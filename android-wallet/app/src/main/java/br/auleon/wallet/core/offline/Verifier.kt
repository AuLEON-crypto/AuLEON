package br.auleon.wallet.core.offline

import br.auleon.wallet.core.toHex
import java.math.BigInteger

/** Sentinel: no fixed value cap (bounded only by the vault slot's real value). */
const val VALUE_CAP_NONE: Long = Long.MAX_VALUE

/** Receiver limits (off-chain policy, identical to auleon/offline/verifier.py).
 *  By default there is no fixed value cap; an explicit cap can still be configured in Receiver policy. */
data class ReceiverPolicy(
    val maxHopsSoftware: Int = 1,
    val maxHopsHardware: Int = 3,
    val maxValueSoftware: Long = VALUE_CAP_NONE,
    val maxValueHardware: Long = VALUE_CAP_NONE,
    val marginHours: Long = 48,
    val minMarginBlocks: Long? = null,
    val rejectFraudVault: Boolean = true,
    val powConfirmations: Int = 6,
) {
    fun marginBlocks(params: OfflineChainParams): Long {
        val fixed = minMarginBlocks
        if (fixed != null) return fixed
        val num = marginHours * 3600
        val t = params.targetBlockTime
        return (num + t - 1) / t
    }
}

/** Local memory: which offline transaction this receiver has already seen spend each note. */
class SeenNotes(entries: Map<String, String> = emptyMap()) {
    private val spent = LinkedHashMap<String, String>().also { it.putAll(entries) }

    fun check(hops: List<Hop>) {
        for (h in hops) {
            val key = h.tx.inputNote.toHex()
            val prev = spent[key]
            if (prev != null && prev != h.tx.txid.toHex()) {
                fail("this note has already been seen spent in another way (possible double spend)")
            }
        }
    }

    fun record(hops: List<Hop>) {
        for (h in hops) {
            val key = h.tx.inputNote.toHex()
            if (!spent.containsKey(key)) spent[key] = h.tx.txid.toHex()
        }
    }

    fun toMap(): Map<String, String> = LinkedHashMap(spent)
}

/** Local memory: which voucher hash this receiver has already seen for each (vault, slot). */
class SeenVouchers(entries: Map<String, String> = emptyMap()) {
    private val seen = LinkedHashMap<String, String>().also { it.putAll(entries) }

    fun check(vaultId: String, slot: Int, hash: String) {
        val prev = seen["$vaultId:$slot"]
        if (prev != null && prev != hash) fail("this slot has already been seen spent in another way (possible double spend)")
    }

    fun record(vaultId: String, slot: Int, hash: String) {
        seen["$vaultId:$slot"] = hash
    }

    fun toMap(): Map<String, String> = LinkedHashMap(seen)
}

class VerifiedPayment(
    val status: String,
    val vaultId: String,
    val slot: Int,
    val depth: Int,
    val level: String,
    val hopLevels: List<String>,
    val value: Long,
    val leafKind: Int,
    val requestId: String,
    val txids: List<String>,
    val deadlineBlocks: Long,
    val checkpointHeight: Long,
    val checkpointHash: String,
    val hops: List<Hop>,
    val kind: String = "note",
)

class VerifiedVoucher(
    val status: String,
    val vaultId: String,
    val slot: Int,
    val depth: Int,
    val level: String,
    val value: Long,
    val requestId: String,
    val voucherHash: String,
    val deadlineBlocks: Long,
    val checkpointHeight: Long,
    val checkpointHash: String,
    val kind: String = "voucher",
)

class OfflineVerifier(
    val params: OfflineChainParams,
    roots: List<ByteArray>,
    val revoked: Set<String> = emptySet(),
    val policy: ReceiverPolicy = ReceiverPolicy(),
    val seen: SeenNotes = SeenNotes(),
    val checkpoints: CheckpointStore = CheckpointStore(),
    val seenVouchers: SeenVouchers = SeenVouchers(),
) {
    private val roots: List<ByteArray> = roots.map { it.copyOf() }

    private fun hopLevel(hop: Hop, expectedChallenge: ByteArray?, now: Long): String {
        val att = hop.attestation ?: return "software"
        return try {
            val res = verifyAttestation(att, roots, now, revoked,
                expectPubkey = hop.pubkey.toHex(), expectKeyType = hop.keyType,
                expectChallenge = expectedChallenge?.toHex())
            if (res.isHardware) "hardware" else "software"
        } catch (e: OfflineValidationException) {
            "software"
        }
    }

    fun verify(payment: Any?, now: Long, myKey: Pair<String, ByteArray>? = null,
               myAddress: String? = null, requestId: ByteArray? = null): VerifiedPayment {
        if ((myKey == null) == (myAddress == null)) {
            fail("provide exactly one: note key or the recipient's address")
        }
        val pay = if (payment is OfflinePayment) payment else OfflinePayment.fromMap(payment)

        // 1. vault and slot (proof + policy)
        val vs = verifyVaultProof(pay.proof, params, minCheckpointHeight = checkpoints.minHeight(),
            powMaxTarget = checkpoints.powMaxTarget, powConfirmations = policy.powConfirmations, now = now,
            anchor = checkpoints.anchor())
        if (vs.state != "OPEN") fail("vault closed")
        if (vs.fraud && policy.rejectFraudVault) fail("vault marked as fraudulent")
        if (vs.slot != pay.slot) fail("the proof is for another slot")
        if (vs.claimed || vs.paid != 0L || vs.compensated != 0L) {
            fail("the slot was already occupied at the checkpoint")
        }
        if (vs.slotKey.isEmpty()) {
            fail("slot without its own key: notes require a vault with slot_keys (use voucher)")
        }
        val deadline = blocksUntilClaimDeadline(vs, now, params)
        if (deadline < policy.marginBlocks(params)) {
            fail("little time left to settle (insufficient margin)")
        }

        // 2. chain of hops
        val chash = chainIdHash(params.chainId)
        var expectedNote = Note.rootNoteId(vs.vaultId, vs.slot)
        var expectedValue = vs.cap
        var ownerCommit: ByteArray? = null
        val levels = ArrayList<String>()
        var prevHop: Hop? = null
        for ((i, hop) in pay.hops.withIndex()) {
            val tx = hop.tx
            if (!bytesEq(tx.chainHash, chash) || tx.vaultId != vs.vaultId) {
                fail("hop from another network or another vault")
            }
            if (!bytesEq(tx.inputNote, expectedNote) || tx.inputValue != expectedValue) {
                fail("hop does not spend the expected note (broken chain or different value)")
            }
            if (tx.outputs.sumOf { it.value } != tx.inputValue) fail("value is not conserved in the hop")
            val ownerOk: Boolean = if (i == 0) {
                hop.keyType == vs.keyType && hop.keyType in Note.KEY_CODES &&
                    hop.pubkey.size == Note.KEY_LENGTHS[hop.keyType] &&
                    Note.ownerCommitment(hop.keyType, hop.pubkey).toHex() == vs.slotKey
            } else {
                bytesEq(Note.ownerCommitment(hop.keyType, hop.pubkey), ownerCommit!!)
            }
            if (!ownerOk) fail("the key that signed is not the owner of the spent note")
            if (!verifyDeviceSignature(hop.keyType, hop.pubkey, hop.signature, tx.signingMessage())) {
                fail("invalid hop signature")
            }
            levels.add(hopLevel(hop, prevHop?.tx?.requestId, now))
            if (i + 1 < pay.hops.size) {
                val nxt = pay.hops[i + 1].tx
                var j = -1
                for (k in tx.outputs.indices) {
                    if (bytesEq(Note.childNoteId(tx.txid, k), nxt.inputNote)) { j = k; break }
                }
                if (j < 0 || tx.outputs[j].kind != Note.KIND_NOTE || tx.outputs[j].value != nxt.inputValue) {
                    fail("the next hop does not spend a note output of the previous hop")
                }
                expectedNote = nxt.inputNote
                expectedValue = nxt.inputValue
                ownerCommit = tx.outputs[j].owner
            }
            prevHop = hop
        }

        // 3. the leaf is MINE
        val last = pay.hops.last().tx
        if (pay.leaf < 0 || pay.leaf >= last.outputs.size) fail("leaf index outside the last hop")
        val leaf = last.outputs[pay.leaf]
        if (myKey != null) {
            if (leaf.kind != Note.KIND_NOTE ||
                !bytesEq(leaf.owner, Note.ownerCommitment(myKey.first, myKey.second))) {
                fail("the leaf is not a note of my key")
            }
        } else {
            if (leaf.kind != Note.KIND_ADDRESS || !bytesEq(leaf.owner, Note.addressOwner(myAddress!!))) {
                fail("the leaf is not an output to my address")
            }
        }
        if (requestId != null && !bytesEq(last.requestId, requestId)) {
            fail("request_id does not match my request")
        }

        // 4. effective level, depth and cap
        val level = if (levels.all { it == "hardware" }) "hardware" else "software"
        val depth = pay.hops.size
        val maxHops = if (level == "hardware") policy.maxHopsHardware else policy.maxHopsSoftware
        if (depth > maxHops) fail("depth $depth above the maximum of $maxHops for $level level")
        val cap = if (level == "hardware") policy.maxValueHardware else policy.maxValueSoftware
        if (cap < VALUE_CAP_NONE) {
            val maxUnits = BigInteger.valueOf(cap).multiply(BigInteger.TEN.pow(params.decimals))
            if (BigInteger.valueOf(leaf.value) > maxUnits) fail("value above the $level level cap")
        }

        // 5. local memory (double spend seen by this receiver)
        seen.check(pay.hops)
        return VerifiedPayment("RECEIVED_OFFLINE", vs.vaultId, vs.slot, depth, level, levels, leaf.value,
            leaf.kind, last.requestId.toHex(), pay.hops.map { it.tx.txid.toHex() }, deadline,
            vs.checkpointHeight, vs.checkpointHash, pay.hops)
    }

    /** Writes to local memory (write-ahead) BEFORE confirming receipt to the payer. */
    fun accept(verified: VerifiedPayment) {
        seen.record(verified.hops)
        checkpoints.observe(verified.checkpointHeight, verified.checkpointHash,
            strict = params.consensus == "poa")
    }

    fun accept(verified: VerifiedVoucher) {
        seenVouchers.record(verified.vaultId, verified.slot, verified.voucherHash)
        checkpoints.observe(verified.checkpointHeight, verified.checkpointHash,
            strict = params.consensus == "poa")
    }

    /** Offline verification of a voucher payment (voucher + vault proof), docs/offline-payments.md §8. */
    fun verifyVoucher(voucherHex: String, proof: Any?, now: Long, myAddress: String,
                      requestId: ByteArray? = null, expectedAmount: Long? = null): VerifiedVoucher =
        verifyVoucher(Voucher.fromHex(voucherHex), proof, now, myAddress, requestId, expectedAmount)

    fun verifyVoucher(voucher: Voucher, proof: Any?, now: Long, myAddress: String,
                      requestId: ByteArray? = null, expectedAmount: Long? = null): VerifiedVoucher {
        val v = voucher
        val vs = verifyVaultProof(proof, params, minCheckpointHeight = checkpoints.minHeight(),
            powMaxTarget = checkpoints.powMaxTarget, powConfirmations = policy.powConfirmations, now = now,
            anchor = checkpoints.anchor())
        if (vs.state != "OPEN") fail("vault closed")
        if (vs.fraud && policy.rejectFraudVault) fail("vault marked as fraudulent")
        if (vs.slot != v.slot) fail("the proof is for another slot")
        if (vs.claimed || vs.paid != 0L || vs.compensated != 0L) fail("the slot was already occupied at the checkpoint")
        if (vs.slotKey.isNotEmpty()) fail("a slot with its own key can only be settled by note (note_claim)")
        val deadline = blocksUntilClaimDeadline(vs, now, params)
        if (deadline < policy.marginBlocks(params)) fail("little time left to settle (insufficient margin)")
        if (!bytesEq(v.chainIdHash, chainIdHash(params.chainId))) fail("voucher from another network")
        if (v.vaultId != vs.vaultId) fail("voucher is for another vault")
        if (!bytesEq(v.receiverHash, br.auleon.wallet.core.Address.toHash(myAddress))) fail("voucher is for another receiver")
        if (requestId != null && !bytesEq(v.requestId, requestId)) fail("request_id does not match my request")
        if (expectedAmount != null && v.amount != expectedAmount) fail("voucher value does not match the agreed amount")
        val minVoucher = params.minVoucherValue
        if (v.amount < minVoucher || v.amount > vs.cap) fail("voucher value outside the slot's limits")
        if (!verifyDeviceSignature(vs.keyType, hexToBytesStrict(vs.deviceKey), v.signature, v.signingMessage())) {
            fail("invalid voucher signature")
        }
        val vh = v.hash
        seenVouchers.check(vs.vaultId, vs.slot, vh)
        return VerifiedVoucher("RECEIVED_OFFLINE", vs.vaultId, vs.slot, 1, "software", v.amount,
            v.requestId.toHex(), vh, deadline, vs.checkpointHeight, vs.checkpointHash)
    }
}
