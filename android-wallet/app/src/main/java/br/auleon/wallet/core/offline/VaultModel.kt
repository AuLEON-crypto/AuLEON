package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.CanonicalJson
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.toHex
import java.math.BigInteger

/** Client-side vault state (auleon/blockchain/vaults.py, web-wallet offline_vault.js). */
class VaultSlot(
    var cap: Long,
    var collateralLeft: Long,
    var paid: Long = 0,
    var claimedBy: String? = null,
    var key: String = "",
    var compensated: Long = 0,
    val compLeaves: MutableList<String> = ArrayList(),
    val spends: MutableMap<String, String> = LinkedHashMap(),
    val settled: MutableList<String> = ArrayList(),
) {
    fun locked(): Long = (cap - paid) + collateralLeft

    fun noteStateDigest(): String {
        val sortedSpends = spends.entries.sortedBy { it.key }.map { listOf<Any?>(it.key, it.value) }
        val sortedSettled = settled.sorted()
        return Hashing.sha256("AULN-NOTESTATE-V1".toByteArray(Charsets.US_ASCII),
            CanonicalJson.encode(listOf<Any?>(sortedSpends, sortedSettled)).toByteArray(Charsets.US_ASCII)).toHex()
    }

    fun copy(): VaultSlot = VaultSlot(cap, collateralLeft, paid, claimedBy, key, compensated,
        compLeaves.toMutableList(), LinkedHashMap(spends), settled.toMutableList())
}

class VaultState(
    val vaultId: String,
    val refundAddress: String,
    val deviceKey: String,
    val keyType: String,
    val openedHeight: Long,
    val expiresHeight: Long,
    val slots: MutableList<VaultSlot>,
    var state: String = "OPEN",
    var fraud: Boolean = false,
) {
    fun locked(): Long = if (state == "CLOSED") 0 else slots.sumOf { it.locked() }

    fun copy(): VaultState = VaultState(vaultId, refundAddress, deviceKey, keyType, openedHeight, expiresHeight,
        slots.map { it.copy() }.toMutableList(), state, fraud)

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "vault_id" to vaultId, "refund_address" to refundAddress, "device_key" to deviceKey,
        "key_type" to keyType, "opened_height" to openedHeight, "expires_height" to expiresHeight,
        "state" to state, "fraud" to fraud,
        "slots" to slots.map { s ->
            listOf<Any?>(s.cap, s.collateralLeft, s.paid, s.claimedBy, s.compensated,
                s.compLeaves.toList(), s.key, s.spends.entries.sortedBy { it.key }.map { listOf(it.key, it.value) },
                s.settled.toList())
        })

    companion object {
        private fun asLong(v: Any?, field: String): Long = when (v) {
            is Long -> v
            is Int -> v.toLong()
            is String -> v.toLongOrNull() ?: fail("malformed $field")
            else -> fail("malformed $field")
        }

        fun fromMap(d: Any?): VaultState {
            val m = d as? Map<*, *> ?: fail("malformed vault")
            val required = listOf("vault_id", "refund_address", "device_key", "key_type",
                "opened_height", "expires_height", "state", "fraud", "slots")
            if (required.any { it !in m }) fail("malformed vault")
            val rawSlots = m["slots"] as? List<*> ?: fail("malformed vault")
            val slots = rawSlots.map { raw ->
                val r = raw as? List<*> ?: fail("malformed slot")
                if (r.size != 9) fail("malformed slot")
                val cap = asLong(r[0], "slot")
                val col = asLong(r[1], "slot")
                val paid = asLong(r[2], "slot")
                val comp = asLong(r[4], "slot")
                if (cap < 0 || col < 0 || paid < 0 || comp < 0) fail("malformed slot")
                val cb = r[3] as? String
                val leaves = r[5] as? List<*> ?: fail("malformed slot")
                val key = r[6] as? String ?: fail("malformed slot")
                val spendsRaw = r[7] as? List<*> ?: fail("malformed slot")
                val settled = r[8] as? List<*> ?: fail("malformed slot")
                val spends = LinkedHashMap<String, String>()
                for (p in spendsRaw) {
                    val pair = p as? List<*> ?: fail("malformed slot")
                    if (pair.size != 2) fail("malformed slot")
                    spends[pair[0] as String] = pair[1] as String
                }
                VaultSlot(cap, col, paid, cb, key, comp,
                    leaves.map { it as String }.toMutableList(), spends,
                    settled.map { it as String }.toMutableList())
            }
            val state = m["state"]
            if (state != "OPEN" && state != "CLOSED") fail("malformed vault")
            val fraud = m["fraud"]
            if (fraud !is Boolean) fail("malformed vault")
            return VaultState(
                m["vault_id"] as String, m["refund_address"] as String, m["device_key"] as String,
                m["key_type"] as String, asLong(m["opened_height"], "vault"),
                asLong(m["expires_height"], "vault"), slots.toMutableList(), state as String, fraud)
        }
    }
}

data class VaultOpenSpec(
    val deviceKey: String, val keyType: String, val caps: List<Long>, val collateralPct: Int,
    val ttlBlocks: Long, val refundAddress: String, val pop: String, val slotKeys: List<String>,
)

data class ClaimPlan(val slot: Int, val payout: Long, val fromCollateral: Boolean, val voucherHash: String)

data class NoteClaimSpec(val vaultId: String, val slot: Int, val leaf: Int, val hops: List<Hop>)

data class NoteClaimPlan(
    val vaultId: String, val slot: Int, val leafId: String, val leafValue: Long, val payout: Long,
    val address: String, val fromCollateral: Boolean, val newSpends: List<Pair<String, String>>,
)

data class RefundPlan(val total: Long, val fee: Long, val payout: Long, val burn: Long)

object VaultLogic {
    const val MAX_SETTLED_PER_SLOT = 64
    private const val COMMITMENT_HEX_LEN = 64
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val HEX_ANY = Regex("^[0-9a-f]+$")

    fun buildSlots(caps: List<Long>, collateralPct: Int, slotKeys: List<String> = emptyList()): List<VaultSlot> =
        caps.mapIndexed { i, cap ->
            val col = (BigInteger.valueOf(cap).multiply(BigInteger.valueOf(collateralPct.toLong()))
                .add(BigInteger.valueOf(99))).divide(BigInteger.valueOf(100)).longValueExact()
            VaultSlot(cap, col, key = if (slotKeys.isNotEmpty()) slotKeys[i] else "")
        }

    fun parseVaultOpen(payload: Any?, params: OfflineChainParams): VaultOpenSpec {
        val m = payload as? Map<*, *> ?: fail("invalid vault_open payload")
        val base = setOf("device_key", "key_type", "slots", "collateral_pct", "ttl_blocks", "refund_address", "pop")
        val keys = m.keys.map { it as String }.toSet()
        if (keys != base && keys != base + "slot_keys") fail("invalid vault_open payload")
        val kt = m["key_type"]
        if (kt !is String || kt !in Note.KEY_CODES) fail("unsupported device key type")
        val dk = m["device_key"]
        if (dk !is String || dk.length != 2 * Note.KEY_LENGTHS[kt]!! || !HEX_ANY.matches(dk)) fail("invalid device key")
        val rawCaps = m["slots"] as? List<*> ?: fail("number of slots out of range")
        if (rawCaps.isEmpty() || rawCaps.size > params.vaultMaxSlots) fail("number of slots out of range")
        val minV = params.minVoucherValue
        val caps = rawCaps.map { c ->
            val v = when (c) {
                is Long -> c
                is Int -> c.toLong()
                else -> fail("slot cap below the minimum voucher")
            }
            if (v < minV) fail("slot cap below the minimum voucher")
            v
        }
        val pct = (m["collateral_pct"] as? Number)?.toInt() ?: fail("collateral below the network minimum")
        if (pct < params.vaultCollateralMinPct || pct > 1000) fail("collateral below the network minimum")
        val ttl = (m["ttl_blocks"] as? Number)?.toLong() ?: fail("vault TTL outside the allowed range")
        if (ttl < params.vaultTtlMinBlocks || ttl > params.vaultTtlMaxBlocks) fail("vault TTL outside the allowed range")
        val refund = m["refund_address"]
        if (refund !is String || !Address.isValid(refund)) fail("invalid refund address")
        val pop = m["pop"]
        if (pop !is String || pop.length != 2 * Note.SIG_LEN || !HEX_ANY.matches(pop)) fail("malformed proof of possession")
        var slotKeys = emptyList<String>()
        if ("slot_keys" in m) {
            val sk = m["slot_keys"] as? List<*> ?: fail("slot_keys must have one key per slot")
            if (sk.size != caps.size) fail("slot_keys must have one key per slot")
            slotKeys = sk.map {
                if (it !is String || it.length != COMMITMENT_HEX_LEN || !HEX_ANY.matches(it)) {
                    fail("invalid slot key commitment")
                }
                it
            }
            if (slotKeys.toSet().size != slotKeys.size) fail("repeated slot keys")
        }
        val locked = buildSlots(caps, pct).sumOf { it.cap + it.collateralLeft }
        if (locked > params.vaultMaxValue) fail("vault value above the maximum allowed")
        return VaultOpenSpec(dk, kt, caps, pct, ttl, refund, pop, slotKeys)
    }

    fun claimDeadline(vault: VaultState, params: OfflineChainParams): Long =
        vault.expiresHeight + params.claimWindowBlocks

    fun parseClaimPayload(payload: Any?): Voucher {
        val m = payload as? Map<*, *> ?: fail("invalid voucher_claim payload")
        if (m.size != 1 || !m.containsKey("voucher")) fail("invalid voucher_claim payload")
        val h = m["voucher"]
        if (h !is String || h.length != 2 * Voucher.TOTAL_LEN || !HEX_ANY.matches(h)) fail("malformed voucher")
        return Voucher.fromHex(h)
    }

    fun planCompensation(collateralLeft: Long, compensatedTotal: Long, contestedValue: Long,
                         paidLeaves: List<String>, maxEvents: Int, leafId: String, leafValue: Long,
                         minPayout: Long): Long {
        if (leafValue <= 0 || contestedValue <= 0) fail("invalid compensation values")
        if (leafId in paidLeaves) fail("claim already compensated")
        if (paidLeaves.size >= maxEvents) fail("slot compensation limit reached")
        if (collateralLeft <= 0) fail("slot collateral exhausted")
        val room = contestedValue - compensatedTotal
        if (room <= 0) fail("compensation limit for the contested value reached")
        val payout = minOf(leafValue, collateralLeft, room)
        if (payout < minPayout) fail("compensation below the minimum")
        return payout
    }

    fun planClaim(vault: VaultState, v: Voucher, params: OfflineChainParams, height: Long? = null): ClaimPlan {
        if (!bytesEq(v.chainIdHash, chainIdHash(params.chainId))) fail("voucher from another network")
        if (vault.state != "OPEN") fail("vault already closed")
        if (height != null && height > claimDeadline(vault, params)) fail("claim deadline passed")
        if (v.slot < 0 || v.slot >= vault.slots.size) fail("nonexistent slot")
        val slot = vault.slots[v.slot]
        if (slot.key.isNotEmpty()) fail("a slot with its own key can only be settled by note (note_claim)")
        val minV = params.minVoucherValue
        if (v.amount < minV || v.amount > slot.cap) fail("voucher value outside the slot's limits")
        if (!verifyDeviceSignature(vault.keyType, hexToBytesStrict(vault.deviceKey), v.signature, v.signingMessage())) {
            fail("invalid voucher signature")
        }
        val vh = v.hash
        if (slot.claimedBy.isNullOrEmpty()) return ClaimPlan(v.slot, v.amount, false, vh)
        if (slot.claimedBy == vh) fail("voucher already settled")
        val minPayout = maxOf(minV, params.minFee + 1)
        val payout = planCompensation(slot.collateralLeft, slot.compensated, slot.cap, slot.compLeaves,
            params.maxCompensationsPerSlot, vh, v.amount, minPayout)
        return ClaimPlan(v.slot, payout, true, vh)
    }

    fun applyClaim(vault: VaultState, plan: ClaimPlan): VaultState {
        val next = vault.copy()
        val slot = next.slots[plan.slot]
        if (plan.fromCollateral) {
            slot.collateralLeft -= plan.payout
            slot.compensated += plan.payout
            slot.compLeaves.add(plan.voucherHash)
            next.fraud = true
        } else {
            slot.paid = plan.payout
            slot.claimedBy = plan.voucherHash
        }
        return next
    }

    fun parseNoteClaim(payload: Any?): NoteClaimSpec {
        val m = payload as? Map<*, *> ?: fail("invalid note_claim payload")
        val keys = setOf("vault_id", "slot", "leaf", "hops")
        if (m.keys.map { it as String }.toSet() != keys) fail("invalid note_claim payload")
        val vid = m["vault_id"]
        if (vid !is String || !HEX64.matches(vid)) fail("invalid vault_id")
        val slot = (m["slot"] as? Number)?.toInt() ?: fail("invalid slot")
        if (slot < 0 || slot >= 65536) fail("invalid slot")
        val leaf = (m["leaf"] as? Number)?.toInt() ?: fail("invalid leaf")
        if (leaf < 0 || leaf >= Note.MAX_OUTPUTS) fail("invalid leaf")
        val raw = m["hops"] as? List<*> ?: fail("invalid chain of hops")
        if (raw.isEmpty() || raw.size > Note.MAX_HOPS) fail("invalid chain of hops")
        val hops = raw.map { h ->
            val hm = h as? Map<*, *> ?: fail("malformed hop")
            if (hm.keys.map { it as String }.toSet() != setOf("tx", "key_type", "pubkey", "sig")) fail("malformed hop")
            Hop.fromMap(hm + ("att" to null))
        }
        return NoteClaimSpec(vid, slot, leaf, hops)
    }

    fun planNoteClaim(vault: VaultState, spec: NoteClaimSpec, params: OfflineChainParams,
                      height: Long? = null): NoteClaimPlan {
        if (vault.state != "OPEN") fail("vault already closed")
        if (height != null && height > claimDeadline(vault, params)) fail("claim deadline passed")
        if (spec.slot < 0 || spec.slot >= vault.slots.size) fail("nonexistent slot")
        val slot = vault.slots[spec.slot]
        if (slot.key.isEmpty()) fail("slot without its own key: use voucher_claim")
        val chk = verifyHopChain(spec.hops, chainIdHash(params.chainId), vault.vaultId, spec.slot, slot.cap,
            vault.keyType, slot.key, spec.leaf)
        if (chk.leaf.kind != Note.KIND_ADDRESS) fail("only an address-type leaf can be settled")
        val floor = maxOf(params.minVoucherValue, params.minFee + 1)
        if (chk.leaf.value < floor) fail("leaf value below the minimum settleable amount")
        val lid = chk.leafId.toHex()
        if (lid in slot.settled || lid in slot.compLeaves) fail("leaf already settled")
        val address = Address.fromHash(chk.leaf.owner)
        val conflict = chk.links.any { (note, txid) -> slot.spends[note]?.let { it != txid } == true }
        if (!conflict) {
            if (slot.settled.size >= MAX_SETTLED_PER_SLOT) fail("slot limit of settled leaves reached")
            if (slot.paid + chk.leaf.value > slot.cap) fail("settlement exceeds the slot's value")
            val newSpends = chk.links.filter { (note, _) -> !slot.spends.containsKey(note) }
            return NoteClaimPlan(vault.vaultId, spec.slot, lid, chk.leaf.value, chk.leaf.value, address, false, newSpends)
        }
        val payout = planCompensation(slot.collateralLeft, slot.compensated, slot.cap, slot.compLeaves,
            params.maxCompensationsPerSlot, lid, chk.leaf.value, floor)
        return NoteClaimPlan(vault.vaultId, spec.slot, lid, chk.leaf.value, payout, address, true, emptyList())
    }

    fun applyNoteClaim(vault: VaultState, plan: NoteClaimPlan): VaultState {
        val next = vault.copy()
        val slot = next.slots[plan.slot]
        if (plan.fromCollateral) {
            slot.collateralLeft -= plan.payout
            slot.compensated += plan.payout
            slot.compLeaves.add(plan.leafId)
            next.fraud = true
        } else {
            slot.paid += plan.payout
            slot.settled.add(plan.leafId)
            for ((note, txid) in plan.newSpends) slot.spends[note] = txid
            slot.claimedBy = slot.noteStateDigest()
        }
        return next
    }

    fun planRefund(vault: VaultState, params: OfflineChainParams, height: Long? = null): RefundPlan {
        if (vault.state != "OPEN") fail("vault already closed")
        if (height != null && height <= claimDeadline(vault, params)) fail("claims window still open")
        val capLeft = vault.slots.sumOf { it.cap - it.paid }
        val col = vault.slots.sumOf { it.collateralLeft }
        val burn = if (vault.fraud) col else 0L
        val total = capLeft + if (vault.fraud) 0L else col
        val fee = minOf(total, params.minFee)
        return RefundPlan(total, fee, total - fee, burn)
    }

    fun parseRefundPayload(payload: Any?): String {
        val m = payload as? Map<*, *> ?: fail("invalid vault_refund payload")
        if (m.size != 1 || !m.containsKey("vault_id")) fail("invalid vault_refund payload")
        val vid = m["vault_id"]
        if (vid !is String || !HEX64.matches(vid)) fail("invalid vault_id")
        return vid
    }

    // ---------------------------------------------------------------- transaction builders
    private fun output(value: Long, address: String): Map<String, Any?> =
        linkedMapOf("value" to value, "address" to address)

    private fun txBody(chainId: String, kind: String, payload: Map<String, Any?>,
                       outputs: List<Map<String, Any?>>): Map<String, Any?> =
        Vaults.txBody(chainId, emptyList(), outputs, kind, payload)

    fun buildVoucherClaimTx(voucher: Voucher, vault: VaultState, params: OfflineChainParams): Map<String, Any?> {
        val plan = planClaim(vault, voucher, params, null)
        val value = plan.payout - params.minFee
        if (value <= 0) fail("claim does not cover the fee")
        return txBody(params.chainId, "voucher_claim", Vaults.voucherClaimPayload(voucher),
            listOf(output(value, voucher.receiverAddress)))
    }

    fun buildNoteClaimTx(payment: OfflinePayment, vault: VaultState, params: OfflineChainParams): Map<String, Any?> {
        val payload = Vaults.noteClaimPayload(vault.vaultId, payment)
        val spec = parseNoteClaim(payload)
        val plan = planNoteClaim(vault, spec, params, null)
        val value = plan.payout - params.minFee
        if (value <= 0) fail("claim does not cover the fee")
        return txBody(params.chainId, "note_claim", payload, listOf(output(value, plan.address)))
    }

    fun buildVaultRefundTx(vault: VaultState, params: OfflineChainParams): Map<String, Any?> {
        val plan = planRefund(vault, params, null)
        val outputs = if (plan.payout > 0) listOf(output(plan.payout, vault.refundAddress)) else emptyList()
        return txBody(params.chainId, "vault_refund", linkedMapOf("vault_id" to vault.vaultId), outputs)
    }
}
