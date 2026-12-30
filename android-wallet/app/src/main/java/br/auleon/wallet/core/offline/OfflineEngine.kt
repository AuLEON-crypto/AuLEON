package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.CanonicalJson
import br.auleon.wallet.core.HdWallet
import br.auleon.wallet.core.Node
import br.auleon.wallet.core.Units
import br.auleon.wallet.core.WalletEngine
import br.auleon.wallet.core.hexToBytes
import br.auleon.wallet.core.toHex
import java.math.BigInteger
import java.security.SecureRandom

sealed class OfflineSource {
    data class VaultSlot(val vaultId: String, val slot: Int) : OfflineSource()
    data class ReceivedNote(val receiptId: String) : OfflineSource()
}

data class GeneratedPayment(
    val payload: Map<String, Any?>,
    val kind: String,
    val depth: Int,
    val level: String,
    val amount: Long,
    val changeAmount: Long?,
    val requestAddress: String,
    val requestId: String,
    val vaultId: String,
    val slot: Int,
    val deadlineBlocks: Long,
    val voucherHash: String? = null,
)

data class ProofSyncResult(val height: Long, val prepared: Int, val failed: Int, val missing: List<String>)

/**
 * Offline wallet workflow engine (pure JVM, no Android): vault opening, request creation,
 * receiving/verification, offline voucher/note issuance with write-ahead journal, claims,
 * reconciliation/refund, policy and cached proofs/params.
 */
class OfflineEngine(
    private val hd: HdWallet,
    private val node: Node,
    private val repo: OfflineRepository,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val randomBytes: (Int) -> ByteArray = { n -> ByteArray(n).also { SecureRandom().nextBytes(it) } },
) {
    private val nowSec: Long get() = nowMs() / 1000

    // ------------------------------------------------------------------ params (cached)
    private fun paramsToMap(p: OfflineChainParams): Map<String, Any?> = linkedMapOf(
        "chainId" to p.chainId, "decimals" to p.decimals.toLong(), "minFee" to p.minFee,
        "minFeePerByte" to p.minFeePerByte, "minVoucher" to p.minVoucher, "maxSupply" to p.maxSupply,
        "targetBlockTime" to p.targetBlockTime, "claimWindowBlocks" to p.claimWindowBlocks,
        "vaultMaxSlots" to p.vaultMaxSlots.toLong(), "vaultCollateralMinPct" to p.vaultCollateralMinPct.toLong(),
        "vaultTtlMinBlocks" to p.vaultTtlMinBlocks, "vaultTtlMaxBlocks" to p.vaultTtlMaxBlocks,
        "vaultMaxValue" to p.vaultMaxValue, "maxCompensationsPerSlot" to p.maxCompensationsPerSlot.toLong(),
        "consensus" to p.consensus, "powLimit" to p.powLimit,
        "powRetargetInterval" to p.powRetargetInterval.toLong(), "maxFutureDrift" to p.maxFutureDrift,
        "authorities" to p.authorities)

    private fun paramsFromMap(m: Map<*, *>): OfflineChainParams {
        fun l(k: String) = (m[k] as? Number)?.toLong() ?: fail("cached params missing $k")
        fun i(k: String) = (m[k] as? Number)?.toInt() ?: fail("cached params missing $k")
        fun s(k: String) = m[k] as? String ?: fail("cached params missing $k")
        return OfflineChainParams(
            chainId = s("chainId"), decimals = i("decimals"), minFee = l("minFee"),
            minFeePerByte = l("minFeePerByte"), minVoucher = l("minVoucher"), maxSupply = l("maxSupply"),
            targetBlockTime = l("targetBlockTime"), claimWindowBlocks = l("claimWindowBlocks"),
            vaultMaxSlots = i("vaultMaxSlots"), vaultCollateralMinPct = i("vaultCollateralMinPct"),
            vaultTtlMinBlocks = l("vaultTtlMinBlocks"), vaultTtlMaxBlocks = l("vaultTtlMaxBlocks"),
            vaultMaxValue = l("vaultMaxValue"), maxCompensationsPerSlot = i("maxCompensationsPerSlot"),
            consensus = s("consensus"), powLimit = s("powLimit"), powRetargetInterval = i("powRetargetInterval"),
            maxFutureDrift = l("maxFutureDrift"),
            authorities = (m["authorities"] as? List<*>)?.map { it as String } ?: emptyList())
    }

    fun params(): OfflineChainParams {
        return try {
            val p = OfflineChain.offlineParamsOf(node.params())
            repo.update { it.copy(offlineParamsJson = CanonicalJson.encode(paramsToMap(p))) }
            p
        } catch (e: Exception) {
            val cached = repo.state.offlineParamsJson ?: throw e
            val parsed = Transport.parsePayloadText(cached) as? Map<*, *> ?: throw e
            paramsFromMap(parsed)
        }
    }

    // ------------------------------------------------------------------ keys / policy / verifier
    fun keyring(): OfflineKeyring = OfflineKeyring(hd.masterCopy(), repo.state.offlineKeyIndex)

    fun keyAt(index: Int): OfflineKey = deriveOfflineKey(hd.masterCopy(), index)

    fun policy(): ReceiverPolicy = repo.state.policy.toReceiverPolicy()

    fun makeVerifier(p: OfflineChainParams, policy: ReceiverPolicy = policy()): OfflineVerifier {
        val roots = repo.state.policy.roots.map { hexToBytesStrict(it) }
        val cp = repo.state.checkpoints[p.chainId]
        val store = CheckpointStore(cp?.height ?: 0, cp?.hash ?: "",
            cp?.powMaxTarget?.let { try { BigInteger(it) } catch (e: Exception) { null } },
            cp?.anchorHeight, cp?.anchorHash ?: "")
        return OfflineVerifier(p, roots, policy = policy,
            seen = SeenNotes(repo.state.seenNotes), checkpoints = store,
            seenVouchers = SeenVouchers(repo.state.seenVouchers))
    }

    private fun persistVerifier(v: OfflineVerifier, chainId: String) {
        val cp = CheckpointRecord(v.checkpoints.height, v.checkpoints.hash, v.checkpoints.powMaxTarget?.toString(),
            v.checkpoints.anchorHeight, v.checkpoints.anchorHash)
        repo.update { s ->
            s.copy(
                seenNotes = v.seen.toMap(), seenVouchers = v.seenVouchers.toMap(),
                checkpoints = s.checkpoints + (chainId to cp))
        }
    }

    fun updatePolicy(config: ReceiverPolicyConfig) = repo.update { it.copy(policy = config) }

    // ------------------------------------------------------------------ receive requests
    fun createRequest(chainId: String, address: String, amount: String? = null): OfflineRequestRecord {
        if (!Address.isValid(address)) fail("invalid receiver address")
        val kr = keyring()
        val key = kr.allocate()
        repo.update { it.copy(offlineKeyIndex = kr.nextIndex) }
        val rid = randomBytes(16)
        val rec = OfflineRequestRecord(
            id = rid.toHex(), chainId = chainId, requestId = rid.toHex(), keyIndex = key.index,
            ownerCommitment = key.commitment, address = address,
            amount = amount?.trim()?.takeIf { it.isNotEmpty() }, createdAt = nowMs(), status = "PENDING")
        repo.addRequest(rec)
        return rec
    }

    fun updateRequestAmount(id: String, amount: String?) = repo.updateRequest(id) {
        it.copy(amount = amount?.trim()?.takeIf { v -> v.isNotEmpty() })
    }

    fun requestPayload(rec: OfflineRequestRecord): Map<String, Any?> = Transport.makeOfflineRequest(
        rec.chainId, rec.address, rec.ownerCommitment, rec.requestId.hexToBytes(), rec.amount)

    // ------------------------------------------------------------------ receive / verify payment
    fun verifyIncoming(payloadObj: Any?, explicitRequestId: String? = null): OfflineReceiptRecord {
        val parsed = Transport.parsePaymentPayload(payloadObj)
        val p = params()
        val chainId = p.chainId
        val payment = if (parsed.kind == "note") parsed.payment!! else null
        val voucher = if (parsed.kind == "voucher") Voucher.fromHex(parsed.voucherHex!!) else null
        val reqIdBytes = payment?.let { it.hops.last().tx.requestId } ?: voucher!!.requestId
        val reqIdHex = reqIdBytes.toHex()
        val matches = repo.state.requests.filter { it.chainId == chainId && it.requestId == reqIdHex }
        val req = (if (explicitRequestId != null) repo.state.requests.firstOrNull { it.id == explicitRequestId } else null)
            ?: matches.firstOrNull { it.status == "PENDING" } ?: matches.firstOrNull()
            ?: fail("no matching receive request on this device for request_id ${reqIdHex.take(12)}…")
        if (req.requestId != reqIdHex) fail("request_id does not match my request")
        val pol = policy()
        val verifier = makeVerifier(p, pol)
        val now = nowSec
        val receipt: OfflineReceiptRecord
        if (parsed.kind == "voucher") {
            val expected = req.amount?.trim()?.takeIf { it.isNotEmpty() }?.let {
                Units.parse(it) ?: fail("invalid requested amount")
            }
            val verified = verifier.verifyVoucher(voucher!!, parsed.proof!!, now, req.address, reqIdBytes, expected)
            verifier.accept(verified)
            persistVerifier(verifier, chainId)
            val payloadJson = Transport.stringifyPayload(Transport.makeVoucherEnvelope(parsed.voucherHex!!, parsed.proof))
            val id = "voucher:${verified.vaultId}:${verified.slot}:${verified.voucherHash}"
            receipt = OfflineReceiptRecord(
                id = id, kind = "voucher", chainId = chainId, vaultId = verified.vaultId, slot = verified.slot,
                amount = verified.value, requestId = reqIdHex, keyIndex = req.keyIndex, myAddress = req.address,
                payloadJson = payloadJson, leafKind = null, depth = 1, level = "software",
                deadlineBlocks = verified.deadlineBlocks, checkpointHeight = verified.checkpointHeight,
                checkpointHash = verified.checkpointHash, status = OfflineStatus.RECEIVED_OFFLINE,
                receivedAt = nowMs(), voucherHash = verified.voucherHash)
        } else {
            val key = keyAt(req.keyIndex)
            val expected = req.amount?.trim()?.takeIf { it.isNotEmpty() }?.let {
                Units.parse(it) ?: fail("invalid requested amount")
            }
            val verified = verifier.verify(payment!!, now, myKey = "mldsa44" to key.publicKey, requestId = reqIdBytes)
            if (expected != null && verified.value != expected) fail("payment value does not match the requested amount")
            verifier.accept(verified)
            persistVerifier(verifier, chainId)
            val id = "note:${verified.vaultId}:${verified.slot}:${verified.txids[0]}"
            receipt = OfflineReceiptRecord(
                id = id, kind = "note", chainId = chainId, vaultId = verified.vaultId, slot = verified.slot,
                amount = verified.value, requestId = reqIdHex, keyIndex = req.keyIndex, myAddress = req.address,
                payloadJson = Transport.stringifyPayload(payment.toMap()), leafKind = verified.leafKind,
                depth = verified.depth, level = verified.level, deadlineBlocks = verified.deadlineBlocks,
                checkpointHeight = verified.checkpointHeight, checkpointHash = verified.checkpointHash,
                status = OfflineStatus.RECEIVED_OFFLINE, receivedAt = nowMs())
        }
        repo.addReceipt(receipt)
        repo.updateRequest(req.id) { it.copy(status = "FULFILLED", receiptId = receipt.id) }
        return receipt
    }

    // ------------------------------------------------------------------ open vault
    fun openVault(walletEngine: WalletEngine, caps: List<Long>, collateralPct: Int, ttlBlocks: Long,
                  refundAddress: String, noteMode: Boolean): String {
        val p = params()
        if (caps.isEmpty() || caps.size > minOf(8, p.vaultMaxSlots)) fail("invalid number of slots")
        val minV = p.minVoucherValue
        if (caps.any { it < minV }) fail("slot cap below the minimum voucher (${Units.format(minV)} AULN)")
        if (collateralPct < p.vaultCollateralMinPct || collateralPct > 1000) fail("collateral percentage outside the allowed range")
        if (ttlBlocks < p.vaultTtlMinBlocks || ttlBlocks > p.vaultTtlMaxBlocks) fail("TTL outside the allowed range")
        if (!Address.isValid(refundAddress)) fail("invalid refund address")
        val slots = Vaults.buildSlots(caps, collateralPct)
        val locked = slots.sumOf { it.first + it.second }
        if (locked > p.vaultMaxValue) fail("vault value above the network maximum")
        val kr = keyring()
        val deviceKey = kr.allocate()
        val slotKeys = if (noteMode) List(caps.size) { kr.allocate() } else emptyList()
        val utxos = walletEngine.spendableUtxos()
        if (utxos.isEmpty()) fail("no spendable coins: refresh while online and wait for confirmations")
        // Owner keys for the vault_open inputs are the HD keys that own the source UTXOs (same
        // namespace as the address), never the AULN-OFFLINE-V1/ offline keys: using an offline key
        // here fails validation with "key does not correspond to the output's owner".
        val tx = Vaults.buildVaultOpenFor(
            { address ->
                walletEngine.keyIndexForAddress(address)?.let { OfflineKeyPair(hd.key(it).seed) }
            },
            walletEngine.receiveAddress(), utxos, deviceKey.signer(), caps, collateralPct, ttlBlocks,
            refundAddress, p, slotKeys = slotKeys.map { it.publicHex })
        val body = LinkedHashMap(tx)
        @Suppress("UNCHECKED_CAST")
        val inputs = (tx["inputs"] as List<Map<String, Any?>>).map {
            linkedMapOf<String, Any?>("txid" to it["txid"], "index" to it["index"], "pubkey" to it["pubkey"])
        }
        body["inputs"] = inputs
        val expectedTxid = Vaults.txidOf(body)
        val txid = node.submit(CanonicalJson.encode(tx))
        if (txid != expectedTxid) fail("node returned an unexpected txid")
        // Only consume offline key indices after the node accepted the vault_open.
        val record = OfflineVaultRecord(
            vaultId = txid, chainId = p.chainId, refundAddress = refundAddress,
            deviceKeyHex = deviceKey.publicHex, keyType = deviceKey.keyType, deviceKeyIndex = deviceKey.index,
            caps = caps, collateralPct = collateralPct, ttlBlocks = ttlBlocks, noteSlots = noteMode,
            slotKeyIndices = slotKeys.map { it.index }, slotKeys = slotKeys.map { it.commitment },
            createdAt = nowMs(), state = "OPEN", fraud = false)
        repo.update { s ->
            s.copy(offlineKeyIndex = kr.nextIndex,
                vaults = listOf(record) + s.vaults.filter { it.vaultId != record.vaultId })
        }
        return txid
    }

    // ------------------------------------------------------------------ proofs sync
    fun prepareProofs(onProgress: ((Long, Long) -> Unit)? = null): ProofSyncResult {
        val p = params()
        val policy = policy()
        val status = node.status()
        val height = status.height
        val k = if (p.consensus == "pow") policy.powConfirmations else Proofs.POW_MIN_CONFIRMATIONS
        // AULN-001: remember the node's tip as trust anchor and next_target as target bound when online.
        if (p.consensus == "pow" && status.tip.isNotEmpty() && status.nextTarget.isNotEmpty()) {
            try {
                val target = BigInteger(status.nextTarget, 16)
                val prev = repo.state.checkpoints[p.chainId]
                val newer = prev?.anchorHeight == null || status.height >= prev.anchorHeight!!
                repo.update { s ->
                    s.copy(checkpoints = s.checkpoints + (p.chainId to CheckpointRecord(
                        prev?.height ?: 0, prev?.hash ?: "", target.toString(),
                        if (newer) status.height else prev?.anchorHeight,
                        if (newer) status.tip else prev?.anchorHash ?: "")))
                }
            } catch (e: Exception) { /* malformed status: ignore */ }
        }
        var prepared = 0
        var failed = 0
        val missing = ArrayList<String>()
        val local = repo.state.vaults.filter { it.chainId == p.chainId }
        var replayTried = false
        var replayView: OfflineChain.ChainView? = null
        // Replay fallback is only allowed for short chains (<= 5000 blocks) and only when the proof endpoint fails.
        fun replay(): OfflineChain.ChainView? {
            if (!replayTried) {
                replayTried = true
                if (height <= 5000L) {
                    replayView = try { OfflineChain.fetchChainView(node, 5000L, onProgress) } catch (e: Exception) { null }
                }
            }
            return replayView
        }
        for (rec in local) {
            val meta = try { node.vault(rec.vaultId)?.let { VaultState.fromMap(it) } } catch (e: Exception) { null }
            if (meta == null) { missing.add(rec.vaultId); continue }
            val proofs = LinkedHashMap(rec.proofs)
            val now = nowSec
            for (slot in meta.slots.indices) {
                if (rec.usedSlots.containsKey(slot.toString())) continue
                var proof: Map<String, Any?>? = null
                // Preferred path: ask the node for the proof and verify it locally before caching.
                try {
                    val raw = node.vaultProof(rec.vaultId, slot, k)
                    if (raw != null) {
                        val cpNow = repo.state.checkpoints[p.chainId]
                        val vs = verifyVaultProof(raw, p, powConfirmations = k, now = now,
                            powMaxTarget = cpNow?.powMaxTarget?.let { try { BigInteger(it) } catch (e: Exception) { null } },
                            anchor = cpNow?.anchorHeight?.let { Pair(it, cpNow.anchorHash) })
                        if (vs.vaultId == rec.vaultId && vs.slot == slot) proof = raw
                    }
                } catch (e: Exception) {
                    // Endpoint failed (unsupported / vault not deep enough / bad proof): try short-chain replay below.
                }
                if (proof == null) {
                    val view = replay()
                    if (view != null) {
                        try {
                            val v = view.vaultsAt(view.height).firstOrNull { it.vaultId == rec.vaultId }
                            if (v != null) {
                                val built = OfflineChain.buildVaultProofFromView(view, rec.vaultId, slot, k)
                                val cpNow = repo.state.checkpoints[p.chainId]
                                val vs = verifyVaultProof(built, p, powConfirmations = k, now = now,
                                    powMaxTarget = cpNow?.powMaxTarget?.let { try { BigInteger(it) } catch (e: Exception) { null } },
                                    anchor = cpNow?.anchorHeight?.let { Pair(it, cpNow.anchorHash) })
                                if (vs.vaultId == rec.vaultId && vs.slot == slot) proof = built
                            }
                        } catch (e: Exception) {
                            // Invalid replay proof is never cached.
                        }
                    }
                }
                if (proof != null) {
                    proofs[slot.toString()] = Transport.stringifyPayload(proof)
                    prepared++
                } else {
                    failed++
                }
            }
            repo.updateVault(rec.vaultId) {
                it.copy(proofs = proofs, openedHeight = meta.openedHeight, expiresHeight = meta.expiresHeight,
                    state = meta.state, fraud = meta.fraud, caps = meta.slots.map { s -> s.cap },
                    slotKeys = meta.slots.map { s -> s.key }, lastSyncHeight = height, lastSyncTime = nowMs())
            }
        }
        return ProofSyncResult(height, prepared, failed, missing)
    }

    // ------------------------------------------------------------------ send offline (write-ahead)
    fun generateOfflinePayment(source: OfflineSource, destText: String, amountText: String,
                               walletEngine: WalletEngine): GeneratedPayment {
        val p = params()
        val chainId = p.chainId
        val dest = destText.trim()
        if (dest.isEmpty()) fail("enter the receiver's request or address")
        val request: OfflineRequest = if (dest.startsWith("{")) {
            val r = Transport.parseOfflineRequest(dest)
            if (r.chainIdHash != chainIdHash(chainId).toHex()) fail("the request is for another network")
            r
        } else {
            if (!Address.isValid(dest)) fail("invalid destination address or request")
            OfflineRequest(chainIdHash(chainId).toHex(), dest, "", randomBytes(16).toHex(), null)
        }
        val amountUnits = Units.parse(amountText) ?: fail("invalid amount")
        if (amountUnits <= 0) fail("invalid amount")
        if (request.amount != null) {
            val requested = Units.parse(request.amount)
            if (requested != null && requested != amountUnits) fail("amount does not match the receiver's request")
        }
        val requestId = request.requestId.hexToBytes()
        val now = nowSec
        val policy = policy()
        val receiveAddress = walletEngine.receiveAddress()
        return when (source) {
            is OfflineSource.VaultSlot -> generateFromVault(source.vaultId, source.slot, p, request, requestId,
                amountUnits, receiveAddress, now, policy)
            is OfflineSource.ReceivedNote -> generateFromNote(source.receiptId, p, request, requestId,
                amountUnits, receiveAddress, now, policy)
        }
    }

    private fun generateFromVault(vaultId: String, slot: Int, p: OfflineChainParams, request: OfflineRequest,
                                  requestId: ByteArray, amountUnits: Long, receiveAddress: String,
                                  now: Long, policy: ReceiverPolicy): GeneratedPayment {
        val chainId = p.chainId
        val rec = repo.state.vaults.firstOrNull { it.vaultId == vaultId && it.chainId == chainId }
            ?: fail("vault not found on this device")
        if (slot < 0 || slot >= rec.caps.size) fail("nonexistent slot")
        val proofJson = rec.proofs[slot.toString()]
            ?: fail("no cached vault proof for this slot: run “Refresh chain & proofs” while online first")
        val proof = Transport.parsePayloadText(proofJson) as? Map<String, Any?>
            ?: fail("invalid cached vault proof")
        val cpRec = repo.state.checkpoints[p.chainId]
        val vs = verifyVaultProof(proof, p, now = now, powConfirmations = policy.powConfirmations,
            powMaxTarget = cpRec?.powMaxTarget?.let { try { BigInteger(it) } catch (e: Exception) { null } },
            anchor = cpRec?.anchorHeight?.let { Pair(it, cpRec.anchorHash) })
        if (vs.vaultId != rec.vaultId || vs.slot != slot) fail("cached proof is for another slot")
        if (vs.state != "OPEN") fail("vault is closed")
        if (vs.fraud) fail("vault is marked fraudulent")
        if (vs.claimed || vs.paid > 0 || vs.compensated > 0) fail("slot already occupied at the proof checkpoint")
        val deadline = blocksUntilClaimDeadline(vs, now, p)
        if (deadline < policy.marginBlocks(p)) fail("little time left to settle (insufficient margin)")
        val cap = rec.caps[slot]
        if (amountUnits > cap) fail("amount above the source value (${Units.format(cap)} AULN)")

        if (rec.noteSlots) {
            if (vs.slotKey.isEmpty()) fail("note slot has no slot key commitment")
            val keyIdx = rec.slotKeyIndices.getOrNull(slot) ?: fail("missing slot key index")
            val signer = keyAt(keyIdx).signer()
            val outputs = ArrayList<NoteOutput>()
            if (request.ownerCommitment.isNotEmpty()) {
                outputs.add(NoteOutput(amountUnits, Note.KIND_NOTE, request.ownerCommitment.hexToBytes()))
            } else {
                outputs.add(NoteOutput(amountUnits, Note.KIND_ADDRESS, Note.addressOwner(request.address)))
            }
            var changeAmount: Long? = null
            if (amountUnits < cap) {
                changeAmount = cap - amountUnits
                outputs.add(NoteOutput(changeAmount, Note.KIND_ADDRESS, Note.addressOwner(receiveAddress)))
            }
            val hop = spendRoot(chainIdHash(chainId), rec.vaultId, slot, cap, outputs, requestId, signer)
            // write-ahead: journal + used slot BEFORE the payload leaves this device
            val journal = Journal(repo.state.journal.entries())
            journal.recordHop(hop, slot)
            val updatedVault = rec.copy(usedSlots = rec.usedSlots +
                (slot.toString() to UsedSlot("note", hop.tx.txid.toHex(), nowMs())))
            repo.update { s ->
                s.copy(journal = journal, vaults = s.vaults.map { if (it.vaultId == rec.vaultId) updatedVault else it })
            }
            val payment = OfflinePayment(proof, slot, listOf(hop), 0)
            if (changeAmount != null) {
                val changePayment = OfflinePayment(proof, slot, listOf(hop), 1)
                repo.addReceipt(OfflineReceiptRecord(
                    id = "note:${rec.vaultId}:$slot:${hop.tx.txid.toHex()}:change", kind = "note",
                    chainId = chainId, vaultId = rec.vaultId, slot = slot, amount = changeAmount,
                    requestId = request.requestId, keyIndex = null, myAddress = receiveAddress,
                    payloadJson = Transport.stringifyPayload(changePayment.toMap()),
                    leafKind = Note.KIND_ADDRESS, depth = 1, level = "software", deadlineBlocks = deadline,
                    checkpointHeight = vs.checkpointHeight, checkpointHash = vs.checkpointHash,
                    status = OfflineStatus.RECEIVED_OFFLINE, receivedAt = nowMs()))
            }
            return GeneratedPayment(payment.toMap(), "note", 1, "software", amountUnits, changeAmount,
                request.address, request.requestId, rec.vaultId, slot, deadline)
        } else {
            if (vs.slotKey.isNotEmpty()) fail("voucher slot cannot have a slot key")
            val deviceKey = keyAt(rec.deviceKeyIndex)
            val voucher = Voucher.issue(deviceKey.signer(), chainId, rec.vaultId, slot, amountUnits,
                request.address, requestId)
            val updatedVault = rec.copy(usedSlots = rec.usedSlots +
                (slot.toString() to UsedSlot("voucher", voucher.hash, nowMs())))
            repo.update { s ->
                s.copy(vaults = s.vaults.map { if (it.vaultId == rec.vaultId) updatedVault else it })
            }
            val payload = Transport.makeVoucherEnvelope(voucher.toHex(), proof)
            return GeneratedPayment(payload, "voucher", 1, "software", amountUnits, null,
                request.address, request.requestId, rec.vaultId, slot, deadline, voucher.hash)
        }
    }

    private fun generateFromNote(receiptId: String, p: OfflineChainParams, request: OfflineRequest,
                                 requestId: ByteArray, amountUnits: Long, receiveAddress: String,
                                 now: Long, policy: ReceiverPolicy): GeneratedPayment {
        val chainId = p.chainId
        val rec = repo.state.receipts.firstOrNull { it.id == receiptId } ?: fail("receipt not found")
        if (rec.kind != "note" || rec.leafKind != Note.KIND_NOTE || rec.spentTxid != null || rec.claimTxid != null) {
            fail("this receipt is not a transferable note")
        }
        if (rec.chainId != chainId) fail("receipt from another network")
        val payment = OfflinePayment.fromMap(Transport.parsePayloadText(rec.payloadJson))
        val lastHop = payment.hops.last()
        val leafOut = lastHop.tx.outputs[payment.leaf]
        if (leafOut.kind != Note.KIND_NOTE) fail("this receipt is not a transferable note")
        val cap = leafOut.value
        if (amountUnits > cap) fail("amount above the source value (${Units.format(cap)} AULN)")
        val keyIndex = rec.keyIndex ?: fail("receipt has no key index")
        val signer = keyAt(keyIndex).signer()
        val outputs = ArrayList<NoteOutput>()
        if (request.ownerCommitment.isNotEmpty()) {
            outputs.add(NoteOutput(amountUnits, Note.KIND_NOTE, request.ownerCommitment.hexToBytes()))
        } else {
            outputs.add(NoteOutput(amountUnits, Note.KIND_ADDRESS, Note.addressOwner(request.address)))
        }
        var changeAmount: Long? = null
        if (amountUnits < cap) {
            changeAmount = cap - amountUnits
            outputs.add(NoteOutput(changeAmount, Note.KIND_ADDRESS, Note.addressOwner(receiveAddress)))
        }
        val hop = spendOutput(lastHop, payment.leaf, outputs, requestId, signer)
        val nextPayment = OfflinePayment(payment.proof, payment.slot, payment.hops + hop, 0)
        val depth = nextPayment.hops.size
        if (depth > Note.MAX_HOPS) fail("depth $depth above the consensus maximum of ${Note.MAX_HOPS}")
        // write-ahead: mark the received note as passed on before showing the payload
        repo.updateReceipt(rec.id) { it.copy(spentTxid = hop.tx.txid.toHex(), spentAt = nowMs()) }
        val cpRec2 = repo.state.checkpoints[p.chainId]
        val vs = verifyVaultProof(payment.proof, p, now = now, powConfirmations = policy.powConfirmations,
            powMaxTarget = cpRec2?.powMaxTarget?.let { try { BigInteger(it) } catch (e: Exception) { null } },
            anchor = cpRec2?.anchorHeight?.let { Pair(it, cpRec2.anchorHash) })
        val deadline = blocksUntilClaimDeadline(vs, now, p)
        if (changeAmount != null) {
            val changePayment = OfflinePayment(payment.proof, payment.slot, nextPayment.hops, 1)
            repo.addReceipt(OfflineReceiptRecord(
                id = "note:${rec.vaultId}:${rec.slot}:${hop.tx.txid.toHex()}:change", kind = "note",
                chainId = chainId, vaultId = rec.vaultId, slot = rec.slot, amount = changeAmount,
                requestId = request.requestId, keyIndex = null, myAddress = receiveAddress,
                payloadJson = Transport.stringifyPayload(changePayment.toMap()),
                leafKind = Note.KIND_ADDRESS, depth = depth, level = "software", deadlineBlocks = deadline,
                checkpointHeight = vs.checkpointHeight, checkpointHash = vs.checkpointHash,
                status = OfflineStatus.RECEIVED_OFFLINE, receivedAt = nowMs()))
        }
        return GeneratedPayment(nextPayment.toMap(), "note", depth, "software", amountUnits, changeAmount,
            request.address, request.requestId, rec.vaultId, rec.slot, deadline)
    }

    /**
     * One-step offline send: reuses a voucher slot that already has a cached proof, or opens a vault
     * sized to the amount (1 slot, minimum collateral and TTL) and waits for its proof, then generates
     * the payment payload. Removes the manual "open vault" + "refresh proofs" steps.
     */
    fun quickOfflineSend(destText: String, amountText: String, walletEngine: WalletEngine,
                         waitMs: Long = 90_000L): GeneratedPayment {
        val p = params()
        val amount = Units.parse(amountText) ?: fail("invalid amount")
        if (amount <= 0) fail("invalid amount")
        if (destText.trim().isEmpty()) fail("enter the receiver's request or address")
        val existing = repo.state.vaults.firstOrNull { v ->
            v.chainId == p.chainId && !v.noteSlots && v.state == "OPEN" && !v.fraud &&
                v.caps.indices.any { i ->
                    !v.usedSlots.containsKey(i.toString()) && v.proofs.containsKey(i.toString()) && v.caps[i] >= amount
                }
        }
        if (existing != null) {
            val slot = existing.caps.indices.first { i ->
                !existing.usedSlots.containsKey(i.toString()) && existing.proofs.containsKey(i.toString()) && existing.caps[i] >= amount
            }
            return generateOfflinePayment(OfflineSource.VaultSlot(existing.vaultId, slot), destText, amountText, walletEngine)
        }
        if (amount < p.minVoucherValue) {
            fail("amount below the offline minimum (${Units.format(p.minVoucherValue)} AULN)")
        }
        if (walletEngine.spendableUtxos().isEmpty()) walletEngine.refresh()
        val vaultId = openVault(walletEngine, listOf(amount), p.vaultCollateralMinPct, p.vaultTtlMinBlocks,
            walletEngine.receiveAddress(), noteMode = false)
        val deadline = System.currentTimeMillis() + waitMs
        while (System.currentTimeMillis() < deadline) {
            try { prepareProofs() } catch (e: Exception) { /* not confirmed yet */ }
            val rec = repo.state.vaults.firstOrNull { it.vaultId == vaultId }
            if (rec != null && rec.proofs.containsKey("0")) break
            Thread.sleep(1000)
        }
        val rec = repo.state.vaults.firstOrNull { it.vaultId == vaultId } ?: fail("vault not found after opening")
        if (!rec.proofs.containsKey("0")) {
            fail("vault opened, but the network did not confirm it in time. Wait a moment and try again.")
        }
        return generateOfflinePayment(OfflineSource.VaultSlot(vaultId, 0), destText, amountText, walletEngine)
    }

    // ------------------------------------------------------------------ claims / status
    fun submitClaim(receiptId: String): String {
        val rec = repo.state.receipts.firstOrNull { it.id == receiptId } ?: fail("receipt not found")
        return try {
            val p = params()
            val vraw = node.vault(rec.vaultId) ?: fail("vault not found on node")
            val vault = VaultState.fromMap(vraw)
            val payload = Transport.parsePayloadText(rec.payloadJson) as? Map<*, *> ?: fail("malformed receipt payload")
            val tx: Map<String, Any?>
            if (rec.kind == "voucher") {
                val voucher = Voucher.fromHex(payload["voucher"] as String)
                tx = VaultLogic.buildVoucherClaimTx(voucher, vault, p)
            } else {
                var payment = OfflinePayment.fromMap(payload)
                val lastOut = payment.hops.last().tx.outputs[payment.leaf]
                if (lastOut.kind == Note.KIND_NOTE) {
                    val keyIdx = rec.keyIndex ?: fail("receipt has no key index")
                    val key = keyAt(keyIdx)
                    val cap = lastOut.value
                    val hop = spendOutput(payment.hops.last(), payment.leaf,
                        listOf(NoteOutput(cap, Note.KIND_ADDRESS, Note.addressOwner(rec.myAddress))),
                        randomBytes(16), key.signer())
                    payment = OfflinePayment(payment.proof, payment.slot, payment.hops + hop, 0)
                    repo.updateReceipt(rec.id) {
                        it.copy(payloadJson = Transport.stringifyPayload(payment.toMap()),
                            leafKind = Note.KIND_ADDRESS, amount = cap, depth = payment.hops.size)
                    }
                }
                tx = VaultLogic.buildNoteClaimTx(payment, vault, p)
            }
            val txid = node.submit(CanonicalJson.encode(tx))
            repo.updateReceipt(rec.id) { it.copy(status = OfflineStatus.SETTLING, claimTxid = txid, error = null) }
            txid
        } catch (e: Exception) {
            val st = classifyClaimError(e.message)
            repo.updateReceipt(rec.id) { it.copy(status = st, error = e.message) }
            throw e
        }
    }

    fun updateReceipts(): Int {
        var changed = 0
        for (r in repo.state.receipts) {
            if (r.claimTxid == null || (r.status != OfflineStatus.SETTLING && r.status != OfflineStatus.CONFIRMED)) continue
            try {
                val st = node.txStatus(r.claimTxid)
                val ns = statusFromClaim(st?.confirmations, r.status)
                if (ns != r.status) {
                    repo.updateReceipt(r.id) { it.copy(status = ns, lastChecked = nowMs()) }
                    changed++
                }
            } catch (e: Exception) {
                // offline: keep the current state
            }
        }
        return changed
    }

    // ------------------------------------------------------------------ reconcile / refund
    fun reconcile(vaultId: String): ReconcileReport {
        val p = params()
        val vraw = node.vault(vaultId) ?: fail("vault not found on node")
        val vault = VaultState.fromMap(vraw)
        val height = (vraw["height"] as? Number)?.toLong() ?: node.status().height
        val report = reconcile(vault, repo.state.journal, p, height)
        repo.updateVault(vaultId) {
            it.copy(state = vault.state, fraud = vault.fraud, openedHeight = vault.openedHeight,
                expiresHeight = vault.expiresHeight)
        }
        return report
    }

    fun refundVault(vaultId: String): String {
        val p = params()
        val vraw = node.vault(vaultId) ?: fail("vault not found on node")
        val vault = VaultState.fromMap(vraw)
        val height = (vraw["height"] as? Number)?.toLong() ?: node.status().height
        val report = reconcile(vault, repo.state.journal, p, height)
        if (!report.canRefundNow) fail("refund not available yet: claims window still open (~${report.blocksUntilRefund} blocks)")
        val tx = VaultLogic.buildVaultRefundTx(vault, p)
        val txid = node.submit(CanonicalJson.encode(tx))
        repo.updateVault(vaultId) { it.copy(state = "CLOSED") }
        return txid
    }
}
