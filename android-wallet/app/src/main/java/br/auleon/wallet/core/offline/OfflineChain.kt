package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Node
import br.auleon.wallet.core.NodeParams
import br.auleon.wallet.core.toHex

/** Builds a chain view from node blocks for vault proof construction and vault-registry replay. */
object OfflineChain {
    fun offlineParamsOf(p: NodeParams): OfflineChainParams = OfflineChainParams(
        chainId = p.chainId, decimals = p.decimals, minFee = p.minFee, minFeePerByte = p.minFeePerByte,
        minVoucher = p.minVoucher, maxSupply = Long.MAX_VALUE, targetBlockTime = p.targetBlockTime,
        claimWindowBlocks = p.claimWindowBlocks, vaultMaxSlots = p.vaultMaxSlots,
        vaultCollateralMinPct = p.vaultCollateralMinPct, vaultTtlMinBlocks = p.vaultTtlMinBlocks,
        vaultTtlMaxBlocks = p.vaultTtlMaxBlocks, vaultMaxValue = p.vaultMaxValue,
        maxCompensationsPerSlot = p.maxCompensationsPerSlot, consensus = p.consensus,
        powLimit = p.powLimit, powRetargetInterval = p.powRetargetInterval,
        maxFutureDrift = p.maxFutureDrift, authorities = p.authorities)

    private fun num(v: Any?, field: String): Long = when (v) {
        is Long -> v
        is Int -> v.toLong()
        is Number -> v.toLong()
        is String -> v.toLongOrNull() ?: fail("invalid $field")
        else -> fail("invalid $field")
    }

    private fun numOpt(v: Any?, field: String): Long? = if (v == null) null else num(v, field)

    fun normalizeHeader(block: Map<String, Any?>): Map<String, Any?> = linkedMapOf(
        "height" to num(block["height"], "height"),
        "prev_hash" to (block["prev_hash"] as? String ?: fail("invalid header")),
        "timestamp" to num(block["timestamp"], "timestamp"),
        "merkle_root" to (block["merkle_root"] as? String ?: fail("invalid header")),
        "producer" to (block["producer"] as? String ?: fail("invalid header")),
        "nonce" to num(block["nonce"], "nonce"),
        "meta" to (block["meta"] as? String ?: fail("invalid header")),
        "state_root" to (block["state_root"] as? String ?: fail("invalid header")),
    )

    private fun normalizeTxPayload(kind: String, payload: Any?): Any? {
        val m = payload as? Map<*, *> ?: return payload
        return when (kind) {
            "vault_open" -> linkedMapOf<String, Any?>(
                "device_key" to m["device_key"], "key_type" to m["key_type"],
                "slots" to ((m["slots"] as? List<*>) ?: fail("invalid vault_open")).map { num(it, "slot cap") },
                "collateral_pct" to num(m["collateral_pct"], "collateral_pct"),
                "ttl_blocks" to num(m["ttl_blocks"], "ttl_blocks"),
                "refund_address" to m["refund_address"],
                "pop" to m["pop"],
            ).also { out ->
                if (m.containsKey("slot_keys")) out["slot_keys"] = (m["slot_keys"] as List<*>).map { it as String }
            }
            "voucher_claim" -> linkedMapOf<String, Any?>("voucher" to m["voucher"])
            "note_claim" -> linkedMapOf<String, Any?>(
                "vault_id" to m["vault_id"], "slot" to num(m["slot"], "slot"),
                "leaf" to num(m["leaf"], "leaf"),
                "hops" to ((m["hops"] as? List<*>) ?: emptyList<Any?>()).map { raw ->
                    val h = raw as? Map<*, *> ?: fail("malformed hop")
                    linkedMapOf<String, Any?>(
                        "tx" to h["tx"], "key_type" to h["key_type"],
                        "pubkey" to h["pubkey"], "sig" to h["sig"])
                })
            "vault_refund" -> linkedMapOf<String, Any?>("vault_id" to m["vault_id"])
            else -> payload
        }
    }

    private class ApiTx(val kind: String, val body: Map<String, Any?>, val txid: String)

    private fun normalizeApiTx(raw: Map<String, Any?>, chainId: String): ApiTx {
        val kind = raw["kind"] as? String ?: "transfer"
        val payload = normalizeTxPayload(kind, raw["payload"])
        val inputs = ((raw["inputs"] as? List<*>) ?: emptyList<Any?>()).map { r ->
            val i = r as? Map<*, *> ?: fail("invalid input")
            linkedMapOf<String, Any?>("txid" to i["txid"], "index" to num(i["index"], "index"),
                "pubkey" to i["pubkey"])
        }
        val outputs = ((raw["outputs"] as? List<*>) ?: emptyList<Any?>()).map { r ->
            val o = r as? Map<*, *> ?: fail("invalid output")
            linkedMapOf<String, Any?>("value" to num(o["value"], "value"), "address" to o["address"])
        }
        val body = linkedMapOf<String, Any?>(
            "version" to num(raw["version"], "version"),
            "chain_id" to (raw["chain_id"] ?: chainId),
            "coinbase_height" to numOpt(raw["coinbase_height"], "coinbase_height"),
            "kind" to kind, "payload" to payload, "inputs" to inputs, "outputs" to outputs)
        return ApiTx(kind, body, Vaults.txidOf(body))
    }

    fun vaultToProofVault(v: VaultState): ProofVault = ProofVault(
        v.vaultId, v.refundAddress, v.deviceKey, v.keyType, v.openedHeight, v.expiresHeight,
        v.slots.map { s ->
            ProofSlot(s.cap, s.collateralLeft, s.paid, s.claimedBy ?: "", s.key, s.compensated, s.compLeaves.toList())
        }, v.state, v.fraud)

    fun registryRoot(chainId: String, vaults: Map<String, VaultState>): String {
        val sorted = vaults.values.sortedBy { it.vaultId }
        val chash = chainIdHash(chainId)
        val leaves = sorted.map { v ->
            val pv = vaultToProofVault(v)
            val static = StateRoot.staticFields(pv.refundAddress, pv.deviceKey, pv.keyType, pv.openedHeight, pv.expiresHeight)
            StateRoot.vaultLeafFromParts(chash, pv.vaultId, static, pv.state, pv.fraud, StateRoot.slotsRoot(pv.slots))
        }
        return StateRoot.bindVaults(sorted.size.toLong(), StateRoot.merkleTop(leaves)).toHex()
    }

    /** Replays blocks 1..uptoHeight, checking every state_root. Returns vaultId -> vault state. */
    fun replayRegistry(params: OfflineChainParams, blocks: List<Map<String, Any?>>, uptoHeight: Long): MutableMap<String, VaultState> {
        val registry = LinkedHashMap<String, VaultState>()
        val byHeight = blocks.associateBy { num(it["height"], "height") }
        val max = minOf(uptoHeight, (byHeight.keys.maxOrNull() ?: 0L))
        for (h in 1..max) {
            val block = byHeight[h] ?: fail("missing block $h")
            val rawTxs = (block["transactions"] as? List<*>) ?: emptyList<Any?>()
            for (raw in rawTxs) {
                @Suppress("UNCHECKED_CAST")
                val tx = normalizeApiTx(raw as? Map<String, Any?> ?: fail("invalid tx"), params.chainId)
                when (tx.kind) {
                    "transfer" -> {}
                    "vault_open" -> {
                        val spec = VaultLogic.parseVaultOpen(tx.body["payload"], params)
                        val slots = VaultLogic.buildSlots(spec.caps, spec.collateralPct, spec.slotKeys)
                        registry[tx.txid] = VaultState(tx.txid, spec.refundAddress, spec.deviceKey, spec.keyType,
                            h, h + spec.ttlBlocks, slots.toMutableList(), "OPEN", false)
                    }
                    "voucher_claim" -> {
                        val voucher = VaultLogic.parseClaimPayload(tx.body["payload"])
                        val vault = registry[voucher.vaultId] ?: fail("voucher_claim at height $h: nonexistent vault")
                        registry[voucher.vaultId] = VaultLogic.applyClaim(vault,
                            VaultLogic.planClaim(vault, voucher, params, h))
                    }
                    "note_claim" -> {
                        val spec = VaultLogic.parseNoteClaim(tx.body["payload"])
                        val vault = registry[spec.vaultId] ?: fail("note_claim at height $h: nonexistent vault")
                        registry[spec.vaultId] = VaultLogic.applyNoteClaim(vault,
                            VaultLogic.planNoteClaim(vault, spec, params, h))
                    }
                    "vault_refund" -> {
                        val vid = VaultLogic.parseRefundPayload(tx.body["payload"])
                        val vault = registry[vid] ?: fail("vault_refund at height $h: nonexistent vault")
                        VaultLogic.planRefund(vault, params, h)
                        val next = vault.copy(); next.state = "CLOSED"
                        registry[vid] = next
                    }
                    else -> fail("unknown transaction kind at height $h: ${tx.kind}")
                }
            }
            val header = normalizeHeader(block)
            val expected = registryRoot(params.chainId, registry)
            if (header["state_root"] != expected) {
                fail("block $h state_root mismatch (node chain does not replay cleanly: ${header["state_root"]} != $expected)")
            }
        }
        return registry
    }

    class ChainBlock(val raw: Map<String, Any?>, val height: Long, val header: Map<String, Any?>,
                     val signature: String, val hash: String)

    class ChainView(val params: OfflineChainParams, rawBlocks: List<Map<String, Any?>>) {
        private val byHeight = HashMap<Long, Map<String, Any?>>()
        val height: Long

        init {
            if (rawBlocks.isEmpty()) fail("empty chain")
            for (b in rawBlocks) byHeight[num(b["height"], "height")] = b
            height = byHeight.keys.max()
        }

        fun blockAt(h: Long): ChainBlock {
            val b = byHeight[h] ?: fail("missing block $h")
            val header = normalizeHeader(b)
            val hash = b["hash"] as? String ?: Proofs.headerHash(header)
            return ChainBlock(b, h, header, b["signature"] as? String ?: "", hash)
        }

        private val cache = HashMap<Long, List<VaultState>>()

        fun vaultsAt(h: Long): List<VaultState> = cache.getOrPut(h) {
            val raw = (0..h).map { blockAt(it).raw }
            replayRegistry(params, raw, h).values.sortedBy { it.vaultId }.map { it.copy() }
        }
    }

    fun fetchChainView(node: Node, maxBlocks: Long = 5000, onProgress: ((Long, Long) -> Unit)? = null): ChainView {
        val status = node.status()
        val height = status.height
        if (height > maxBlocks) {
            fail("chain has $height blocks (limit $maxBlocks for replay): use a cached vault proof or a dedicated proof endpoint")
        }
        val params = offlineParamsOf(node.params())
        val blocks = ArrayList<Map<String, Any?>>()
        for (h in 0..height) {
            val b = node.block(h) ?: fail("missing block $h")
            blocks.add(b)
            onProgress?.invoke(h + 1, height + 1)
        }
        return ChainView(params, blocks)
    }

    /** Proof construction (payer's side, online), mirroring web-wallet offline_proofs.buildVaultProof. */
    fun buildVaultProofFromView(view: ChainView, vaultId: String, slotIndex: Int,
                                confirmations: Int = Proofs.POW_MIN_CONFIRMATIONS): Map<String, Any?> {
        val params = view.params
        val vaults: List<VaultState>
        val checkpoint: Map<String, Any?>
        if (params.consensus == "pow") {
            if (confirmations < 1 || confirmations > Proofs.POW_MAX_HEADERS - 1) fail("invalid number of confirmations")
            val stateHeight = view.height - confirmations
            if (stateHeight < 0) fail("the chain is too short for a PoW checkpoint with $confirmations confirmations")
            vaults = view.vaultsAt(stateHeight)
            val headers = (stateHeight..view.height).map { view.blockAt(it).header }
            checkpoint = linkedMapOf("headers" to headers)
        } else {
            val tip = view.blockAt(view.height)
            if (tip.signature.isEmpty()) fail("there is no signed block yet to serve as a checkpoint")
            vaults = view.vaultsAt(view.height)
            checkpoint = linkedMapOf("header" to tip.header, "signature" to tip.signature)
        }
        val vault = vaults.firstOrNull { it.vaultId == vaultId }
        if (vault == null) {
            if (view.vaultsAt(view.height).any { it.vaultId == vaultId }) {
                fail("the vault is not yet confirmed deep enough for a PoW checkpoint")
            }
            fail("nonexistent vault")
        }
        if (slotIndex < 0 || slotIndex >= vault.slots.size) fail("nonexistent slot")
        return buildVaultProof(params.chainId, vaults.map { vaultToProofVault(it) }, vaultId, slotIndex, checkpoint)
    }
}
