package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.CanonicalJson
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.InsufficientFunds
import br.auleon.wallet.core.Utxo
import br.auleon.wallet.core.WalletException
import br.auleon.wallet.core.toHex
import java.math.BigInteger

/** Offline vault helpers: vault_open (with slot_keys) and voucher_claim/note_claim payloads. */
object Vaults {
    const val TX_VERSION = 3
    val POP_DOMAIN = "AULN-VAULT-POP-V2".toByteArray(Charsets.US_ASCII)
    val TX_SIGN_DOMAIN = "AULN-TX-SIGN-V3".toByteArray(Charsets.US_ASCII)

    fun slotKeyCommitment(keyType: String, keyHex: String): String =
        if (keyHex.length == 2 * Note.KEY_LENGTHS["mldsa44"]!!) {
            Note.ownerCommitment(keyType, hexToBytesStrict(keyHex)).toHex()
        } else keyHex

    /** Collateral rounds up: `(cap * pct + 99) // 100`, like `vaults.build_slots`. */
    fun buildSlots(caps: List<Long>, collateralPct: Int): List<Pair<Long, Long>> =
        caps.map { cap ->
            val col = BigInteger.valueOf(cap).multiply(BigInteger.valueOf(collateralPct.toLong()))
                .add(BigInteger.valueOf(99)).divide(BigInteger.valueOf(100))
            cap to col.longValueExact()
        }

    private fun inputMap(txid: String, index: Int, pubkey: String): Map<String, Any?> =
        linkedMapOf("txid" to txid, "index" to index.toLong(), "pubkey" to pubkey)

    private fun outputMap(value: Long, address: String): Map<String, Any?> =
        linkedMapOf("value" to value, "address" to address)

    fun txBody(chainId: String, inputs: List<Map<String, Any?>>, outputs: List<Map<String, Any?>>,
               kind: String, payload: Map<String, Any?>?, coinbaseHeight: Long? = null,
               version: Int = TX_VERSION): Map<String, Any?> = linkedMapOf(
        "version" to version.toLong(), "chain_id" to chainId, "coinbase_height" to coinbaseHeight,
        "kind" to kind, "payload" to payload, "inputs" to inputs, "outputs" to outputs)

    fun txidOf(body: Map<String, Any?>): String =
        Hashing.sha256("AULN-TXID-V3".toByteArray(Charsets.US_ASCII), canonicalBytes(body)).toHex()

    fun signingMessage(txid: String): ByteArray = TX_SIGN_DOMAIN + hexToBytesStrict(txid)

    fun popMessage(bodyWithoutPop: Map<String, Any?>): ByteArray =
        POP_DOMAIN + Hashing.sha256(canonicalBytes(bodyWithoutPop))

    fun buildVaultOpen(
        owner: OfflineKeyPair,
        utxos: List<Utxo>,
        deviceKey: Signer,
        caps: List<Long>,
        collateralPct: Int,
        ttlBlocks: Long,
        refundAddress: String,
        params: OfflineChainParams,
        fee: Long? = null,
        changeAddress: String? = null,
        maxInputs: Int = 256,
        slotKeys: List<String> = emptyList(),
    ): Map<String, Any?> = buildVaultOpenFor({ owner }, owner.address, utxos, deviceKey, caps,
        collateralPct, ttlBlocks, refundAddress, params, fee, changeAddress, maxInputs, slotKeys)

    /** Multi-address variant: `ownerKeys(address)` returns the owner key for each source UTXO. */
    fun buildVaultOpenFor(
        ownerKeys: (String) -> OfflineKeyPair?,
        defaultChangeAddress: String,
        utxos: List<Utxo>,
        deviceKey: Signer,
        caps: List<Long>,
        collateralPct: Int,
        ttlBlocks: Long,
        refundAddress: String,
        params: OfflineChainParams,
        fee: Long? = null,
        changeAddress: String? = null,
        maxInputs: Int = 256,
        slotKeys: List<String> = emptyList(),
    ): Map<String, Any?> {
        if (!Address.isValid(refundAddress)) throw WalletException("invalid refund address")
        val change = changeAddress ?: defaultChangeAddress
        if (!Address.isValid(change)) throw WalletException("invalid address")
        if (fee != null) {
            return openOnce(ownerKeys, utxos, deviceKey, caps, collateralPct, ttlBlocks, refundAddress, change,
                params, fee, maxInputs, slotKeys)
        }
        var trial = params.minFee
        repeat(8) {
            val tx = openOnce(ownerKeys, utxos, deviceKey, caps, collateralPct, ttlBlocks, refundAddress, change,
                params, trial, maxInputs, slotKeys)
            val size = CanonicalJson.encode(tx).length
            val need = maxOf(params.minFee, params.minFeePerByte * size)
            if (trial >= need) return tx
            trial = need
        }
        throw WalletException("could not estimate the fee")
    }

    private fun openOnce(
        ownerKeys: (String) -> OfflineKeyPair?, utxos: List<Utxo>, deviceKey: Signer, caps: List<Long>,
        collateralPct: Int, ttlBlocks: Long, refundAddress: String, changeAddress: String,
        params: OfflineChainParams, fee: Long, maxInputs: Int, slotKeys: List<String>,
    ): Map<String, Any?> {
        val slots = buildSlots(caps, collateralPct)
        val locked = slots.fold(BigInteger.ZERO) { acc, p ->
            acc.add(BigInteger.valueOf(p.first)).add(BigInteger.valueOf(p.second))
        }
        val need = locked.add(BigInteger.valueOf(fee))
        val chosen = ArrayList<Utxo>()
        var total = BigInteger.ZERO
        for (u in utxos.sortedWith(compareByDescending<Utxo> { it.value }.thenBy { it.txid }.thenBy { it.index })) {
            chosen.add(u)
            total = total.add(BigInteger.valueOf(u.value))
            if (total >= need) break
        }
        if (total < need) {
            throw InsufficientFunds("insufficient funds: have $total, need $need")
        }
        if (chosen.size > maxInputs) throw WalletException("too many inputs: consolidate the coins first")
        val change = total.subtract(need)
        val outputs = ArrayList<Map<String, Any?>>()
        if (change.signum() > 0) outputs.add(outputMap(change.longValueExact(), changeAddress))
        val chosenKeys = chosen.map { u ->
            ownerKeys(u.address) ?: throw WalletException("no key for one of the source addresses")
        }
        val inputs = chosen.mapIndexed { i, u -> inputMap(u.txid, u.index, chosenKeys[i].publicHex) }
        val payload = linkedMapOf<String, Any?>(
            "device_key" to deviceKey.publicKey.toHex(), "key_type" to deviceKey.keyType,
            "slots" to caps, "collateral_pct" to collateralPct.toLong(), "ttl_blocks" to ttlBlocks,
            "refund_address" to refundAddress)
        if (slotKeys.isNotEmpty()) {
            payload["slot_keys"] = slotKeys.map { slotKeyCommitment(deviceKey.keyType, it) }
        }
        val draftBody = txBody(params.chainId, inputs, outputs, "vault_open", payload)
        val pop = deviceKey.sign(popMessage(draftBody)).toHex()
        val finalPayload = LinkedHashMap(payload).also { it["pop"] = pop }
        val finalBody = txBody(params.chainId, inputs, outputs, "vault_open", finalPayload)
        val txid = txidOf(finalBody)
        val msg = signingMessage(txid)
        val signedInputs = inputs.mapIndexed { i, inp ->
            LinkedHashMap(inp).also { m -> m["signature"] = chosenKeys[i].sign(msg).toHex() }
        }
        return LinkedHashMap(finalBody).also { it["inputs"] = signedInputs }
    }

    /** `voucher_claim` payload: `{"voucher": <2543-byte hex>}`. */
    fun voucherClaimPayload(voucher: Voucher): Map<String, Any?> =
        mapOf("voucher" to voucher.toBytes().toHex())

    /** `note_claim` payload: `{"vault_id", "slot", "leaf", "hops":[{tx,key_type,pubkey,sig}]}` (no attestations). */
    fun noteClaimPayload(vaultId: String, payment: OfflinePayment): Map<String, Any?> {
        val hops = payment.hops.map { h ->
            linkedMapOf<String, Any?>(
                "tx" to h.tx.toBytes().toHex(), "key_type" to h.keyType,
                "pubkey" to h.pubkey.toHex(), "sig" to h.signature.toHex())
        }
        return linkedMapOf(
            "vault_id" to vaultId, "slot" to payment.slot.toLong(),
            "leaf" to payment.leaf.toLong(), "hops" to hops)
    }

    fun noteClaimPayload(payment: OfflinePayment): Map<String, Any?> {
        val vid = payment.hops.firstOrNull()?.tx?.vaultId ?: fail("payment without hops")
        return noteClaimPayload(vid, payment)
    }

    /** Builds a claim transaction (voucher_claim or note_claim): no inputs, one output, fixed min_fee. */
    fun buildClaimTx(chainId: String, kind: String, payload: Map<String, Any?>, payout: Long,
                     receiverAddress: String, minFee: Long): Map<String, Any?> {
        if (!Address.isValid(receiverAddress)) throw WalletException("invalid address")
        val value = payout - minFee
        if (value <= 0) throw WalletException("claim does not cover the fee")
        val body = txBody(chainId, emptyList(), listOf(outputMap(value, receiverAddress)), kind, payload)
        return body
    }
}
