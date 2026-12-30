package br.auleon.wallet.core

data class NodeParams(
    val chainId: String, val symbol: String, val decimals: Int, val minFee: Long, val minFeePerByte: Long,
    val maxTxSize: Int, val maxTxInputs: Int, val maxTxOutputs: Int, val coinbaseMaturity: Int,
    // --- offline module / consensus parameters (defaults keep older nodes and fakes compatible) ---
    val consensus: String = "poa",
    val powLimit: String = "f".repeat(64),
    val powRetargetInterval: Int = 144,
    val maxFutureDrift: Long = 7200,
    val targetBlockTime: Long = 5,
    val claimWindowBlocks: Long = 120_960,
    val minVoucher: Long = 0,
    val vaultMaxSlots: Int = 64,
    val vaultCollateralMinPct: Int = 100,
    val vaultTtlMinBlocks: Long = 17_280,
    val vaultTtlMaxBlocks: Long = 518_400,
    val vaultMaxValue: Long = 100_000_000L * 100_000_000L,
    val maxCompensationsPerSlot: Int = 16,
    val authorities: List<String> = emptyList(),
)
data class AddrUtxo(val txid: String, val index: Int, val value: Long, val spendableAt: Long)
data class AddrInfo(val address: String, val balance: Long, val seen: Boolean, val height: Long, val utxos: List<AddrUtxo>)

data class NodeStatus(val chainId: String, val symbol: String, val height: Long, val peers: Int, val version: String,
                       val tip: String = "", val nextTarget: String = "", val syncing: Boolean = false,
                       val syncState: String = "")

/** Connection to a node (any node will do: the API has no accounts). Blocking; the app calls it off the main thread. */
interface Node {
    fun params(): NodeParams
    fun address(address: String): AddrInfo
    fun submit(txJson: String): String
    fun status(): NodeStatus
    /** null = the node does not know the transaction. */
    fun txStatus(txid: String): TxStatus?
    /** Outpoints (`"txid:index"`) spent by transactions still in the node's mempool. Optional (default: none). */
    fun mempoolSpends(): Set<String> = emptySet()
    /** Vault state from GET /api/vault/<id>, or null if the node does not know it. Optional. */
    fun vault(vaultId: String): Map<String, Any?>? = null
    /** Offline vault proof from GET /api/vault/<id>/proof/<slot>?confirmations=<k>, or null if not found. Optional. */
    fun vaultProof(vaultId: String, slot: Int, confirmations: Int): Map<String, Any?>? = null
    /** Vaults whose refund goes to `address` (GET /api/vaults/<address>). Optional. */
    fun vaults(address: String): List<Map<String, Any?>> = emptyList()
    /** Block at height (GET /api/block/<height>) for vault proof replay. Optional. */
    fun block(height: Long): Map<String, Any?>? = null
}

data class Coin(val txid: String, val index: Int, val value: Long, val address: String, val spendableAt: Long, val pending: Boolean)
data class Snapshot(
    val balance: Long, val spendable: Long, val height: Long, val receiveAddress: String, val nextIndex: Int,
    val coins: List<Coin> = emptyList(),
)
data class Prepared(val tx: SignedTx, val fee: Long, val amount: Long, val to: String, val change: String?, val nextIndexAfter: Int)

/** Wallet logic on top of a node: address discovery (gap 20), balance, preparation and sending. No Android. */
class WalletEngine(val hd: HdWallet, private val node: Node, nextIndex: Int = 0) {
    var nextIndex: Int = nextIndex
        private set
    private var params: NodeParams? = null
    private val scanned = ArrayList<Pair<Int, AddrInfo>>()
    private val pendingSpent = HashSet<Pair<String, Int>>()
    private var height = 0L

    fun params(): NodeParams = params ?: node.params().also { params = it }

    /** Scans the addresses until 20 empty ones in a row; updates the balance, UTXOs and the next receiving address. */
    fun refresh(gap: Int = GAP_LIMIT): Snapshot {
        params = node.params()
        scanned.clear()
        var i = 0; var misses = 0; var lastUsed = -1
        while (misses < gap || i < nextIndex) {      // until `gap` empty ones in a row AND beyond the addresses already handed out
            val info = node.address(hd.address(i))
            scanned.add(i to info)
            if (info.seen) { lastUsed = i; misses = 0 } else misses++
            i++
        }
        nextIndex = maxOf(nextIndex, lastUsed + 1)
        height = scanned.maxOfOrNull { it.second.height } ?: 0
        val live = scanned.flatMap { (_, a) -> a.utxos.map { it.txid to it.index } }.toSet()
        pendingSpent.retainAll(live)                 // what has already left the UTXO set is no longer "pending"
        try {                                        // coins spent by txs still in the mempool (e.g. after the app restarted)
            val liveKeys = live.map { "${it.first}:${it.second}" }.toSet()
            for (k in node.mempoolSpends()) if (k in liveKeys) pendingSpent.add(k.substringBeforeLast(':') to k.substringAfterLast(':').toInt())
        } catch (e: Exception) { /* optional: older node or rate limit */ }
        return snapshot()
    }

    fun snapshot(): Snapshot {
        val spendable = spendableUtxos().sumOf { it.value }
        val coins = scanned.flatMap { (_, a) ->
            a.utxos.map { Coin(it.txid, it.index, it.value, a.address, it.spendableAt, (it.txid to it.index) in pendingSpent) }
        }
        return Snapshot(scanned.sumOf { it.second.balance }, spendable, height, receiveAddress(), nextIndex, coins)
    }

    /** First address (≥ nextIndex) not yet seen on the chain: never reuses. */
    fun receiveAddress(): String {
        var i = nextIndex
        while (scanned.any { it.first == i && it.second.seen }) i++
        return hd.address(i)
    }

    fun spendableUtxos(): List<Utxo> {
        val next = height + 1                         // height of the next block (reward maturity)
        return scanned.flatMap { (_, a) ->
            a.utxos.filter { it.spendableAt <= next && (it.txid to it.index) !in pendingSpent }
                .map { Utxo(it.txid, it.index, it.value, a.address) }
        }
    }

    fun prepare(to: String, amount: Long): Prepared {
        if (scanned.isEmpty()) refresh()
        val p = params()
        val owner = scanned.associate { it.second.address to it.first }
        var ci = nextIndex
        while (scanned.any { it.first == ci && it.second.seen }) ci++
        val change = hd.address(ci)
        val utxos = spendableUtxos()
        val rules = FeeRules(p.minFee, p.minFeePerByte, p.maxTxSize, p.maxTxInputs, p.maxTxOutputs)
        val tx = TxBuilder.build(hd, { owner[it] }, utxos, to, amount, change, p.chainId, rules)
        val usesChange = tx.outputs.any { it.address == change }
        return Prepared(tx, TxBuilder.feeOf(tx, utxos), amount, to, if (usesChange) change else null, if (usesChange) ci + 1 else nextIndex)
    }

    /** Offline module parameters derived from the node's /api/params. */
    /** HD index of the address that controls `address`, if it was discovered in the last refresh. */
    fun keyIndexForAddress(address: String): Int? =
        scanned.firstOrNull { it.second.address == address }?.first

    fun offlineParams(): br.auleon.wallet.core.offline.OfflineChainParams {
        val p = params()
        return br.auleon.wallet.core.offline.OfflineChainParams(
            chainId = p.chainId, decimals = p.decimals, minFee = p.minFee, minFeePerByte = p.minFeePerByte,
            minVoucher = p.minVoucher, maxSupply = Long.MAX_VALUE, targetBlockTime = p.targetBlockTime,
            claimWindowBlocks = p.claimWindowBlocks, vaultMaxSlots = p.vaultMaxSlots,
            vaultCollateralMinPct = p.vaultCollateralMinPct, vaultTtlMinBlocks = p.vaultTtlMinBlocks,
            vaultTtlMaxBlocks = p.vaultTtlMaxBlocks, vaultMaxValue = p.vaultMaxValue,
            maxCompensationsPerSlot = p.maxCompensationsPerSlot, consensus = p.consensus,
            powLimit = p.powLimit, powRetargetInterval = p.powRetargetInterval,
            maxFutureDrift = p.maxFutureDrift, authorities = p.authorities)
    }

    /** GET /api/vault/<id> through the node connection (null if unknown). */
    fun vault(vaultId: String): Map<String, Any?>? = node.vault(vaultId)

    /** GET /api/vaults/<refund-address> through the node connection. `address` must be the refund address stored
     *  in the local vault record, never the wallet's current receive address (which advances after opening a vault). */
    fun vaultsFor(address: String): List<Map<String, Any?>> = node.vaults(address)

    /** Sends and marks the coins as pending (avoids reusing them before inclusion in a block). */
    fun send(p: Prepared): String {
        val txid = node.submit(p.tx.toJson())
        p.tx.inputs.forEach { pendingSpent.add(it.txid to it.index) }
        nextIndex = maxOf(nextIndex, p.nextIndexAfter)
        return txid
    }

    companion object { const val GAP_LIMIT = 20 }
}
