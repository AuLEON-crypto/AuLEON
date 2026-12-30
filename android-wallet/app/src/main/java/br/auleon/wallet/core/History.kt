package br.auleon.wallet.core

/** A payment sent from THIS device (the node has no per-address history yet). Amounts in units. */
data class SentTx(val txid: String, val to: String, val amount: Long, val fee: Long, val time: Long, val chainId: String?)

/** What the node says about a transaction: 0 confirmations = in the mempool. */
data class TxStatus(val confirmations: Int, val height: Long?) {
    fun label(confirmedAt: Int = 6): String = when {
        confirmations <= 0 -> "pending (mempool)"
        confirmations >= confirmedAt -> "confirmed ($confirmedAt+)"
        else -> "$confirmations confirmation" + if (confirmations > 1) "s" else ""
    }
}
