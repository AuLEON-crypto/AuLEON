package br.auleon.wallet.core.offline

/** Receiver-side state machine for offline receipts (docs/offline-payments.md §9). */
object OfflineStatus {
    const val RECEIVED_OFFLINE = "RECEIVED_OFFLINE"
    const val SETTLING = "SETTLING"
    const val CONFIRMED = "CONFIRMED"
    const val FINAL = "FINAL"
    const val CONFLICT_REJECTED = "CONFLICT_REJECTED"
    const val COMPENSATED = "COMPENSATED"
    const val LOSS = "LOSS"
    const val EXPIRED = "EXPIRED"

    const val FINAL_CONFIRMATIONS = 6
    val ALL = listOf(RECEIVED_OFFLINE, SETTLING, CONFIRMED, FINAL, CONFLICT_REJECTED, COMPENSATED, LOSS, EXPIRED)
}

/** Maps an on-chain claim status (confirmations or null) to the receipt state. */
fun statusFromClaim(confirmations: Int?, previous: String = OfflineStatus.RECEIVED_OFFLINE): String {
    if (confirmations == null) {
        return if (previous == OfflineStatus.CONFIRMED || previous == OfflineStatus.FINAL || previous == OfflineStatus.SETTLING)
            OfflineStatus.RECEIVED_OFFLINE else previous
    }
    if (confirmations <= 0) return OfflineStatus.SETTLING
    if (confirmations < OfflineStatus.FINAL_CONFIRMATIONS) return OfflineStatus.CONFIRMED
    return OfflineStatus.FINAL
}

/** Classifies a node rejection when submitting a claim. */
fun classifyClaimError(message: String?): String {
    val m = message ?: ""
    return when {
        Regex("deadline|expired|window", RegexOption.IGNORE_CASE).containsMatchIn(m) -> OfflineStatus.EXPIRED
        Regex("compensation|compensated|collateral|limit", RegexOption.IGNORE_CASE).containsMatchIn(m) -> OfflineStatus.CONFLICT_REJECTED
        Regex("already settled|nonexistent vault|vault already closed|closed", RegexOption.IGNORE_CASE).containsMatchIn(m) -> OfflineStatus.CONFLICT_REJECTED
        Regex("minimum|dust|outside the slot|below", RegexOption.IGNORE_CASE).containsMatchIn(m) -> OfflineStatus.LOSS
        else -> OfflineStatus.CONFLICT_REJECTED
    }
}

fun isOfflinePending(status: String): Boolean =
    status == OfflineStatus.RECEIVED_OFFLINE || status == OfflineStatus.SETTLING || status == OfflineStatus.CONFIRMED
