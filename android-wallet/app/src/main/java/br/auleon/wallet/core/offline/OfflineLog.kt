package br.auleon.wallet.core.offline

/**
 * Minimal structured logger for the offline transports/readers. The Android layer installs a
 * sink that forwards to Log.i/Log.w with tag "AulnOffline"; JVM tests can install a collector.
 */
object OfflineLog {
    const val TAG = "AulnOffline"
    @Volatile var sink: (level: String, message: String) -> Unit = { _, _ -> }

    fun i(event: String, vararg fields: Pair<String, Any?>) = emit("I", event, fields)
    fun w(event: String, vararg fields: Pair<String, Any?>) = emit("W", event, fields)

    private fun emit(level: String, event: String, fields: Array<out Pair<String, Any?>>) {
        val line = buildString {
            append(event)
            for ((k, v) in fields) append(' ').append(k).append('=').append(v)
        }
        try { sink(level, line) } catch (e: Exception) { /* logging must never break transport */ }
    }
}
