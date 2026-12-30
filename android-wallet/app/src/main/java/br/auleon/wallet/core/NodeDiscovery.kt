package br.auleon.wallet.core

/** Automatic node discovery rules (pure; the UDP probe lives in net/LanDiscovery.kt). */
object NodeDiscovery {
    /** Candidate API URLs in priority order: stored URL, LAN-discovered URLs, then the usual local/emulator hosts. */
    fun candidates(stored: String?, discovered: List<String> = emptyList()): List<String> {
        val out = LinkedHashSet<String>()
        fun add(u: String?) { if (u != null) NodeUrl.normalize(u)?.let { out.add(it) } }
        add(stored)
        discovered.forEach { add(it) }
        add("http://10.0.2.2:8081")   // Android emulator -> node on the host machine
        add("http://10.0.2.2:8080")
        add("http://127.0.0.1:8081")
        add("http://127.0.0.1:8080")
        return out.toList()
    }

    /** Picks the first probe that is reachable and on the expected network (or any reachable one when no network is known). */
    fun choose(results: List<Pair<String, NodeStatus>>, expectedChainId: String?): Pair<String, NodeStatus>? {
        if (expectedChainId == null) return results.firstOrNull()
        return results.firstOrNull { it.second.chainId == expectedChainId } ?: results.firstOrNull()
    }

    /** Real connection/sync label shown in the UI. */
    fun label(chainMismatch: Boolean, status: NodeStatus?, error: String?): String = when {
        chainMismatch -> "node on another network"
        status == null && error != null -> "offline: $error"
        status == null -> "connecting…"
        status.syncing || status.syncState == "syncing" -> "syncing · height ${status.height}"
        status.syncState == "isolated" -> "no peers · height ${status.height}"
        else -> "online · synced · height ${status.height} · ${status.peers} peer(s)"
    }
}
