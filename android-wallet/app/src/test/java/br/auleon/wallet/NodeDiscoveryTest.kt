package br.auleon.wallet

import br.auleon.wallet.core.NodeDiscovery
import br.auleon.wallet.core.NodeStatus
import org.junit.Assert.*
import org.junit.Test

class NodeDiscoveryTest {
    private fun st(chain: String, height: Long = 5, peers: Int = 1, syncing: Boolean = false, state: String = "synced") =
        NodeStatus(chain, "AULN", height, peers, "1.0.0", "", "", syncing, state)

    @Test fun candidatesKeepStoredFirstAndAddDiscoveredAndLocalDefaults() {
        val c = NodeDiscovery.candidates("http://192.168.0.10:8080", listOf("http://192.168.0.20:8080"))
        assertEquals("http://192.168.0.10:8080", c[0])
        assertEquals("http://192.168.0.20:8080", c[1])
        assertTrue(c.contains("http://10.0.2.2:8081"))
        assertTrue(c.contains("http://127.0.0.1:8080"))
        assertEquals(c.size, c.toSet().size)
    }

    @Test fun choosePrefersExpectedChainAndFallsBackToAnyReachable() {
        val a = "http://a" to st("other")
        val b = "http://b" to st("mine")
        assertEquals("http://b", NodeDiscovery.choose(listOf(a, b), "mine")?.first)
        assertEquals("http://a", NodeDiscovery.choose(listOf(a, b), null)?.first)
        assertNull(NodeDiscovery.choose(emptyList(), "mine"))
    }

    @Test fun labelsShowRealConnectionAndSyncStates() {
        assertTrue(NodeDiscovery.label(false, null, null).contains("connecting"))
        assertTrue(NodeDiscovery.label(false, st("c"), null).startsWith("online"))
        assertTrue(NodeDiscovery.label(false, st("c", syncing = true, state = "syncing"), null).startsWith("syncing"))
        assertTrue(NodeDiscovery.label(false, st("c", peers = 0, state = "isolated"), null).startsWith("no peers"))
        assertTrue(NodeDiscovery.label(true, st("c"), null).contains("another network"))
        assertTrue(NodeDiscovery.label(false, null, "boom").startsWith("offline"))
    }
}
