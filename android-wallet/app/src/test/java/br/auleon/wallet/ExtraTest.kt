package br.auleon.wallet

import br.auleon.wallet.core.*
import br.auleon.wallet.net.NodeApi
import br.auleon.wallet.net.NodeException
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger

class PaymentUriTest {
    private val addr = Vectors.KEYS[0].second

    @Test fun parseAndBuild() {
        assertEquals(PaymentRequest(addr, null), PaymentUri.parse(addr))
        assertEquals(PaymentRequest(addr, "1.5"), PaymentUri.parse("auleon:$addr?amount=1.5"))
        assertEquals(PaymentRequest(addr, "2.25"), PaymentUri.parse("  auleon:$addr?amount=2,25 "))
        assertEquals("auleon:$addr?amount=1.5", PaymentUri.build(addr, "1.5"))
        assertEquals("auleon:$addr", PaymentUri.build(addr, ""))
        assertEquals("auleon:$addr", PaymentUri.build(addr, null))
    }

    @Test fun rejectsGarbage() {
        for (bad in listOf("", "hello", "auleon:auln3abc", "auleon:$addr?amount=abc", "auleon:$addr?amount=-1",
            "auleon:$addr?amount=0", addr.dropLast(1), addr.uppercase())) assertNull(bad, PaymentUri.parse(bad))
        assertNull(PaymentUri.parse(null))
        try { PaymentUri.build("bad", "1"); fail() } catch (e: IllegalArgumentException) {}
        try { PaymentUri.build(addr, "x"); fail() } catch (e: IllegalArgumentException) {}
    }

    @Test fun txStatusLabels() {
        assertEquals("pending (mempool)", TxStatus(0, null).label())
        assertEquals("1 confirmation", TxStatus(1, 5).label())
        assertEquals("3 confirmations", TxStatus(3, 5).label())
        assertEquals("confirmed (6+)", TxStatus(9, 5).label())
    }
}

/** NodeApi against a REAL local HTTP server (JDK): status codes, 429 retry, error bodies, 64-bit values. */
class NodeApiTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    private val hits = AtomicInteger()
    private val sleeps = ArrayList<Long>()
    private val api by lazy { NodeApi("http://127.0.0.1:${server.address.port}") { sleeps.add(it) } }
    private fun route(path: String, f: (Int) -> Triple<Int, String, Map<String, String>>) {
        server.createContext(path) { ex ->
            val (code, body, headers) = f(hits.incrementAndGet())
            headers.forEach { (k, v) -> ex.responseHeaders.add(k, v) }
            val b = body.toByteArray(); ex.sendResponseHeaders(code, b.size.toLong()); ex.responseBody.use { it.write(b) }
        }
        server.start()
    }
    @After fun stop() = server.stop(0)

    @Test fun retriesOn429ThenSucceeds() {
        route("/api/status") { n -> if (n < 3) Triple(429, """{"error":"request limit"}""", mapOf("Retry-After" to "10"))
            else Triple(200, """{"chain_id":"c1","symbol":"AULN","height":7,"peers":2,"version":"0.1"}""", emptyMap()) }
        val s = api.status()
        assertEquals("c1", s.chainId); assertEquals(7L, s.height); assertEquals(3, hits.get())
        assertEquals(listOf(3000L, 3000L), sleeps)                 // Retry-After is capped at 3 s
    }

    @Test fun gives429ErrorAfterFiveAttempts() {
        route("/api/status") { Triple(429, """{"error":"request limit"}""", emptyMap()) }
        try { api.status(); fail() } catch (e: NodeException) { assertTrue(e.message!!.contains("rate-limiting")); assertEquals(429, e.httpCode) }
        assertEquals(5, hits.get())
    }

    @Test fun nodeErrorsAndBadBodies() {
        route("/api/tx") { Triple(400, """{"error":"insufficient fee"}""", emptyMap()) }
        try { api.submit("{}"); fail() } catch (e: NodeException) { assertEquals("insufficient fee", e.message) }
    }

    @Test fun htmlBodyIsAnInvalidResponse() {
        route("/api/status") { Triple(200, "<html>", emptyMap()) }
        try { api.status(); fail() } catch (e: NodeException) { assertTrue(e.message!!.contains("invalid response")) }
    }

    @Test fun addressKeepsSixtyFourBitValues() {
        val big = 10_000_000_000_000_001L
        route("/api/address") { Triple(200, """{"address":"a","balance":$big,"seen":true,"height":5,"utxos":[{"txid":"${"a".repeat(64)}","index":0,"value":$big,"spendable_at_height":0}]}""", emptyMap()) }
        val a = api.address("a")
        assertEquals(big, a.balance); assertEquals(big, a.utxos[0].value)
    }

    @Test fun txStatusAndMempool() {
        val id = "ab".repeat(32)
        route("/api/tx") { Triple(404, """{"error":"transaction not found"}""", emptyMap()) }
        assertNull(api.txStatus(id))
    }

    @Test fun unreachableNode() {
        server.start(); val port = server.address.port; server.stop(0)
        try { NodeApi("http://127.0.0.1:$port") {}.status(); fail() } catch (e: NodeException) { assertTrue(e.message!!.contains("could not talk")) }
    }
}
