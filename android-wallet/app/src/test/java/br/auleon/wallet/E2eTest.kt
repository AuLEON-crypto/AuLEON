package br.auleon.wallet

import br.auleon.wallet.core.*
import br.auleon.wallet.net.NodeApi
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * End-to-end against a REAL local testnet (opt-in, skipped otherwise):
 *   AULN_E2E_NODE=http://127.0.0.1:18081 AULN_E2E_MINER=/tmp/lt/miner.wallet.json AULN_E2E_REPO=/path/to/auleon-chain
 * Funds come from the Python CLI wallet; everything else is the Kotlin core + NodeApi.
 */
class E2eTest {
    private val nodeUrl = System.getenv("AULN_E2E_NODE")
    private val miner = System.getenv("AULN_E2E_MINER")
    private val repo = System.getenv("AULN_E2E_REPO")

    private fun cli(vararg args: String): Pair<Int, String> {
        val pb = ProcessBuilder(listOf("python", "-m", "auleon.cli", "--node", nodeUrl, "--wallet", miner) + args).directory(File(repo))
        pb.environment()["PYTHONPATH"] = repo; pb.environment()["AULEON_WALLET_PASSWORD"] = "devnet-only-password"
        pb.redirectErrorStream(true)
        val p = pb.start(); val out = p.inputStream.bufferedReader().readText(); return p.waitFor() to out
    }

    private fun fund(addr: String, amount: String): String {
        repeat(60) {
            val (code, out) = cli("send", addr, amount)
            if (code == 0) return Regex("sent: (\\w+)").find(out)!!.groupValues[1]
            check(Regex("insufficient|request limit").containsMatchIn(out)) { out }
            Thread.sleep(2000)
        }
        error("miner could not fund")
    }

    private fun until(what: String, f: () -> Boolean) {
        val end = System.currentTimeMillis() + 90_000
        while (!f()) { check(System.currentTimeMillis() < end) { "timeout: $what" }; Thread.sleep(1000) }
    }

    @Test fun walletWorksAgainstARealNode() {
        assumeTrue("set AULN_E2E_NODE/MINER/REPO to run", nodeUrl != null && miner != null && repo != null)
        val node = NodeApi(nodeUrl)
        val hd = HdWallet.generate(BcMlDsa)
        val engine = WalletEngine(hd, node)
        val st = node.status(); assertTrue(st.height >= 0)

        val fundTx = fund(hd.address(0), "2")
        until("funding confirmed") { (node.txStatus(fundTx)?.confirmations ?: 0) >= 1 }
        var s = engine.refresh()
        assertEquals(200_000_000L, s.balance); assertEquals(200_000_000L, s.spendable); assertEquals(1, s.nextIndex)

        val dest = cli("address").second.trim()
        val p = engine.prepare(dest, 75_000_000L)
        assertEquals(hd.address(1), p.change)                               // change goes to a NEW address
        val txid = engine.send(p)
        assertEquals(p.tx.txid, txid)                                       // node txid == locally computed txid
        try { engine.prepare(dest, 190_000_000L); fail() } catch (e: InsufficientFunds) {}   // the only coin is pending
        try { node.submit(p.tx.toJson()); fail() } catch (e: Exception) {}                    // the node refuses a re-submission

        // a restarted wallet sees the coin as pending through the mempool
        if ((node.txStatus(txid)?.confirmations ?: 0) == 0) {
            val s2 = WalletEngine(HdWallet(hd.masterCopy(), BcMlDsa), node).refresh()
            assertEquals(0L, s2.spendable); assertTrue(s2.coins.all { it.pending })
        }
        until("payment confirmed") { (node.txStatus(txid)?.confirmations ?: 0) >= 1 }
        s = engine.refresh()
        assertEquals(200_000_000L - 75_000_000L - p.fee, s.balance); assertEquals(2, s.nextIndex)

        val restored = WalletEngine(HdWallet.fromRecoveryKey(hd.recoveryKey(), BcMlDsa), node)
        assertEquals(s.balance, restored.refresh().balance); assertEquals(2, restored.nextIndex)

        // multi-address spend
        val fund2 = fund(hd.address(2), "1")
        until("2nd funding") { (node.txStatus(fund2)?.confirmations ?: 0) >= 1 }
        engine.refresh()
        val big = engine.prepare(dest, 200_000_000L)
        assertTrue(big.tx.inputs.size >= 2)
        engine.send(big)
        until("multi-input confirmed") { (node.txStatus(big.tx.txid)?.confirmations ?: 0) >= 1 }
        assertNull(node.txStatus("00".repeat(32)))
    }
}
