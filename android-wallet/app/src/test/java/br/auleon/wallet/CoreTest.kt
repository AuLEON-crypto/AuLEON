package br.auleon.wallet

import br.auleon.wallet.core.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Byte-for-byte compatibility with the Python node: addresses, HD, recovery key, canonical JSON, txid and signatures. */
class CoreTest {
    private val master = Vectors.MASTER.hexToBytes()
    private fun hd() = HdWallet(master, BcMlDsa)

    private fun expectFail(f: () -> Unit) {
        try { f() } catch (e: Exception) { return }
        fail("should have failed")
    }

    @Test fun hdKeysAndAddressesMatchPython() {
        val w = hd()
        Vectors.KEYS.forEachIndexed { i, (pub, addr) ->
            assertEquals(pub, w.key(i).pub.toHex()); assertEquals(addr, w.address(i))
            assertTrue(Address.isValid(addr))
        }
    }

    @Test fun recoveryKeyMatchesPythonAndToleratesFormatting() {
        assertEquals(Vectors.RECOVERY, hd().recoveryKey())
        assertEquals(Vectors.MASTER, HdWallet.decodeRecoveryKey(Vectors.RECOVERY).toHex())
        assertEquals(Vectors.MASTER, HdWallet.decodeRecoveryKey(Vectors.RECOVERY.uppercase()).toHex())
        assertEquals(Vectors.MASTER, HdWallet.decodeRecoveryKey(Vectors.RECOVERY.replace("-", " ")).toHex())
        assertEquals(Vectors.KEYS[5].second, HdWallet.fromRecoveryKey(Vectors.RECOVERY, BcMlDsa).address(5))
    }

    @Test fun recoveryKeyRejectsTyposAndGarbage() {
        val r = Vectors.RECOVERY
        val i = r.length - 3
        expectFail { HdWallet.decodeRecoveryKey(r.substring(0, i) + (if (r[i] == 'a') 'b' else 'a') + r.substring(i + 1)) }
        expectFail { HdWallet.decodeRecoveryKey(r.dropLast(1)) }
        expectFail { HdWallet.decodeRecoveryKey("xxxx" + r) }
        expectFail { HdWallet.decodeRecoveryKey("aulnk1-!!!!") }
        expectFail { HdWallet.decodeRecoveryKey("") }
    }

    @Test fun addressValidationIsStrict() {
        val a = Vectors.KEYS[0].second
        assertTrue(Address.isValid(a))
        assertFalse(Address.isValid(a.uppercase()))
        assertFalse(Address.isValid(a + "a"))
        assertFalse(Address.isValid(a.dropLast(1)))
        assertFalse(Address.isValid("x" + a.drop(1)))
        assertFalse(Address.isValid(""))
        assertFalse(Address.isValid("auln3"))
        for (bad in Vectors.BAD_ADDRESSES) assertFalse(bad, Address.isValid(bad))   // same list as the web wallet
        for (pos in 5 until a.length) {                         // swapping any character breaks the checksum
            val c = if (a[pos] == 'a') 'b' else 'a'
            assertFalse(Address.isValid(a.substring(0, pos) + c + a.substring(pos + 1)))
        }
    }

    @Test fun canonicalJsonMatchesPython() {
        val v = mapOf("b" to listOf(1, null, true), "a" to "x\"\\\n\t\u00e9\u007f\uD83D\uDE00\u0001")
        assertEquals(Vectors.ESCAPE_EXPECTED, CanonicalJson.encode(v))
    }

    // ---------------------------------------------------------------- transactions
    private val rules = FeeRules(1000, 1, 100_000, 256, 256)
    private val utxos = Vectors.UTXOS.map {
        Utxo(it.getString("txid"), it.getInt("index"), it.getLong("value"), hd().address(it.getInt("addr_index")))
    }

    /** Signatures are randomized, so the comparison with Python is on the unsigned JSON. */
    private fun unsigned(tx: SignedTx) = SignedTx(tx.chainId, tx.inputs.map { it.copy(signature = "") }, tx.outputs).toJson()

    private fun build(rules: FeeRules, list: List<Utxo> = utxos, amount: Long = Vectors.SEND_AMOUNT): SignedTx {
        val w = hd()
        val owner = (0 until 5).associate { w.address(it) to it }
        return TxBuilder.build(w, { owner[it] }, list, Vectors.DEST, amount, w.address(Vectors.CHANGE_INDEX), Vectors.CHAIN, rules)
    }

    private fun assertMatches(v: Vectors.Tx, tx: SignedTx) {
        assertEquals(v.jsonUnsigned, unsigned(tx))
        assertEquals(v.txid, tx.txid)
        assertEquals(v.fee, TxBuilder.feeOf(tx, utxos))
        assertEquals(v.size, tx.size())
        assertEquals(v.signingMessage, SignedTx.signingMessage(tx.txid).toHex())
        assertEquals(v.signatures.map { it.first }, tx.inputs.map { it.pubkey })
    }

    @Test fun transferMatchesPython() = assertMatches(Vectors.TX, build(rules))

    @Test fun perByteFeeLoopMatchesPython() {
        val tx = build(rules.copy(minFeePerByte = Vectors.TX_PER_BYTE3.perByte))
        assertMatches(Vectors.TX_PER_BYTE3, tx)
        assertTrue(TxBuilder.feeOf(tx, utxos) >= 3L * tx.size())
    }

    @Test fun acceptsSignaturesMadeByThePythonNode() {
        for (v in listOf(Vectors.TX, Vectors.TX_PER_BYTE3)) {
            val msg = v.signingMessage.hexToBytes()
            for ((pub, sig) in v.signatures) {
                assertTrue(BcMlDsa.verify(pub.hexToBytes(), msg, sig.hexToBytes()))
                assertFalse(BcMlDsa.verify(pub.hexToBytes(), msg + 0, sig.hexToBytes()))
            }
        }
    }

    @Test fun builderRejectsBadRequests() {
        expectFail { build(rules, amount = 0) }
        expectFail { build(rules, amount = 10_000_000_000L) }                 // insufficient funds
        expectFail { build(rules, list = emptyList()) }
        expectFail { build(rules.copy(maxInputs = 1)) }                        // would need 2 inputs
        val w = hd()
        expectFail { TxBuilder.build(w, { 0 }, utxos, "auln3invalid", 1, w.address(2), "c", rules) }
        expectFail { TxBuilder.build(w, { null }, utxos, Vectors.DEST, 600_000_000L, w.address(2), "c", rules) }   // no key
    }

    @Test fun signaturesVerifyAgainstTheTxid() {
        val tx = build(rules)
        val msg = SignedTx.signingMessage(tx.txid)
        tx.inputs.forEach {
            assertEquals(2 * MlDsa.SIGNATURE_LEN, it.signature.length)
            assertTrue(BcMlDsa.verify(it.pubkey.hexToBytes(), msg, it.signature.hexToBytes()))
        }
        // The txid does not depend on the signatures
        assertEquals(tx.txid, SignedTx.txidOf(tx.chainId, tx.inputs.map { it.copy(signature = "") }, tx.outputs))
        assertEquals(15 + 32, msg.size)
    }

    // ---------------------------------------------------------------- engine (wallet on top of a fake node)
    private class FakeNode(val height: Long = 100) : Node {
        var mempool: Set<String> = emptySet()
        override fun mempoolSpends() = mempool
        override fun status() = NodeStatus(Vectors.CHAIN, "AULN", height, 1, "test")
        override fun txStatus(txid: String): TxStatus? = null
        val byAddr = HashMap<String, MutableList<AddrUtxo>>()
        val submitted = ArrayList<String>()
        override fun params() = NodeParams(Vectors.CHAIN, "AULN", 8, 1000, 1, 100_000, 256, 256, 0)
        override fun address(address: String): AddrInfo {
            val l = byAddr[address] ?: mutableListOf()
            return AddrInfo(address, l.sumOf { it.value }, l.isNotEmpty(), height, l)
        }
        override fun submit(txJson: String): String { submitted.add(txJson); return "ab".repeat(32) }
    }

    private fun fake(): FakeNode = FakeNode().also { n ->
        utxos.forEach { n.byAddr.getOrPut(it.address) { mutableListOf() }.add(AddrUtxo(it.txid, it.index, it.value, 0)) }
    }

    @Test fun engineDiscoversBalanceAndFreshReceiveAddress() {
        val e = WalletEngine(hd(), fake())
        val s = e.refresh()
        assertEquals(900_000_000L, s.balance)
        assertEquals(900_000_000L, s.spendable)
        assertEquals(2, s.nextIndex)                                   // addresses 0 and 1 used
        assertEquals(hd().address(2), s.receiveAddress)                // the next receiving address is new
    }

    @Test fun enginePreparesTheSameTxAsPythonAndNeverReusesCoins() {
        val node = fake()
        val e = WalletEngine(hd(), node)
        e.refresh()
        val p = e.prepare(Vectors.DEST, 600_000_000L)
        assertEquals(Vectors.TX.txid, p.tx.txid)
        assertEquals(Vectors.TX.jsonUnsigned, unsigned(p.tx))
        assertEquals(Vectors.TX.fee, p.fee)
        e.send(p)
        assertEquals(1, node.submitted.size)
        assertEquals(p.tx.toJson(), node.submitted[0])
        expectFail { e.prepare(Vectors.DEST, 600_000_000L) }           // the large coins are pending: no balance
        val small = e.prepare(Vectors.DEST, 50_000_000L)               // the 1 AULN coin is left
        assertEquals(1, small.tx.inputs.size)
    }

    @Test fun coinsInTheNodesMempoolArePendingAfterARestart() {
        val node = fake()
        node.mempool = utxos.take(2).map { "${it.txid}:${it.index}" }.toSet()
        val s = WalletEngine(hd(), node).refresh()
        assertEquals(900_000_000L, s.balance)
        assertEquals(100_000_000L, s.spendable)
        assertEquals(2, s.coins.count { it.pending })
    }

    @Test fun immatureOutputsAreNotSpent() {
        val node = FakeNode(height = 100)
        val a0 = hd().address(0)
        node.byAddr[a0] = mutableListOf(AddrUtxo("11".repeat(32), 0, 500_000_000L, 150), AddrUtxo("22".repeat(32), 0, 100_000_000L, 101))
        val e = WalletEngine(hd(), node)
        val s = e.refresh()
        assertEquals(600_000_000L, s.balance)
        assertEquals(100_000_000L, s.spendable)                        // the 5 AULN one can only be spent at height 150
        expectFail { e.prepare(Vectors.DEST, 200_000_000L) }
    }

    @Test fun restoringFromTheRecoveryKeyFindsFundsBeyondTheGap() {
        val node = FakeNode()
        val w = hd()
        node.byAddr[w.address(17)] = mutableListOf(AddrUtxo("44".repeat(32), 0, 700_000_000L, 0))   // within the gap of 20
        val e = WalletEngine(HdWallet.fromRecoveryKey(Vectors.RECOVERY, BcMlDsa), node)
        val s = e.refresh()
        assertEquals(700_000_000L, s.balance)
        assertEquals(18, e.nextIndex)
        val node2 = FakeNode()
        node2.byAddr[w.address(25)] = mutableListOf(AddrUtxo("55".repeat(32), 0, 1L, 0))             // beyond the gap: not found
        assertEquals(0L, WalletEngine(hd(), node2).refresh().balance)
    }

    // ---------------------------------------------------------------- utilidades
    @Test fun unitsAreIntegerOnly() {
        assertEquals(150_000_000L, Units.parse("1,5")); assertEquals(1L, Units.parse("0.00000001"))
        assertEquals(100_000_000L, Units.parse(" 1 "))
        for (bad in listOf("", "-1", "1.123456789", "1e3", "abc", "1..2", ".5", "92233720368547758079")) assertNull(bad, Units.parse(bad))
        assertEquals("1.50000000", Units.format(150_000_000L)); assertEquals("0.00000001", Units.format(1L))
        assertEquals("0.00000000", Units.format(0L))
    }

    @Test fun nodeUrlPolicy() {
        assertEquals("http://192.168.0.10:8081", NodeUrl.normalize("http://192.168.0.10:8081/"))
        assertEquals("http://10.0.2.2:8081", NodeUrl.normalize("http://10.0.2.2:8081"))
        assertEquals("https://node.example.org", NodeUrl.normalize("https://node.example.org"))
        for (bad in listOf("http://node.example.org", "http://8.8.8.8:8081", "http://172.32.0.1", "ftp://10.0.0.1", "10.0.0.1", "http://", "http://a b"))
            assertNull(bad, NodeUrl.normalize(bad))
        assertNull(NodeUrl.normalize("http://192.168.0.256"))
    }
}
