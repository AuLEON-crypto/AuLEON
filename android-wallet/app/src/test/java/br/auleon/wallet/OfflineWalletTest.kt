package br.auleon.wallet

import br.auleon.wallet.core.AddrInfo
import br.auleon.wallet.core.AddrUtxo
import br.auleon.wallet.core.BcMlDsa
import br.auleon.wallet.core.HdWallet
import br.auleon.wallet.core.Node
import br.auleon.wallet.core.NodeParams
import br.auleon.wallet.core.NodeStatus
import br.auleon.wallet.core.TxStatus
import br.auleon.wallet.core.WalletEngine
import br.auleon.wallet.core.hexToBytes
import br.auleon.wallet.core.offline.*
import br.auleon.wallet.core.toHex
import org.junit.Assert.*
import org.junit.Test

/** JVM tests for the offline wallet transport, keys, state, vault model, persistence and engine. */
class OfflineWalletTest {
    private val vectors: Map<String, Any?> = Json.parse(
        OfflineWalletTest::class.java.getResourceAsStream("/offline_core_vectors.json")!!.bufferedReader().use { it.readText() }
    ) as Map<String, Any?>

    private val transportVec: Map<String, Any?> = Json.parse(
        OfflineWalletTest::class.java.getResourceAsStream("/offline_transport_vectors.json")!!.bufferedReader().use { it.readText() }
    ) as Map<String, Any?>

    private val walletVec: Map<String, Any?> = Json.parse(
        OfflineWalletTest::class.java.getResourceAsStream("/offline_wallet_vectors.json")!!.bufferedReader().use { it.readText() }
    ) as Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    private fun map(x: Any?): Map<String, Any?> = x as Map<String, Any?>
    private fun list(x: Any?): List<Any?> = x as List<Any?>

    private fun paramsFromSnake(m: Map<String, Any?>): OfflineChainParams = OfflineChainParams(
        chainId = m["chain_id"] as String, decimals = (m["decimals"] as Number).toInt(),
        minFee = (m["min_fee"] as Number).toLong(), minFeePerByte = (m["min_fee_per_byte"] as Number).toLong(),
        minVoucher = (m["min_voucher"] as Number).toLong(), maxSupply = (m["max_supply"] as Number).toLong(),
        targetBlockTime = (m["target_block_time"] as Number).toLong(),
        claimWindowBlocks = (m["claim_window_blocks"] as Number).toLong(),
        vaultMaxSlots = (m["vault_max_slots"] as Number).toInt(),
        vaultCollateralMinPct = (m["vault_collateral_min_pct"] as Number).toInt(),
        vaultTtlMinBlocks = (m["vault_ttl_min_blocks"] as Number).toLong(),
        vaultTtlMaxBlocks = (m["vault_ttl_max_blocks"] as Number).toLong(),
        vaultMaxValue = (m["vault_max_value"] as Number).toLong(),
        maxCompensationsPerSlot = (m["max_compensations_per_slot"] as Number).toInt(),
        consensus = m["consensus"] as String, powLimit = m["pow_limit"] as String,
        powRetargetInterval = (m["pow_retarget_interval"] as Number).toInt(),
        maxFutureDrift = (m["max_future_drift"] as Number).toLong(),
        authorities = list(m["authorities"]).map { it as String })

    private fun params(): OfflineChainParams {
        val m = map(vectors["params"])
        return OfflineChainParams(
            chainId = m["chain_id"] as String, decimals = (m["decimals"] as Number).toInt(),
            minFee = (m["min_fee"] as Number).toLong(), minFeePerByte = (m["min_fee_per_byte"] as Number).toLong(),
            minVoucher = (m["min_voucher"] as Number).toLong(), maxSupply = (m["max_supply"] as Number).toLong(),
            targetBlockTime = (m["target_block_time"] as Number).toLong(),
            claimWindowBlocks = (m["claim_window_blocks"] as Number).toLong(),
            vaultMaxSlots = (m["vault_max_slots"] as Number).toInt(),
            vaultCollateralMinPct = (m["vault_collateral_min_pct"] as Number).toInt(),
            vaultTtlMinBlocks = (m["vault_ttl_min_blocks"] as Number).toLong(),
            vaultTtlMaxBlocks = (m["vault_ttl_max_blocks"] as Number).toLong(),
            vaultMaxValue = (m["vault_max_value"] as Number).toLong(),
            maxCompensationsPerSlot = (m["max_compensations_per_slot"] as Number).toInt(),
            consensus = m["consensus"] as String, powLimit = m["pow_limit"] as String,
            powRetargetInterval = (m["pow_retarget_interval"] as Number).toInt(),
            maxFutureDrift = (m["max_future_drift"] as Number).toLong(),
            authorities = list(m["authorities"]).map { it as String })
    }

    private fun expectFail(contains: String? = null, f: () -> Unit) {
        try { f() } catch (e: Exception) {
            if (contains != null) assertTrue("expected '$contains' in '${e.message}'",
                e.message?.contains(contains) == true)
            return
        }
        throw AssertionError("should have failed")
    }

    // ---------------------------------------------------------------- WFX1 frames
    @Test fun framesMatchWebWalletAndRoundTrip() {
        val payload = (transportVec["payload_hex"] as String).hexToBytes()
        val expectedCrc = transportVec["crc"] as String
        assertEquals(expectedCrc, Frames.hex8(Frames.crc32(payload)))
        val expected = list(transportVec["frames"]).map { it as String }
        val frames = Frames.encodeFrames(payload, maxChars = 120)
        assertEquals(expected, frames)
        assertEquals(17, frames.size)

        // reassembly in reverse order with duplicates
        val asm = Frames.FrameAssembler()
        var result: Frames.AddResult? = null
        for (f in frames.reversed()) result = asm.add(f)
        result = asm.add(frames[3])
        assertTrue(result!!.done)
        assertArrayEquals(payload, result.payload)
        assertEquals(frames[0], Frames.parseFrame(frames[0]).let { f ->
            "WFX1.${f.id}.${f.index}.${f.total}.${f.crc}.${Frames.b64urlEncode(f.data)}"
        })

        // large proof-sized payload (12 KB) round-trip
        val big = ByteArray(12_000) { (it * 37 + 11).toByte() }
        val bigFrames = Frames.encodeFrames(big, maxChars = 480)
        assertTrue(bigFrames.size > 1)
        val a2 = Frames.FrameAssembler()
        var r2: Frames.AddResult? = null
        for (f in bigFrames) r2 = a2.add(f)
        assertTrue(r2!!.done)
        assertArrayEquals(big, r2.payload)

        expectFail("not a AuLEØN frame") { Frames.parseFrame("hello") }
        expectFail("invalid frame numbering") { Frames.parseFrame("WFX1.12345678.2.2.12345678.AA") }
        expectFail("invalid frame data") { Frames.parseFrame("WFX1.12345678.0.1.12345678.!!!") }

        // conflicting frame copy and frame from another payload
        val a3 = Frames.FrameAssembler()
        a3.add(frames[0])
        val mutated = frames[0].dropLast(1) + (if (frames[0].last() == 'A') 'B' else 'A')
        expectFail("conflicting copies") { a3.add(mutated) }
        expectFail("different payload") { a3.add(Frames.encodeFrames(ByteArray(20) { 7 }, maxChars = 120)[0]) }

        // corrupted payload fails CRC and resets the assembler
        val a4 = Frames.FrameAssembler()
        for (i in 0 until frames.size - 1) a4.add(frames[i])
        val badLast = frames.last().dropLast(1) + (if (frames.last().last() == 'A') 'B' else 'A')
        expectFail("checksum") { a4.add(badLast) }
        assertFalse(a4.complete)
        assertEquals(0, a4.have)
    }

    // ---------------------------------------------------------------- transport JSON/frames
    @Test fun transportRequestsAndPayloadFrames() {
        val master = ByteArray(32) { it.toByte() }
        val key = deriveOfflineKey(master, 3)
        val rid = ByteArray(16) { (it + 1).toByte() }
        val req = Transport.makeOfflineRequest("testnet", key.address, key.commitment, rid, "1.25")
        assertEquals("offline-request", req["kind"])
        val parsed = Transport.parseOfflineRequest(Transport.stringifyPayload(req))
        assertEquals(key.address, parsed.address)
        assertEquals(key.commitment, parsed.ownerCommitment)
        assertEquals(rid.toHex(), parsed.requestId)
        assertEquals("1.25", parsed.amount)

        val frames = Transport.encodePayloadFrames(req, maxChars = 160)
        assertTrue(frames.all { it.startsWith("WFX1.") })
        val decoded = Transport.parseOfflineRequest(Transport.decodeFramesText(frames.joinToString("\n")))
        assertEquals(parsed, decoded)
        val imported = Transport.importPayloadText(Transport.stringifyPayload(req))
        assertEquals(parsed, Transport.parseOfflineRequest(imported))
        assertEquals(parsed, Transport.parseOfflineRequest(Transport.importPayloadText(frames.joinToString(" "))))

        expectFail { Transport.parseOfflineRequest(mapOf("v" to 2L, "kind" to "offline-request")) }
        expectFail { Transport.importPayloadText("  ") }
        expectFail("incomplete") { Transport.decodeFramesText(frames.dropLast(1).joinToString("\n")) }
    }

    // ---------------------------------------------------------------- offline keys
    @Test fun offlineKeysDeriveLikeWebWallet() {
        val master = ByteArray(32) { it.toByte() }
        val expectedSeeds = listOf(
            "58bdb5479ad48cf46457876b639ac4641fb0100fb01ed529e4e91fdcda69298c",
            "b8d96c5aae1651e2b56b1c1ecd056115ff2d79ac8c8f77ccea902820baf9ad6f",
            "407fb0e9da0e2ee0efbe5650b1372cda699450b53c6d6bf81b08464d215f984e",
        )
        for ((idx, expected) in listOf(0, 1, 7).zip(expectedSeeds)) {
            val k = deriveOfflineKey(master, idx)
            assertEquals(expected, k.seed.toHex())
            assertEquals(idx, k.index)
            assertEquals(Note.ownerCommitment("mldsa44", k.publicKey).toHex(), k.commitment)
            assertEquals(k.address, br.auleon.wallet.core.Address.fromPubkey(k.publicKey))
            val msg = "hello offline".toByteArray()
            val sig = k.signer().sign(msg)
            assertTrue(BcMlDsa.verify(k.publicKey, msg, sig))
        }
        val kr = OfflineKeyring(master, 5)
        val a = kr.allocate(); val b = kr.allocate()
        assertEquals(5, a.index); assertEquals(6, b.index); assertEquals(7, kr.nextIndex)
        assertEquals(a.commitment, kr.key(5).commitment)
    }

    // ---------------------------------------------------------------- receipt state machine
    @Test fun receiptStatesAndClaimErrorClassification() {
        assertEquals(OfflineStatus.SETTLING, statusFromClaim(0))
        assertEquals(OfflineStatus.CONFIRMED, statusFromClaim(1))
        assertEquals(OfflineStatus.CONFIRMED, statusFromClaim(5))
        assertEquals(OfflineStatus.FINAL, statusFromClaim(6))
        assertEquals(OfflineStatus.RECEIVED_OFFLINE, statusFromClaim(null, OfflineStatus.SETTLING))
        assertEquals(OfflineStatus.RECEIVED_OFFLINE, statusFromClaim(null, OfflineStatus.CONFIRMED))
        assertEquals(OfflineStatus.CONFLICT_REJECTED, statusFromClaim(null, OfflineStatus.CONFLICT_REJECTED))

        assertEquals(OfflineStatus.EXPIRED, classifyClaimError("claim deadline passed"))
        assertEquals(OfflineStatus.CONFLICT_REJECTED, classifyClaimError("compensation limit reached"))
        assertEquals(OfflineStatus.CONFLICT_REJECTED, classifyClaimError("voucher already settled"))
        assertEquals(OfflineStatus.LOSS, classifyClaimError("leaf value below the minimum settleable amount"))
        assertEquals(OfflineStatus.CONFLICT_REJECTED, classifyClaimError("something else"))
        assertTrue(isOfflinePending(OfflineStatus.RECEIVED_OFFLINE))
        assertTrue(isOfflinePending(OfflineStatus.SETTLING))
        assertTrue(isOfflinePending(OfflineStatus.CONFIRMED))
        assertFalse(isOfflinePending(OfflineStatus.FINAL))
        assertFalse(isOfflinePending(OfflineStatus.LOSS))
    }

    // ---------------------------------------------------------------- vault model / reconcile / journal
    @Test fun vaultModelReconcileAndJournal() {
        val p = params()
        val vaultId = "ab".repeat(32)
        val devSeed = ByteArray(32) { 9 }
        val dev = OfflineKeyPair(devSeed)
        val slots = VaultLogic.buildSlots(listOf(10L * 100_000_000L, 20L * 100_000_000L), 100)
        val vault = VaultState(vaultId, dev.address, dev.publicHex, "mldsa44", 1, 100, slots.toMutableList())
        val round = VaultState.fromMap(vault.toMap())
        assertEquals(vault.vaultId, round.vaultId)
        assertEquals(2, round.slots.size)
        assertEquals(10L * 100_000_000L, round.slots[0].cap)
        assertEquals(10L * 100_000_000L, round.slots[0].collateralLeft)

        val journal = Journal()
        assertTrue(journal.recordHop(spendRoot(chainIdHash(p.chainId), vaultId, 0, slots[0].cap,
            listOf(NoteOutput(4L * 100_000_000L, Note.KIND_ADDRESS, Note.addressOwner(dev.address))),
            ByteArray(16) { 1 }, dev.signer()), 0))
        assertFalse(journal.recordHop(spendRoot(chainIdHash(p.chainId), vaultId, 0, slots[0].cap,
            listOf(NoteOutput(4L * 100_000_000L, Note.KIND_ADDRESS, Note.addressOwner(dev.address))),
            ByteArray(16) { 1 }, dev.signer()), 0))
        val journal2 = Journal.fromMap(journal.toMap())
        assertEquals(journal.length, journal2.length)
        assertEquals(journal.roots(vaultId, 0), journal2.roots(vaultId, 0))

        val report = reconcile(vault, journal, p, 50)
        assertEquals(ReconcileStatus.OUTSTANDING, report.slots[0].status)
        assertTrue(report.slots[0].issued)
        assertEquals(ReconcileStatus.UNUSED, report.slots[1].status)
        assertTrue(report.claimsOpen)
        assertFalse(report.canRefundNow)
        assertEquals(60L * 100_000_000L, report.refundTotal)
        assertTrue(report.clean)
        assertTrue(report.warnings.any { it.contains("Slots [0]") })

        val deadline = VaultLogic.claimDeadline(vault, p)
        val after = reconcile(vault, journal, p, deadline + 1)
        assertFalse(after.claimsOpen)
        assertTrue(after.canRefundNow)
        assertEquals(ReconcileStatus.LAPSED, after.slots[0].status)
        assertEquals(10L * 100_000_000L, after.slots[0].unsettledIssued)

        // fraud burns collateral on refund
        val fraudVault = vault.copy(); fraudVault.fraud = true
        val refund = VaultLogic.planRefund(fraudVault, p, deadline + 1)
        assertEquals(30L * 100_000_000L, refund.total)
        assertEquals(30L * 100_000_000L, refund.burn)
        assertEquals(p.minFee, refund.fee)
        assertEquals(refund.total - p.minFee, refund.payout)
    }

    // ---------------------------------------------------------------- persistence serialization
    @Test fun persistenceRoundTripAndRepository() {
        val store = InMemoryOfflineStore()
        val repo = OfflineRepository(store)
        assertTrue(repo.state.vaults.isEmpty())
        val vault = OfflineVaultRecord(
            vaultId = "cd".repeat(32), chainId = "testnet", refundAddress = "auln3x",
            deviceKeyHex = "aa", keyType = "mldsa44", deviceKeyIndex = 2,
            caps = listOf(100L, 200L), collateralPct = 100, ttlBlocks = 10, noteSlots = true,
            slotKeyIndices = listOf(3, 4), slotKeys = listOf("k3", "k4"),
            usedSlots = mapOf("0" to UsedSlot("note", "txid", 123L)),
            proofs = mapOf("1" to "{\"v\":2}"), createdAt = 99L, openedHeight = 1, expiresHeight = 11,
            lastSyncHeight = 5, lastSyncTime = 555L)
        repo.addVault(vault)
        val request = OfflineRequestRecord("id1", "testnet", "01".repeat(16), 5, "cc", "auln3addr",
            "2.5", 1000L, "PENDING")
        repo.addRequest(request)
        val receipt = OfflineReceiptRecord(
            id = "note:v:0:tx", kind = "note", chainId = "testnet", vaultId = "cd".repeat(32), slot = 0,
            amount = 4L * 100_000_000L, requestId = "02".repeat(16), keyIndex = 5, myAddress = "auln3addr",
            payloadJson = "{\"v\":2}", leafKind = Note.KIND_NOTE, depth = 1, level = "software",
            deadlineBlocks = 100, checkpointHeight = 1, checkpointHash = "ee".repeat(32),
            status = OfflineStatus.RECEIVED_OFFLINE, receivedAt = 2000L)
        repo.addReceipt(receipt)
        repo.update {
            it.copy(
                seenNotes = mapOf("aa" to "bb"), seenVouchers = mapOf("v:0" to "hh"),
                journal = Journal(listOf(Triple("cd".repeat(32), 0, "ff".repeat(32)))),
                policy = ReceiverPolicyConfig(maxHopsSoftware = 2, roots = listOf("ab".repeat(1312))),
                offlineKeyIndex = 7,
                checkpoints = mapOf("testnet" to CheckpointRecord(10, "hh", "12345")),
                offlineParamsJson = "{\"chainId\":\"testnet\"}")
        }

        // a fresh repository over the same storage reads everything back
        val loaded = OfflineRepository(store)
        val s = loaded.state
        assertEquals(1, s.vaults.size)
        assertEquals(vault, s.vaults[0])
        assertEquals(request, s.requests[0])
        assertEquals(receipt, s.receipts[0])
        assertEquals(mapOf("aa" to "bb"), s.seenNotes)
        assertEquals(mapOf("v:0" to "hh"), s.seenVouchers)
        assertEquals(1, s.journal.length)
        assertEquals(7, s.offlineKeyIndex)
        assertEquals(2, s.policy.maxHopsSoftware)
        assertEquals(CheckpointRecord(10, "hh", "12345"), s.checkpoints["testnet"])
        assertEquals("{\"chainId\":\"testnet\"}", s.offlineParamsJson)

        // writes are synchronous/write-ahead: present in the raw storage immediately
        repo.updateVault(vault.vaultId) { it.copy(usedSlots = it.usedSlots + ("1" to UsedSlot("voucher", "vv", 9L))) }
        assertTrue(store.json!!.contains("\"voucher\""))
        assertEquals(2, OfflineRepository(store).state.vaults[0].usedSlots.size)
    }

    // ---------------------------------------------------------------- engine with fake node
    private class FakeNode(val params: NodeParams, val hd: HdWallet) : Node {
        var submitted: MutableList<String> = ArrayList()
        var utxos: List<AddrUtxo> = listOf(AddrUtxo("11".repeat(32), 0, 500L * 100_000_000L, 0))
        override fun params(): NodeParams = params
        override fun address(address: String): AddrInfo {
            val has = hd.address(0) == address
            return AddrInfo(address, if (has) utxos.sumOf { it.value } else 0, has, 3, if (has) utxos else emptyList())
        }
        override fun submit(txJson: String): String {
            submitted.add(txJson)
            // return a deterministic 64-hex id (engine verifies txid for vault_open, so return actual txid)
            val obj = Json.parse(txJson) as Map<*, *>
            val inputs = (obj["inputs"] as List<*>).map { r ->
                val m = r as Map<*, *>
                linkedMapOf<String, Any?>("txid" to m["txid"], "index" to m["index"], "pubkey" to m["pubkey"])
            }
            val body = linkedMapOf<String, Any?>(
                "version" to obj["version"], "chain_id" to obj["chain_id"],
                "coinbase_height" to obj["coinbase_height"], "kind" to obj["kind"],
                "payload" to obj["payload"], "inputs" to inputs, "outputs" to obj["outputs"])
            return Vaults.txidOf(body)
        }
        override fun status(): NodeStatus = NodeStatus(params.chainId, params.symbol, 3, 0, "test")
        override fun txStatus(txid: String): TxStatus? = null
        override fun vault(vaultId: String): Map<String, Any?>? = null
        override fun vaults(address: String): List<Map<String, Any?>> = emptyList()
        override fun block(height: Long): Map<String, Any?>? = null
    }

    @Test fun engineRequestPolicyAndOpenVault() {
        val p = params()
        val np = NodeParams(chainId = p.chainId, symbol = "AULN", decimals = p.decimals, minFee = p.minFee,
            minFeePerByte = p.minFeePerByte, maxTxSize = 400_000, maxTxInputs = 256, maxTxOutputs = 256,
            coinbaseMaturity = 100, consensus = p.consensus, powLimit = p.powLimit,
            powRetargetInterval = p.powRetargetInterval, maxFutureDrift = p.maxFutureDrift,
            targetBlockTime = p.targetBlockTime, claimWindowBlocks = p.claimWindowBlocks,
            minVoucher = p.minVoucher, vaultMaxSlots = p.vaultMaxSlots,
            vaultCollateralMinPct = p.vaultCollateralMinPct, vaultTtlMinBlocks = p.vaultTtlMinBlocks,
            vaultTtlMaxBlocks = p.vaultTtlMaxBlocks, vaultMaxValue = p.vaultMaxValue,
            maxCompensationsPerSlot = p.maxCompensationsPerSlot, authorities = p.authorities)
        val hd = HdWallet(ByteArray(32) { it.toByte() }, BcMlDsa)
        val node = FakeNode(np, hd)
        val repo = OfflineRepository(InMemoryOfflineStore())
        val engine = OfflineEngine(hd, node, repo, nowMs = { 1_700_000_000_000L })

        // params cached
        assertEquals(p.chainId, engine.params().chainId)
        assertTrue(repo.state.offlineParamsJson!!.contains(p.chainId))

        // request allocation persists the key index and owner commitment
        val req = engine.createRequest(p.chainId, hd.address(0), "2.5")
        assertEquals(1, repo.state.offlineKeyIndex)
        assertEquals(deriveOfflineKey(hd.masterCopy(), 0).commitment, req.ownerCommitment)
        assertEquals("2.5", engine.requestPayload(req)["amount"])
        engine.updateRequestAmount(req.id, "")
        assertNull(repo.state.requests.first { it.id == req.id }.amount)

        // policy edit persists
        engine.updatePolicy(ReceiverPolicyConfig(maxHopsSoftware = 2, maxValueSoftware = 9, roots = emptyList()))
        assertEquals(2, engine.policy().maxHopsSoftware)
        assertEquals(9L, engine.policy().maxValueSoftware)

        // open a note vault using the fake node's spendable coin
        val wallet = WalletEngine(hd, node)
        wallet.refresh()
        val vaultId = engine.openVault(wallet, listOf(1L * 100_000_000L, 2L * 100_000_000L),
            100, p.vaultTtlMinBlocks, hd.address(0), noteMode = true)
        assertEquals(1, node.submitted.size)
        val rec = repo.state.vaults.first { it.vaultId == vaultId }
        assertTrue(rec.noteSlots)
        assertEquals(2, rec.slotKeyIndices.size)
        assertEquals(2, rec.slotKeys.size)
        // device key + 2 slot keys allocated
        assertEquals(4, repo.state.offlineKeyIndex)
        val tx = Json.parse(node.submitted[0]) as Map<*, *>
        assertEquals("vault_open", tx["kind"])
        val payload = tx["payload"] as Map<*, *>
        assertEquals(listOf(100_000_000L, 200_000_000L), payload["slots"])
        assertEquals(2, (payload["slot_keys"] as List<*>).size)
        // note slots need proofs before spending: fails without marking slot used
        expectFail("no cached vault proof") {
            engine.generateOfflinePayment(OfflineSource.VaultSlot(vaultId, 0),
                hd.address(1), "0.5", wallet)
        }
        assertTrue(repo.state.vaults.first { it.vaultId == vaultId }.usedSlots.isEmpty())
    }

    // ---------------------------------------------------------------- voucher verification vs Python/web vectors
    @Test fun voucherVerificationMatchesVectors() {
        val p = paramsFromSnake(map(walletVec["params"]))
        val vp = map(walletVec["voucher_payment"])
        val expected = map(vp["expected"])
        val now = (walletVec["now"] as Number).toLong()
        val verifier = OfflineVerifier(p, emptyList(), policy = ReceiverPolicy(minMarginBlocks = 1))
        val verified = verifier.verifyVoucher(
            vp["voucher"] as String, vp["proof"], now, vp["my_address"] as String,
            (vp["request_id"] as String).hexToBytes(), (vp["expected_amount"] as Number).toLong())
        assertEquals(expected["status"], verified.status)
        assertEquals(expected["vault_id"], verified.vaultId)
        assertEquals((expected["slot"] as Number).toInt(), verified.slot)
        assertEquals("software", verified.level)
        assertEquals((expected["value"] as Number).toLong(), verified.value)
        assertEquals(expected["voucher_hash"], verified.voucherHash)
        assertEquals(expected["request_id"], verified.requestId)
        assertEquals((expected["deadline_blocks"] as Number).toLong(), verified.deadlineBlocks)
        assertEquals(expected["checkpoint_hash"], verified.checkpointHash)

        // write-ahead local memory rejects another voucher for the same slot
        verifier.accept(verified)
        expectFail("already been seen") {
            val v2 = Voucher.issue(deriveOfflineKey(ByteArray(32) { 4 }, 0).signer(), p.chainId,
                verified.vaultId, verified.slot, verified.value, vp["my_address"] as String,
                (vp["request_id"] as String).hexToBytes())
            // different voucher hash but same slot/vault must be rejected by SeenVouchers
            verifier.seenVouchers.record(verified.vaultId, verified.slot, "other")
            verifier.seenVouchers.check(verified.vaultId, verified.slot, v2.hash)
        }
        // wrong receiver / wrong request are rejected
        expectFail("another receiver") {
            OfflineVerifier(p, emptyList(), policy = ReceiverPolicy(minMarginBlocks = 1))
                .verifyVoucher(vp["voucher"] as String, vp["proof"], now,
                    deriveOfflineKey(ByteArray(32) { 8 }, 0).address,
                    (vp["request_id"] as String).hexToBytes(), (vp["expected_amount"] as Number).toLong())
        }
        expectFail("request_id") {
            OfflineVerifier(p, emptyList(), policy = ReceiverPolicy(minMarginBlocks = 1))
                .verifyVoucher(vp["voucher"] as String, vp["proof"], now, vp["my_address"] as String,
                    ByteArray(16) { 0x7f }, (vp["expected_amount"] as Number).toLong())
        }
    }

    // ---------------------------------------------------------------- chain replay and proof construction
    @Test fun chainReplayAndProofConstructionMatchVectors() {
        val cv = map(walletVec["chain_view"])
        val p = paramsFromSnake(map(cv["params"]))
        val blocks = list(cv["blocks"]).map { map(it) }
        val view = OfflineChain.ChainView(p, blocks)
        val at4 = view.vaultsAt(4)
        val vaultsVec = map(walletVec["vaults"])
        val expectedIds = listOf(
            map(vaultsVec["note"])["vault_id"] as String,
            map(vaultsVec["voucher"])["vault_id"] as String,
            map(vaultsVec["hw"])["vault_id"] as String,
        ).sorted()
        assertEquals(expectedIds, at4.map { it.vaultId })
        val proofs = map(walletVec["proofs"])
        val builtNote = OfflineChain.buildVaultProofFromView(view, map(vaultsVec["note"])["vault_id"] as String, 0)
        assertEquals(Transport.stringifyPayload(proofs["note"]), Transport.stringifyPayload(builtNote))
        val builtVoucher = OfflineChain.buildVaultProofFromView(view, map(vaultsVec["voucher"])["vault_id"] as String, 0)
        assertEquals(Transport.stringifyPayload(proofs["voucher"]), Transport.stringifyPayload(builtVoucher))
        // built proof verifies with the same verifier rules
        val now = (walletVec["now"] as Number).toLong()
        val vs = verifyVaultProof(builtNote, p, now = now)
        assertEquals(map(vaultsVec["note"])["vault_id"], vs.vaultId)
        assertEquals(0, vs.slot)
    }
}
