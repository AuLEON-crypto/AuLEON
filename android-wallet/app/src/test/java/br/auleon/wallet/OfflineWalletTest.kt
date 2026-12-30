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

    // ---------------------------------------------------------------- AULN1 frames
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
            "AULN1.${f.id}.${f.index}.${f.total}.${f.crc}.${Frames.b64urlEncode(f.data)}"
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
        expectFail("invalid frame numbering") { Frames.parseFrame("AULN1.12345678.2.2.12345678.AA") }
        expectFail("invalid frame data") { Frames.parseFrame("AULN1.12345678.0.1.12345678.!!!") }

        // conflicting frame copy and frame from another payload are rejected WITHOUT resetting progress
        val a3 = Frames.FrameAssembler()
        a3.add(frames[0])
        val mutated = frames[0].dropLast(1) + (if (frames[0].last() == 'A') 'B' else 'A')
        val rej1 = a3.add(mutated)
        assertTrue(rej1.rejected); assertTrue(rej1.reason.contains("conflicting copy"))
        assertEquals(1, a3.have); assertEquals(1, a3.rejectedCount)
        val rej2 = a3.add(Frames.encodeFrames(ByteArray(20) { 7 }, maxChars = 120)[0])
        assertTrue(rej2.rejected); assertTrue(rej2.reason.contains("another payload"))
        assertEquals(1, a3.have); assertEquals(frames.size, a3.total)
        // the first valid copy is kept and the batch can still complete
        for (i in 1 until frames.size) {
            val r = a3.add(frames[i])
            if (i == frames.size - 1) { assertTrue(r.done); assertArrayEquals(payload, r.payload) }
        }

        // corrupted payload fails CRC but does NOT reset the collected frames
        val a4 = Frames.FrameAssembler()
        for (i in 0 until frames.size - 1) a4.add(frames[i])
        val lparts = frames.last().split(".")
        val lchunk = lparts[5]
        val flipped = lchunk.substring(0, lchunk.length / 2) +
            (if (lchunk[lchunk.length / 2] == 'A') 'B' else 'A') + lchunk.substring(lchunk.length / 2 + 1)
        val badLast = "${lparts[0]}.${lparts[1]}.${lparts[2]}.${lparts[3]}.${lparts[4]}.$flipped"
        val rej3 = a4.add(badLast)
        assertTrue(rej3.rejected); assertTrue(rej3.reason.contains("checksum"))
        assertTrue(a4.complete)                                 // all indices present, kept for inspection
        assertEquals(frames.size, a4.have)
        a4.reset()
        assertEquals(0, a4.have); assertEquals(0, a4.rejectedCount)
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
        assertTrue(frames.all { it.startsWith("AULN1.") })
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
        var rejectSubmit = false
        var vaultMeta: Map<String, Any?>? = null
        var proofBySlot: Map<Int, Map<String, Any?>> = emptyMap()
        override fun params(): NodeParams = params
        override fun address(address: String): AddrInfo {
            val has = hd.address(0) == address
            return AddrInfo(address, if (has) utxos.sumOf { it.value } else 0, has, 3, if (has) utxos else emptyList())
        }
        override fun submit(txJson: String): String {
            if (rejectSubmit) throw RuntimeException("rejected by node")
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
        override fun vault(vaultId: String): Map<String, Any?>? =
            if (vaultId == vaultMeta?.get("vault_id")) vaultMeta else null
        override fun vaultProof(vaultId: String, slot: Int, confirmations: Int): Map<String, Any?>? =
            if (vaultId == vaultMeta?.get("vault_id")) proofBySlot[slot] else null
        override fun vaults(address: String): List<Map<String, Any?>> = emptyList()
        override fun block(height: Long): Map<String, Any?>? = null
    }

    private fun nodeParamsOf(p: OfflineChainParams): NodeParams = NodeParams(
        chainId = p.chainId, symbol = "AULN", decimals = p.decimals, minFee = p.minFee,
        minFeePerByte = p.minFeePerByte, maxTxSize = 400_000, maxTxInputs = 256, maxTxOutputs = 256,
        coinbaseMaturity = 100, consensus = p.consensus, powLimit = p.powLimit,
        powRetargetInterval = p.powRetargetInterval, maxFutureDrift = p.maxFutureDrift,
        targetBlockTime = p.targetBlockTime, claimWindowBlocks = p.claimWindowBlocks,
        minVoucher = p.minVoucher, vaultMaxSlots = p.vaultMaxSlots,
        vaultCollateralMinPct = p.vaultCollateralMinPct, vaultTtlMinBlocks = p.vaultTtlMinBlocks,
        vaultTtlMaxBlocks = p.vaultTtlMaxBlocks, vaultMaxValue = p.vaultMaxValue,
        maxCompensationsPerSlot = p.maxCompensationsPerSlot, authorities = p.authorities)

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

    @Test fun openVaultFailureDoesNotConsumeOfflineKeys() {
        val p = params()
        val hd = HdWallet(ByteArray(32) { it.toByte() }, BcMlDsa)
        val node = FakeNode(nodeParamsOf(p), hd)
        val repo = OfflineRepository(InMemoryOfflineStore())
        val engine = OfflineEngine(hd, node, repo, nowMs = { 1_700_000_000_000L })
        val wallet = WalletEngine(hd, node)
        wallet.refresh()
        val before = repo.state.offlineKeyIndex
        node.rejectSubmit = true
        expectFail("rejected by node") {
            engine.openVault(wallet, listOf(1L * 100_000_000L, 2L * 100_000_000L),
                100, p.vaultTtlMinBlocks, hd.address(0), noteMode = true)
        }
        assertEquals(before, repo.state.offlineKeyIndex)
        assertTrue(repo.state.vaults.isEmpty())
        node.rejectSubmit = false
        engine.openVault(wallet, listOf(1L * 100_000_000L), 100, p.vaultTtlMinBlocks,
            hd.address(0), noteMode = true)
        assertEquals(before + 2, repo.state.offlineKeyIndex)      // device key + one slot key
        assertEquals(1, repo.state.vaults.size)
    }

    @Test fun prepareProofsUsesEndpointAndVerifiesBeforeCaching() {
        val p = paramsFromSnake(map(walletVec["params"]))
        val hd = HdWallet(ByteArray(32) { it.toByte() }, BcMlDsa)
        val node = FakeNode(nodeParamsOf(p), hd)
        val repo = OfflineRepository(InMemoryOfflineStore())
        val now = (walletVec["now"] as Number).toLong()
        val engine = OfflineEngine(hd, node, repo, nowMs = { now * 1000 })
        val cv = map(walletVec["chain_view"])
        val view = OfflineChain.ChainView(p, list(cv["blocks"]).map { map(it) })
        val noteProof = map(map(walletVec["proofs"])["note"])
        val noteId = map(noteProof["vault"])["id"] as String
        val noteVault = view.vaultsAt(4).first { it.vaultId == noteId }
        val meta = noteVault.toMap()
        node.vaultMeta = meta
        node.proofBySlot = mapOf(0 to noteProof)
        repo.addVault(OfflineVaultRecord(
            vaultId = noteId, chainId = p.chainId, refundAddress = noteVault.refundAddress,
            deviceKeyHex = noteVault.deviceKey, keyType = noteVault.keyType, deviceKeyIndex = 0,
            caps = noteVault.slots.map { it.cap }, collateralPct = 100, ttlBlocks = 8,
            noteSlots = true, slotKeyIndices = noteVault.slots.indices.toList(),
            slotKeys = noteVault.slots.map { it.key },
            usedSlots = mapOf("1" to UsedSlot("note", "used", 1L))))
        val res = engine.prepareProofs()
        assertEquals(1, res.prepared)
        assertEquals(0, res.failed)
        assertTrue(res.missing.isEmpty())
        val rec = repo.state.vaults.first { it.vaultId == noteId }
        assertTrue(rec.proofs.containsKey("0"))
        val cached = Transport.parsePayloadText(rec.proofs["0"]!!) as Map<String, Any?>
        assertEquals(noteId, verifyVaultProof(cached, p, now = now).vaultId)
        assertEquals(noteVault.openedHeight, rec.openedHeight)
        assertEquals(noteVault.expiresHeight, rec.expiresHeight)

        // an invalid proof from the endpoint is never cached
        val bad = LinkedHashMap(noteProof)
        val badCheckpoint = map(noteProof["checkpoint"])
        val badHeader = LinkedHashMap(map(badCheckpoint["header"]))
        badHeader["state_root"] = "00".repeat(32)
        bad["checkpoint"] = linkedMapOf("header" to badHeader, "signature" to badCheckpoint["signature"])
        node.proofBySlot = mapOf(0 to bad)
        val repo2 = OfflineRepository(InMemoryOfflineStore())
        repo2.addVault(repo.state.vaults.first().copy(proofs = emptyMap()))
        val engine2 = OfflineEngine(hd, node, repo2, nowMs = { now * 1000 })
        val res2 = engine2.prepareProofs()
        assertEquals(0, res2.prepared)
        assertTrue(repo2.state.vaults.first().proofs.isEmpty())
    }

    @Test fun framesRoundTripVoucherPayloadVerifyAndClaimPayload() {
        val p = paramsFromSnake(map(walletVec["params"]))
        val vp = map(walletVec["voucher_payment"])
        val envelope = linkedMapOf<String, Any?>(
            "v" to 2L, "kind" to Transport.VOUCHER_KIND, "voucher" to vp["voucher"], "proof" to vp["proof"])
        val frames = Transport.encodePayloadFrames(envelope)
        assertTrue(frames.isNotEmpty())
        assertTrue(frames.all { it.startsWith("AULN1.") && it.length <= Transport.QR_MAX_CHARS })
        // Reassemble in reverse order with duplicate frames, like the camera reader would.
        val mixed = ArrayList<String>()
        for (i in frames.indices.reversed()) {
            mixed.add(frames[i])
            if (i % 3 == 0) mixed.add(frames[i])
        }
        val imported = Transport.importPayloadText(mixed.joinToString("\n")) as Map<String, Any?>
        val parsed = Transport.parsePaymentPayload(imported)
        assertEquals("voucher", parsed.kind)
        val now = (walletVec["now"] as Number).toLong()
        val verifier = OfflineVerifier(p, emptyList(), policy = ReceiverPolicy(minMarginBlocks = 1))
        val verified = verifier.verifyVoucher(parsed.voucherHex!!, parsed.proof, now,
            vp["my_address"] as String, (vp["request_id"] as String).hexToBytes(),
            (vp["expected_amount"] as Number).toLong())
        verifier.accept(verified)
        assertEquals("RECEIVED_OFFLINE", verified.status)
        // Legacy WFX1 is still accepted by the importer.
        val legacy = frames.joinToString("\n").replace("AULN1.", "WFX1.")
        val legacyParsed = Transport.parsePaymentPayload(Transport.importPayloadText(legacy))
        assertEquals(parsed.voucherHex, legacyParsed.voucherHex)
        // The reassembled payload produces the exact on-chain voucher_claim payload.
        val cv = map(walletVec["chain_view"])
        val view = OfflineChain.ChainView(p, list(cv["blocks"]).map { map(it) })
        val vault = view.vaultsAt(4).first { it.vaultId == verified.vaultId }
        val voucher = Voucher.fromHex(parsed.voucherHex!!)
        val claim = VaultLogic.buildVoucherClaimTx(voucher, vault, p)
        assertEquals("voucher_claim", claim["kind"])
        assertEquals(parsed.voucherHex, (claim["payload"] as Map<*, *>)["voucher"])
        // Incomplete batches explain how many frames are missing.
        expectFail("incomplete frames") { Transport.decodeFramesText(frames.dropLast(1).joinToString("\n")) }
    }

    @Test fun frameAssemblerExplainsProgressDuplicatesConflictsAndChecksum() {
        val payload = ByteArray(600) { (it * 13 + 7).toByte() }
        val frames = Frames.encodeFrames(payload, maxChars = 160)
        assertTrue(frames.size >= 3)
        val a = Frames.FrameAssembler()
        val r1 = a.add(frames[0])
        assertEquals(1, r1.have); assertEquals(frames.size, r1.total); assertFalse(r1.duplicate); assertFalse(r1.rejected)
        val r2 = a.add(frames[0])
        assertTrue(r2.duplicate); assertEquals(1, a.duplicates)
        assertEquals(frames.size - 1, a.missingIndices().size)
        // conflicting copy: rejected, first copy kept, progress intact
        val conflict = frames[0].dropLast(2) + (if (frames[0].endsWith("AA")) "BB" else "AA")
        val rej = a.add(conflict)
        assertTrue(rej.rejected); assertTrue(rej.reason.contains("conflicting copy"))
        assertEquals(1, a.have); assertEquals(1, a.rejectedCount)
        // different payload: ignored, active batch intact
        val other = Frames.encodeFrames(ByteArray(20) { 7 }, maxChars = 160)
        val rej2 = a.add(other[0])
        assertTrue(rej2.rejected); assertTrue(rej2.reason.contains("another payload"))
        assertEquals(1, a.have); assertEquals(frames.size, a.total)
        // invalid frame text: rejected with reason, progress intact
        val rej3 = a.add("not a frame")
        assertTrue(rej3.rejected); assertTrue(rej3.reason.isNotEmpty())
        assertEquals(1, a.have)
        // inconsistent chunk size: rejected, progress intact
        val parts = frames[1].split(".")
        val shortChunk = "${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]}.${parts[4]}.${parts[5].dropLast(2)}"
        val rej4 = a.add(shortChunk)
        assertTrue(rej4.rejected); assertTrue(rej4.reason.contains("inconsistent chunk size"))
        assertEquals(1, a.have)
        // complete the batch with valid frames; rejected frames did not clear it
        var last: Frames.AddResult? = null
        for (i in 1 until frames.size) last = a.add(frames[i])
        assertTrue(last!!.done); assertArrayEquals(payload, last.payload)
        // CRC mismatch rejects completion but keeps parts until explicit reset
        val b = Frames.FrameAssembler()
        for (f in frames.dropLast(1)) b.add(f)
        val lastFrame = frames.last()
        val badLast = lastFrame.dropLast(4) + (if (lastFrame.endsWith("AAAA")) "BBBB" else "AAAA")
        val crcRej = b.add(badLast)
        assertTrue(crcRej.rejected); assertTrue(crcRej.reason.contains("checksum CRC32 mismatch"))
        assertTrue(b.complete); assertEquals(frames.size, b.have)
        b.reset(); assertEquals(0, b.have)
    }

    @Test fun frames62CorruptedAndOutOfOrderStillCompletes() {
        // 13,300 bytes at 320 chars/frame (216 payload bytes per frame) => 62 frames, matching the Android sender bug report.
        val payload = ByteArray(13_300) { ((it * 31 + 17) and 0xff).toByte() }
        val frames = Frames.encodeFrames(payload)
        assertEquals(62, frames.size)
        assertTrue(frames.all { it.startsWith("AULN1.") && it.length <= Transport.QR_MAX_CHARS })
        val a = Frames.FrameAssembler()
        // reverse order + duplicates + a corrupted copy in the middle + a frame from another batch
        val other = Frames.encodeFrames(ByteArray(500) { 3 }, maxChars = 160)
        var done: Frames.AddResult? = null
        for ((n, i) in frames.indices.reversed().withIndex()) {
            if (n == 10) {
                // corrupt copy of an already received frame: ignored, progress kept
                val f = frames[61]
                val corrupt = f.dropLast(2) + (if (f.endsWith("AA")) "BB" else "AA")
                val r = a.add(corrupt)
                assertTrue(r.rejected); assertTrue(r.reason.contains("conflicting copy"))
            }
            if (n == 20) {
                val r = a.add(other[0])
                assertTrue(r.rejected); assertTrue(r.reason.contains("another payload"))
            }
            if (n == 30) {
                // invalid base64 chunk for a not-yet-received index: rejected, not stored
                val p = frames[i].split(".")
                val bad = "${p[0]}.${p[1]}.${p[2]}.${p[3]}.${p[4]}.@@@"
                val r = a.add(bad)
                assertTrue(r.rejected)
            }
            val r = a.add(frames[i])
            if (r.done) done = r
            if (n % 7 == 0) a.add(frames[i])                    // duplicate after storing
        }
        assertTrue(done != null && done!!.done)
        assertArrayEquals(payload, done!!.payload)
        assertEquals(0, a.missingIndices().size)
        assertTrue(a.rejectedCount >= 3)
        assertTrue(a.duplicates > 0)
    }

    private class SyntheticNoteSetup(
        val engine: OfflineEngine, val repo: OfflineRepository, val req: OfflineRequestRecord,
        val payment: Map<String, Any?>, val params: OfflineChainParams,
    )

    /** Builds a self-consistent PoA vault proof + software note payment owned by the engine's offline key. */
    private fun syntheticNoteSetup(cap: Long, requestAmount: String?, paymentRequestId: ByteArray? = null): SyntheticNoteSetup {
        val base = params()
        val producerSeed = ByteArray(32) { 0x77 }
        val producerPub = BcMlDsa.publicKey(producerSeed).toHex()
        val p = base.copy(authorities = listOf(producerPub))
        val nowSec = 1_700_000_000L
        val hd = HdWallet(ByteArray(32) { it.toByte() }, BcMlDsa)
        val node = FakeNode(nodeParamsOf(p), hd)
        val repo = OfflineRepository(InMemoryOfflineStore())
        val engine = OfflineEngine(hd, node, repo, nowMs = { nowSec * 1000 })
        val req = engine.createRequest(p.chainId, hd.address(0), requestAmount)
        val key = deriveOfflineKey(hd.masterCopy(), req.keyIndex)
        val vaultId = "cd".repeat(32)
        val deviceSeed = ByteArray(32) { 0x66 }
        val devicePub = BcMlDsa.publicKey(deviceSeed).toHex()
        val opened = 1L
        val expires = 100_000_000L
        val slot = ProofSlot(cap = cap, collateralLeft = cap, key = key.commitment)
        val static = StateRoot.staticFields(hd.address(0), devicePub, "mldsa44", opened, expires)
        val chainHash = chainIdHash(p.chainId)
        val slotsRoot = StateRoot.slotsRoot(listOf(slot))
        val leaf = StateRoot.vaultLeafFromParts(chainHash, vaultId, static, "OPEN", false, slotsRoot)
        val stateRoot = StateRoot.bindVaults(1, StateRoot.merkleTop(listOf(leaf))).toHex()
        val header = linkedMapOf<String, Any?>(
            "height" to 1L, "prev_hash" to "00".repeat(32), "timestamp" to nowSec,
            "merkle_root" to "00".repeat(32), "producer" to producerPub, "nonce" to 0L,
            "meta" to "", "state_root" to stateRoot)
        val headerHash = Proofs.headerHash(header)
        val sig = BcMlDsa.sign(producerSeed,
            Proofs.BLOCK_SIG_DOMAIN.toByteArray(Charsets.US_ASCII) + headerHash.hexToBytes()).toHex()
        val checkpoint = mapOf("header" to header, "signature" to sig)
        val proof = buildVaultProof(p.chainId,
            listOf(ProofVault(vaultId, hd.address(0), devicePub, "mldsa44", opened, expires, listOf(slot))),
            vaultId, 0, checkpoint)
        val rid = paymentRequestId ?: req.requestId.hexToBytes()
        val hop = spendRoot(chainHash, vaultId, 0, cap,
            listOf(NoteOutput(cap, Note.KIND_NOTE, Note.ownerCommitment("mldsa44", key.publicKey))),
            rid, key.signer())
        val payment = OfflinePayment(proof, 0, listOf(hop), 0).toMap()
        return SyntheticNoteSetup(engine, repo, req, payment, p)
    }

    @Test fun verifyIncomingNoteSuccessFulfillsRequestAndCreatesReceipt() {
        val cap = 4L * 100_000_000L
        val setup = syntheticNoteSetup(cap, "4")
        val rec = setup.engine.verifyIncoming(setup.payment, setup.req.id)
        assertEquals(OfflineStatus.RECEIVED_OFFLINE, rec.status)
        assertEquals("note", rec.kind)
        assertEquals(cap, rec.amount)
        assertEquals(setup.req.requestId, rec.requestId)
        assertEquals("software", rec.level)
        assertEquals(1, rec.depth)
        val req = setup.repo.state.requests.first { it.id == setup.req.id }
        assertEquals("FULFILLED", req.status)
        assertEquals(rec.id, req.receiptId)
        assertEquals(1, setup.repo.state.receipts.size)
    }

    @Test fun verifyIncomingDefaultPolicyAccepts20And1000Auln() {
        // Default ReceiverPolicy has no fixed value cap: real vault values pass without changing policy.
        for (amount in listOf(20L, 1000L)) {
            val cap = amount * 100_000_000L
            val setup = syntheticNoteSetup(cap, amount.toString())
            val rec = setup.engine.verifyIncoming(setup.payment, setup.req.id)
            assertEquals(OfflineStatus.RECEIVED_OFFLINE, rec.status)
            assertEquals(cap, rec.amount)
            assertEquals("software", rec.level)
            assertEquals("FULFILLED", setup.repo.state.requests.first { it.id == setup.req.id }.status)
            assertEquals(1, setup.repo.state.receipts.size)
        }
    }

    @Test fun verifyIncomingRejectsValueAboveExplicitSoftwarePolicyCapWithoutReceipt() {
        // An explicit cap (maxValueSoftware = 5) still rejects a 20 AULN note with the exact reason.
        val cap = 20L * 100_000_000L
        val setup = syntheticNoteSetup(cap, "20")
        setup.engine.updatePolicy(ReceiverPolicyConfig(maxValueSoftware = 5, maxValueHardware = 5))
        try {
            setup.engine.verifyIncoming(setup.payment, setup.req.id)
            throw AssertionError("should have failed")
        } catch (e: Exception) {
            assertEquals("value above the software level cap", e.message)
        }
        assertTrue(setup.repo.state.receipts.isEmpty())
        assertEquals("PENDING", setup.repo.state.requests.first { it.id == setup.req.id }.status)
    }

    @Test fun verifyIncomingRejectsRequestIdMismatch() {
        val cap = 4L * 100_000_000L
        val otherRequestId = ByteArray(16) { 0x5a }
        val setup = syntheticNoteSetup(cap, "4", otherRequestId)
        try {
            setup.engine.verifyIncoming(setup.payment, setup.req.id)
            throw AssertionError("should have failed")
        } catch (e: Exception) {
            assertTrue("expected request_id mismatch in '${e.message}'",
                e.message?.contains("request_id does not match my request") == true)
        }
        assertTrue(setup.repo.state.receipts.isEmpty())
        assertEquals("PENDING", setup.repo.state.requests.first { it.id == setup.req.id }.status)
    }

    @Test fun frames63CompleteOutOfOrderWithCorruption() {
        // 13,500 bytes at 320 chars/frame (216 payload bytes) => 63 frames, matching the 20 AULN report.
        val payload = ByteArray(13_500) { ((it * 29 + 11) and 0xff).toByte() }
        val frames = Frames.encodeFrames(payload)
        assertEquals(63, frames.size)
        assertTrue(frames.all { it.startsWith("AULN1.") && it.length <= Transport.QR_MAX_CHARS })
        val a = Frames.FrameAssembler()
        var done: Frames.AddResult? = null
        for ((n, i) in frames.indices.reversed().withIndex()) {
            if (n == 12) {
                val f = frames[62]
                val corrupt = f.dropLast(2) + (if (f.endsWith("AA")) "BB" else "AA")
                val r = a.add(corrupt)
                assertTrue(r.rejected); assertTrue(r.reason.contains("conflicting copy"))
            }
            val r = a.add(frames[i])
            if (r.done) done = r
            if (n % 8 == 0) a.add(frames[i])
        }
        assertTrue(done != null && done!!.done)
        assertArrayEquals(payload, done!!.payload)
        assertEquals(0, a.missingIndices().size)
        assertTrue(a.rejectedCount >= 1)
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
