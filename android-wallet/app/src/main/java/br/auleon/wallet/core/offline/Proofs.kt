package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.BcMlDsa
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.toHex
import java.math.BigInteger

/** Checkpoint parameters (subset of ChainParams needed offline, full field names matching Python). */
data class OfflineChainParams(
    val chainId: String,
    val decimals: Int,
    val minFee: Long,
    val minFeePerByte: Long = 0,
    val minVoucher: Long = 0,
    val maxSupply: Long = Long.MAX_VALUE,
    val targetBlockTime: Long = 5,
    val claimWindowBlocks: Long = 120_960,
    val vaultMaxSlots: Int = 64,
    val vaultCollateralMinPct: Int = 100,
    val vaultTtlMinBlocks: Long = 17_280,
    val vaultTtlMaxBlocks: Long = 518_400,
    val vaultMaxValue: Long = 100_000_000L * 100_000_000L,
    val maxCompensationsPerSlot: Int = 16,
    val consensus: String = "poa",
    val powLimit: String = "f".repeat(64),
    val powRetargetInterval: Int = 144,
    val maxFutureDrift: Long = 7200,
    val authorities: List<String> = emptyList(),
) {
    val minVoucherValue: Long get() = if (minVoucher != 0L) minVoucher else 10 * minFee
}

data class CheckpointBlock(
    val height: Long, val prevHash: String, val timestamp: Long, val merkleRoot: String,
    val producer: String, val nonce: Long, val meta: String, val stateRoot: String,
    val header: Map<String, Any?>, val hash: String,
)

object Proofs {
    const val PROOF_VERSION = 2
    const val POW_MIN_CONFIRMATIONS = 6
    const val POW_MAX_HEADERS = 64
    const val MAX_NONCE = Long.MAX_VALUE
    const val BLOCK_SIG_DOMAIN = "AULN-BLOCK-SIG-V3"
    const val HEADER_DOMAIN = "AULN-BLOCK-HEADER-V3"
    private val HEADER_KEYS = setOf("height", "prev_hash", "timestamp", "merkle_root", "producer", "nonce",
        "meta", "state_root")

    fun headerHash(header: Map<String, Any?>): String =
        Hashing.sha256(HEADER_DOMAIN.toByteArray(Charsets.US_ASCII), canonicalBytes(header)).toHex()

    fun makeCheckpoint(block: CheckpointBlock): Map<String, Any?> {
        if (block.producer.isEmpty()) fail("a block without a signature is not a checkpoint")
        return mapOf("header" to block.header, "signature" to "")
    }

    fun makeCheckpoint(header: Map<String, Any?>, signature: String): Map<String, Any?> =
        mapOf("header" to header, "signature" to signature)

    fun makePowCheckpoint(blocks: List<CheckpointBlock>): Map<String, Any?> {
        if (blocks.size < 2 || blocks.size > POW_MAX_HEADERS) {
            fail("a PoW checkpoint needs between 2 and $POW_MAX_HEADERS headers")
        }
        return mapOf("headers" to blocks.map { it.header })
    }

    private fun parseHeader(hRaw: Any?, pow: Boolean): CheckpointBlock {
        val h = requireKeys(hRaw, HEADER_KEYS, "invalid header")
        val meta = h["meta"]
        if (meta !is String || meta.length > 128) fail("invalid header")
        val producer = h["producer"]
        if (pow) {
            if (producer != "") fail("a PoW header has no producer")
        } else {
            if (producer !is String || producer.length != 2624 || !HEX_RE.matches(producer)) {
                fail("invalid header")
            }
        }
        val height = requireInt(h["height"])
        val timestamp = requireInt(h["timestamp"])
        val prevHash = requireHex(h["prev_hash"], 64)
        val merkleRoot = requireHex(h["merkle_root"], 64)
        val stateRoot = requireHex(h["state_root"], 64)
        val nonce = if (pow) requireInt(h["nonce"], 0L, MAX_NONCE) else requireInt(h["nonce"])
        val normalized = linkedMapOf<String, Any?>(
            "height" to height, "prev_hash" to prevHash, "timestamp" to timestamp,
            "merkle_root" to merkleRoot, "producer" to producer, "nonce" to nonce,
            "meta" to meta, "state_root" to stateRoot)
        return CheckpointBlock(height, prevHash, timestamp, merkleRoot, producer as String, nonce, meta,
            stateRoot, normalized, headerHash(normalized))
    }

    fun blockFromCheckpoint(cp: Any?): CheckpointBlock {
        val c = requireKeys(cp, setOf("header", "signature"), "invalid proof structure")
        val sig = requireHex(c["signature"], 4840)
        val block = parseHeader(c["header"], pow = false)
        // store signature validation by caller; return a block carrying signature in a side map via verify
        return block
    }

    fun verifyCheckpoint(cp: Any?, params: OfflineChainParams): CheckpointBlock {
        if (params.consensus != "poa") fail("this network uses proof of work: its checkpoint is a header chain")
        val c = requireKeys(cp, setOf("header", "signature"), "invalid proof structure")
        val sig = requireHex(c["signature"], 4840)
        val block = parseHeader(c["header"], pow = false)
        if (params.authorities.isEmpty()) fail("network without configured authorities")
        val expected = params.authorities[Math.floorMod(block.height - 1, params.authorities.size.toLong()).toInt()]
        if (block.producer != expected) fail("producer is not the one whose turn it is")
        if (!BcMlDsa.verify(hexToBytesStrict(block.producer),
                (BLOCK_SIG_DOMAIN.toByteArray(Charsets.US_ASCII) + hexToBytesStrict(block.hash)),
                hexToBytesStrict(sig))) {
            fail("invalid block signature")
        }
        return block
    }

    fun verifyPowCheckpoint(cp: Any?, params: OfflineChainParams, maxTarget: BigInteger? = null,
                            minConfirmations: Int = POW_MIN_CONFIRMATIONS, now: Long? = null,
                            anchor: Pair<Long, String>? = null):
        Pair<CheckpointBlock, CheckpointBlock> {
        if (params.consensus != "pow") fail("this network does not use proof of work")
        val c = requireKeys(cp, setOf("headers"), "invalid proof structure")
        val hs = c["headers"]
        if (hs !is List<*> || hs.size < minConfirmations + 1 || hs.size > POW_MAX_HEADERS) {
            fail("the checkpoint needs at least ${minConfirmations + 1} headers (and at most $POW_MAX_HEADERS)")
        }
        val limit = parseBigIntHex(params.powLimit)
        // Trust anchor (AULN-001): explicit target required, and target == pow_limit refused without an anchor.
        if (maxTarget == null && anchor == null) {
            fail("untrusted PoW checkpoint: an explicit target (from a trusted node) or an anchor is required")
        }
        val target = if (maxTarget == null) limit else limit.min(maxTarget)
        if (target < BigInteger.ONE) fail("invalid target")
        if (anchor == null && target >= limit) {
            fail("untrusted PoW checkpoint: a target equal to the network pow_limit requires an anchor")
        }
        val blocks = ArrayList<CheckpointBlock>()
        var prev: CheckpointBlock? = null
        for (raw in hs) {
            val b = parseHeader(raw, pow = true)
            if (b.nonce > MAX_NONCE || parseBigIntHex(b.hash) > target) {
                fail("insufficient proof of work in the checkpoint")
            }
            if (prev != null) {
                if (b.prevHash != prev.hash || b.height != prev.height + 1 || b.timestamp <= prev.timestamp) {
                    fail("the checkpoint headers do not form a chain")
                }
            }
            blocks.add(b)
            prev = b
        }
        if (anchor != null) {
            val inside = blocks.any { it.height == anchor.first && it.hash == anchor.second }
            val continues = blocks.first().height == anchor.first + 1 && blocks.first().prevHash == anchor.second
            if (!(inside || continues)) fail("the checkpoint does not connect to the trusted anchor")
        }
        if (now != null && blocks.last().timestamp > now + params.maxFutureDrift) fail("checkpoint from the future")
        return blocks.first() to blocks.last()
    }

    private fun parsePath(pRaw: Any?): List<ByteArray> {
        if (pRaw !is List<*> || pRaw.size > StateRoot.MAX_PATH) fail("invalid Merkle path")
        return pRaw.map { hexToBytesStrict(requireHex(it, 64)) }
    }

    private fun parseSlotRecord(rRaw: Any?): Map<String, Any?> {
        val r = requireKeys(rRaw, setOf("cap", "collateral_left", "paid", "claimed_by", "compensated",
            "comp_digest", "key"), "invalid proof structure")
        val cap = requireInt(r["cap"])
        val col = requireInt(r["collateral_left"])
        val paid = requireInt(r["paid"])
        val comp = requireInt(r["compensated"])
        val claimedBy = requireHex(r["claimed_by"], 64, allowEmpty = true)
        val compDigest = requireHex(r["comp_digest"], 64)
        val key = requireHex(r["key"], 64, allowEmpty = true)
        return linkedMapOf(
            "cap" to cap, "collateral_left" to col, "paid" to paid, "claimed_by" to claimedBy,
            "compensated" to comp, "comp_digest" to compDigest, "key" to key)
    }
}

class VerifiedSlot(
    val vaultId: String,
    val slot: Int,
    val cap: Long,
    val collateralLeft: Long,
    val paid: Long,
    val claimed: Boolean,
    val compensated: Long,
    val slotKey: String,
    val deviceKey: String,
    val keyType: String,
    val refundAddress: String,
    val openedHeight: Long,
    val expiresHeight: Long,
    val state: String,
    val fraud: Boolean,
    val checkpointHeight: Long,
    val checkpointHash: String,
    val checkpointTimestamp: Long,
    val tipHeight: Long = checkpointHeight,
    val tipTimestamp: Long = checkpointTimestamp,
    val confirmations: Long = 0,
)

fun verifyVaultProof(proof: Any?, params: OfflineChainParams, minCheckpointHeight: Long = 0,
                     powMaxTarget: BigInteger? = null, powConfirmations: Int = Proofs.POW_MIN_CONFIRMATIONS,
                     now: Long? = null, anchor: Pair<Long, String>? = null): VerifiedSlot {
    val p = requireKeys(proof, setOf("v", "checkpoint", "vault", "slot"), "invalid proof structure")
    if (p["v"] != 2L) fail("unsupported proof version")
    val block: CheckpointBlock
    val tip: CheckpointBlock
    if (params.consensus == "pow") {
        val (b, t) = Proofs.verifyPowCheckpoint(p["checkpoint"], params, powMaxTarget, powConfirmations, now, anchor)
        block = b; tip = t
    } else {
        block = Proofs.verifyCheckpoint(p["checkpoint"], params)
        tip = block
    }
    if (block.height < minCheckpointHeight) fail("checkpoint older than the one already known to the receiver")

    val v = requireKeys(p["vault"], setOf("id", "static", "state", "fraud", "index", "count", "path"),
        "invalid proof structure")
    val vid = requireHex(v["id"], 64)
    val st = requireKeys(v["static"], setOf("refund_address", "device_key", "key_type", "opened_height",
        "expires_height"), "invalid proof structure")
    val keyType = st["key_type"]
    if (keyType !is String || keyType !in Note.KEY_CODES) fail("invalid key type in the proof")
    val deviceKey = requireHex(st["device_key"], 2 * Note.KEY_LENGTHS[keyType]!!)
    val refundAddress = st["refund_address"]
    if (refundAddress !is String || !Address.isValid(refundAddress)) fail("invalid address in the proof")
    val openedHeight = requireInt(st["opened_height"])
    val expiresHeight = requireInt(st["expires_height"])
    val state = v["state"]
    val fraud = v["fraud"]
    if (state !is String || state !in StateRoot.STATE_CODES || fraud !is Boolean) {
        fail("invalid vault state in the proof")
    }
    val vIndex = requireInt(v["index"])
    val vCount = requireInt(v["count"], 1L)

    val s = requireKeys(p["slot"], setOf("index", "count", "record", "path"), "invalid proof structure")
    val sIndex = requireInt(s["index"])
    val sCount = requireInt(s["count"], 1L, 65535L)
    val r = requireKeys(s["record"], setOf("cap", "collateral_left", "paid", "claimed_by", "compensated",
        "comp_digest", "key"), "invalid proof structure")
    val cap = requireInt(r["cap"])
    val collateralLeft = requireInt(r["collateral_left"])
    val paid = requireInt(r["paid"])
    val compensated = requireInt(r["compensated"])
    val claimedBy = requireHex(r["claimed_by"], 64, allowEmpty = true)
    val compDigest = requireHex(r["comp_digest"], 64)
    val key = requireHex(r["key"], 64, allowEmpty = true)
    val record = linkedMapOf<String, Any?>(
        "cap" to cap, "collateral_left" to collateralLeft, "paid" to paid, "claimed_by" to claimedBy,
        "compensated" to compensated, "comp_digest" to compDigest, "key" to key)

    val slotsTop = StateRoot.topFromPath(StateRoot.slotLeaf(sIndex, record), sIndex, sCount, parsePathFor(s["path"]))
        ?: fail("inconsistent slot path")
    val staticMap = linkedMapOf<String, Any?>(
        "refund_address" to refundAddress, "device_key" to deviceKey, "key_type" to keyType,
        "opened_height" to openedHeight, "expires_height" to expiresHeight)
    val leaf = StateRoot.vaultLeafFromParts(chainIdHash(params.chainId), vid, staticMap, state, fraud,
        StateRoot.bindSlots(sCount, slotsTop))
    val vaultTop = StateRoot.topFromPath(leaf, vIndex, vCount, parsePathFor(v["path"]))
        ?: fail("the proof does not match the checkpoint's state_root")
    if (StateRoot.bindVaults(vCount, vaultTop).toHex() != block.stateRoot) {
        fail("the proof does not match the checkpoint's state_root")
    }
    return VerifiedSlot(vid, sIndex.toInt(), cap, collateralLeft, paid, claimedBy.isNotEmpty(), compensated,
        key, deviceKey, keyType, refundAddress, openedHeight, expiresHeight, state, fraud,
        block.height, block.hash, block.timestamp, tip.height, tip.timestamp, tip.height - block.height)
}

private fun parsePathFor(pRaw: Any?): List<ByteArray> {
    if (pRaw !is List<*> || pRaw.size > StateRoot.MAX_PATH) fail("invalid Merkle path")
    return pRaw.map { hexToBytesStrict(requireHex(it, 64)) }
}

/** Receiver clock estimation, never trusting payer-declared time. */
fun estimatedHeight(checkpointHeight: Long, checkpointTimestamp: Long, now: Long, targetBlockTime: Long): Long {
    val diff = now - checkpointTimestamp
    return checkpointHeight + if (diff <= 0) 0 else Math.floorDiv(diff, targetBlockTime)
}

fun blocksUntilClaimDeadline(vs: VerifiedSlot, now: Long, params: OfflineChainParams): Long {
    val est = estimatedHeight(vs.tipHeight, vs.tipTimestamp, now, params.targetBlockTime)
    return vs.expiresHeight + params.claimWindowBlocks - est
}

class CheckpointStore(height: Long = 0, hash: String = "", powMaxTarget: BigInteger? = null,
                      anchorHeight: Long? = null, anchorHash: String = "") {
    var height: Long = height
        private set
    var hash: String = hash
        private set
    var powMaxTarget: BigInteger? = powMaxTarget
        private set
    var anchorHeight: Long? = anchorHeight
        private set
    var anchorHash: String = anchorHash
        private set

    fun observeAnchor(height: Long, blockHash: String, target: BigInteger? = null) {
        if (height < 0) fail("invalid anchor height")
        if (!Regex("^[0-9a-f]{64}$").matches(blockHash)) fail("invalid anchor hash")
        if (anchorHeight == null || height >= anchorHeight!!) {
            anchorHeight = height; anchorHash = blockHash
        }
        if (target != null) observeTarget(target)
    }

    fun anchor(): Pair<Long, String>? = if (anchorHeight == null) null else Pair(anchorHeight!!, anchorHash)

    fun observe(height: Long, blockHash: String, strict: Boolean = true) {
        if (strict && height == this.height && this.hash.isNotEmpty() && blockHash != this.hash) {
            fail("conflicting checkpoints at the same height (possible fork or fraud)")
        }
        if (height > this.height) {
            this.height = height
            this.hash = blockHash
        }
    }

    fun observeTarget(target: BigInteger) {
        if (target < BigInteger.ONE) fail("invalid target")
        this.powMaxTarget = target
    }

    fun minHeight(): Long = height
}
