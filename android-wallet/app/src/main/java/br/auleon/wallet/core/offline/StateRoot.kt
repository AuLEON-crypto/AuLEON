package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.toHex
import java.nio.ByteBuffer

/** Merkle commitment to the vault registry (auleon/blockchain/state_root.py). Consensus-critical. */
object StateRoot {
    const val MAX_PATH = 40
    val STATE_CODES = mapOf("OPEN" to 1, "CLOSED" to 2)
    private val LEAF = byteArrayOf(0)
    private val NODE = byteArrayOf(1)
    private val PAD = Hashing.sha256("AULN-PAD-V1".toByteArray(Charsets.US_ASCII))
    private val EMPTY_TOP = Hashing.sha256("AULN-EMPTY-TREE-V1".toByteArray(Charsets.US_ASCII))
    private val VAULT_TAG = "AULN-VAULT-ROOT-V1".toByteArray(Charsets.US_ASCII)
    private val SLOTS_TAG = "AULN-SLOTS-V1".toByteArray(Charsets.US_ASCII)

    fun leaf(data: ByteArray): ByteArray = Hashing.sha256(LEAF, data)
    fun node(left: ByteArray, right: ByteArray): ByteArray = Hashing.sha256(NODE, left, right)

    fun depthFor(count: Int): Int = if (count > 1) 32 - Integer.numberOfLeadingZeros(count - 1) else 0

    fun merkleTop(leaves: List<ByteArray>): ByteArray {
        val n = leaves.size
        if (n == 0) return EMPTY_TOP.copyOf()
        val total = 1 shl depthFor(n)
        var level = ArrayList<ByteArray>(total)
        level.addAll(leaves)
        repeat(total - n) { level.add(PAD) }
        while (level.size > 1) {
            val next = ArrayList<ByteArray>(level.size / 2)
            var i = 0
            while (i < level.size) { next.add(node(level[i], level[i + 1])); i += 2 }
            level = next
        }
        return level[0]
    }

    fun merklePath(leaves: List<ByteArray>, index: Int): List<ByteArray> {
        val n = leaves.size
        if (index < 0 || index >= n) fail("index outside the tree")
        val total = 1 shl depthFor(n)
        var level = ArrayList<ByteArray>(total)
        level.addAll(leaves)
        repeat(total - n) { level.add(PAD) }
        val path = ArrayList<ByteArray>()
        var i = index
        while (level.size > 1) {
            path.add(level[i xor 1])
            val next = ArrayList<ByteArray>(level.size / 2)
            var j = 0
            while (j < level.size) { next.add(node(level[j], level[j + 1])); j += 2 }
            level = next
            i /= 2
        }
        return path
    }

    /** Recomputes the top from a leaf and the path; null if the format is inconsistent. */
    fun topFromPath(leafHash: ByteArray, index: Long, count: Long, path: List<ByteArray>): ByteArray? {
        if (count < 0 || count > Int.MAX_VALUE) return null
        val c = count.toInt()
        if (index < 0 || index >= count || path.size != depthFor(c) || path.size > MAX_PATH) return null
        var cur = leafHash
        for (level in path.indices) {
            val sib = path[level]
            cur = if (((index shr level) and 1L) == 1L) node(sib, cur) else node(cur, sib)
        }
        return cur
    }

    fun bind(tag: ByteArray, count: Long, top: ByteArray): ByteArray =
        Hashing.sha256(tag, ByteBuffer.allocate(8).putLong(count).array(), top)

    fun bindSlots(count: Long, top: ByteArray): ByteArray = bind(SLOTS_TAG, count, top)
    fun bindVaults(count: Long, top: ByteArray): ByteArray = bind(VAULT_TAG, count, top)

    fun slotRecord(cap: Long, collateralLeft: Long, paid: Long, claimedBy: String, compensated: Long,
                   compDigest: String, key: String): Map<String, Any?> = mapOf(
        "cap" to cap, "collateral_left" to collateralLeft, "paid" to paid,
        "claimed_by" to (claimedBy), "compensated" to compensated,
        "comp_digest" to compDigest, "key" to key)

    fun slotRecordFor(slot: ProofSlot): Map<String, Any?> {
        val compDigest = Hashing.sha256(canonicalBytes(slot.compLeaves)).toHex()
        return slotRecord(slot.cap, slot.collateralLeft, slot.paid, slot.claimedBy, slot.compensated,
            compDigest, slot.key)
    }

    fun slotLeaf(index: Long, record: Map<String, Any?>): ByteArray = leaf(canonicalBytes(listOf(
        index, record["cap"], record["collateral_left"], record["paid"], record["claimed_by"],
        record["compensated"], record["comp_digest"], record["key"])))

    fun slotsRoot(slots: List<ProofSlot>): ByteArray {
        val leaves = slots.mapIndexed { i, s -> slotLeaf(i.toLong(), slotRecordFor(s)) }
        return bindSlots(slots.size.toLong(), merkleTop(leaves))
    }

    fun staticFields(refundAddress: String, deviceKey: String, keyType: String,
                     openedHeight: Long, expiresHeight: Long): Map<String, Any?> = mapOf(
        "refund_address" to refundAddress, "device_key" to deviceKey, "key_type" to keyType,
        "opened_height" to openedHeight, "expires_height" to expiresHeight)

    fun vaultLeafFromParts(chainHash: ByteArray, vaultId: String, static: Map<String, Any?>, state: String,
                           fraud: Boolean, slotsRoot: ByteArray): ByteArray {
        val stateCode = STATE_CODES[state] ?: fail("invalid vault state in the proof")
        return leaf(chainHash + hexToBytesStrict(vaultId) + Hashing.sha256(canonicalBytes(static)) +
            byteArrayOf(stateCode.toByte(), if (fraud) 1 else 0) + slotsRoot)
    }

    val EMPTY_VAULT_ROOT: String get() = bindVaults(0, EMPTY_TOP).toHex()
}

/** Minimal vault/slot model for proof construction helpers. */
class ProofSlot(
    val cap: Long, val collateralLeft: Long, val paid: Long = 0, val claimedBy: String = "",
    val key: String = "", val compensated: Long = 0, val compLeaves: List<String> = emptyList(),
)

class ProofVault(
    val vaultId: String, val refundAddress: String, val deviceKey: String, val keyType: String,
    val openedHeight: Long, val expiresHeight: Long, val slots: List<ProofSlot>,
    val state: String = "OPEN", val fraud: Boolean = false,
)

/** Pure proof construction (equivalent to `proofs.build_vault_proof` for an already-built state/checkpoint). */
fun buildVaultProof(chainId: String, vaultsSorted: List<ProofVault>, vaultId: String, slotIndex: Int,
                    checkpoint: Map<String, Any?>): Map<String, Any?> {
    val sorted = vaultsSorted.sortedBy { it.vaultId }
    val vidx = sorted.indexOfFirst { it.vaultId == vaultId }
    if (vidx < 0) fail("nonexistent vault")
    val vault = sorted[vidx]
    if (slotIndex < 0 || slotIndex >= vault.slots.size) fail("nonexistent slot")
    val chash = chainIdHash(chainId)
    val vleaves = sorted.map { v ->
        val static = StateRoot.staticFields(v.refundAddress, v.deviceKey, v.keyType, v.openedHeight, v.expiresHeight)
        StateRoot.vaultLeafFromParts(chash, v.vaultId, static, v.state, v.fraud, StateRoot.slotsRoot(v.slots))
    }
    val vpath = StateRoot.merklePath(vleaves, vidx)
    val records = vault.slots.mapIndexed { i, s -> StateRoot.slotRecordFor(s) }
    val sleaves = records.mapIndexed { i, r -> StateRoot.slotLeaf(i.toLong(), r) }
    val spath = StateRoot.merklePath(sleaves, slotIndex)
    val static = StateRoot.staticFields(vault.refundAddress, vault.deviceKey, vault.keyType,
        vault.openedHeight, vault.expiresHeight)
    return mapOf(
        "v" to 2L,
        "checkpoint" to checkpoint,
        "vault" to mapOf(
            "id" to vaultId, "static" to static, "state" to vault.state, "fraud" to vault.fraud,
            "index" to vidx.toLong(), "count" to sorted.size.toLong(),
            "path" to vpath.map { it.toHex() }),
        "slot" to mapOf(
            "index" to slotIndex.toLong(), "count" to vault.slots.size.toLong(),
            "record" to records[slotIndex], "path" to spath.map { it.toHex() }),
    )
}
