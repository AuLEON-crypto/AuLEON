package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.toHex
import java.nio.ByteBuffer

/** Transferable note / offline transaction v2 (auleon/offline/note.py). */
object Note {
    const val VERSION = 2
    const val KIND_NOTE = 1
    const val KIND_ADDRESS = 2
    const val MAX_OUTPUTS = 4
    const val MAX_HOPS = 8
    const val SIG_LEN = 2420
    const val MAX_VALUE = Long.MAX_VALUE
    val KEY_CODES = mapOf("mldsa44" to 1)
    val KEY_LENGTHS = mapOf("mldsa44" to 1312)
    const val HEAD_LEN = 106
    const val OUT_LEN = 41

    fun rootNoteId(vaultId: String, slot: Int): ByteArray {
        if (!HEX64_RE.matches(vaultId)) fail("invalid vault_id")
        return Hashing.sha256("AULN-NOTE-ROOT-V1".toByteArray(Charsets.US_ASCII),
            hexToBytesStrict(vaultId), u16be(slot))
    }

    fun childNoteId(txid: ByteArray, index: Int): ByteArray {
        if (index < 0 || index > 255) fail("invalid output index")
        return Hashing.sha256("AULN-NOTE-V1".toByteArray(Charsets.US_ASCII), txid, byteArrayOf(index.toByte()))
    }

    fun ownerCommitment(keyType: String, pubkey: ByteArray): ByteArray {
        val code = KEY_CODES[keyType] ?: fail("invalid key for an owner commitment")
        if (pubkey.size != KEY_LENGTHS[keyType]) fail("invalid key for an owner commitment")
        return Hashing.sha256("AULN-NOTE-OWNER-V2".toByteArray(Charsets.US_ASCII), byteArrayOf(code.toByte()), pubkey)
    }

    fun addressOwner(address: String): ByteArray {
        if (!Address.isValid(address)) fail("invalid address")
        return Address.toHash(address)
    }
}

class NoteOutput(val value: Long, val kind: Int, val owner: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is NoteOutput && value == other.value && kind == other.kind && bytesEq(owner, other.owner)

    override fun hashCode(): Int = (value.hashCode() * 31 + kind) * 31 + owner.toHex().hashCode()

    fun toMap(): Map<String, Any?> = mapOf("value" to value, "kind" to kind.toLong(), "owner" to owner.toHex())
}

class OfflineTx(
    val chainHash: ByteArray,
    val vaultId: String,
    val inputNote: ByteArray,
    val inputValue: Long,
    val outputs: List<NoteOutput>,
    val requestId: ByteArray,
    val version: Int = Note.VERSION,
) {
    fun body(): ByteArray {
        if (version != Note.VERSION) fail("unsupported offline transaction version")
        if (chainHash.size != 32) fail("offline transaction with invalid fields: chain_hash")
        if (!HEX64_RE.matches(vaultId)) fail("offline transaction with invalid fields: vault_id")
        if (inputNote.size != 32) fail("offline transaction with invalid fields: input_note")
        if (inputValue <= 0 || inputValue > Note.MAX_VALUE) fail("invalid input value")
        if (outputs.isEmpty() || outputs.size > Note.MAX_OUTPUTS) fail("offline transaction with invalid size/outputs")
        if (requestId.size != 16) fail("offline transaction with invalid fields: request_id")
        val buf = ByteBuffer.allocate(Note.HEAD_LEN + outputs.size * Note.OUT_LEN + 16)
        buf.put(version.toByte())
        buf.put(chainHash)
        buf.put(hexToBytesStrict(vaultId))
        buf.put(inputNote)
        buf.putLong(inputValue)
        buf.put(outputs.size.toByte())
        for (o in outputs) {
            if (o.value <= 0 || o.value > Note.MAX_VALUE) fail("invalid offline output")
            if (o.kind != Note.KIND_NOTE && o.kind != Note.KIND_ADDRESS) fail("invalid offline output")
            if (o.owner.size != 32) fail("invalid offline output")
            buf.putLong(o.value)
            buf.put(o.kind.toByte())
            buf.put(o.owner)
        }
        buf.put(requestId)
        return buf.array()
    }

    val txid: ByteArray get() = Hashing.sha256("AULN-OTX-ID-V2".toByteArray(Charsets.US_ASCII), body())

    fun txidHex(): String = txid.toHex()

    fun signingMessage(): ByteArray = "AULN-OTX-SIG-V2".toByteArray(Charsets.US_ASCII) + body()

    fun toBytes(): ByteArray = body()

    override fun equals(other: Any?): Boolean {
        if (other !is OfflineTx) return false
        if (version != other.version || vaultId != other.vaultId || inputValue != other.inputValue) return false
        if (!bytesEq(chainHash, other.chainHash) || !bytesEq(inputNote, other.inputNote) ||
            !bytesEq(requestId, other.requestId)) return false
        if (outputs.size != other.outputs.size) return false
        return outputs.indices.all { outputs[it] == other.outputs[it] }
    }

    override fun hashCode(): Int = listOf(chainHash.toHex(), vaultId, inputNote.toHex(), inputValue,
        outputs.map { "${it.value}:${it.kind}:${it.owner.toHex()}" }, requestId.toHex(), version).hashCode()

    companion object {
        fun fromBytes(raw: ByteArray): OfflineTx {
            if (raw.size < Note.HEAD_LEN + Note.OUT_LEN + 16) fail("offline transaction too short")
            val ver = raw[0].toInt() and 0xff
            if (ver != Note.VERSION) fail("unsupported offline transaction version")
            val b = ByteBuffer.wrap(raw)
            b.position(1)
            val ch = ByteArray(32).also { b.get(it) }
            val vid = ByteArray(32).also { b.get(it) }.toHex()
            val note = ByteArray(32).also { b.get(it) }
            val value = b.long
            val n = raw[Note.HEAD_LEN - 1].toInt() and 0xff
            if (n < 1 || n > Note.MAX_OUTPUTS || raw.size != Note.HEAD_LEN + n * Note.OUT_LEN + 16) {
                fail("offline transaction with invalid size/outputs")
            }
            val outs = ArrayList<NoteOutput>()
            var off = Note.HEAD_LEN
            for (i in 0 until n) {
                val v = ByteBuffer.wrap(raw, off, 8).long
                val kind = raw[off + 8].toInt() and 0xff
                val owner = raw.copyOfRange(off + 9, off + 41)
                if (v <= 0 || v > Note.MAX_VALUE || (kind != Note.KIND_NOTE && kind != Note.KIND_ADDRESS)) {
                    fail("invalid offline output")
                }
                outs.add(NoteOutput(v, kind, owner))
                off += Note.OUT_LEN
            }
            val req = raw.copyOfRange(raw.size - 16, raw.size)
            if (value <= 0 || value > Note.MAX_VALUE) fail("invalid input value")
            return OfflineTx(ch, vid, note, value, outs, req, ver)
        }
    }
}

class Hop(
    val tx: OfflineTx,
    val keyType: String,
    val pubkey: ByteArray,
    val signature: ByteArray,
    val attestation: Map<String, Any?>? = null,
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "tx" to tx.toBytes().toHex(), "key_type" to keyType, "pubkey" to pubkey.toHex(),
        "sig" to signature.toHex(), "att" to attestation)

    override fun equals(other: Any?): Boolean =
        other is Hop && tx == other.tx && keyType == other.keyType && bytesEq(pubkey, other.pubkey) &&
            bytesEq(signature, other.signature) && attestation == other.attestation

    override fun hashCode(): Int = listOf(tx.txidHex(), keyType, pubkey.toHex(), signature.toHex(), attestation).hashCode()

    companion object {
        private val KEYS = setOf("tx", "key_type", "pubkey", "sig", "att")

        fun fromMap(d: Any?): Hop {
            val m = requireKeys(d, KEYS, "malformed hop")
            val kt = m["key_type"]
            if (kt !is String || kt !in Note.KEY_CODES) fail("invalid key type in the hop")
            val txHex = m["tx"]
            if (txHex !is String || !HEX_RE.matches(txHex)) fail("invalid hexadecimal field in the hop")
            val pubHex = m["pubkey"]
            if (pubHex !is String || pubHex.length != 2 * Note.KEY_LENGTHS[kt]!! || !HEX_RE.matches(pubHex)) {
                fail("invalid hexadecimal field in the hop")
            }
            val sigHex = m["sig"]
            if (sigHex !is String || sigHex.length != 2 * Note.SIG_LEN || !HEX_RE.matches(sigHex)) {
                fail("invalid hexadecimal field in the hop")
            }
            if (txHex.length > 2 * (Note.HEAD_LEN + Note.MAX_OUTPUTS * Note.OUT_LEN + 16)) {
                fail("offline transaction too large")
            }
            val att = m["att"]
            if (att != null && att !is Map<*, *>) fail("malformed attestation")
            @Suppress("UNCHECKED_CAST")
            val attMap = att as? Map<String, Any?>
            return Hop(OfflineTx.fromBytes(hexToBytesStrict(txHex)), kt, hexToBytesStrict(pubHex),
                hexToBytesStrict(sigHex), attMap)
        }
    }
}

class OfflinePayment(
    val proof: Map<String, Any?>,
    val slot: Int,
    val hops: List<Hop>,
    val leaf: Int,
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "v" to 2L, "proof" to proof, "slot" to slot.toLong(), "hops" to hops.map { it.toMap() },
        "leaf" to leaf.toLong())

    override fun equals(other: Any?): Boolean =
        other is OfflinePayment && proof == other.proof && slot == other.slot && hops == other.hops && leaf == other.leaf

    override fun hashCode(): Int = listOf(proof, slot, hops, leaf).hashCode()

    companion object {
        private val KEYS = setOf("v", "proof", "slot", "hops", "leaf")

        fun fromMap(d: Any?): OfflinePayment {
            val m = requireKeys(d, KEYS, "malformed offline payment")
            val v = m["v"]
            if (v !is Long || v != 2L) fail("malformed offline payment")
            val slot = requireInt(m["slot"], 0L, 65535L).toInt()
            val leaf = requireInt(m["leaf"], 0L, 65535L).toInt()
            val rawHops = m["hops"]
            if (rawHops !is List<*> || rawHops.size < 1 || rawHops.size > Note.MAX_HOPS) fail("invalid chain of hops")
            val proof = m["proof"]
            if (proof !is Map<*, *>) fail("invalid chain of hops")
            @Suppress("UNCHECKED_CAST")
            val hops = rawHops.map { Hop.fromMap(it) }
            @Suppress("UNCHECKED_CAST")
            return OfflinePayment(proof as Map<String, Any?>, slot, hops, leaf)
        }
    }
}

// ---------------------------------------------------------------- construction (payer's side)
fun makeHop(chainHash: ByteArray, vaultId: String, inputNote: ByteArray, inputValue: Long,
            outputs: List<NoteOutput>, requestId: ByteArray, signer: Signer): Hop {
    val tx = OfflineTx(chainHash, vaultId, inputNote, inputValue, outputs, requestId)
    return Hop(tx, signer.keyType, signer.publicKey, signer.sign(tx.signingMessage()), signer.attestation)
}

fun spendRoot(chainHash: ByteArray, vaultId: String, slot: Int, cap: Long, outputs: List<NoteOutput>,
              requestId: ByteArray, signer: Signer): Hop =
    makeHop(chainHash, vaultId, Note.rootNoteId(vaultId, slot), cap, outputs, requestId, signer)

fun spendOutput(prev: Hop, index: Int, outputs: List<NoteOutput>, requestId: ByteArray, signer: Signer): Hop {
    if (index < 0 || index >= prev.tx.outputs.size) fail("output index out of range")
    val out = prev.tx.outputs[index]
    return makeHop(prev.tx.chainHash, prev.tx.vaultId, Note.childNoteId(prev.tx.txid, index), out.value,
        outputs, requestId, signer)
}

// ---------------------------------------------------------------- chain verification (consensus: note_claim)
class ChainCheck(val leaf: NoteOutput, val leafId: ByteArray, val links: List<Pair<String, String>>)

fun verifyHopChain(hops: List<Hop>, chainHash: ByteArray, vaultId: String, slot: Int, cap: Long,
                   rootKeyType: String, rootKeyCommitment: String, leaf: Int): ChainCheck {
    if (hops.isEmpty() || hops.size > Note.MAX_HOPS) fail("number of hops out of range")
    var expectedNote = Note.rootNoteId(vaultId, slot)
    var expectedValue = cap
    var ownerCommit: ByteArray? = null
    val links = ArrayList<Pair<String, String>>()
    for ((i, hop) in hops.withIndex()) {
        val tx = hop.tx
        if (!bytesEq(tx.chainHash, chainHash) || tx.vaultId != vaultId) fail("hop from another network or another vault")
        if (!bytesEq(tx.inputNote, expectedNote) || tx.inputValue != expectedValue) {
            fail("hop does not spend the expected note (broken chain or different value)")
        }
        if (tx.outputs.sumOf { it.value } != tx.inputValue) fail("value is not conserved in the hop")
        val ownerOk: Boolean = if (i == 0) {
            hop.keyType == rootKeyType && hop.keyType in Note.KEY_CODES &&
                hop.pubkey.size == Note.KEY_LENGTHS[hop.keyType] &&
                Note.ownerCommitment(hop.keyType, hop.pubkey).toHex() == rootKeyCommitment
        } else {
            bytesEq(Note.ownerCommitment(hop.keyType, hop.pubkey), ownerCommit!!)
        }
        if (!ownerOk) fail("the key that signed is not the owner of the spent note")
        if (!verifyDeviceSignature(hop.keyType, hop.pubkey, hop.signature, tx.signingMessage())) {
            fail("invalid hop signature")
        }
        links.add(tx.inputNote.toHex() to tx.txid.toHex())
        if (i + 1 < hops.size) {
            val nxt = hops[i + 1].tx
            var j = -1
            for (k in tx.outputs.indices) {
                if (bytesEq(Note.childNoteId(tx.txid, k), nxt.inputNote)) { j = k; break }
            }
            if (j < 0 || tx.outputs[j].kind != Note.KIND_NOTE || tx.outputs[j].value != nxt.inputValue) {
                fail("the next hop does not spend a note output of the previous hop")
            }
            expectedNote = nxt.inputNote
            expectedValue = nxt.inputValue
            ownerCommit = tx.outputs[j].owner
        }
    }
    val last = hops.last().tx
    if (leaf < 0 || leaf >= last.outputs.size) fail("leaf index outside the last hop")
    return ChainCheck(last.outputs[leaf], Note.childNoteId(last.txid, leaf), links)
}
