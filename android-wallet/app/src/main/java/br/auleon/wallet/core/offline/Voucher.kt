package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.BcMlDsa
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.MlDsa
import br.auleon.wallet.core.toHex
import java.nio.ByteBuffer

/** Offline voucher v2 (auleon/offline/voucher.py): fixed binary layout, 123 B body + 2420 B ML-DSA-44 signature. */
class Voucher(
    val chainIdHash: ByteArray,
    val vaultId: String,
    val slot: Int,
    val amount: Long,
    val receiverHash: ByteArray,
    val requestId: ByteArray,
    val signature: ByteArray = ByteArray(0),
    val version: Int = VERSION,
) {
    fun body(): ByteArray {
        if (version != VERSION) fail("unsupported voucher version")
        if (chainIdHash.size != 32) fail("voucher with invalid fields: chain_id_hash")
        if (!HEX64_RE.matches(vaultId)) fail("voucher with invalid fields: vault_id")
        if (slot < 0 || slot > 65535) fail("voucher with invalid fields: slot")
        if (amount < 0) fail("voucher with invalid fields: amount")
        if (receiverHash.size != 32) fail("voucher with invalid fields: receiver_hash")
        if (requestId.size != 16) fail("voucher with invalid fields: request_id")
        val buf = ByteBuffer.allocate(BODY_LEN)
        buf.put(version.toByte())
        buf.put(chainIdHash)
        buf.put(hexToBytesStrict(vaultId))
        buf.putShort(slot.toShort())
        buf.putLong(amount)
        buf.put(receiverHash)
        buf.put(requestId)
        return buf.array()
    }

    fun signingMessage(): ByteArray = SIGN_DOMAIN + body()

    val hash: String get() = Hashing.sha256(ID_DOMAIN, body()).toHex()

    val receiverAddress: String get() = Address.fromHash(receiverHash)

    fun toBytes(): ByteArray = body() + signature

    fun toHex(): String = toBytes().toHex()

    override fun equals(other: Any?): Boolean {
        if (other !is Voucher) return false
        return version == other.version && bytesEq(chainIdHash, other.chainIdHash) && vaultId == other.vaultId &&
            slot == other.slot && amount == other.amount && bytesEq(receiverHash, other.receiverHash) &&
            bytesEq(requestId, other.requestId) && bytesEq(signature, other.signature)
    }

    override fun hashCode(): Int = listOf(chainIdHash.toHex(), vaultId, slot, amount, receiverHash.toHex(),
        requestId.toHex(), signature.toHex(), version).hashCode()

    companion object {
        const val VERSION = 2
        const val BODY_LEN = 123
        const val SIG_LEN = 2420
        const val TOTAL_LEN = BODY_LEN + SIG_LEN
        val SIGN_DOMAIN = "AULN-VOUCHER-V2".toByteArray(Charsets.US_ASCII)
        val ID_DOMAIN = "AULN-VOUCHER-ID-V2".toByteArray(Charsets.US_ASCII)

        fun fromBytes(raw: ByteArray): Voucher {
            if (raw.size != TOTAL_LEN) fail("voucher with invalid size")
            val b = ByteBuffer.wrap(raw, 0, BODY_LEN)
            val ver = b.get().toInt() and 0xff
            if (ver != VERSION) fail("unsupported voucher version")
            val cid = ByteArray(32).also { b.get(it) }
            val vid = ByteArray(32).also { b.get(it) }.toHex()
            val slot = b.short.toInt() and 0xffff
            val amount = b.long
            if (amount < 0) fail("voucher with invalid fields: amount")
            val rh = ByteArray(32).also { b.get(it) }
            val req = ByteArray(16).also { b.get(it) }
            return Voucher(cid, vid, slot, amount, rh, req, raw.copyOfRange(BODY_LEN, TOTAL_LEN), ver)
        }

        fun fromHex(hex: String): Voucher {
            if (hex.length != 2 * TOTAL_LEN || !HEX_RE.matches(hex)) fail("malformed voucher")
            return fromBytes(hexToBytesStrict(hex))
        }

        fun issue(deviceKey: Signer, chainId: String, vaultId: String, slot: Int, amount: Long,
                  receiverAddress: String, requestId: ByteArray): Voucher {
            if (!Address.isValid(receiverAddress)) fail("invalid receiver address")
            val v = Voucher(chainIdHash(chainId), vaultId, slot, amount, Address.toHash(receiverAddress), requestId)
            return Voucher(v.chainIdHash, v.vaultId, v.slot, v.amount, v.receiverHash, v.requestId,
                deviceKey.sign(v.signingMessage()))
        }
    }
}

/** Key used to sign offline artefacts (software key today; hardware KeyHandle can implement the same interface). */
interface Signer {
    val keyType: String
    val publicKey: ByteArray
    val attestation: Map<String, Any?>?
    fun sign(message: ByteArray): ByteArray
}

/** Software ML-DSA-44 key (no attestation), like `SoftwareSigner` in Python. */
class SoftwareSigner(seed: ByteArray, private val dsa: MlDsa = BcMlDsa) : Signer {
    private val seedCopy = seed.copyOf()
    override val keyType: String = "mldsa44"
    override val publicKey: ByteArray = dsa.publicKey(seedCopy)
    override val attestation: Map<String, Any?>? = null
    val publicHex: String get() = publicKey.toHex()
    val address: String get() = Address.fromPubkey(publicKey)
    override fun sign(message: ByteArray): ByteArray = dsa.sign(seedCopy, message)
}

/** Convenience keypair used by vault_open construction (owner key). */
class OfflineKeyPair(seed: ByteArray, private val dsa: MlDsa = BcMlDsa) {
    private val seedCopy = seed.copyOf()
    val publicKey: ByteArray = dsa.publicKey(seedCopy)
    val publicHex: String get() = publicKey.toHex()
    val address: String get() = Address.fromPubkey(publicKey)
    fun sign(message: ByteArray): ByteArray = dsa.sign(seedCopy, message)
    fun signer(): Signer = SoftwareSigner(seedCopy, dsa)
}

internal fun verifyDeviceSignature(keyType: String, pubkey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
    if (keyType != "mldsa44") return false
    return BcMlDsa.verify(pubkey, message, signature)
}
