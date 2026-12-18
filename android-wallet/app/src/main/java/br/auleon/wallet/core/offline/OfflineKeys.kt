package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.BcMlDsa
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.MlDsa
import br.auleon.wallet.core.toHex
import java.nio.ByteBuffer

/**
 * Offline keys derived deterministically from the wallet master seed (recovery key restores them),
 * in a dedicated namespace that never collides with online HD addresses.
 * Mirrors web-wallet/src/core/offline_keys.js.
 */
class OfflineKey(
    val index: Int,
    val seed: ByteArray,
    val publicKey: ByteArray,
    private val dsa: MlDsa = BcMlDsa,
) {
    val keyType: String = "mldsa44"
    val publicHex: String get() = publicKey.toHex()
    val address: String get() = Address.fromPubkey(publicKey)
    val commitment: String get() = Note.ownerCommitment(keyType, publicKey).toHex()

    fun sign(message: ByteArray): ByteArray = dsa.sign(seed, message)

    fun keyPair(): OfflineKeyPair = OfflineKeyPair(seed, dsa)

    fun signer(): Signer = object : Signer {
        override val keyType: String = "mldsa44"
        override val publicKey: ByteArray get() = this@OfflineKey.publicKey
        override val attestation: Map<String, Any?>? = null
        override fun sign(message: ByteArray): ByteArray = this@OfflineKey.sign(message)
    }
}

fun deriveOfflineKey(master: ByteArray, index: Int, dsa: MlDsa = BcMlDsa): OfflineKey {
    if (master.size != 32) throw OfflineValidationException("master seed must be 32 bytes")
    if (index < 0) throw OfflineValidationException("offline key index out of range")
    val seed = Hashing.hkdfSha256(
        master,
        "AULN-HD-SALT-V1".toByteArray(Charsets.US_ASCII),
        "AULN-OFFLINE-V1/".toByteArray(Charsets.US_ASCII) + ByteBuffer.allocate(4).putInt(index).array(),
        32,
    )
    return OfflineKey(index, seed, dsa.publicKey(seed), dsa)
}

class OfflineKeyring(private val master: ByteArray, var nextIndex: Int = 0, private val dsa: MlDsa = BcMlDsa) {
    private val cache = HashMap<Int, OfflineKey>()

    fun key(index: Int): OfflineKey = cache.getOrPut(index) { deriveOfflineKey(master, index, dsa) }

    fun allocate(): OfflineKey {
        val index = nextIndex++
        return key(index)
    }
}
