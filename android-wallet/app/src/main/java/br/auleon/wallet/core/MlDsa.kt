package br.auleon.wallet.core

/** ML-DSA-44 (FIPS 204) behind an interface; keys come from a 32-byte seed, as in auleon/crypto/keys.py. */
interface MlDsa {
    fun publicKey(seed: ByteArray): ByteArray
    fun sign(seed: ByteArray, message: ByteArray): ByteArray
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean

    companion object {
        const val PUBLIC_KEY_LEN = 1312
        const val SIGNATURE_LEN = 2420
    }
}
