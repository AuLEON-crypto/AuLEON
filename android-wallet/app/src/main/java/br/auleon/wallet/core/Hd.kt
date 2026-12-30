package br.auleon.wallet.core

/** Deterministic HD wallet, compatible with `auleon/wallet/hd.py` (same recovery key, same addresses). */
class HdWallet(master: ByteArray, private val dsa: MlDsa) {
    private val master = master.copyOf()

    init { require(master.size == 32) { "master seed must be 32 bytes" } }

    class Key(val index: Int, val seed: ByteArray, val pub: ByteArray, val address: String)

    private val cache = HashMap<Int, Key>()

    fun key(index: Int): Key = cache.getOrPut(index) {
        require(index in 0 until Int.MAX_VALUE)
        val seed = Hashing.hkdfSha256(
            master, "AULN-HD-SALT-V1".toByteArray(Charsets.US_ASCII),
            "AULN-HD-V1/".toByteArray(Charsets.US_ASCII) + java.nio.ByteBuffer.allocate(4).putInt(index).array())
        val pub = dsa.publicKey(seed)
        Key(index, seed, pub, Address.fromPubkey(pub))
    }

    fun address(index: Int) = key(index).address

    fun sign(index: Int, message: ByteArray) = dsa.sign(key(index).seed, message)

    fun masterCopy(): ByteArray = master.copyOf()

    fun recoveryKey(): String = encodeRecoveryKey(master)

    companion object {
        const val RECOVERY_PREFIX = "aulnk1-"

        fun generate(dsa: MlDsa): HdWallet = HdWallet(ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }, dsa)

        fun fromRecoveryKey(text: String, dsa: MlDsa) = HdWallet(decodeRecoveryKey(text), dsa)

        private fun tag(seed: ByteArray) = Hashing.sha256("AULN-RECOVERY-V1".toByteArray(Charsets.US_ASCII), seed).copyOf(4)

        fun encodeRecoveryKey(seed: ByteArray): String {
            require(seed.size == 32)
            val b32 = Base32.encode(seed + tag(seed))
            return RECOVERY_PREFIX + b32.chunked(4).joinToString("-")
        }

        /** Tolerates hyphens, spaces and uppercase. Throws IllegalArgumentException if invalid (typo etc.). */
        fun decodeRecoveryKey(text: String): ByteArray {
            val t = text.lowercase().filter { !it.isWhitespace() && it != '-' }
            val prefix = RECOVERY_PREFIX.trimEnd('-')
            require(t.startsWith(prefix)) { "recovery key with invalid prefix" }
            val body = t.substring(prefix.length)
            val raw = Base32.decode(body) ?: throw IllegalArgumentException("malformed recovery key")
            require(raw.size == 36 && Base32.encode(raw) == body && raw.copyOfRange(32, 36).contentEquals(tag(raw.copyOf(32)))) {
                "invalid recovery key (typo?)"
            }
            return raw.copyOf(32)
        }
    }
}
