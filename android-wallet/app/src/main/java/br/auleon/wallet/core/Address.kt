package br.auleon.wallet.core

/** `auln3…` addresses (auleon/crypto/address.py): base32(SHA-256(domain ‖ scheme ‖ pubkey) ‖ checksum(4)). */
object Address {
    const val PREFIX = "auln3"
    private const val HASH_LEN = 32
    private const val SCHEME_MLDSA44: Byte = 1

    private fun checksum(h: ByteArray) = Hashing.sha256("AULN-ADDR-V3".toByteArray(Charsets.US_ASCII), h).copyOf(4)

    private fun encode(h: ByteArray): String = PREFIX + Base32.encode(h + checksum(h))

    fun fromPubkey(pub: ByteArray): String {
        require(pub.size == MlDsa.PUBLIC_KEY_LEN) { "public key must be 1312 bytes (ML-DSA-44)" }
        return encode(Hashing.sha256("AULN-PK-V3".toByteArray(Charsets.US_ASCII), byteArrayOf(SCHEME_MLDSA44), pub))
    }

    /** Only the canonical form is valid (lowercase, correct checksum, no leftover bits). */
    fun isValid(addr: String): Boolean {
        if (!addr.startsWith(PREFIX)) return false
        val raw = Base32.decode(addr.substring(PREFIX.length)) ?: return false
        if (raw.size != HASH_LEN + 4) return false
        val h = raw.copyOf(HASH_LEN)
        if (!raw.copyOfRange(HASH_LEN, raw.size).contentEquals(checksum(h))) return false
        return encode(h) == addr
    }

    /** 32-byte address hash -> `auln3...` (auleon/crypto/address.py `address_from_hash`). */
    fun fromHash(h: ByteArray): String {
        require(h.size == HASH_LEN) { "hash must be 32 bytes" }
        return encode(h)
    }

    /** `auln3...` -> 32-byte hash. Throws IllegalArgumentException if invalid. */
    fun toHash(addr: String): ByteArray {
        require(isValid(addr)) { "invalid address" }
        val raw = Base32.decode(addr.substring(PREFIX.length))!!
        return raw.copyOf(HASH_LEN)
    }
}
