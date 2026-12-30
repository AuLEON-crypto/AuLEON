package br.auleon.wallet.core.offline

import br.auleon.wallet.core.CanonicalJson
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.hexToBytes
import br.auleon.wallet.core.toHex
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.math.BigInteger
import java.nio.ByteBuffer

/** Validation error of the offline module (equivalent to Python's ValidationError). */
class OfflineValidationException(message: String) : Exception(message)

internal fun fail(message: String): Nothing = throw OfflineValidationException(message)

internal val HEX_RE = Regex("^[0-9a-f]*$")
internal val HEX64_RE = Regex("^[0-9a-f]{64}$")

internal fun bytesEq(a: ByteArray, b: ByteArray): Boolean = a.contentEquals(b)

internal fun isHex(s: Any?, len: Int? = null, allowEmpty: Boolean = false): Boolean {
    if (s !is String) return false
    if (allowEmpty && s.isEmpty()) return true
    if (len != null && s.length != len) return false
    return HEX_RE.matches(s)
}

internal fun requireHex(x: Any?, len: Int? = null, allowEmpty: Boolean = false): String {
    if (!isHex(x, len, allowEmpty)) fail("invalid hexadecimal field")
    return x as String
}

/** Python's `_int`: integer (not bool), lo..hi inclusive. JSON integers are parsed as Long. */
internal fun requireInt(x: Any?, lo: Long = 0L, hi: Long = Long.MAX_VALUE): Long {
    val v: Long = when (x) {
        is Long -> x
        is Int -> x.toLong()
        else -> fail("invalid integer field")
    }
    if (v < lo || v > hi) fail("invalid integer field")
    return v
}

internal fun requireBool(x: Any?, message: String = "invalid boolean field"): Boolean {
    if (x !is Boolean) fail(message)
    return x
}

@Suppress("UNCHECKED_CAST")
internal fun requireMap(x: Any?, message: String = "invalid structure"): Map<String, Any?> {
    if (x !is Map<*, *>) fail(message)
    return x as Map<String, Any?>
}

internal fun requireKeys(d: Any?, keys: Set<String>, message: String = "invalid structure"): Map<String, Any?> {
    val m = requireMap(d, message)
    if (m.keys != keys) fail(message)
    return m
}

@Suppress("UNCHECKED_CAST")
internal fun requireList(x: Any?, message: String = "invalid list"): List<Any?> {
    if (x !is List<*>) fail(message)
    return x as List<Any?>
}

internal fun hexToBytesStrict(s: String): ByteArray = try { s.hexToBytes() } catch (e: Exception) { fail("invalid hexadecimal field") }

internal fun chainIdHash(chainId: String): ByteArray =
    Hashing.sha256("AULN-CHAIN-ID-V1".toByteArray(Charsets.UTF_8), chainId.toByteArray(Charsets.UTF_8))

internal fun canonicalBytes(v: Any?): ByteArray = CanonicalJson.encode(v).toByteArray(Charsets.US_ASCII)

internal fun sha256(vararg parts: ByteArray): ByteArray = Hashing.sha256(*parts)

internal fun sha256Hex(vararg parts: ByteArray): String = Hashing.sha256(*parts).toHex()

internal fun u16be(v: Int): ByteArray = byteArrayOf(((v ushr 8) and 0xff).toByte(), (v and 0xff).toByte())

internal fun u64be(v: Long): ByteArray = ByteBuffer.allocate(8).putLong(v).array()

internal fun parseBigIntHex(s: String): BigInteger = BigInteger(s, 16)

/** Strict JSON -> Kotlin (null, Boolean, Long, String, Map<String, Any?>, List<Any?>). */
object Json {
    fun parse(text: String): Any? {
        try {
            val tok = JSONTokener(text)
            val v = tok.nextValue()
            if (tok.nextClean() != 0.toChar()) fail("trailing data in JSON")
            return convert(v)
        } catch (e: OfflineValidationException) {
            throw e
        } catch (e: Exception) {
            fail("invalid JSON")
        }
    }

    private fun convert(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> {
            val m = LinkedHashMap<String, Any?>()
            val it = v.keys()
            while (it.hasNext()) {
                val k = it.next()
                m[k] = convert(v.get(k))
            }
            m
        }
        is JSONArray -> (0 until v.length()).map { convert(v.get(it)) }
        is Number -> when (v) {
            is Int, is Long, is Short, is Byte -> v.toLong()
            is BigInteger -> try { v.longValueExact() } catch (e: ArithmeticException) { fail("integer out of range") }
            is Double, is Float -> v.toDouble()
            else -> v.toLong()
        }
        is Boolean, is String -> v
        else -> fail("unsupported JSON value")
    }

    fun stringify(v: Any?): String = CanonicalJson.encode(v)
}
