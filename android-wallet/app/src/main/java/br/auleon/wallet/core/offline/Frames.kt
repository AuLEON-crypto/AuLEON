package br.auleon.wallet.core.offline

import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * WFX1 framing for payloads that do not fit in one QR code (a vault proof is ~5-12 KB).
 * Byte-for-byte compatible with web-wallet/src/core/frames.js. Transport only: the payload is
 * always verified by the offline verifier, never trusted here.
 *
 * frame text = "WFX1" "." <id:8 hex> "." <index> "." <total> "." <crc32:8 hex> "." <base64url chunk>
 */
object Frames {
    const val PREFIX = "WFX1"
    const val MAX_FRAMES = 512
    private val B64_RE = Regex("^[A-Za-z0-9_-]*$")
    private val HEX8_RE = Regex("^[0-9a-f]{8}$")

    private val CRC_TABLE = LongArray(256) { n ->
        var c = n.toLong()
        for (k in 0 until 8) c = if ((c and 1L) != 0L) 0xedb88320L xor (c ushr 1) else c ushr 1
        c and 0xffffffffL
    }

    fun crc32(bytes: ByteArray): Long {
        var c = 0xffffffffL
        for (b in bytes) {
            val idx = ((c xor (b.toLong() and 0xffL)) and 0xffL).toInt()
            c = CRC_TABLE[idx] xor (c ushr 8)
        }
        return (c xor 0xffffffffL) and 0xffffffffL
    }

    fun hex8(n: Long): String = java.lang.Long.toHexString(n and 0xffffffffL).padStart(8, '0')

    fun b64urlEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun b64urlDecode(s: String): ByteArray {
        if (!B64_RE.matches(s) || s.length % 4 == 1) fail("invalid frame data")
        return try {
            Base64.getUrlDecoder().decode(s)
        } catch (e: IllegalArgumentException) {
            fail("invalid frame data")
        }
    }

    /** Splits [payload] into frames of at most [maxChars] characters each. */
    fun encodeFrames(payload: ByteArray, maxChars: Int = 400, id: String? = null): List<String> {
        if (payload.isEmpty()) fail("empty payload")
        val crc = hex8(crc32(payload))
        val fid = id ?: crc
        if (!HEX8_RE.matches(fid)) fail("invalid id")
        val overhead = "$PREFIX.$fid.$MAX_FRAMES.$MAX_FRAMES.$crc.".length
        val room = ((maxChars - overhead) * 3) / 4
        if (room < 16) fail("frames too small")
        val total = (payload.size + room - 1) / room
        if (total > MAX_FRAMES) fail("payload needs $total frames (max $MAX_FRAMES): send it over BLE/NFC")
        return (0 until total).map { i ->
            val from = i * room
            val to = minOf(payload.size, (i + 1) * room)
            "$PREFIX.$fid.$i.$total.$crc.${b64urlEncode(payload.copyOfRange(from, to))}"
        }
    }

    fun parseFrame(text: String): Frame {
        val p = text.trim().split(".")
        if (p.size != 6 || p[0] != PREFIX || !HEX8_RE.matches(p[1]) || !HEX8_RE.matches(p[4])) {
            fail("not a AuLEØN frame")
        }
        val index = p[2].toIntOrNull() ?: fail("invalid frame numbering")
        val total = p[3].toIntOrNull() ?: fail("invalid frame numbering")
        if (total < 1 || total > MAX_FRAMES || index < 0 || index >= total) fail("invalid frame numbering")
        return Frame(p[1], index, total, p[4], b64urlDecode(p[5]))
    }

    class Frame(val id: String, val index: Int, val total: Int, val crc: String, val data: ByteArray)

    class AddResult(val done: Boolean, val have: Int, val total: Int, val payload: ByteArray?)

    /** Collects frames in any order, duplicates allowed. Frames of a different payload are rejected, never mixed. */
    class FrameAssembler {
        var id: String? = null
            private set
        var total: Int = 0
            private set
        var crc: String? = null
            private set
        private val parts = HashMap<Int, ByteArray>()

        val progress: Double get() = if (total > 0) parts.size.toDouble() / total else 0.0
        val complete: Boolean get() = total > 0 && parts.size == total
        val have: Int get() = parts.size

        fun reset() {
            id = null; total = 0; crc = null; parts.clear()
        }

        fun add(text: String): AddResult {
            val f = parseFrame(text)
            if (id == null) {
                id = f.id; total = f.total; crc = f.crc
            } else if (f.id != id || f.total != total || f.crc != crc) {
                fail("this frame belongs to a different payload: reset to start over")
            }
            val prev = parts[f.index]
            if (prev != null && !prev.contentEquals(f.data)) fail("conflicting copies of the same frame")
            parts[f.index] = f.data
            if (!complete) return AddResult(false, parts.size, total, null)
            val out = ByteArrayOutputStream()
            for (i in 0 until total) out.write(parts.getValue(i))
            val bytes = out.toByteArray()
            if (hex8(crc32(bytes)) != crc) {
                reset()
                fail("the received payload is corrupted (checksum): scan again")
            }
            return AddResult(true, parts.size, total, bytes)
        }
    }
}
