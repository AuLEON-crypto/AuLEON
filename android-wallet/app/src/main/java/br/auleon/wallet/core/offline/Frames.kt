package br.auleon.wallet.core.offline

import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * AULN1 framing (legacy WFX1 still accepted on parse) for payloads that do not fit in one QR code (a vault proof is ~5-12 KB).
 * Byte-for-byte compatible with web-wallet/src/core/frames.js. Transport only: the payload is
 * always verified by the offline verifier, never trusted here.
 *
 * frame text = "AULN1" "." <id:8 hex> "." <index> "." <total> "." <crc32:8 hex> "." <base64url chunk>
 *
 * The assembler is intentionally non-destructive: an invalid frame, a frame from another batch, a
 * conflicting copy or an inconsistent chunk size is REJECTED (returned in AddResult) while all
 * valid frames already collected are kept. Only an explicit reset() (or starting a new batch after
 * a completed one is cleared by the caller) clears the batch.
 */
object Frames {
    const val PREFIX = "AULN1"
    const val LEGACY_PREFIX = "WFX1"
    const val MAX_FRAMES = 512
    /**
     * Default QR chunk size in characters. 480-char byte-mode QRs are very dense and hard to scan
     * from a phone screen; 320 keeps each QR around version 13-14 with only a few more frames
     * (the 32-char header is fixed, so per-frame overhead stays ~10%). Readers accept any chunk size.
     */
    const val DEFAULT_MAX_CHARS = 320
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
    fun encodeFrames(payload: ByteArray, maxChars: Int = DEFAULT_MAX_CHARS, id: String? = null): List<String> {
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
        if (p.size != 6) fail("not a AuLEØN frame (expected 6 dot-separated fields)")
        if (p[0] != PREFIX && p[0] != LEGACY_PREFIX) fail("not a AuLEØN frame (unknown prefix)")
        if (!HEX8_RE.matches(p[1])) fail("not a AuLEØN frame (invalid batch id)")
        if (!HEX8_RE.matches(p[4])) fail("not a AuLEØN frame (invalid CRC field)")
        val index = p[2].toIntOrNull() ?: fail("invalid frame numbering")
        val total = p[3].toIntOrNull() ?: fail("invalid frame numbering")
        if (total < 1 || total > MAX_FRAMES || index < 0 || index >= total) fail("invalid frame numbering")
        return Frame(p[1], index, total, p[4], b64urlDecode(p[5]))
    }

    class Frame(val id: String, val index: Int, val total: Int, val crc: String, val data: ByteArray)

    class AddResult(val done: Boolean, val have: Int, val total: Int, val payload: ByteArray?,
                    val duplicate: Boolean = false, val rejected: Boolean = false, val index: Int = -1,
                    val message: String = "", val reason: String = "")

    /** Collects frames in any order, duplicates allowed. Bad frames are rejected without discarding progress. */
    class FrameAssembler {
        var id: String? = null
            private set
        var total: Int = 0
            private set
        var crc: String? = null
            private set
        var duplicates: Int = 0
            private set
        var rejectedCount: Int = 0
            private set
        var lastIndex: Int = -1
            private set
        var lastError: String? = null
            private set
        var expectedChunkSize: Int = -1
            private set
        private val parts = HashMap<Int, ByteArray>()

        val progress: Double get() = if (total > 0) parts.size.toDouble() / total else 0.0
        val complete: Boolean get() = total > 0 && parts.size == total
        val have: Int get() = parts.size

        fun missingIndices(): List<Int> = if (total <= 0) emptyList() else (0 until total).filter { !parts.containsKey(it) }

        fun reset() {
            id = null; total = 0; crc = null; parts.clear()
            duplicates = 0; rejectedCount = 0; lastIndex = -1; lastError = null; expectedChunkSize = -1
        }

        private fun reject(index: Int, reason: String): AddResult {
            rejectedCount++
            lastError = reason
            return AddResult(false, parts.size, total, null, rejected = true, index = index,
                message = reason, reason = reason)
        }

        private fun finish(duplicate: Boolean, index: Int): AddResult {
            val out = ByteArrayOutputStream()
            for (i in 0 until total) out.write(parts.getValue(i))
            val bytes = out.toByteArray()
            val got = hex8(crc32(bytes))
            if (got != crc) {
                val msg = "the received payload is corrupted (checksum CRC32 mismatch: expected $crc, got $got): press Reset and scan again"
                return reject(index, msg)
            }
            return AddResult(true, parts.size, total, bytes, duplicate = duplicate, index = index,
                message = "batch complete ($total/$total frames)")
        }

        fun add(text: String): AddResult {
            val f = try { parseFrame(text) } catch (e: Exception) {
                return reject(-1, e.message ?: "invalid frame")
            }
            lastIndex = f.index
            if (f.data.isEmpty()) return reject(f.index, "frame ${f.index + 1}/${f.total} has empty data")
            if (id == null) {
                id = f.id; total = f.total; crc = f.crc; parts.clear()
                duplicates = 0; rejectedCount = 0; lastError = null; expectedChunkSize = -1
            } else if (f.id != id || f.total != total || f.crc != crc) {
                return reject(f.index,
                    "ignored frame from another payload (batch ${f.id}/${f.total} vs active $id/$total)")
            }
            val isLast = f.index == total - 1
            if (!isLast) {
                if (expectedChunkSize > 0 && f.data.size != expectedChunkSize) {
                    return reject(f.index,
                        "inconsistent chunk size at frame ${f.index + 1}/$total: expected $expectedChunkSize bytes, got ${f.data.size}")
                }
                if (expectedChunkSize < 0) {
                    val last = parts[total - 1]
                    if (last != null && last.size > f.data.size) {
                        return reject(f.index,
                            "inconsistent chunk size at frame ${f.index + 1}/$total: ${f.data.size} bytes is smaller than the already received last frame (${last.size} bytes)")
                    }
                    expectedChunkSize = f.data.size
                }
            } else if (expectedChunkSize > 0 && f.data.size > expectedChunkSize) {
                return reject(f.index,
                    "inconsistent chunk size at last frame ${f.index + 1}/$total: expected at most $expectedChunkSize bytes, got ${f.data.size}")
            }
            val prev = parts[f.index]
            var duplicate = false
            if (prev != null) {
                if (!prev.contentEquals(f.data)) {
                    return reject(f.index,
                        "conflicting copy of frame ${f.index + 1}/$total ignored (keeping the first received copy)")
                }
                duplicates++
                duplicate = true
            } else {
                parts[f.index] = f.data
            }
            if (!complete) {
                return AddResult(false, parts.size, total, null, duplicate = duplicate, index = f.index,
                    message = if (duplicate) "duplicate frame ${f.index + 1}/$total (${parts.size}/$total received)"
                    else "frame ${f.index + 1}/$total received (${parts.size}/$total)")
            }
            return finish(duplicate, f.index)
        }
    }
}
