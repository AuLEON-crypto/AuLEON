package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Address
import br.auleon.wallet.core.CanonicalJson
import br.auleon.wallet.core.toHex

/** Web-wallet transport formats for offline requests/payments (JSON over QR frames, NFC, BLE or paste). */
data class OfflineRequest(
    val chainIdHash: String,
    val address: String,
    val ownerCommitment: String,
    val requestId: String,
    val amount: String?,
)

data class ParsedPaymentPayload(
    val kind: String,                       // "voucher" | "note"
    val voucherHex: String? = null,
    val proof: Map<String, Any?>? = null,
    val payment: OfflinePayment? = null,
)

object Transport {
    const val REQUEST_KIND = "offline-request"
    const val VOUCHER_KIND = "offline-voucher"
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val HEX32 = Regex("^[0-9a-f]{32}$")

    fun makeOfflineRequest(chainId: String, address: String, ownerCommitment: String,
                           requestId: ByteArray, amount: String? = null): Map<String, Any?> {
        if (!Address.isValid(address)) fail("invalid receiver address")
        if (!HEX64.matches(ownerCommitment)) fail("invalid owner commitment")
        if (requestId.size != 16) fail("invalid request_id")
        val req = linkedMapOf<String, Any?>(
            "v" to 2L, "kind" to REQUEST_KIND,
            "chain_id_hash" to chainIdHash(chainId).toHex(),
            "address" to address,
            "owner_commitment" to ownerCommitment,
            "request_id" to requestId.toHex(),
        )
        if (!amount.isNullOrBlank()) req["amount"] = amount.trim()
        return req
    }

    fun parseOfflineRequest(input: Any?): OfflineRequest {
        val o = if (input is String) Json.parse(input) else input
        val m = o as? Map<*, *> ?: fail("not an offline payment request")
        if (m["v"] != 2L || m["kind"] != REQUEST_KIND) fail("not an offline payment request")
        val ch = m["chain_id_hash"]
        if (ch !is String || !HEX64.matches(ch)) fail("invalid request chain hash")
        val addr = m["address"]
        if (addr !is String || !Address.isValid(addr)) fail("invalid request address")
        val oc = m["owner_commitment"]
        if (oc !is String || !HEX64.matches(oc)) fail("invalid request key commitment")
        val rid = m["request_id"]
        if (rid !is String || !HEX32.matches(rid)) fail("invalid request_id")
        val amount = m["amount"]
        if (amount != null && amount !is String) fail("invalid request amount")
        return OfflineRequest(ch, addr, oc, rid, amount as String?)
    }

    fun makeVoucherEnvelope(voucherHex: String, proof: Map<String, Any?>): Map<String, Any?> =
        linkedMapOf("v" to 2L, "kind" to VOUCHER_KIND, "voucher" to voucherHex, "proof" to proof)

    fun parsePaymentPayload(input: Any?): ParsedPaymentPayload {
        val o = if (input is String) Json.parse(input) else input
        val m = o as? Map<*, *> ?: fail("not an offline payment")
        if (m["kind"] == VOUCHER_KIND) {
            if (m["v"] != 2L || m["voucher"] !is String || m["proof"] !is Map<*, *>) {
                fail("malformed voucher payment")
            }
            @Suppress("UNCHECKED_CAST")
            return ParsedPaymentPayload("voucher", m["voucher"] as String, m["proof"] as Map<String, Any?>)
        }
        if ("hops" in m && "proof" in m && "slot" in m && "leaf" in m) {
            return ParsedPaymentPayload("note", payment = OfflinePayment.fromMap(m))
        }
        fail("unrecognised offline payment payload")
    }

    fun stringifyPayload(obj: Any?): String = CanonicalJson.encode(obj)

    fun parsePayloadText(text: String): Any? = Json.parse(text)

    const val QR_MAX_CHARS = Frames.DEFAULT_MAX_CHARS

    fun encodePayloadFrames(obj: Any?, maxChars: Int = QR_MAX_CHARS, id: String? = null): List<String> =
        Frames.encodeFrames(stringifyPayload(obj).toByteArray(Charsets.UTF_8), maxChars, id)

    /** Reassembles pasted AULN1 frames (legacy WFX1 accepted) (one per line or whitespace separated) into the parsed JSON payload. */
    fun decodeFramesText(text: String): Any? {
        val lines = text.split(Regex("\\s+")).map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.isEmpty()) fail("no frames to import")
        val a = Frames.FrameAssembler()
        var res: Frames.AddResult? = null
        for ((i, line) in lines.withIndex()) {
            res = a.add(line)
            if (res.rejected) {
                OfflineLog.w("frames_import_rejected", "line" to i + 1, "reason" to res.reason,
                    "have" to res.have, "total" to res.total, "rejected" to a.rejectedCount)
                continue
            }
            if (res.done || (i + 1) % 10 == 0 || i == lines.size - 1) {
                OfflineLog.i(if (res.duplicate) "frames_import_duplicate" else "frames_import_progress",
                    "line" to i + 1, "index" to res.index + 1, "have" to res.have,
                    "total" to res.total, "duplicates" to a.duplicates)
            }
        }
        if (res == null || !res.done) {
            val missing = a.missingIndices().joinToString(",")
            val msg = "incomplete frames: have ${a.have} of ${a.total}" +
                (if (missing.isNotEmpty()) " (missing: $missing)" else "") +
                (a.lastError?.let { " — $it" } ?: "")
            OfflineLog.w("frames_import_incomplete", "have" to a.have, "total" to a.total,
                "missing" to missing, "reason" to (a.lastError ?: "incomplete"))
            fail(msg)
        }
        return Json.parse(String(res.payload!!, Charsets.UTF_8))
    }

    fun decodeFramePayload(payloadBytes: ByteArray): Any? =
        Json.parse(String(payloadBytes, Charsets.UTF_8))

    /** Imports either a single JSON payload or a block of AULN1/WFX1 frames. */
    fun importPayloadText(text: String?): Any? {
        val t = (text ?: "").trim()
        if (t.isEmpty()) fail("paste a payment JSON or AULN1 frames")
        if (t.startsWith("${Frames.PREFIX}.") || t.startsWith("${Frames.LEGACY_PREFIX}.")) return decodeFramesText(t)
        return Json.parse(t)
    }
}
