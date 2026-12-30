package br.auleon.wallet.transport

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import android.os.Build
import br.auleon.wallet.core.offline.Frames
import br.auleon.wallet.core.offline.OfflineLog
import br.auleon.wallet.core.offline.Transport

/** NFC NDEF transport with AULN1 chunking for payloads that exceed one record/tag. */
object NfcTransport {
    const val MIME = "application/vnd.auleon.offline"

    fun isAvailable(context: Context): Boolean = NfcAdapter.getDefaultAdapter(context) != null

    fun isEnabled(context: Context): Boolean = NfcAdapter.getDefaultAdapter(context)?.isEnabled == true

    /** Encodes the payload as AULN1 frames, one NDEF MIME record per chunk. */
    fun buildMessage(payload: Any?, maxChars: Int = 3000): NdefMessage {
        val frames = Transport.encodePayloadFrames(payload, maxChars)
        val records = frames.map { NdefRecord.createMime(MIME, it.toByteArray(Charsets.UTF_8)) }
        return NdefMessage(records.toTypedArray())
    }

    /** Extracts AULN1 frames (or a plain JSON payload) from an NFC intent. */
    @Suppress("DEPRECATION")
    fun extractFrames(intent: Intent?): List<String> {
        if (intent == null) return emptyList()
        val out = ArrayList<String>()
        val messages = intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)
        if (messages != null) {
            for (m in messages) {
                val msg = m as? NdefMessage ?: continue
                for (r in msg.records) {
                    val text = String(r.payload, Charsets.UTF_8).trim()
                    if (r.toMimeType() == MIME || text.startsWith("${Frames.PREFIX}.") || text.startsWith("{")) {
                        out.add(text)
                    }
                }
            }
        }
        if (out.isEmpty()) {
            val tag: Tag? = intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
            if (tag != null) {
                try {
                    val cached = Ndef.get(tag)?.cachedNdefMessage
                    if (cached != null) {
                        for (r in cached.records) {
                            val text = String(r.payload, Charsets.UTF_8).trim()
                            if (text.startsWith("${Frames.PREFIX}.") || text.startsWith("{")) out.add(text)
                        }
                    }
                } catch (e: Exception) {
                    // tag without cached NDEF
                }
            }
        }
        return out
    }

    /** Reassembles frames from NFC (or returns the single JSON payload). */
    fun assemble(frames: List<String>): String {
        if (frames.isEmpty()) throw IllegalArgumentException("no NFC payload found")
        if (frames.size == 1 && frames[0].trim().startsWith("{")) return frames[0].trim()
        val assembler = Frames.FrameAssembler()
        var res: Frames.AddResult? = null
        for ((i, f) in frames.withIndex()) {
            try {
                res = assembler.add(f)
                OfflineLog.i("nfc_frame", "index" to i + 1, "have" to res.have, "total" to res.total,
                    "duplicate" to res.duplicate)
            } catch (e: Exception) {
                val reason = e.message ?: "invalid NFC frame"
                OfflineLog.w("nfc_rejected", "index" to i + 1, "reason" to reason)
                throw IllegalArgumentException("NFC frame ${i + 1} rejected: $reason")
            }
        }
        if (res == null || !res.done) {
            val missing = assembler.missingIndices().joinToString(",")
            OfflineLog.w("nfc_incomplete", "have" to (res?.have ?: 0), "total" to (res?.total ?: 0), "missing" to missing)
            throw IllegalArgumentException("incomplete NFC frames: have ${res?.have ?: 0} of ${res?.total ?: 0}" +
                (if (missing.isNotEmpty()) " (missing: $missing)" else ""))
        }
        return String(res.payload!!, Charsets.UTF_8)
    }

    fun enableForeground(activity: Activity, adapter: NfcAdapter) {
        val intent = Intent(activity, activity.javaClass).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
        val pending = PendingIntent.getActivity(activity, 0, intent, flags)
        val filters = arrayOf(IntentFilter(NfcAdapter.ACTION_NDEF_DISCOVERED).apply { addDataType(MIME) })
        val techLists = arrayOf(
            arrayOf(Ndef::class.java.name),
            arrayOf(NdefFormatable::class.java.name),
        )
        adapter.enableForegroundDispatch(activity, pending, filters, techLists)
    }

    fun disableForeground(activity: Activity, adapter: NfcAdapter) {
        try {
            adapter.disableForegroundDispatch(activity)
        } catch (e: Exception) {
            // not enabled
        }
    }

    /** Writes an NDEF message to a tag (call from the NFC intent handler when a write is pending). */
    fun writeNdef(tag: Tag, message: NdefMessage): String {
        val ndef = Ndef.get(tag) ?: throw IllegalArgumentException("this NFC tag does not support NDEF")
        try {
            ndef.connect()
            if (!ndef.isWritable) throw IllegalArgumentException("this NFC tag is read-only")
            val size = ndef.maxSize
            val needed = message.toByteArray().size
            if (size in 1 until needed) {
                throw IllegalArgumentException("payload too large for this NFC tag ($needed > $size bytes): use animated QR or BLE")
            }
            ndef.writeNdefMessage(message)
            return "NFC tag written ($needed bytes, ${message.records.size} chunk(s))"
        } finally {
            try {
                ndef.close()
            } catch (e: Exception) {
                // ignore close failure
            }
        }
    }
}
