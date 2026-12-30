package br.auleon.wallet.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import com.google.zxing.BarcodeFormat
import com.google.zxing.ResultPoint
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import br.auleon.wallet.core.offline.Frames
import br.auleon.wallet.core.offline.OfflineLog

/**
 * Continuous QR scanner for a single JSON QR or an animated sequence of AULN1 frames.
 * Returns the complete JSON payload in EXTRA_RESULT (RESULT_OK) once all frames are collected.
 * Bad frames are rejected without discarding progress; only the explicit Reset button clears the batch.
 */
class FrameScanActivity : Activity() {
    private lateinit var barcodeView: DecoratedBarcodeView
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var resetButton: Button
    private lateinit var overlay: LinearLayout
    private val assembler = Frames.FrameAssembler()
    private var finished = false
    private var lastError: String? = null
    private var lastText: String? = null
    private var lastTextAt = 0L
    private val handler = Handler(Looper.getMainLooper())

    private val timeoutRunnable = Runnable {
        if (finished) return@Runnable
        if (assembler.total > 0 && !assembler.complete) {
            val missing = assembler.missingIndices().joinToString(",")
            val reason = lastError ?: assembler.lastError ?: "no frame received recently"
            OfflineLog.w("scan_timeout", "have" to assembler.have, "total" to assembler.total,
                "missing" to missing, "reason" to reason, "rejected" to assembler.rejectedCount)
            status.text = "Incomplete batch: ${assembler.have} of ${assembler.total} frames (timeout ${INACTIVITY_TIMEOUT_MS / 1000}s)"
            detail.text = "Last error: $reason. Press Reset and scan the sender's animated QR again."
            detail.contentDescription = detail.text
        }
    }

    private val callback = object : BarcodeCallback {
        override fun barcodeResult(result: BarcodeResult) {
            if (finished) return
            val text = result.text
            // ZXing can deliver the same QR on consecutive camera frames; throttle exact repeats briefly.
            val now = SystemClock.elapsedRealtime()
            if (text == lastText && now - lastTextAt < REPEAT_THROTTLE_MS) return
            lastText = text; lastTextAt = now
            runOnUiThread { onText(text) }
        }

        override fun possibleResultPoints(resultPoints: List<ResultPoint>?) {}
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        OfflineLog.sink = { level, msg ->
            if (level == "W") android.util.Log.w(OfflineLog.TAG, msg) else android.util.Log.i(OfflineLog.TAG, msg)
        }
        val root = FrameLayout(this)
        barcodeView = DecoratedBarcodeView(this)
        barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
        root.addView(barcodeView, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        overlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.argb(200, 0, 0, 0))
            setPadding(28, 20, 28, 20)
            elevation = 1000f
        }
        status = TextView(this).apply {
            setTextColor(Color.WHITE)
            textSize = 16f
            contentDescription = "QR scan status"
            text = "Point the camera at the QR code (single QR or animated AULN1 frames)"
        }
        detail = TextView(this).apply {
            setTextColor(Color.rgb(255, 210, 120))
            textSize = 13f
            contentDescription = "QR scan details"
            text = ""
        }
        resetButton = Button(this).apply {
            text = "Reset scan"
            contentDescription = "Reset scan"
            setOnClickListener { resetScan("manual reset") }
        }
        overlay.addView(status)
        overlay.addView(detail)
        overlay.addView(resetButton)
        root.addView(overlay, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM))
        overlay.bringToFront()
        setContentView(root)
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
        }
    }

    override fun onResume() {
        super.onResume()
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            barcodeView.resume()
            barcodeView.decodeContinuous(callback)
        }
    }

    override fun onPause() {
        super.onPause()
        try {
            barcodeView.pause()
        } catch (e: Exception) {
            // camera not started yet
        }
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA) {
            if (grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                barcodeView.resume()
                barcodeView.decodeContinuous(callback)
            } else {
                status.text = "Camera permission is required to scan QR codes"
                detail.text = "Use Paste / Load file in the offline payment dialog instead."
            }
        }
    }

    private fun resetScan(reason: String) {
        assembler.reset()
        lastError = null
        lastText = null
        handler.removeCallbacks(timeoutRunnable)
        OfflineLog.i("scan_reset", "reason" to reason)
        status.text = "Point the camera at the QR code (single QR or animated AULN1 frames)"
        detail.text = "Scan reset ($reason)"
        detail.contentDescription = detail.text
    }

    private fun scheduleTimeout() {
        handler.removeCallbacks(timeoutRunnable)
        if (assembler.total > 0 && !assembler.complete) {
            handler.postDelayed(timeoutRunnable, INACTIVITY_TIMEOUT_MS)
        }
    }

    private fun onText(raw: String) {
        if (finished) return
        val text = raw.trim()
        if (text.isEmpty()) return
        if (text.startsWith("{")) {
            OfflineLog.i("scan_single_json", "chars" to text.length)
            finishWith(text)
            return
        }
        val res = try { assembler.add(text) } catch (e: Exception) {
            // Defensive: FrameAssembler.add must not throw, but never lose progress if it does.
            Frames.AddResult(false, assembler.have, assembler.total, null, rejected = true, index = -1,
                message = e.message ?: "invalid frame", reason = e.message ?: "invalid frame")
        }
        if (res.rejected) {
            val reason = res.reason.ifEmpty { res.message.ifEmpty { "invalid frame" } }
            lastError = reason
            OfflineLog.w("scan_frame_rejected", "reason" to reason, "have" to res.have,
                "total" to res.total, "duplicates" to assembler.duplicates,
                "rejected" to assembler.rejectedCount)
            if (res.total > 0) {
                status.text = "Frames ${res.have} of ${res.total} (${assembler.rejectedCount} rejected)"
            } else {
                status.text = "Ignored QR ($reason)"
            }
            detail.text = "Rejected: $reason" +
                (if (assembler.total > 0) " — progress kept (${assembler.have}/${assembler.total})." else "")
            detail.contentDescription = detail.text
            scheduleTimeout()
            return
        }
        if (res.done) {
            OfflineLog.i("scan_complete", "have" to res.have, "total" to res.total,
                "duplicates" to assembler.duplicates, "rejected" to assembler.rejectedCount,
                "bytes" to (res.payload?.size ?: 0))
            finishWith(String(res.payload!!, Charsets.UTF_8))
            return
        }
        if (res.duplicate) {
            OfflineLog.i("scan_duplicate", "index" to res.index + 1, "have" to res.have,
                "total" to res.total, "duplicates" to assembler.duplicates,
                "rejected" to assembler.rejectedCount)
        } else {
            OfflineLog.i("scan_progress", "index" to res.index + 1, "have" to res.have,
                "total" to res.total, "duplicates" to assembler.duplicates,
                "rejected" to assembler.rejectedCount)
        }
        status.text = "Frames ${res.have} of ${res.total}" +
            (if (assembler.duplicates > 0) " (${assembler.duplicates} duplicate)" else "") +
            (if (assembler.rejectedCount > 0) " (${assembler.rejectedCount} rejected)" else "")
        detail.text = if (res.duplicate) "Duplicate frame ${res.index + 1}/${res.total} ignored"
            else "Last frame: ${res.index + 1}/${res.total}"
        detail.contentDescription = detail.text
        scheduleTimeout()
    }

    private fun finishWith(json: String) {
        if (finished) return
        finished = true
        handler.removeCallbacksAndMessages(null)
        setResult(RESULT_OK, Intent().putExtra(EXTRA_RESULT, json))
        finish()
    }

    companion object {
        /** True while an in-app scanner launch is in flight: MainActivity must not treat it as backgrounding. */
        @Volatile var launching = false
        const val EXTRA_RESULT = "auleon.offline.scan_result"
        private const val REQ_CAMERA = 4201
        private const val INACTIVITY_TIMEOUT_MS = 30_000L
        private const val REPEAT_THROTTLE_MS = 250L
    }
}
