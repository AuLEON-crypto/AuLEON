package br.auleon.wallet.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import com.google.zxing.BarcodeFormat
import com.google.zxing.ResultPoint
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import br.auleon.wallet.core.offline.Frames

/**
 * Continuous QR scanner for a single JSON QR or an animated sequence of WFX1 frames.
 * Returns the complete JSON payload in EXTRA_RESULT (RESULT_OK) once all frames are collected.
 */
class FrameScanActivity : Activity() {
    private lateinit var barcodeView: DecoratedBarcodeView
    private lateinit var status: TextView
    private val assembler = Frames.FrameAssembler()
    private var finished = false

    private val callback = object : BarcodeCallback {
        override fun barcodeResult(result: BarcodeResult) {
            if (finished) return
            onText(result.text)
        }

        override fun possibleResultPoints(resultPoints: List<ResultPoint>?) {}
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        barcodeView = DecoratedBarcodeView(this)
        barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
        root.addView(barcodeView, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        status = TextView(this).apply {
            setTextColor(Color.WHITE)
            textSize = 16f
            setBackgroundColor(Color.argb(170, 0, 0, 0))
            setPadding(28, 28, 28, 28)
            text = "Point the camera at the QR code (single QR or animated WFX1 frames)"
        }
        root.addView(status, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM))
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

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA) {
            if (grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                barcodeView.resume()
                barcodeView.decodeContinuous(callback)
            } else {
                status.text = "Camera permission is required to scan QR codes"
            }
        }
    }

    private fun onText(raw: String) {
        val text = raw.trim()
        if (text.isEmpty()) return
        if (text.startsWith("{")) {
            finishWith(text)
            return
        }
        try {
            val res = assembler.add(text)
            if (res.done) {
                finishWith(String(res.payload!!, Charsets.UTF_8))
            } else {
                status.text = "Scanned ${res.have} of ${res.total} frames…"
            }
        } catch (e: Exception) {
            status.text = e.message ?: "invalid frame"
            val msg = e.message ?: ""
            if (msg.contains("corrupted") || msg.contains("conflicting") || msg.contains("different payload")) {
                assembler.reset()
            }
        }
    }

    private fun finishWith(json: String) {
        if (finished) return
        finished = true
        setResult(RESULT_OK, Intent().putExtra(EXTRA_RESULT, json))
        finish()
    }

    companion object {
        const val EXTRA_RESULT = "auleon.offline.scan_result"
        private const val REQ_CAMERA = 4201
    }
}
