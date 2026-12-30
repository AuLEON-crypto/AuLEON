package br.auleon.wallet.ui

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.material3.MaterialTheme
import androidx.fragment.app.FragmentActivity
import br.auleon.wallet.core.offline.OfflineLog
import br.auleon.wallet.transport.NfcTransport

/** FragmentActivity (not just ComponentActivity): BiometricPrompt needs it. */
class MainActivity : FragmentActivity() {
    private val vm: WalletViewModel by viewModels()
    private var stoppedAt = 0L
    private var nfcAdapter: NfcAdapter? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Structured logs for offline transports/reader (tag "AulnOffline").
        OfflineLog.sink = { level, msg ->
            if (level == "W") android.util.Log.w(OfflineLog.TAG, msg) else android.util.Log.i(OfflineLog.TAG, msg)
        }
        // Blocks screen capture and the thumbnail in "recents" in release builds: the recovery key is shown on this screen.
        // Debug/test builds leave it off so uiautomator dumps/screenshots can inspect the Compose UI.
        val debuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (!debuggable) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        nfcAdapter = NfcAdapter.getDefaultAdapter(this)
        setContent { MaterialTheme { WalletApp(vm) } }
        if (savedInstanceState == null) { handleLink(intent); handleNfc(intent) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLink(intent)
        handleNfc(intent)
    }

    private fun handleLink(i: Intent?) {
        if (i?.action == Intent.ACTION_VIEW) vm.onPaymentText(i.dataString)
    }

    @Suppress("DEPRECATION")
    private fun handleNfc(i: Intent?) {
        if (i == null) return
        val action = i.action
        if (action != NfcAdapter.ACTION_NDEF_DISCOVERED && action != NfcAdapter.ACTION_TECH_DISCOVERED &&
            action != NfcAdapter.ACTION_TAG_DISCOVERED) return
        val write = vm.pendingNfcWrite
        if (write != null) {
            val tag: Tag? = i.getParcelableExtra(NfcAdapter.EXTRA_TAG)
            if (tag != null) {
                try {
                    val res = NfcTransport.writeNdef(tag, write)
                    vm.pendingNfcWrite = null
                    vm.message = res
                } catch (e: Exception) {
                    vm.message = e.message ?: "NFC write failed"
                }
            }
            return
        }
        try {
            val frames = NfcTransport.extractFrames(i)
            if (frames.isNotEmpty()) vm.nfcIncomingText = NfcTransport.assemble(frames)
        } catch (e: Exception) {
            vm.message = e.message ?: "could not read NFC tag"
        }
    }

    override fun onStart() {
        super.onStart()
        vm.foreground = true
        if (FrameScanActivity.launching) {
            // Returning from the in-app QR scanner: not a real trip to the background, so do not re-lock
            // (the offline scan result would be lost behind the lock screen).
            FrameScanActivity.launching = false
            stoppedAt = 0L
        } else if (stoppedAt != 0L && SystemClock.elapsedRealtime() - stoppedAt > LOCK_AFTER_MS && vm.requireAuth && Auth.available(this)) {
            vm.lockApp()
        }
        vm.refresh()
    }

    override fun onResume() {
        super.onResume()
        nfcAdapter?.let { try { NfcTransport.enableForeground(this, it) } catch (e: Exception) { /* no NFC */ } }
    }

    override fun onPause() {
        nfcAdapter?.let { NfcTransport.disableForeground(this, it) }
        super.onPause()
    }

    override fun onStop() {
        super.onStop()
        vm.foreground = false
        // Opening the in-app QR scanner pauses this activity; do not count it as going to the background.
        if (!FrameScanActivity.launching) stoppedAt = SystemClock.elapsedRealtime()
    }

    companion object { private const val LOCK_AFTER_MS = 60_000L }
}
