package br.auleon.wallet.ui

import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.material3.MaterialTheme
import androidx.fragment.app.FragmentActivity
import br.auleon.wallet.transport.NfcTransport

/** FragmentActivity (not just ComponentActivity): BiometricPrompt needs it. */
class MainActivity : FragmentActivity() {
    private val vm: WalletViewModel by viewModels()
    private var stoppedAt = 0L
    private var nfcAdapter: NfcAdapter? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Blocks screen capture and the thumbnail in "recents": the recovery key is shown on this screen.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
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
        // Re-lock if the app stayed in the background for a while (needs a secure lock screen to be enabled).
        if (stoppedAt != 0L && SystemClock.elapsedRealtime() - stoppedAt > LOCK_AFTER_MS && vm.requireAuth && Auth.available(this)) vm.lockApp()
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
        stoppedAt = SystemClock.elapsedRealtime()
    }

    companion object { private const val LOCK_AFTER_MS = 60_000L }
}
