package br.auleon.wallet.ui

import android.app.Application
import android.nfc.NdefMessage
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import br.auleon.wallet.core.Address
import br.auleon.wallet.core.BcMlDsa
import br.auleon.wallet.core.HdWallet
import br.auleon.wallet.core.Node
import br.auleon.wallet.core.NodeDiscovery
import br.auleon.wallet.core.NodeStatus
import br.auleon.wallet.core.NodeUrl
import br.auleon.wallet.core.PaymentRequest
import br.auleon.wallet.core.PaymentUri
import br.auleon.wallet.core.Prepared
import br.auleon.wallet.core.SentTx
import br.auleon.wallet.core.Snapshot
import br.auleon.wallet.core.TxStatus
import br.auleon.wallet.core.Units
import br.auleon.wallet.core.WalletEngine
import br.auleon.wallet.net.LanDiscovery
import br.auleon.wallet.net.NodeApi
import br.auleon.wallet.core.offline.GeneratedPayment
import br.auleon.wallet.core.offline.OfflineChainParams
import br.auleon.wallet.core.offline.OfflineEngine
import br.auleon.wallet.core.offline.OfflineLog
import br.auleon.wallet.core.offline.OfflinePersistedState
import br.auleon.wallet.core.offline.OfflineReceiptRecord
import br.auleon.wallet.core.offline.OfflineRepository
import br.auleon.wallet.core.offline.OfflineRequestRecord
import br.auleon.wallet.core.offline.OfflineSource
import br.auleon.wallet.core.offline.ReceiverPolicyConfig
import br.auleon.wallet.core.offline.ReconcileReport
import br.auleon.wallet.core.offline.Transport
import br.auleon.wallet.store.KeystoreUnreadable
import br.auleon.wallet.store.OfflinePrefsStore
import br.auleon.wallet.store.SecureStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

enum class Screen { WELCOME, BACKUP, HOME, UNREADABLE }

class WalletViewModel(app: Application) : AndroidViewModel(app) {
    private val store = SecureStore(app)
    private var engine: WalletEngine? = null
    private var node: Node = NodeApi(store.nodeUrl)
    private val offlineRepo = OfflineRepository(OfflinePrefsStore(app))
    private var offlineEngine: OfflineEngine? = null
    var offlineState by mutableStateOf(offlineRepo.state); private set
    var pendingNfcWrite by mutableStateOf<NdefMessage?>(null)
    var nfcIncomingText by mutableStateOf<String?>(null)
    private val mutex = Mutex()                       // ONE engine operation at a time (refresh, prepare, send never interleave)
    private var busyCount by mutableStateOf(0)

    var screen by mutableStateOf(Screen.WELCOME); private set
    val busy: Boolean get() = busyCount > 0
    var message by mutableStateOf<String?>(null)
    /** Blocking error to be shown in a dialog over any open screen/dialog (launchOp failures). */
    var errorMessage by mutableStateOf<String?>(null)
    var snapshot by mutableStateOf<Snapshot?>(null); private set
    var nodeInfo by mutableStateOf<NodeStatus?>(null); private set
    var chainMismatch by mutableStateOf(false); private set
    var recoveryKey by mutableStateOf<String?>(null); private set          // shown on the backup screen
    var revealedKey by mutableStateOf<String?>(null)                       // "show recovery key" dialog
    var prepared by mutableStateOf<Prepared?>(null); private set
    var nodeUrl by mutableStateOf(store.nodeUrl); private set
    var connState by mutableStateOf("connecting…"); private set
    @Volatile private var discovering = false
    var history by mutableStateOf(store.history); private set
    val statuses = mutableStateMapOf<String, TxStatus?>()                   // txid -> status (null = the node does not know it)
    var incoming by mutableStateOf<PaymentRequest?>(null)                  // scanned QR / tapped link, consumed by the Send dialog
    var locked by mutableStateOf(false); private set
    var requireAuth by mutableStateOf(store.requireAuth); private set
    @Volatile var foreground = true                                        // set by the Activity: no polling in the background

    init { open() }

    // ------------------------------------------------------------------ lifecycle of the wallet
    private fun open() {
        if (!store.hasWallet()) { screen = Screen.WELCOME; return }
        try {
            val master = store.loadMaster()
            if (master == null) { screen = Screen.WELCOME; return }
            val hd = HdWallet(master, BcMlDsa)
            engine = WalletEngine(hd, node, store.nextIndex)
            offlineEngine = OfflineEngine(hd, node, offlineRepo)
            offlineState = offlineRepo.state
            screen = Screen.HOME
            locked = store.requireAuth                  // cold start: the UI asks for auth (or unlocks at once if the device has no lock screen)
            refresh()
        } catch (e: KeystoreUnreadable) {
            screen = Screen.UNREADABLE
            message = e.message
        }
    }

    fun createWallet() {
        try {
            val hd = HdWallet.generate(BcMlDsa)
            store.saveMaster(hd.masterCopy())
            store.nextIndex = 0; store.chainId = null
            recoveryKey = hd.recoveryKey()
            engine = WalletEngine(hd, node, 0)
            offlineEngine = OfflineEngine(hd, node, offlineRepo)
            offlineState = offlineRepo.state
            screen = Screen.BACKUP
        } catch (e: Exception) { message = e.message ?: "could not create the wallet" }
    }

    fun restoreWallet(text: String) {
        try {
            val hd = HdWallet.fromRecoveryKey(text, BcMlDsa)
            store.saveMaster(hd.masterCopy())
            store.nextIndex = 0; store.chainId = null
            engine = WalletEngine(hd, node, 0)
            offlineEngine = OfflineEngine(hd, node, offlineRepo)
            offlineState = offlineRepo.state
            screen = Screen.HOME; locked = false
            refresh()                                   // discovers the addresses already used (gap 20)
        } catch (e: IllegalArgumentException) {
            message = e.message
        } catch (e: Exception) { message = e.message ?: "could not restore the wallet" }
    }

    fun confirmBackup() { recoveryKey = null; screen = Screen.HOME; locked = false; refresh() }

    fun deleteWallet() {
        store.wipe(); engine = null; snapshot = null; history = emptyList(); statuses.clear()
        prepared = null; chainMismatch = false; nodeInfo = null; revealedKey = null; screen = Screen.WELCOME
        offlineRepo.update { OfflinePersistedState() }
        offlineEngine = null; offlineState = offlineRepo.state; pendingNfcWrite = null; nfcIncomingText = null
    }

    fun lockApp() { if (screen == Screen.HOME) { locked = true; prepared = null; revealedKey = null } }
    fun unlockApp() { locked = false }

    fun updateRequireAuth(v: Boolean) { store.requireAuth = v; requireAuth = v }

    fun revealRecovery() {
        try { revealedKey = HdWallet.encodeRecoveryKey(store.loadMaster() ?: return) }
        catch (e: KeystoreUnreadable) { message = e.message }
    }

    // ------------------------------------------------------------------ node
    fun setNode(url: String) {
        val n = NodeUrl.normalize(url)
        if (n == null) { message = "Use https://… or http:// only with a local IP (e.g.: http://192.168.0.10:8081)"; return }
        store.nodeUrl = n; nodeUrl = n
        node = NodeApi(n)
        nodeInfo = null; snapshot = null; chainMismatch = false; prepared = null
        if (screen != Screen.HOME) return                // on the welcome screen only the URL is saved
        val master = try { store.loadMaster() } catch (e: KeystoreUnreadable) { message = e.message; return } ?: return
        val hd = HdWallet(master, BcMlDsa)
        engine = WalletEngine(hd, node, store.nextIndex)
        offlineEngine = OfflineEngine(hd, node, offlineRepo)
        offlineState = offlineRepo.state
        refresh()
    }

    /** Finds a reachable node automatically: stored URL, LAN UDP discovery, emulator/local defaults. */
    fun autoDiscover() {
        if (discovering || engine == null) return
        discovering = true
        connState = "searching for a node…"
        viewModelScope.launch {
            try {
                val e = engine ?: return@launch
                val found = withContext(Dispatchers.IO) {
                    val lan = try { LanDiscovery.discover() } catch (ex: Exception) { emptyList() }
                    val cands = NodeDiscovery.candidates(store.nodeUrl, lan)
                    val probes = ArrayList<Pair<String, NodeStatus>>()
                    for (u in cands) {
                        try { probes.add(Pair(u, NodeApi(u).status())) } catch (ex: Exception) { /* unreachable */ }
                        if (probes.isNotEmpty() && NodeDiscovery.choose(probes, store.chainId) != null &&
                            probes.any { it.second.chainId == store.chainId || store.chainId == null }) break
                    }
                    NodeDiscovery.choose(probes, store.chainId)
                }
                if (found == null) {
                    connState = NodeDiscovery.label(false, null, "no node found")
                    return@launch
                }
                val (url, st) = found
                if (store.chainId != null && st.chainId != store.chainId) {
                    chainMismatch = true
                    connState = NodeDiscovery.label(true, st, null)
                    return@launch
                }
                if (url != store.nodeUrl) {
                    store.nodeUrl = url; nodeUrl = url; node = NodeApi(url)
                    engine = WalletEngine(HdWallet(store.loadMaster()!!, BcMlDsa), node, store.nextIndex)
                    offlineEngine = OfflineEngine(HdWallet(store.loadMaster()!!, BcMlDsa), node, offlineRepo)
                    snapshot = null; prepared = null; chainMismatch = false
                    nodeInfo = st; connState = NodeDiscovery.label(false, st, null)
                }
                if (e === engine) refresh()
            } catch (ex: Exception) {
                connState = NodeDiscovery.label(false, null, ex.message ?: "offline")
            } finally { discovering = false }
        }
    }

    /** The node now reports another chain_id: the user explicitly accepts the new network. */
    fun acceptNetwork() { nodeInfo?.let { store.chainId = it.chainId; chainMismatch = false; refresh() } }

    // ------------------------------------------------------------------ operations
    private class Refreshed(val status: NodeStatus, val snapshot: Snapshot?, val statuses: Map<String, TxStatus?>)

    fun refresh() {
        val e = engine ?: return
        if (screen != Screen.HOME) return
        val n = node
        launchOp({
            val st = n.status()
            val known = store.chainId
            if (known != null && known != st.chainId) Refreshed(st, null, emptyMap())
            else {
                store.chainId = st.chainId
                val s = e.refresh()
                store.nextIndex = e.nextIndex
                val fresh = HashMap<String, TxStatus?>()
                for (h in store.history.take(10)) {
                    val cur = statuses[h.txid]
                    if (cur != null && cur.confirmations >= CONFIRMED) continue
                    try { fresh[h.txid] = n.txStatus(h.txid) } catch (ex: Exception) { /* shown as "checking…" */ }
                }
                Refreshed(st, s, fresh)
            }
        }, onOk = { r ->
            if (e !== engine) return@launchOp                  // the node was changed meanwhile: stale result
            nodeInfo = r.status
            if (r.snapshot == null) {
                chainMismatch = true; snapshot = null
                message = "This node is on a DIFFERENT network. Switch node, or accept the new network in Settings."
            } else { chainMismatch = false; snapshot = r.snapshot }
            connState = NodeDiscovery.label(chainMismatch, r.status, null)
            statuses.putAll(r.statuses)
            history = store.history
        }, onError = { msg ->
            connState = NodeDiscovery.label(false, null, msg)
            autoDiscover()
        })
    }

    /** Called every ~20 s by the UI while the Home screen is visible. */
    fun poll() { if (foreground && !busy && prepared == null && screen == Screen.HOME && !locked) refresh() }

    fun prepareSend(toText: String, amountText: String) {
        val e = engine ?: return
        val pr = PaymentUri.parse(toText)
        val to = pr?.address ?: toText.trim()
        val rawAmount = if (amountText.isBlank()) (pr?.amount ?: amountText) else amountText
        val amount = Units.parse(rawAmount)
        if (!Address.isValid(to)) { message = "Invalid destination address (check for typos)"; return }
        if (amount == null || amount <= 0) { message = "Invalid amount (up to 8 decimal places)"; return }
        launchOp({ e.prepare(to, amount) }, onOk = { prepared = it })
    }

    fun cancelSend() { prepared = null }

    fun confirmSend() {
        val e = engine ?: return
        val p = prepared ?: return
        launchOp({
            val txid = e.send(p)
            store.nextIndex = e.nextIndex
            store.addHistory(SentTx(txid, p.to, p.amount, p.fee, System.currentTimeMillis(), store.chainId))
            val snap = e.refresh()
            store.nextIndex = e.nextIndex
            Pair(txid, snap)
        }, onOk = { (txid, snap) ->
            prepared = null; snapshot = snap; history = store.history; statuses.remove(txid)
            message = "Sent: ${txid.take(12)}…"
        })
    }

    // ------------------------------------------------------------------ payment links / QR
    fun onPaymentText(text: String?) {
        val p = PaymentUri.parse(text)
        if (p == null) message = "That is not a valid AuLEØN address or payment link" else incoming = p
    }

    // ------------------------------------------------------------------ offline wallet
    private fun syncOffline() { offlineState = offlineRepo.state }

    fun createOfflineRequest(amount: String?): OfflineRequestRecord? {
        val e = offlineEngine ?: return null
        val chain = store.chainId ?: nodeInfo?.chainId
        if (chain == null) { message = "Refresh while online once to learn the network"; return null }
        val addr = snapshot?.receiveAddress
        if (addr == null) { message = "Refresh while online first"; return null }
        return try {
            val rec = e.createRequest(chain, addr, amount)
            syncOffline()
            rec
        } catch (ex: Exception) { message = ex.message ?: "could not create request"; null }
    }

    fun updateOfflineRequestAmount(id: String, amount: String?) {
        val e = offlineEngine ?: return
        try { e.updateRequestAmount(id, amount); syncOffline() } catch (ex: Exception) { message = ex.message }
    }

    fun updateOfflinePolicy(config: ReceiverPolicyConfig) {
        val e = offlineEngine ?: return
        try { e.updatePolicy(config); syncOffline(); message = "Receiver policy saved" }
        catch (ex: Exception) { message = ex.message ?: "could not save policy" }
    }

    fun refreshOfflineParams(onParams: (OfflineChainParams) -> Unit) {
        val e = offlineEngine ?: return
        launchOp({ e.params() }, onOk = { p -> syncOffline(); onParams(p) })
    }

    fun openOfflineVault(caps: List<Long>, collateralPct: Int, ttlBlocks: Long, refundAddress: String,
                         noteMode: Boolean, onDone: () -> Unit = {}) {
        val e = offlineEngine ?: return
        val w = engine ?: return
        launchOp({ e.openVault(w, caps, collateralPct, ttlBlocks, refundAddress, noteMode) }, onOk = { txid ->
            syncOffline()
            message = "Vault open submitted: ${txid.take(12)}…"
            onDone()
        })
    }

    fun prepareOfflineProofs(onDone: (String) -> Unit = {}) {
        val e = offlineEngine ?: return
        launchOp({ e.prepareProofs() }, onOk = { res ->
            syncOffline()
            val msg = "Chain height ${res.height}: cached ${res.prepared} proof(s)" +
                (if (res.failed > 0) ", ${res.failed} slot(s) not deep enough" else "") +
                (if (res.missing.isNotEmpty()) ", ${res.missing.size} vault(s) not found" else "")
            message = msg
            onDone(msg)
        })
    }

    fun verifyOfflinePaymentText(text: String, requestId: String? = null,
                                 onVerified: (OfflineReceiptRecord) -> Unit = {},
                                 onError: (String) -> Unit = {}) {
        val e = offlineEngine ?: run {
            val msg = "wallet is locked or offline engine unavailable"
            OfflineLog.w("verify_failed", "requestId" to (requestId ?: ""), "reason" to msg)
            onError(msg)
            return
        }
        OfflineLog.i("verify_start", "requestId" to (requestId ?: ""), "chars" to text.length)
        launchOp({
            val obj = Transport.importPayloadText(text)
            e.verifyIncoming(obj, requestId)
        }, { rec ->
            syncOffline()
            OfflineLog.i("verify_success", "requestId" to rec.requestId, "amount" to rec.amount,
                "kind" to rec.kind, "vaultId" to rec.vaultId, "slot" to rec.slot,
                "level" to rec.level, "depth" to rec.depth, "status" to rec.status)
            message = "Verified: ${Units.format(rec.amount)} AULN — RECEIVED_OFFLINE (pending, not confirmed)"
            onVerified(rec)
        }, { reason ->
            OfflineLog.w("verify_failed", "requestId" to (requestId ?: ""), "reason" to reason)
            onError(reason)
        })
    }

    fun generateOfflinePayment(source: OfflineSource, destText: String, amountText: String,
                               onGenerated: (GeneratedPayment) -> Unit) {
        val e = offlineEngine ?: return
        val w = engine ?: return
        launchOp({ e.generateOfflinePayment(source, destText, amountText, w) }, onOk = { gen ->
            syncOffline()
            onGenerated(gen)
        })
    }

    fun quickOfflineSend(destText: String, amountText: String, onGenerated: (GeneratedPayment) -> Unit) {
        val e = offlineEngine ?: return
        val w = engine ?: return
        launchOp({ e.quickOfflineSend(destText, amountText, w) }, onOk = { gen ->
            store.nextIndex = w.nextIndex
            syncOffline()
            onGenerated(gen)
        })
    }

    fun submitOfflineClaim(receiptId: String, onDone: () -> Unit = {}) {
        val e = offlineEngine ?: return
        launchOp({ e.submitClaim(receiptId) }, onOk = { txid ->
            syncOffline()
            message = "Claim submitted: ${txid.take(12)}…"
            onDone()
        })
    }

    fun updateOfflineReceipts() {
        val e = offlineEngine ?: return
        launchOp({ e.updateReceipts() }, onOk = { changed ->
            syncOffline()
            if (changed > 0) message = "Receipt states updated"
        })
    }

    fun reconcileOfflineVault(vaultId: String, onReport: (ReconcileReport) -> Unit) {
        val e = offlineEngine ?: return
        launchOp({ e.reconcile(vaultId) }, onOk = { report -> syncOffline(); onReport(report) })
    }

    fun refundOfflineVault(vaultId: String, onDone: () -> Unit = {}) {
        val e = offlineEngine ?: return
        launchOp({ e.refundVault(vaultId) }, onOk = { txid ->
            syncOffline()
            message = "Refund submitted: ${txid.take(12)}…"
            onDone()
        })
    }

    fun prepareNfcWrite(payload: Any?) {
        try {
            pendingNfcWrite = br.auleon.wallet.transport.NfcTransport.buildMessage(payload)
            message = "Hold the phone near an NFC tag to write the payload"
        } catch (ex: Exception) {
            message = ex.message ?: "could not build NFC payload"
        }
    }

    fun clearNfcWrite() { pendingNfcWrite = null }

    // ------------------------------------------------------------------ plumbing
    /** Runs `block` on IO under the engine mutex; `onOk` runs on the main thread. Cancellation is never swallowed. */
    private fun <T> launchOp(block: () -> T, onOk: (T) -> Unit, onError: ((String) -> Unit)? = null) {
        viewModelScope.launch {
            busyCount++
            try {
                val r = mutex.withLock { withContext(Dispatchers.IO) { block() } }
                onOk(r)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val msg = e.message ?: "error"       // InsufficientFunds, NodeException, WalletException…
                message = msg
                if (onError != null) onError(msg) else errorMessage = msg
            } finally {
                busyCount--
            }
        }
    }

    companion object { const val CONFIRMED = 6 }
}
