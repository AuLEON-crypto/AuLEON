package br.auleon.wallet.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import br.auleon.wallet.core.PaymentUri
import br.auleon.wallet.core.SentTx
import br.auleon.wallet.core.Units
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date

private const val SYMBOL = "AULN"
private const val POLL_MS = 20_000L

private enum class Dlg { RECEIVE, SEND, DELETE, RECOVERY }

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun WalletApp(vm: WalletViewModel) {
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(vm.message) { vm.message?.let { snackbar.showSnackbar(it); vm.message = null } }
    Scaffold(snackbarHost = { SnackbarHost(snackbar) }) { pad ->
        // Expose Compose testTags as resource-id so uiautomator/automation can find controls.
        Box(Modifier.padding(pad).fillMaxSize().semantics { testTagsAsResourceId = true }) {
            if (vm.screen == Screen.HOME && vm.locked) Locked(vm)
            else when (vm.screen) {
                Screen.WELCOME -> Welcome(vm)
                Screen.BACKUP -> Backup(vm)
                Screen.UNREADABLE -> Unreadable(vm)
                Screen.HOME -> Home(vm)
            }
            if (vm.busy) LinearProgressIndicator(Modifier.fillMaxWidth().align(Alignment.TopCenter))
        }
    }
}

@Composable
private fun Page(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp), content = content)

private fun fmt(units: Long) = Units.format(units)
private fun short(s: String, a: Int = 10, b: Int = 6) = if (s.length > a + b + 1) s.take(a) + "…" + s.takeLast(b) else s

/** Runs `action` after fingerprint / face / screen lock when the setting is on and the device supports it. */
private fun gated(ctx: Context, vm: WalletViewModel, title: String, subtitle: String?, action: () -> Unit) {
    val act = ctx.findActivity()
    if (!vm.requireAuth || act == null || !Auth.available(act)) { action(); return }
    Auth.prompt(act, title, subtitle, onOk = action, onFail = { vm.message = it })
}

// ---------------------------------------------------------------------------- welcome / backup / errors
@Composable
private fun Welcome(vm: WalletViewModel) {
    var restore by remember { mutableStateOf(false) }
    var text by remember { mutableStateOf("") }
    Page {
        Text("AuLEØN", fontSize = 32.sp, fontWeight = FontWeight.Bold)
        Text("TESTNET wallet. Do not use with real money: the network has not been audited yet.", color = MaterialTheme.colorScheme.error)
        if (!restore) {
            Button(onClick = { vm.createWallet() }, Modifier.fillMaxWidth()) { Text("Create wallet") }
            OutlinedButton(onClick = { restore = true }, Modifier.fillMaxWidth()) { Text("Restore with recovery key") }
        } else {
            OutlinedTextField(text, { text = it }, label = { Text("aulnk1-…") }, modifier = Modifier.fillMaxWidth(), minLines = 3)
            Button(onClick = { vm.restoreWallet(text); text = "" }, Modifier.fillMaxWidth()) { Text("Restore") }
            TextButton(onClick = { restore = false }) { Text("Back") }
        }
        NodeField(vm)
    }
}

@Composable
private fun Backup(vm: WalletViewModel) {
    val key = vm.recoveryKey ?: ""
    val groups = key.split("-")                          // ["aulnk1", g1, g2, ...]
    var saved by remember { mutableStateOf(false) }
    var probe by remember { mutableStateOf("") }
    val ok = saved && groups.size > 3 && probe.trim().lowercase() == groups[3]
    Page {
        Text("Write down your recovery key", fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text("It is the ONLY way to recover your funds if you lose the phone. Whoever has this key controls the wallet. " +
            "Write it on paper, keep it offline and never send it by message or photo.")
        SelectionContainer { Text(key, fontFamily = FontFamily.Monospace, fontSize = 16.sp) }
        OutlinedTextField(probe, { probe = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            label = { Text("To confirm, type the 3rd block of 4 letters") })
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(saved, { saved = it }); Text("I wrote the key down in a safe place")
        }
        Button(onClick = { vm.confirmBackup() }, enabled = ok, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
    }
}

@Composable
private fun Unreadable(vm: WalletViewModel) {
    Page {
        Text("Wallet unreadable", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.error)
        Text("The secure key that protected your wallet on this device is gone or the data is corrupted (this can happen after a " +
            "system restore or a security reset). Your funds are safe if you wrote down the recovery key: delete this wallet and restore it.")
        Button(onClick = { vm.deleteWallet() }, Modifier.fillMaxWidth()) { Text("Delete and restore with the recovery key") }
    }
}

@Composable
private fun Locked(vm: WalletViewModel) {
    val ctx = LocalContext.current
    fun ask() {
        val act = ctx.findActivity()
        if (act == null || !Auth.available(act)) { vm.unlockApp(); return }   // no secure lock screen on the device: nothing to ask
        Auth.prompt(act, "Unlock AuLEØN", null, onOk = { vm.unlockApp() }, onFail = { vm.message = it })
    }
    LaunchedEffect(Unit) { ask() }
    Page {
        Text("AuLEØN", fontSize = 32.sp, fontWeight = FontWeight.Bold)
        Text("The wallet is locked.")
        Button(onClick = { ask() }, Modifier.fillMaxWidth()) { Text("Unlock") }
    }
}

// ---------------------------------------------------------------------------- home
@Composable
private fun Home(vm: WalletViewModel) {
    val ctx = LocalContext.current
    val s = vm.snapshot
    var dialog by remember { mutableStateOf<Dlg?>(null) }
    var to by remember { mutableStateOf("") }
    var amount by remember { mutableStateOf("") }
    var showCoins by remember { mutableStateOf(false) }
    var showOffline by remember { mutableStateOf(false) }

    val scanner = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let { vm.onPaymentText(it) } }
    LaunchedEffect(vm.incoming) {                         // scanned QR or tapped auleon: link -> prefilled Send dialog
        vm.incoming?.let { inc -> to = inc.address; inc.amount?.let { amount = it }; dialog = Dlg.SEND; vm.incoming = null }
    }
    LaunchedEffect(Unit) { while (true) { delay(POLL_MS); vm.poll() } }      // keeps balance / confirmations fresh

    if (showOffline) {
        OfflineScreen(vm) { showOffline = false }
        return
    }

    Page {
        Text("Balance", color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(if (s == null) "…" else "${fmt(s.balance)} $SYMBOL", fontSize = 34.sp, fontWeight = FontWeight.Bold)
        Text(vm.connState, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (s != null && s.spendable != s.balance)
            Text("Available to spend: ${fmt(s.spendable)} $SYMBOL (the rest is pending or maturing)", fontSize = 13.sp)
        if (vm.chainMismatch) Text("This node is on a different network than your wallet used before.", color = MaterialTheme.colorScheme.error, fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = { dialog = Dlg.SEND }, enabled = s != null) { Text("Send") }
            OutlinedButton(onClick = { dialog = Dlg.RECEIVE }, enabled = s != null) { Text("Receive") }
            OutlinedButton(onClick = { vm.refresh() }) { Text("Refresh") }
        }
        OutlinedButton(onClick = { showOffline = true }, modifier = Modifier.fillMaxWidth().testTag("home_offline")) { Text("Vaults & Offline") }

        HorizontalDivider()
        Text("Activity", fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
        if (vm.history.isEmpty()) Text("No payments sent from this device yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        else vm.history.take(20).forEach { ActivityRow(vm, it) }
        Text("Only payments sent from this device are listed (the node has no per-address history yet). " +
            "Incoming funds show up in the balance and in “Coins”.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)

        if (s != null) {
            TextButton(onClick = { showCoins = !showCoins }) { Text(if (showCoins) "Hide coins" else "Coins (${s.coins.size})") }
            if (showCoins) {
                if (s.coins.isEmpty()) Text("No coins.")
                s.coins.forEach { c ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text("${fmt(c.value)} $SYMBOL", fontWeight = FontWeight.SemiBold)
                            Text(
                                when {
                                    c.pending -> "spending…"
                                    c.spendableAt > s.height + 1 -> "matures at block ${c.spendableAt}"
                                    else -> "spendable"
                                }, fontSize = 12.sp)
                            Text("${short(c.txid, 12, 6)}:${c.index} · ${short(c.address)}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        HorizontalDivider()
        Text("Settings", fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
        NodeField(vm)
        Text(vm.connState, fontSize = 12.sp)
        vm.nodeInfo?.let { Text("${it.symbol} · ${short(it.chainId, 14, 0)} · height ${it.height} · peers ${it.peers} · v${it.version}", fontSize = 12.sp) }
        if (vm.chainMismatch) OutlinedButton(onClick = { vm.acceptNetwork() }) { Text("Accept this network") }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Switch(vm.requireAuth, { vm.updateRequireAuth(it) })
            Text("Ask for fingerprint / screen lock to send, show the recovery key and re-open the app", Modifier.weight(1f))
        }
        OutlinedButton(onClick = { gated(ctx, vm, "Show recovery key", null) { vm.revealRecovery(); dialog = Dlg.RECOVERY } }) { Text("Show recovery key") }
        TextButton(onClick = { dialog = Dlg.DELETE }) { Text("Delete wallet from this device", color = MaterialTheme.colorScheme.error) }
    }

    when (dialog) {
        // The snapshot can vanish while the dialog is open (network change detected by a poll): close it instead of building a QR for "".
        Dlg.RECEIVE -> if (s != null && s.receiveAddress.isNotEmpty()) ReceiveDialog(s.receiveAddress, ctx) { dialog = null }
                       else LaunchedEffect(Unit) { dialog = null }
        Dlg.SEND -> {
            val p = vm.prepared
            if (p == null) AlertDialog(onDismissRequest = { dialog = null },
                title = { Text("Send") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(to, { to = it }, label = { Text("To (auln3…)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(amount, { amount = it }, label = { Text("Amount in $SYMBOL") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                        if (s != null) Text("Available: ${fmt(s.spendable)} $SYMBOL", fontSize = 12.sp)
                        TextButton(onClick = {
                            scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan a AuLEØN address or payment QR")
                                .setBeepEnabled(false).setOrientationLocked(false))
                        }) { Text("Scan QR code") }
                    }
                },
                confirmButton = { TextButton({ vm.prepareSend(to, amount) }) { Text("Review") } },
                dismissButton = { TextButton({ dialog = null }) { Text("Cancel") } })
            else AlertDialog(onDismissRequest = { vm.cancelSend() },
                title = { Text("Confirm sending") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("To:"); Text(p.to, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        Text("Amount: ${fmt(p.amount)} $SYMBOL")
                        Text("Fee: ${fmt(p.fee)} $SYMBOL")
                        Text("Total: ${fmt(p.amount + p.fee)} $SYMBOL", fontWeight = FontWeight.Bold)
                        if (p.change != null) Text("Change returns to a new address of yours.", fontSize = 12.sp)
                        Text("Transactions cannot be undone.", fontSize = 12.sp)
                    }
                },
                confirmButton = {
                    TextButton({
                        gated(ctx, vm, "Confirm payment", "${fmt(p.amount)} $SYMBOL to ${short(p.to)}") {
                            vm.confirmSend(); dialog = null; to = ""; amount = ""
                        }
                    }) { Text("Send") }
                },
                dismissButton = { TextButton({ vm.cancelSend() }) { Text("Back") } })
        }
        Dlg.RECOVERY -> AlertDialog(onDismissRequest = { vm.revealedKey = null; dialog = null },
            title = { Text("Recovery key") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Whoever sees this controls the wallet.", color = MaterialTheme.colorScheme.error)
                    SelectionContainer { Text(vm.revealedKey ?: "", fontFamily = FontFamily.Monospace, fontSize = 15.sp) }
                }
            },
            confirmButton = { TextButton({ vm.revealedKey = null; dialog = null }) { Text("Close") } })
        Dlg.DELETE -> {
            var typed by remember { mutableStateOf("") }
            AlertDialog(onDismissRequest = { dialog = null },
                title = { Text("Delete wallet?") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Without the recovery key written down, the funds will be lost forever.")
                        OutlinedTextField(typed, { typed = it }, label = { Text("Type DELETE to confirm") }, singleLine = true)
                    }
                },
                confirmButton = { TextButton({ vm.deleteWallet(); dialog = null }, enabled = typed.trim() == "DELETE") { Text("Delete", color = MaterialTheme.colorScheme.error) } },
                dismissButton = { TextButton({ dialog = null }) { Text("Cancel") } })
        }
        null -> {}
    }
}

@Composable
private fun ActivityRow(vm: WalletViewModel, t: SentTx) {
    val known = vm.statuses.containsKey(t.txid)
    val st = vm.statuses[t.txid]
    val label = when {
        !known -> "checking…"
        st == null -> if (System.currentTimeMillis() - t.time > 3_600_000L) "not found (dropped?)" else "not seen by the node yet"
        else -> st.label(WalletViewModel.CONFIRMED)
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("−${fmt(t.amount)} $SYMBOL", fontWeight = FontWeight.SemiBold)
                Text(label, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text("to ${short(t.to, 14, 8)}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            Text("${DateFormat.getDateTimeInstance().format(Date(t.time))} · fee ${fmt(t.fee)}", fontSize = 12.sp)
            Text(short(t.txid, 16, 8), fontFamily = FontFamily.Monospace, fontSize = 11.sp)
        }
    }
}

@Composable
private fun ReceiveDialog(addr: String, ctx: Context, onClose: () -> Unit) {
    var req by remember { mutableStateOf("") }
    val payload = remember(addr, req) {
        try { PaymentUri.build(addr, req.trim()) } catch (e: IllegalArgumentException) { try { PaymentUri.build(addr, null) } catch (e2: IllegalArgumentException) { addr } }
    }
    AlertDialog(onDismissRequest = onClose, confirmButton = { TextButton(onClose) { Text("Close") } },
        dismissButton = {
            TextButton(onClick = {
                (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("address", addr))
            }) { Text("Copy address") }
        },
        title = { Text("Receive") },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Image(remember(payload) { qrBitmap(payload).asImageBitmap() }, "Payment QR code", Modifier.size(220.dp))
                SelectionContainer { Text(addr, fontFamily = FontFamily.Monospace, fontSize = 12.sp) }
                OutlinedTextField(req, { req = it }, label = { Text("Request an amount (optional)") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                Text("Each receipt uses a new address (more privacy). Refresh after being paid to get the next one.", fontSize = 12.sp)
            }
        })
}

@Composable
private fun NodeField(vm: WalletViewModel) {
    var url by remember(vm.nodeUrl) { mutableStateOf(vm.nodeUrl) }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(url, { url = it }, label = { Text("Node (API)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { vm.setNode(url) }) { Text("Use this node") }
            OutlinedButton(onClick = { vm.autoDiscover() }) { Text("Find node automatically") }
        }
    }
}
