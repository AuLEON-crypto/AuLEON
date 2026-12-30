package br.auleon.wallet.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import br.auleon.wallet.core.Address
import br.auleon.wallet.core.Units
import br.auleon.wallet.core.offline.Frames
import br.auleon.wallet.core.offline.GeneratedPayment
import br.auleon.wallet.core.offline.Note
import br.auleon.wallet.core.offline.OfflineChainParams
import br.auleon.wallet.core.offline.OfflineLog
import br.auleon.wallet.core.offline.OfflineReceiptRecord
import br.auleon.wallet.core.offline.OfflineSource
import br.auleon.wallet.core.offline.OfflineStatus
import br.auleon.wallet.core.offline.OfflineVaultRecord
import br.auleon.wallet.core.offline.ReceiverPolicyConfig
import br.auleon.wallet.core.offline.ReconcileReport
import br.auleon.wallet.core.offline.Transport
import br.auleon.wallet.core.offline.VALUE_CAP_NONE
import br.auleon.wallet.core.offline.VaultLogic
import br.auleon.wallet.transport.BleCentral
import br.auleon.wallet.transport.BlePeripheral
import br.auleon.wallet.transport.BleTransport
import br.auleon.wallet.transport.NfcTransport
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date

private const val OFFLINE_SYMBOL = "AULN"
private const val FRAME_INTERVAL_MS = 500L

private fun ofmt(units: Long) = Units.format(units)
private fun policyValueText(v: Long): String =
    if (v >= VALUE_CAP_NONE) "no fixed cap (vault max)" else "≤ $v $OFFLINE_SYMBOL"
private fun oshort(s: String, a: Int = 10, b: Int = 6) =
    if (s.length > a + b + 1) s.take(a) + "…" + s.takeLast(b) else s

@Composable
private fun OfflinePage(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp), content = content)

private fun offlineGated(ctx: Context, vm: WalletViewModel, title: String, subtitle: String?, action: () -> Unit) {
    val act = ctx.findActivity()
    if (!vm.requireAuth || act == null || !Auth.available(act)) { action(); return }
    Auth.prompt(act, title, subtitle, onOk = action, onFail = { vm.message = it })
}

private fun copyToClipboard(ctx: Context, label: String, text: String) {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

private fun readClipboard(ctx: Context): String? {
    return try {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = cm.primaryClip ?: return null
        if (clip.itemCount == 0) return null
        clip.getItemAt(0).coerceToText(ctx)?.toString()
    } catch (e: Exception) { null }
}

@Composable
private fun statusColor(status: String): Color = when (status) {
    OfflineStatus.FINAL -> Color(0xFF2E7D32)
    OfflineStatus.CONFIRMED -> Color(0xFF1565C0)
    OfflineStatus.RECEIVED_OFFLINE, OfflineStatus.SETTLING -> Color(0xFFEF6C00)
    OfflineStatus.CONFLICT_REJECTED, OfflineStatus.LOSS, OfflineStatus.EXPIRED -> MaterialTheme.colorScheme.error
    else -> Color(0xFF6A1B9A)
}

private fun date(ms: Long): String = DateFormat.getDateTimeInstance().format(Date(ms))

private data class SourceOption(val source: OfflineSource, val label: String)

@Composable
fun OfflineScreen(vm: WalletViewModel, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val state = vm.offlineState
    val chainId = vm.nodeInfo?.chainId
    var params by remember { mutableStateOf<OfflineChainParams?>(null) }
    var dialog by remember { mutableStateOf<String?>(null) }
    var framesTitle by remember { mutableStateOf("") }
    var framesPayload by remember { mutableStateOf<Any?>(null) }
    var framesSummary by remember { mutableStateOf<List<String>>(emptyList()) }
    var activeRequestId by remember { mutableStateOf<String?>(null) }
    var importText by remember { mutableStateOf("") }
    var importRequestId by remember { mutableStateOf<String?>(null) }
    var scanMode by remember { mutableStateOf("import") }
    var scanRequestId by remember { mutableStateOf<String?>(null) }
    var resultReceipt by remember { mutableStateOf<OfflineReceiptRecord?>(null) }
    var resultError by remember { mutableStateOf<String?>(null) }
    var sendDest by remember { mutableStateOf("") }
    var reconcileVaultId by remember { mutableStateOf<String?>(null) }
    var reconcileReport by remember { mutableStateOf<ReconcileReport?>(null) }

    fun verifyAndShow(text: String, requestId: String?) {
        dialog = "verifying"
        OfflineLog.i("ui_verify_payload", "requestId" to (requestId ?: ""), "chars" to text.length)
        vm.verifyOfflinePaymentText(text, requestId,
            onVerified = { rec ->
                resultReceipt = rec
                resultError = null
                dialog = "result_received"
            },
            onError = { reason ->
                resultError = reason
                resultReceipt = null
                dialog = "result_error"
            })
    }

    val frameScanner = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) {
            val text = r.data?.getStringExtra(FrameScanActivity.EXTRA_RESULT)
            if (text != null) {
                OfflineLog.i("ui_scan_returned", "mode" to scanMode, "requestId" to (scanRequestId ?: ""),
                    "chars" to text.length)
                when (scanMode) {
                    "request" -> sendDest = text
                    "receive", "import" -> verifyAndShow(text, scanRequestId)
                    else -> {
                        importText = text
                        importRequestId = scanRequestId
                        dialog = "import"
                    }
                }
            } else {
                resultError = "Scanner returned no payload"
                resultReceipt = null
                dialog = "result_error"
            }
        } else {
            OfflineLog.i("ui_scan_cancelled", "mode" to scanMode)
        }
    }

    fun launchScanner(mode: String, requestId: String? = null) {
        scanMode = mode
        scanRequestId = requestId
        OfflineLog.i("ui_scan_start", "mode" to mode, "requestId" to (requestId ?: ""))
        FrameScanActivity.launching = true
        frameScanner.launch(android.content.Intent(ctx, FrameScanActivity::class.java))
    }

    LaunchedEffect(Unit) { vm.refreshOfflineParams { params = it } }
    LaunchedEffect(vm.nfcIncomingText) {
        vm.nfcIncomingText?.let {
            importText = it
            importRequestId = null
            dialog = "import"
            vm.nfcIncomingText = null
        }
    }

    val vaults = state.vaults.filter { chainId == null || it.chainId == chainId }
    val requests = state.requests.filter { it.status == "PENDING" && (chainId == null || it.chainId == chainId) }
    val receipts = state.receipts.filter { chainId == null || it.chainId == chainId }
    val policy = state.policy

    OfflinePage {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically) {
            Text("Vaults & Offline", fontSize = 24.sp, fontWeight = FontWeight.Bold)
            TextButton(onClick = onBack) { Text("Back") }
        }
        Text("Offline payments are PENDING (not confirmed balance) until a claim transaction is mined. " +
            "No real hardware attestation exists in this wallet: keys are software level (default receiver policy: " +
            "depth ≤ ${policy.maxHopsSoftware}, value ≤ ${policy.maxValueSoftware} AULN). Value can be lost if the payer " +
            "double-spends; collateral deters but does not prevent it.",
            color = MaterialTheme.colorScheme.error, fontSize = 13.sp)

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { dialog = "open" }, modifier = Modifier.testTag("offline_open_vault")) { Text("Open vault") }
            Button(onClick = { activeRequestId = null; scanRequestId = null; dialog = "receive" },
                modifier = Modifier.testTag("offline_receive")) { Text("Receive offline") }
            OutlinedButton(onClick = { dialog = "send" }, modifier = Modifier.testTag("offline_send")) { Text("Send offline") }
            OutlinedButton(onClick = { dialog = "quick" }, modifier = Modifier.testTag("offline_quick_send")) { Text("Quick send") }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                activeRequestId = null; importRequestId = null; scanRequestId = null; importText = ""; dialog = "import"
            }, modifier = Modifier.testTag("offline_import")) { Text("Import payment") }
            OutlinedButton(onClick = { vm.prepareOfflineProofs() }, modifier = Modifier.testTag("offline_refresh_proofs")) { Text("Refresh chain & proofs") }
            OutlinedButton(onClick = { vm.updateOfflineReceipts() }, modifier = Modifier.testTag("offline_update_receipts")) { Text("Update receipts") }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("Receiver policy", fontWeight = FontWeight.SemiBold)
                    TextButton(onClick = { dialog = "policy" }) { Text("Edit") }
                }
                Text("Software: depth ≤ ${policy.maxHopsSoftware}, cap ${policyValueText(policy.maxValueSoftware)} · " +
                    "Attested hardware: depth ≤ ${policy.maxHopsHardware}, cap ${policyValueText(policy.maxValueHardware)} · " +
                    "margin ${policy.marginHours}h · PoW confirmations ${policy.powConfirmations} · " +
                    "reject fraudulent vault: ${if (policy.rejectFraudVault) "yes" else "no"} · " +
                    "trusted attestation roots: ${policy.roots.size}",
                    fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        HorizontalDivider()
        Text("Vaults (${vaults.size})", fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
        if (vaults.isEmpty()) Text("No offline vaults on this device. Open one while online to lock value and collateral.",
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        vaults.forEach { v ->
            VaultCard(v, onSend = {
                sendDest = ""
                dialog = "send_vault_${v.vaultId}"
            }, onReconcile = {
                reconcileVaultId = v.vaultId
                reconcileReport = null
                dialog = "reconcile"
            })
        }

        HorizontalDivider()
        Text("Pending receive requests (${requests.size})", fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
        if (requests.isEmpty()) Text("No pending receive requests.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        requests.forEach { r ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("request ${oshort(r.requestId, 10, 6)}", fontWeight = FontWeight.SemiBold)
                        Text(date(r.createdAt), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text("Amount: ${r.amount ?: "any"} $OFFLINE_SYMBOL · address ${oshort(r.address, 10, 6)}", fontSize = 12.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { activeRequestId = r.id; scanRequestId = null; dialog = "receive" }) { Text("Show request") }
                        OutlinedButton(onClick = {
                            activeRequestId = r.id
                            importRequestId = r.id
                            scanRequestId = r.id
                            importText = ""
                            dialog = "import"
                        }) { Text("Verify payment") }
                    }
                }
            }
        }

        HorizontalDivider()
        Text("Offline receipts (${receipts.size})", fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
        Text("Offline receipts never count as confirmed balance until the claim is mined. Confirmed claims appear in " +
            "the normal on-chain balance after Refresh.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (receipts.isEmpty()) Text("No offline payments received yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        receipts.forEach { r ->
            ReceiptCard(vm, r)
        }
    }

    // ------------------------------------------------------------------ dialogs
    when {
        dialog == "open" -> OpenVaultDialog(vm, params, ctx) { dialog = null }
        dialog == "receive" -> ReceiveOfflineDialog(vm, activeRequestId, onRequestCreated = { activeRequestId = it },
            onScan = { id -> activeRequestId = id; launchScanner("receive", id) }, onPaste = {
                importRequestId = activeRequestId; scanRequestId = activeRequestId; importText = ""; dialog = "import"
            }, onClose = { dialog = null; activeRequestId = null })
        dialog == "import" -> ImportPaymentDialog(vm, importText, { importText = it }, importRequestId,
            onScan = { launchScanner("import", importRequestId) },
            onVerify = { verifyAndShow(importText, importRequestId) }, onClose = { dialog = null })
        dialog == "verifying" -> AlertDialog(onDismissRequest = {},
            title = { Text("Verifying payment…") },
            text = { Text("Checking vault proof, checkpoint, signatures, request_id, receiver policy limits and deadline…") },
            confirmButton = {})
        dialog == "result_received" -> resultReceipt?.let { rec ->
            PaymentReceivedDialog(vm, rec, onClose = { dialog = null; resultReceipt = null })
        }
        dialog == "result_error" -> resultError?.let { reason ->
            PaymentErrorDialog(reason, onEditPolicy = { dialog = "policy"; resultError = null },
                onClose = { dialog = null; resultError = null })
        }
        dialog == "policy" -> PolicyDialog(vm, policy) { dialog = null }
        dialog == "frames" -> FramesDialog(vm, framesTitle, framesPayload, framesSummary,
            onClose = { dialog = null; framesPayload = null })
        dialog == "reconcile" -> ReconcileDialog(vm, reconcileVaultId, reconcileReport,
            onReport = { reconcileReport = it }, onClose = { dialog = null })
        dialog == "quick" -> QuickSendDialog(vm, sendDest, onDestChange = { sendDest = it },
            onScanRequest = { launchScanner("request") },
            onGenerated = { gen ->
                framesTitle = "Offline payment"
                framesPayload = gen.payload
                framesSummary = listOf(
                    "Amount: ${ofmt(gen.amount)} $OFFLINE_SYMBOL",
                    "To: ${gen.requestAddress}",
                    "Request ID: ${gen.requestId}",
                    "Vault ${oshort(gen.vaultId, 12, 6)} slot ${gen.slot} · ${gen.kind} · depth ${gen.depth} · level ${gen.level}",
                )
                dialog = "frames"
            },
            onClose = { dialog = null })
        dialog == "send" || (dialog?.startsWith("send_vault_") == true) -> SendOfflineDialog(vm, state, params,
            preselectVaultId = dialog?.removePrefix("send_vault_")?.takeIf { dialog != "send" },
            destText = sendDest, onDestChange = { sendDest = it },
            onScanRequest = { launchScanner("request") },
            onGenerated = { gen ->
                framesTitle = "Send offline payment"
                framesPayload = gen.payload
                framesSummary = listOf(
                    "Amount: ${ofmt(gen.amount)} $OFFLINE_SYMBOL",
                    "To: ${gen.requestAddress}",
                    "Request ID: ${gen.requestId}",
                    "Vault ${oshort(gen.vaultId, 12, 6)} slot ${gen.slot} · ${gen.kind} · depth ${gen.depth} · " +
                        "level ${gen.level} · deadline ~${gen.deadlineBlocks} blocks",
                ) + (gen.changeAmount?.let { listOf("Change of ${ofmt(it)} $OFFLINE_SYMBOL goes to your address (stored as an offline receipt).") } ?: emptyList()) +
                    (if (gen.depth > policy.maxHopsSoftware) listOf(
                        "Warning: depth ${gen.depth} — a receiver using the default software policy will reject it " +
                            "unless they raise max_hops_software.") else emptyList())
                dialog = "frames"
            },
            onClose = { dialog = null })
    }

    val globalError = vm.errorMessage
    if (globalError != null) {
        AlertDialog(onDismissRequest = { vm.errorMessage = null },
            title = { Text("Error") },
            text = { Text(globalError, color = MaterialTheme.colorScheme.error) },
            confirmButton = { TextButton(onClick = { vm.errorMessage = null }) { Text("Close") } })
    }
}

@Composable
private fun PaymentReceivedDialog(vm: WalletViewModel, rec: OfflineReceiptRecord, onClose: () -> Unit) {
    var claimSent by remember(rec.id) { mutableStateOf(false) }
    val settleable = !claimSent && rec.spentTxid == null && rec.claimTxid == null &&
        (rec.kind == "voucher" || rec.leafKind == Note.KIND_ADDRESS || rec.leafKind == Note.KIND_NOTE)
    AlertDialog(onDismissRequest = onClose,
        title = { Text("Offline payment received") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("${ofmt(rec.amount)} $OFFLINE_SYMBOL", fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text("Status: ${rec.status} — PENDING (not part of confirmed balance yet)",
                    color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                Text("Type: ${rec.kind}" + (if (rec.kind == "note") " (depth ${rec.depth ?: "?"}, level ${rec.level ?: "?"})" else " (depth 1, level software)"),
                    fontSize = 12.sp)
                Text("Vault: ${rec.vaultId}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                Text("Slot: ${rec.slot} · request_id: ${rec.requestId}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                rec.deadlineBlocks?.let { Text("Deadline in ~$it blocks", fontSize = 12.sp) }
                if (claimSent) Text("Claim submitted. Use Update receipts to follow confirmations.", fontSize = 12.sp)
                else Text("Offline value stays pending until the claim is mined. Settle on-chain to claim it to your address.",
                    fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = {
            if (settleable) Button(onClick = {
                vm.submitOfflineClaim(rec.id) { claimSent = true }
            }, modifier = Modifier.testTag("result_settle")) { Text("Settle on-chain") }
            else TextButton(onClick = onClose) { Text("Close") }
        },
        dismissButton = if (settleable) { { TextButton(onClick = onClose) { Text("Close") } } } else null)
}

@Composable
private fun PaymentErrorDialog(reason: String, onEditPolicy: () -> Unit, onClose: () -> Unit) {
    val lower = reason.lowercase()
    val policyIssue = lower.contains("cap") || lower.contains("above the maximum") ||
        lower.contains("depth") || lower.contains("margin") || lower.contains("little time") ||
        lower.contains("policy")
    AlertDialog(onDismissRequest = onClose,
        title = { Text("Payment not accepted") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Reason: $reason", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold)
                if (policyIssue) {
                    Text("This payment exceeds the current Receiver policy limits. If you trust the payer, you can " +
                        "review Receiver policy in Vaults & Offline and raise/clear the configured cap (default: depth ≤ 1, " +
                        "no fixed value cap — leave the value field blank). The default is not changed automatically.", fontSize = 12.sp)
                    Text("Also check that the payer scanned this request and that the amount/value matches the request.",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    Text("Check that the payer scanned this receiver's request (matching request_id) and that the " +
                        "payload was not modified or truncated. Diagnostics are logged under AulnOffline.",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose, modifier = Modifier.testTag("result_error_close")) { Text("Close") } },
        dismissButton = if (policyIssue) { { TextButton(onClick = onEditPolicy) { Text("Edit policy") } } } else null)
}

@Composable
private fun VaultCard(v: OfflineVaultRecord, onSend: () -> Unit, onReconcile: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Vault ${oshort(v.vaultId, 12, 6)}", fontWeight = FontWeight.SemiBold)
                Text(if (v.noteSlots) "note slots" else "voucher slots", fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text("${v.caps.size} slot(s): ${v.caps.joinToString(", ") { ofmt(it) }} $OFFLINE_SYMBOL · " +
                "collateral ${v.collateralPct}% · TTL ${v.ttlBlocks} blocks", fontSize = 12.sp)
            Text("State: ${v.state}${if (v.fraud) " (FRAUD)" else ""} · used ${v.usedSlots.size}/${v.caps.size} · " +
                "proofs cached ${v.proofs.size}", fontSize = 12.sp)
            if (v.expiresHeight != null) Text("Opened ${v.openedHeight ?: "?"} · expires ${v.expiresHeight}", fontSize = 12.sp)
            Text(oshort(v.vaultId, 20, 8), fontFamily = FontFamily.Monospace, fontSize = 11.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onSend) { Text("Send from vault") }
                OutlinedButton(onClick = onReconcile) { Text("Reconcile / refund") }
            }
        }
    }
}

@Composable
private fun ReceiptCard(vm: WalletViewModel, r: OfflineReceiptRecord) {
    val settleable = r.spentTxid == null && r.claimTxid == null &&
        (r.status == OfflineStatus.RECEIVED_OFFLINE || r.status == OfflineStatus.CONFIRMED) &&
        (r.kind == "voucher" || r.leafKind == Note.KIND_ADDRESS || r.leafKind == Note.KIND_NOTE)
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${ofmt(r.amount)} $OFFLINE_SYMBOL", fontWeight = FontWeight.SemiBold)
                Text(r.status, fontWeight = FontWeight.Bold, color = statusColor(r.status), fontSize = 12.sp)
            }
            Text(if (r.kind == "voucher") "voucher" else "note (depth ${r.depth ?: "?"}, ${r.level ?: "?"})",
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("vault ${oshort(r.vaultId, 8, 4)} slot ${r.slot} · request ${oshort(r.requestId, 10, 6)} · " +
                "deadline in ~${r.deadlineBlocks ?: "?"} blocks · ${date(r.receivedAt)}", fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            r.spentTxid?.let { tx -> Text("passed on offline (tx ${oshort(tx, 12, 6)})", fontSize = 12.sp) }
            r.claimTxid?.let { tx -> Text("claim ${oshort(tx, 14, 8)}", fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
            if (r.error != null) Text("reason: ${r.error}", fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
            if (r.status == OfflineStatus.RECEIVED_OFFLINE || r.status == OfflineStatus.SETTLING)
                Text("Risk notice: value is pending and not part of your confirmed balance until the claim is mined.",
                    fontSize = 11.sp, color = MaterialTheme.colorScheme.error)
            if (r.status == OfflineStatus.CONFLICT_REJECTED || r.status == OfflineStatus.LOSS ||
                r.status == OfflineStatus.EXPIRED)
                Text("This payment could not be settled (${r.status}). Keep the receipt for reconciliation; " +
                    "collateral compensation may apply only if the slot was double-spent.", fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.error)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (settleable) Button(onClick = { vm.submitOfflineClaim(r.id) }) { Text("Settle on-chain") }
                if (r.claimTxid != null && (r.status == OfflineStatus.SETTLING || r.status == OfflineStatus.CONFIRMED))
                    OutlinedButton(onClick = { vm.updateOfflineReceipts() }) { Text("Update status") }
            }
        }
    }
}

@Composable
private fun OpenVaultDialog(vm: WalletViewModel, params: OfflineChainParams?, ctx: Context, onClose: () -> Unit) {
    var slots by remember { mutableStateOf("1") }
    var cap by remember { mutableStateOf("1") }
    var pct by remember { mutableStateOf((params?.vaultCollateralMinPct ?: 100).toString()) }
    var ttl by remember { mutableStateOf((params?.vaultTtlMinBlocks ?: 17_280).toString()) }
    var noteMode by remember { mutableStateOf(true) }
    var refund by remember { mutableStateOf(vm.snapshot?.receiveAddress ?: "") }
    var confirm by remember { mutableStateOf(false) }
    var caps by remember { mutableStateOf<List<Long>>(emptyList()) }
    var error by remember { mutableStateOf<String?>(null) }

    fun review() {
        error = null
        val p = params ?: run { error = "network parameters not loaded: refresh while online"; return }
        val n = slots.trim().toIntOrNull()
        val c = Units.parse(cap)
        val pc = pct.trim().toIntOrNull()
        val t = ttl.trim().toLongOrNull()
        if (n == null || n < 1 || n > minOf(8, p.vaultMaxSlots)) { error = "invalid number of slots"; return }
        if (c == null || c < p.minVoucherValue) { error = "cap per slot must be at least ${ofmt(p.minVoucherValue)} $OFFLINE_SYMBOL"; return }
        if (pc == null || pc < p.vaultCollateralMinPct || pc > 1000) { error = "collateral percentage outside the allowed range"; return }
        if (t == null || t < p.vaultTtlMinBlocks || t > p.vaultTtlMaxBlocks) { error = "TTL outside the allowed range"; return }
        if (!Address.isValid(refund.trim())) { error = "invalid refund address"; return }
        val list = List(n) { c }
        val col = VaultLogic.buildSlots(list, pc).sumOf { it.collateralLeft }
        if (list.sumOf { it } + col > p.vaultMaxValue) { error = "vault value above the network maximum"; return }
        caps = list
        confirm = true
    }

    AlertDialog(onDismissRequest = onClose,
        title = { Text(if (confirm) "Confirm opening vault" else "Open offline vault") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!confirm) {
                    val p = params
                    Text("Locks caps + collateral on-chain. Min slot cap ${p?.let { ofmt(it.minVoucherValue) } ?: "?"} $OFFLINE_SYMBOL, " +
                        "collateral min ${p?.vaultCollateralMinPct ?: "?"}%, TTL ${p?.vaultTtlMinBlocks ?: "?"}–${p?.vaultTtlMaxBlocks ?: "?"} blocks. " +
                        "Spendable now: ${vm.snapshot?.let { ofmt(it.spendable) } ?: "?"} $OFFLINE_SYMBOL.", fontSize = 12.sp)
                    OutlinedTextField(slots, { slots = it }, label = { Text("Slots") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    OutlinedTextField(cap, { cap = it }, label = { Text("Cap per slot (AULN)") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                    OutlinedTextField(pct, { pct = it }, label = { Text("Collateral %") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    OutlinedTextField(ttl, { ttl = it }, label = { Text("TTL (blocks)") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Switch(noteMode, { noteMode = it })
                        Text("Transferable notes (own slot keys) — off = vouchers (device key only)", fontSize = 12.sp)
                    }
                    OutlinedTextField(refund, { refund = it }, label = { Text("Refund address") }, singleLine = true)
                    Text("There is no early close: the refund is only available after expiry + the claim window.",
                        color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
                } else {
                    val total = caps.sumOf { it }
                    val col = VaultLogic.buildSlots(caps, pct.trim().toIntOrNull() ?: 100).sumOf { it.collateralLeft }
                    Text("Slots: ${caps.size} × ${ofmt(caps.firstOrNull() ?: 0)} $OFFLINE_SYMBOL")
                    Text("Collateral: ${ofmt(col)} $OFFLINE_SYMBOL · Total locked: ${ofmt(total + col)} $OFFLINE_SYMBOL",
                        fontWeight = FontWeight.Bold)
                    Text("Mode: ${if (noteMode) "transferable notes" else "vouchers"} · TTL $ttl blocks")
                    Text("Refund to: $refund", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    Text("This spends your spendable coins and locks them on-chain. There is no early close.",
                        color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            if (!confirm) TextButton(onClick = { review() }) { Text("Review") }
            else TextButton(onClick = {
                offlineGated(ctx, vm, "Confirm vault open", "${caps.size} slot(s) locked") {
                    vm.openOfflineVault(caps, pct.trim().toIntOrNull() ?: 100, ttl.trim().toLongOrNull() ?: 0,
                        refund.trim(), noteMode) { onClose() }
                }
            }) { Text("Confirm & open vault") }
        },
        dismissButton = { TextButton(onClick = { if (confirm) confirm = false else onClose() }) { Text(if (confirm) "Back" else "Cancel") } })
}

@Composable
private fun ReceiveOfflineDialog(vm: WalletViewModel, requestId: String?, onRequestCreated: (String) -> Unit,
                                onScan: (String) -> Unit, onPaste: () -> Unit, onClose: () -> Unit) {
    val ctx = LocalContext.current
    var request by remember {
        mutableStateOf(if (requestId != null) vm.offlineState.requests.firstOrNull { it.id == requestId } else null)
    }
    LaunchedEffect(requestId) {
        if (request == null) {
            val rec = vm.createOfflineRequest(null)
            if (rec != null) { request = rec; onRequestCreated(rec.id) }
        }
    }
    val rec = request
    if (rec == null) {
        AlertDialog(onDismissRequest = onClose, title = { Text("Receive offline") },
            text = { Text("Refresh while online once to learn the network and get a receiving address.") },
            confirmButton = { TextButton(onClick = onClose) { Text("Close") } })
        return
    }
    var amount by remember(rec.id) { mutableStateOf(rec.amount ?: "") }
    val payload = remember(rec.id, amount) {
        Transport.makeOfflineRequest(rec.chainId, rec.address, rec.ownerCommitment,
            rec.requestId.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), amount)
    }
    val json = remember(payload) { Transport.stringifyPayload(payload) }
    val frames = remember(payload) { Transport.encodePayloadFrames(payload) }

    AlertDialog(onDismissRequest = onClose,
        title = { Text("Receive offline") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Show this request to the payer. It contains a fresh note key commitment and request_id; a payment " +
                    "is accepted only if it verifies against them. Offline value stays PENDING until claimed on-chain.",
                    fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
                Image(remember(json) { qrBitmap(json, 520).asImageBitmap() }, "Offline request QR", Modifier.size(200.dp))
                Text("Request ID", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                SelectionContainer { Text(rec.requestId, fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
                Text("New note key (owner commitment)", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                SelectionContainer { Text(rec.ownerCommitment, fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
                Text("Receiver address", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                SelectionContainer { Text(rec.address, fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
                OutlinedTextField(amount, {
                    amount = it
                    vm.updateOfflineRequestAmount(rec.id, it)
                }, label = { Text("Request an amount (optional)") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                Text("Frames (animated QR / paste): ${frames.size}", fontSize = 11.sp)
                SelectionContainer { Text(frames.joinToString("\n"), fontFamily = FontFamily.Monospace, fontSize = 9.sp) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onScan(rec.id) }, modifier = Modifier.testTag("receive_scan_payment")) { Text("Scan payment") }
                    OutlinedButton(onClick = onPaste) { Text("Paste payment") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { copyToClipboard(ctx, "offline request", json); vm.message = "Request copied" },
                        modifier = Modifier.testTag("receive_copy_request")) { Text("Copy request") }
                    OutlinedButton(onClick = { copyToClipboard(ctx, "AULN1 frames", frames.joinToString("\n")); vm.message = "Frames copied" },
                        modifier = Modifier.testTag("receive_copy_frames")) { Text("Copy frames") }
                    OutlinedButton(onClick = { vm.prepareNfcWrite(payload) }) { Text("Write NFC") }
                }
                if (vm.pendingNfcWrite != null) Text("Hold the phone near an NFC tag to write the request.", fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text("Close") } },
        dismissButton = { TextButton(onClick = {
            vm.prepareOfflineProofs()
        }) { Text("Prepare proofs") } })
}

@Composable
private fun ImportPaymentDialog(vm: WalletViewModel, text: String, onTextChange: (String) -> Unit,
                               requestId: String?, onScan: () -> Unit, onVerify: () -> Unit, onClose: () -> Unit) {
    val ctx = LocalContext.current
    var ble by remember { mutableStateOf<BleCentral?>(null) }
    val handler = remember { Handler(Looper.getMainLooper()) }
    val loadLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            try {
                val loaded = ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: ""
                onTextChange(loaded)
                OfflineLog.i("import_file_loaded", "chars" to loaded.length)
                vm.message = "Loaded ${loaded.length} characters"
            } catch (e: Exception) {
                OfflineLog.w("import_file_failed", "reason" to (e.message ?: "read failed"))
                vm.message = e.message ?: "could not read file"
            }
        }
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res.values.all { it }) {
            val b = BleCentral(ctx,
                onPayload = { json -> handler.post { onTextChange(json); vm.message = "BLE payload received" } },
                onStatus = { s -> handler.post { vm.message = s } },
                onError = { e -> handler.post { vm.message = e } })
            ble = b
            b.start()
        } else vm.message = "BLE permissions denied"
    }
    DisposableEffect(Unit) { onDispose { ble?.stop() } }

    AlertDialog(onDismissRequest = { ble?.stop(); onClose() },
        title = { Text("Import offline payment") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Paste the payment JSON or all AULN1 frames (one per line), or scan the animated QR / read NFC.",
                    fontSize = 12.sp)
                OutlinedTextField(text, onTextChange, label = { Text("Payment JSON or AULN1 frames") },
                    modifier = Modifier.fillMaxWidth().testTag("import_text"), minLines = 5,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { ble?.stop(); onScan() },
                        modifier = Modifier.testTag("import_scan_qr")) { Text("Scan QR") }
                    OutlinedButton(onClick = {
                        val pasted = readClipboard(ctx)
                        if (pasted.isNullOrEmpty()) vm.message = "Clipboard is empty"
                        else {
                            onTextChange(pasted)
                            OfflineLog.i("import_clipboard", "chars" to pasted.length)
                            vm.message = "Pasted ${pasted.length} characters"
                        }
                    }, modifier = Modifier.testTag("import_paste_clipboard")) { Text("Paste clipboard") }
                    OutlinedButton(onClick = { loadLauncher.launch(arrayOf("text/plain", "*/*")) },
                        modifier = Modifier.testTag("import_load_file")) { Text("Load file") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.clearNfcWrite(); vm.message = "Hold the phone near the sender's NFC tag to read" }) {
                        Text("NFC ready")
                    }
                    OutlinedButton(onClick = {
                        if (ble != null) { ble?.stop(); ble = null; vm.message = "BLE scan stopped" }
                        else if (BleTransport.missingPermissions(ctx).isNotEmpty())
                            permLauncher.launch(BleTransport.missingPermissions(ctx).toTypedArray())
                        else {
                            val b = BleCentral(ctx,
                                onPayload = { json -> handler.post { onTextChange(json); vm.message = "BLE payload received" } },
                                onStatus = { s -> handler.post { vm.message = s } },
                                onError = { e -> handler.post { vm.message = e } })
                            ble = b; b.start()
                        }
                    }) { Text(if (ble != null) "Stop BLE" else "Read via BLE") }
                    OutlinedButton(onClick = { copyToClipboard(ctx, "offline payment", text); vm.message = "Copied" }) { Text("Copy") }
                }
                Text("Transport only: the receiver must verify the vault proof, signatures, limits and deadline before " +
                    "accepting. Offline value is PENDING until claimed on-chain.", fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            TextButton(onClick = {
                ble?.stop()
                onVerify()
            }, enabled = text.trim().isNotEmpty(), modifier = Modifier.testTag("import_verify")) { Text("Verify") }
        },
        dismissButton = { TextButton(onClick = { ble?.stop(); onClose() }) { Text("Cancel") } })
}

@Composable
private fun PolicyDialog(vm: WalletViewModel, current: ReceiverPolicyConfig, onClose: () -> Unit) {
    var hs by remember { mutableStateOf(current.maxHopsSoftware.toString()) }
    var hh by remember { mutableStateOf(current.maxHopsHardware.toString()) }
    var vs by remember { mutableStateOf(if (current.maxValueSoftware >= VALUE_CAP_NONE) "" else current.maxValueSoftware.toString()) }
    var vh by remember { mutableStateOf(if (current.maxValueHardware >= VALUE_CAP_NONE) "" else current.maxValueHardware.toString()) }
    var mh by remember { mutableStateOf(current.marginHours.toString()) }
    var pc by remember { mutableStateOf(current.powConfirmations.toString()) }
    var reject by remember { mutableStateOf(current.rejectFraudVault) }
    var roots by remember { mutableStateOf(current.roots.joinToString(",")) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(onDismissRequest = onClose,
        title = { Text("Receiver policy") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("No real hardware attestation exists yet. Any attestation problem downgrades a hop to software; " +
                    "software limits are the most restrictive. Raising limits increases the risk you accept offline.",
                    fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
                OutlinedTextField(hs, { hs = it }, label = { Text("Max hops (software)") }, singleLine = true)
                OutlinedTextField(hh, { hh = it }, label = { Text("Max hops (hardware)") }, singleLine = true)
                OutlinedTextField(vs, { vs = it }, label = { Text("Max value AULN (software; blank = no fixed cap)") }, singleLine = true)
                OutlinedTextField(vh, { vh = it }, label = { Text("Max value AULN (hardware; blank = no fixed cap)") }, singleLine = true)
                OutlinedTextField(mh, { mh = it }, label = { Text("Margin hours") }, singleLine = true)
                OutlinedTextField(pc, { pc = it }, label = { Text("PoW confirmations") }, singleLine = true)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Switch(reject, { reject = it }); Text("Reject vaults marked fraudulent", fontSize = 12.sp)
                }
                OutlinedTextField(roots, { roots = it }, label = { Text("Trusted attestation roots (hex, comma separated)") },
                    minLines = 2)
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val ints = listOf(hs, hh, mh, pc).map { it.trim().toLongOrNull() }
                if (ints.any { it == null || it < 0 }) { error = "invalid numeric policy field"; return@TextButton }
                val caps = listOf(vs, vh).map {
                    val t = it.trim()
                    if (t.isEmpty()) VALUE_CAP_NONE else t.toLongOrNull()
                }
                if (caps.any { it == null || it < 0 }) { error = "invalid value cap (blank = no fixed cap)"; return@TextButton }
                val rootList = roots.split(Regex("[\\s,]+")).map { it.trim() }.filter { it.isNotEmpty() }
                if (rootList.any { !Regex("^[0-9a-f]{2624}$").matches(it) }) {
                    error = "trusted root must be a 1312-byte ML-DSA-44 public key in lowercase hex"; return@TextButton
                }
                vm.updateOfflinePolicy(ReceiverPolicyConfig(
                    maxHopsSoftware = ints[0]!!.toInt(), maxHopsHardware = ints[1]!!.toInt(),
                    maxValueSoftware = caps[0]!!, maxValueHardware = caps[1]!!, marginHours = ints[2]!!,
                    minMarginBlocks = null, rejectFraudVault = reject, powConfirmations = ints[3]!!.toInt(),
                    roots = rootList))
                onClose()
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onClose) { Text("Cancel") } })
}

@Composable
private fun QuickSendDialog(vm: WalletViewModel, destText: String, onDestChange: (String) -> Unit,
                            onScanRequest: () -> Unit, onGenerated: (GeneratedPayment) -> Unit, onClose: () -> Unit) {
    val ctx = LocalContext.current
    var amount by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun review() {
        error = null
        val units = Units.parse(amount)
        if (units == null || units <= 0) { error = "invalid amount"; return }
        if (destText.trim().isEmpty()) { error = "enter the receiver's request or address"; return }
        confirm = true
    }

    AlertDialog(onDismissRequest = onClose,
        title = { Text(if (confirm) "Confirm offline payment" else "Quick offline payment") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (!confirm) {
                    Text("Enter the receiver's request (or address) and the amount. The app opens a vault sized to the " +
                        "amount (locks amount + 100% collateral on-chain), waits for confirmation and generates the QR " +
                        "frames automatically. Offline value stays PENDING until claimed.",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
                    OutlinedTextField(destText, onDestChange, label = { Text("Receiver's offline request JSON, or auln3… address") },
                        modifier = Modifier.fillMaxWidth().testTag("quick_dest"), minLines = 2,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onScanRequest, modifier = Modifier.testTag("quick_scan_request")) { Text("Scan request") }
                        OutlinedButton(onClick = {
                            val pasted = readClipboard(ctx)
                            if (pasted.isNullOrBlank()) error = "Clipboard is empty"
                            else { onDestChange(pasted.trim()); error = null }
                        }) { Text("Paste request") }
                    }
                    OutlinedTextField(amount, { amount = it }, label = { Text("Amount in $OFFLINE_SYMBOL") }, singleLine = true,
                        modifier = Modifier.testTag("quick_amount"),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
                } else {
                    Text("Amount: ${ofmt(Units.parse(amount) ?: 0)} $OFFLINE_SYMBOL", fontWeight = FontWeight.Bold)
                    Text("Destination: ${destText.trim()}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    Text("A vault of ${ofmt(Units.parse(amount) ?: 0)} $OFFLINE_SYMBOL + collateral will be locked on-chain " +
                        "(refundable only after expiry + claim window). The payment is marked used before the frames are shown.",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            if (!confirm) TextButton(onClick = { review() }) { Text("Review") }
            else TextButton(onClick = {
                offlineGated(ctx, vm, "Confirm offline payment", "${ofmt(Units.parse(amount) ?: 0)} $OFFLINE_SYMBOL") {
                    vm.quickOfflineSend(destText, amount, onGenerated)
                    onClose()
                }
            }, modifier = Modifier.testTag("quick_confirm")) { Text("Send") }
        },
        dismissButton = { TextButton(onClick = { if (confirm) confirm = false else onClose() }) { Text(if (confirm) "Back" else "Cancel") } })
}

@Composable
private fun SendOfflineDialog(vm: WalletViewModel, state: br.auleon.wallet.core.offline.OfflinePersistedState,
                             params: OfflineChainParams?, preselectVaultId: String?, destText: String,
                             onDestChange: (String) -> Unit, onScanRequest: () -> Unit,
                             onGenerated: (GeneratedPayment) -> Unit, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val chainId = params?.chainId ?: vm.nodeInfo?.chainId
    val options = remember(state, chainId, preselectVaultId) {
        val out = ArrayList<SourceOption>()
        for (v in state.vaults) {
            if (chainId != null && v.chainId != chainId) continue
            for (i in v.caps.indices) {
                if (v.usedSlots.containsKey(i.toString())) continue
                out.add(SourceOption(OfflineSource.VaultSlot(v.vaultId, i),
                    "Vault ${oshort(v.vaultId, 8, 4)} slot $i — ${ofmt(v.caps[i])} $OFFLINE_SYMBOL " +
                        "(${if (v.noteSlots) "note" else "voucher"})${if (v.proofs.containsKey(i.toString())) "" else " — needs proofs"}"))
            }
        }
        for (r in state.receipts) {
            if ((chainId != null && r.chainId != chainId) || r.kind != "note" || r.leafKind != Note.KIND_NOTE ||
                r.spentTxid != null || r.claimTxid != null) continue
            out.add(SourceOption(OfflineSource.ReceivedNote(r.id),
                "Note ${oshort(r.id, 12, 4)} — ${ofmt(r.amount)} $OFFLINE_SYMBOL (depth ${r.depth})"))
        }
        out
    }
    var selected by remember(options, preselectVaultId) {
        val preferred = if (preselectVaultId != null) options.firstOrNull {
            (it.source as? OfflineSource.VaultSlot)?.vaultId == preselectVaultId
        } else null
        mutableStateOf((preferred ?: options.firstOrNull())?.source)
    }
    var amount by remember(selected) {
        val cap = when (val s = selected) {
            is OfflineSource.VaultSlot -> state.vaults.firstOrNull { it.vaultId == s.vaultId }?.caps?.getOrNull(s.slot)
            is OfflineSource.ReceivedNote -> state.receipts.firstOrNull { it.id == s.receiptId }?.amount
            null -> null
        }
        mutableStateOf(cap?.let { ofmt(it) } ?: "")
    }
    var confirm by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    if (options.isEmpty()) {
        AlertDialog(onDismissRequest = onClose, title = { Text("Send offline") },
            text = { Text("No offline source available: open a vault and cache proofs, or receive a note first.") },
            confirmButton = { TextButton(onClick = onClose) { Text("Close") } })
        return
    }

    fun review() {
        error = null
        val units = Units.parse(amount)
        if (units == null || units <= 0) { error = "invalid amount"; return }
        if (destText.trim().isEmpty()) { error = "enter the receiver's request or address"; return }
        if (selected == null) { error = "select a source"; return }
        confirm = true
    }

    AlertDialog(onDismissRequest = onClose,
        title = { Text(if (confirm) "Confirm offline payment" else "Send offline") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (!confirm) {
                    Text("Offline payment: the slot/note is recorded as used BEFORE the QR is shown (write-ahead). " +
                        "Software keys allow only depth 1 / small value under the default receiver policy. The receiver " +
                        "must verify everything offline; value stays PENDING until claimed.",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
                    Text("Source (vault slot or received transferable note)", fontSize = 12.sp)
                    options.forEach { opt ->
                        Row(Modifier.fillMaxWidth().clickable {
                            selected = opt.source
                            val cap = when (val s = opt.source) {
                                is OfflineSource.VaultSlot -> state.vaults.firstOrNull { it.vaultId == s.vaultId }?.caps?.getOrNull(s.slot)
                                is OfflineSource.ReceivedNote -> state.receipts.firstOrNull { it.id == s.receiptId }?.amount
                            }
                            if (cap != null) amount = ofmt(cap)
                        }, verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected == opt.source, onClick = null)
                            Text(opt.label, fontSize = 11.sp)
                        }
                    }
                    OutlinedTextField(destText, onDestChange, label = { Text("Receiver's offline request JSON, or auln3… address") },
                        modifier = Modifier.fillMaxWidth().testTag("send_dest"), minLines = 2,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onScanRequest, modifier = Modifier.testTag("send_scan_request")) { Text("Scan request") }
                        OutlinedButton(onClick = {
                            val pasted = readClipboard(ctx)
                            if (pasted.isNullOrBlank()) error = "Clipboard is empty"
                            else { onDestChange(pasted.trim()); error = null; vm.message = "Request pasted" }
                        }, modifier = Modifier.testTag("send_paste_request")) { Text("Paste request") }
                    }
                    OutlinedTextField(amount, { amount = it }, label = { Text("Amount in $OFFLINE_SYMBOL") }, singleLine = true,
                        modifier = Modifier.testTag("send_amount"),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
                } else {
                    Text("Source: ${options.firstOrNull { it.source == selected }?.label ?: "?"}", fontSize = 12.sp)
                    Text("Amount: ${ofmt(Units.parse(amount) ?: 0)} $OFFLINE_SYMBOL", fontWeight = FontWeight.Bold)
                    Text("Destination: ${destText.trim()}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    Text("The source will be marked as USED before the payment payload is displayed. This cannot be undone.",
                        color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                    Text("Receiver must verify proof, signatures, limits and deadline offline. Value stays PENDING until claimed.",
                        fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            if (!confirm) TextButton(onClick = { review() }) { Text("Review") }
            else TextButton(onClick = {
                val src = selected ?: return@TextButton
                offlineGated(ctx, vm, "Confirm offline payment", "${ofmt(Units.parse(amount) ?: 0)} $OFFLINE_SYMBOL") {
                    vm.generateOfflinePayment(src, destText, amount) { gen -> onGenerated(gen) }
                }
            }) { Text("Confirm & generate") }
        },
        dismissButton = { TextButton(onClick = { if (confirm) confirm = false else onClose() }) { Text(if (confirm) "Back" else "Cancel") } })
}

@Composable
private fun FramesDialog(vm: WalletViewModel, title: String, payload: Any?, summary: List<String>, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val frames = remember(payload) { payload?.let { Transport.encodePayloadFrames(it) } ?: emptyList() }
    val json = remember(payload) { payload?.let { Transport.stringifyPayload(it) } ?: "" }
    LaunchedEffect(payload) {
        if (payload != null) OfflineLog.i("frames_exported", "frames" to frames.size, "chars" to json.length,
            "maxChars" to Transport.QR_MAX_CHARS)
    }
    val saveLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        if (uri != null) {
            try {
                ctx.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(frames.joinToString("\n").toByteArray(Charsets.UTF_8))
                }
                OfflineLog.i("frames_saved", "frames" to frames.size, "chars" to json.length)
                vm.message = "Frames saved (${frames.size} frame(s))"
            } catch (e: Exception) {
                OfflineLog.w("frames_save_failed", "reason" to (e.message ?: "write failed"))
                vm.message = e.message ?: "could not save file"
            }
        }
    }
    var idx by remember(frames) { mutableStateOf(0) }
    var cycle by remember(frames) { mutableStateOf(1) }
    LaunchedEffect(frames) {
        if (frames.size > 1) {
            while (true) {
                delay(FRAME_INTERVAL_MS)
                idx = (idx + 1) % frames.size
                if (idx == 0) cycle++
            }
        }
    }
    var ble by remember { mutableStateOf<BlePeripheral?>(null) }
    val handler = remember { Handler(Looper.getMainLooper()) }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res.values.all { it }) {
            val p = BlePeripheral(ctx,
                onPayload = { incoming -> handler.post { vm.nfcIncomingText = incoming; vm.message = "BLE payload received" } },
                onStatus = { s -> handler.post { vm.message = s } },
                onError = { e -> handler.post { vm.message = e } })
            ble = p
            p.start()
            p.sendPayload(payload)
        } else vm.message = "BLE permissions denied"
    }
    DisposableEffect(Unit) { onDispose { ble?.stop() } }

    AlertDialog(onDismissRequest = { ble?.stop(); onClose() },
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp),
                horizontalAlignment = Alignment.CenterHorizontally) {
                summary.forEach { Text(it, fontSize = 12.sp) }
                Text("Transport only: the receiver must verify the vault proof, signatures, limits and deadline before " +
                    "accepting. Offline value is PENDING until claimed on-chain.",
                    fontSize = 11.sp, color = MaterialTheme.colorScheme.error)
                if (frames.isNotEmpty()) {
                    Image(remember(frames[idx]) { qrBitmap(frames[idx], 640).asImageBitmap() },
                        "Animated QR frame", Modifier.size(240.dp))
                    Text("Frame ${idx + 1} of ${frames.size} · cycle $cycle · ${FRAME_INTERVAL_MS} ms/frame · max ${Transport.QR_MAX_CHARS} chars",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text("Animated QR: keep this open while the receiver scans every frame, or copy/save the frames below.",
                    fontSize = 11.sp)
                SelectionContainer {
                    Text(frames.joinToString("\n"), fontFamily = FontFamily.Monospace, fontSize = 9.sp)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { copyToClipboard(ctx, "AULN1 frames", frames.joinToString("\n")); vm.message = "Frames copied" },
                        modifier = Modifier.testTag("frames_copy_frames")) { Text("Copy frames") }
                    OutlinedButton(onClick = { copyToClipboard(ctx, "offline JSON", json); vm.message = "JSON copied" },
                        modifier = Modifier.testTag("frames_copy_json")) { Text("Copy JSON") }
                    OutlinedButton(onClick = { saveLauncher.launch("auln1-frames.txt") },
                        modifier = Modifier.testTag("frames_save_file")) { Text("Save .txt") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.prepareNfcWrite(payload) }) { Text("Write NFC") }
                    OutlinedButton(onClick = {
                        if (ble != null) { ble?.stop(); ble = null; vm.message = "BLE stopped" }
                        else if (BleTransport.missingPermissions(ctx).isNotEmpty())
                            permLauncher.launch(BleTransport.missingPermissions(ctx).toTypedArray())
                        else {
                            val p = BlePeripheral(ctx,
                                onPayload = { incoming -> handler.post { vm.nfcIncomingText = incoming; vm.message = "BLE payload received" } },
                                onStatus = { s -> handler.post { vm.message = s } },
                                onError = { e -> handler.post { vm.message = e } })
                            ble = p; p.start(); p.sendPayload(payload)
                        }
                    }) { Text(if (ble != null) "Stop BLE" else "Share via BLE") }
                }
                if (vm.pendingNfcWrite != null) Text("Hold the phone near an NFC tag to write the payload.",
                    fontSize = 11.sp, color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = { TextButton(onClick = { ble?.stop(); onClose() }) { Text("Close") } })
}

@Composable
private fun ReconcileDialog(vm: WalletViewModel, vaultId: String?, report: ReconcileReport?,
                           onReport: (ReconcileReport) -> Unit, onClose: () -> Unit) {
    var confirmRefund by remember { mutableStateOf(false) }
    LaunchedEffect(vaultId) {
        if (vaultId != null && report == null) vm.reconcileOfflineVault(vaultId) { onReport(it) }
    }
    val r = report
    if (r == null) {
        AlertDialog(onDismissRequest = onClose, title = { Text("Reconcile vault") },
            text = { Text("Reading vault state from the node…") },
            confirmButton = { TextButton(onClick = onClose) { Text("Close") } })
        return
    }
    if (confirmRefund) {
        AlertDialog(onDismissRequest = { confirmRefund = false },
            title = { Text("Confirm refund") },
            text = { Text("Submit vault_refund? Net payout: ${ofmt(r.refundNet)} $OFFLINE_SYMBOL " +
                "(fee ${ofmt(r.refundFee)}" + (if (r.burned > 0) ", burned ${ofmt(r.burned)}" else "") + "). " +
                "Once closed the vault cannot be reopened.") },
            confirmButton = { TextButton(onClick = {
                confirmRefund = false
                if (vaultId != null) vm.refundOfflineVault(vaultId) { onClose() }
            }) { Text("Confirm refund") } },
            dismissButton = { TextButton(onClick = { confirmRefund = false }) { Text("Back") } })
        return
    }
    AlertDialog(onDismissRequest = onClose,
        title = { Text("Reconcile vault") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Vault ${oshort(r.vaultId, 16, 8)} · ${r.state}${if (r.fraud) " FRAUD" else ""} · height ${r.height}",
                    fontWeight = FontWeight.SemiBold)
                Text("Claim deadline block ${r.claimDeadline} · claims ${if (r.claimsOpen) "open" else "closed"} · " +
                    "refund ${if (r.canRefundNow) "available now" else "in ~${r.blocksUntilRefund} blocks"}", fontSize = 12.sp)
                Text("Refund projection: net ${ofmt(r.refundNet)} $OFFLINE_SYMBOL (fee ${ofmt(r.refundFee)}" +
                    (if (r.burned > 0) ", burned ${ofmt(r.burned)}" else "") + ")", fontSize = 12.sp)
                r.slots.forEach { s ->
                    Text("Slot ${s.slot}: ${s.status}${if (s.flags.isNotEmpty()) " [" + s.flags.joinToString(", ") + "]" else ""}",
                        fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Text("paid ${ofmt(s.paid)} / ${ofmt(s.cap)} $OFFLINE_SYMBOL · collateral left ${ofmt(s.collateralLeft)}" +
                        (if (s.compensated > 0) " · compensated ${ofmt(s.compensated)}" else "") +
                        (if (s.issued) " · issued" else ""), fontSize = 11.sp)
                }
                r.warnings.forEach { Text("Warning: $it", color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
            }
        },
        confirmButton = {
            if (r.canRefundNow) Button(onClick = { confirmRefund = true }) { Text("Refund vault") }
            else TextButton(onClick = onClose) { Text("Close") }
        },
        dismissButton = { TextButton(onClick = onClose) { Text("Close") } })
}
