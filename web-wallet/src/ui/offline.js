// Vaults & offline payment screens for the PWA. DOM is built with the safe `h()` helper (no innerHTML).
import { randomBytes, fromHex, toHex } from "../core/bytes.js";
import { chainIdHash, Voucher } from "../core/offline_voucher.js";
import {
  OfflinePayment, KIND_NOTE, KIND_ADDRESS, NoteOutput, addressOwner, spendRoot, spendOutput, MAX_HOPS,
} from "../core/offline_note.js";
import {
  verifyVaultProof, blocksUntilClaimDeadline, CheckpointStore, buildVaultProof, POW_MIN_CONFIRMATIONS,
} from "../core/offline_proofs.js";
import {
  OfflineVerifier, ReceiverPolicy, SeenNotes, SeenVouchers, VALUE_CAP_NONE,
} from "../core/offline_verifier.js";
import {
  Vault, buildSlots, minVoucherValue, planNoteClaim,
} from "../core/offline_vault.js";
import {
  buildVaultOpen, buildVoucherClaim, buildNoteClaim, buildVaultRefund, txToJson, txidOfBody, txBody,
} from "../core/offline_tx.js";
import { fetchChainView } from "../core/offline_chain.js";
import { Journal, reconcile } from "../core/offline_reconcile.js";
import { STATUS, statusFromClaim, classifyClaimError } from "../core/offline_state.js";
import { deriveOfflineKey, OfflineKeyring } from "../core/offline_keys.js";
import { normalizeParams } from "../core/offline_params.js";
import {
  makeOfflineRequest, parseOfflineRequest, makeVoucherEnvelope, parsePaymentPayload,
  stringifyPayload, parsePayloadText, encodePayloadFrames, decodeFramePayload, importPayloadText,
  offlineLog, QR_MAX_CHARS,
} from "../core/offline_transport.js";
import { parseJsonBig, stringifyJsonBig } from "../core/offline_common.js";
import { parseUnits, formatUnits } from "../core/units.js";
import { isValidAddress, addressToHash } from "../core/address.js";
import { FrameAssembler } from "../core/frames.js";

export function createOfflineUi(ctx) {
  const { h, clear, short, btn, store, toast, guarded } = ctx;
  const sym = "AULN";
  const SCAN_TIMEOUT_MS = 30000;
  const policyValueText = (v) => (Number(v) >= VALUE_CAP_NONE ? "no fixed cap (vault max)" : `≤ ${v} ${sym}`);

  // ------------------------------------------------------------------ helpers
  async function params() {
    const e = ctx.getEngine();
    if (e?.params) return normalizeParams(e.params);
    if (store.offlineParams) return normalizeParams(parseJsonBig(store.offlineParams));
    const p = await ctx.getNode().params();
    store.offlineParams = stringifyJsonBig(p);
    return normalizeParams(p);
  }
  function master() {
    const m = ctx.getMaster();
    if (!m) throw new Error("wallet is locked");
    return m;
  }
  function keyring() { return new OfflineKeyring(master(), store.offlineKeyIndex); }
  function commitKeyring(kr) { store.offlineKeyIndex = kr.nextIndex; }
  function keyAt(index) { return deriveOfflineKey(master(), index); }
  function rawPolicy() { return store.receiverPolicy ?? {}; }
  function makePolicy() { return new ReceiverPolicy(rawPolicy()); }
  function makeVerifier(p, policy) {
    const raw = rawPolicy();
    const chainId = p.chainId;
    return new OfflineVerifier(p, {
      roots: Array.isArray(raw.roots) ? raw.roots : [],
      policy: policy ?? makePolicy(),
      seen: new SeenNotes(store.seenNotes),
      seenVouchers: new SeenVouchers(store.seenVouchers),
      checkpoints: new CheckpointStore(store.checkpointFor(chainId) ?? {}),
    });
  }
  /** Online: remember the node's tip as the trust anchor and its next_target as the target bound (AULN-001). */
  function learnAnchor(status, p, chainId) {
    if (p.consensus !== "pow" || !status || !status.tip || !status.next_target) return;
    const cp = store.checkpointFor(chainId) ?? { height: 0, hash: "", powMaxTarget: null, anchorHeight: null, anchorHash: "" };
    let target = null;
    try { target = BigInt("0x" + status.next_target); } catch { target = null; }
    const h = Number(status.height);
    const newer = cp.anchorHeight == null || h >= Number(cp.anchorHeight);
    store.setCheckpoint(chainId, {
      height: cp.height ?? 0, hash: cp.hash ?? "",
      powMaxTarget: target != null ? target.toString() : cp.powMaxTarget,
      anchorHeight: newer ? h : cp.anchorHeight,
      anchorHash: newer ? status.tip : cp.anchorHash,
    });
  }
  function proofOpts(p, chainId, now, confirmations) {
    const cp = store.checkpointFor(chainId);
    const opts = { now, powConfirmations: confirmations };
    if (cp) {
      if (cp.powMaxTarget != null) opts.powMaxTarget = BigInt(cp.powMaxTarget);
      if (cp.anchorHash) opts.anchor = { height: Number(cp.anchorHeight), hash: cp.anchorHash };
    }
    return opts;
  }
  function persistVerifier(verifier, chainId) {
    store.seenNotes = verifier.seen.toObject();
    store.seenVouchers = verifier.seenVouchers.toObject();
    store.setCheckpoint(chainId, verifier.checkpoints.toJSON());
  }
  const nowSec = () => Math.floor(Date.now() / 1000);
  const big = (v) => BigInt(v);
  const statusClass = (s) => "badge " + String(s).toLowerCase().replaceAll("_", "-");

  // ------------------------------------------------------------------ screen
  function render() {
    const chainId = store.chainId;
    const vaults = store.offlineVaults.filter((v) => !chainId || v.chainId === chainId);
    const requests = store.offlineRequests.filter((r) => r.status === "PENDING" && (!chainId || r.chainId === chainId));
    const receipts = store.offlineReceived.filter((r) => !chainId || r.chainId === chainId);
    const pol = makePolicy();

    const main = h("main", {},
      h("div", { class: "row between" },
        h("h2", {}, "Vaults & Offline"),
        btn("Back", () => ctx.goHome(), "ghost")),
      h("p", { class: "warn" },
        "Offline payments are PENDING (not confirmed balance) until a claim transaction is mined. " +
        "No real hardware attestation exists in this wallet: keys are software level (default receiver policy: depth ≤ " +
        `${pol.maxHopsSoftware}, value ≤ ${pol.maxValueSoftware} AULN). Value can be lost if the payer double-spends; collateral deters but does not prevent it.`),
      h("div", { class: "row wrap" },
        btn("Open vault", () => guarded(openVaultModal), "primary"),
        btn("Receive offline", openReceiveModal, "primary"),
        btn("Send offline", () => guarded(() => openSendModal()), ""),
        btn("Import payment", () => openImportModal(), "ghost"),
        btn("Refresh chain & proofs", () => guarded(prepareProofs), "ghost"),
        btn("Update receipts", () => guarded(updateReceipts), "ghost")),
      h("div", { class: "card" },
        h("div", { class: "row between" },
          h("strong", {}, "Receiver policy"),
          btn("Edit", openPolicyModal, "ghost small-btn")),
        h("p", { class: "muted small" },
          `Software: depth ≤ ${pol.maxHopsSoftware}, cap ${policyValueText(pol.maxValueSoftware)} · ` +
          `Attested hardware: depth ≤ ${pol.maxHopsHardware}, cap ${policyValueText(pol.maxValueHardware)} · ` +
          `margin ${pol.marginHours}h · PoW confirmations ${pol.powConfirmations} · ` +
          `reject fraudulent vault: ${pol.rejectFraudVault ? "yes" : "no"} · ` +
          `trusted attestation roots: ${(rawPolicy().roots ?? []).length}`)),

      h("h3", {}, `Vaults (${vaults.length})`),
      vaults.length ? h("ul", { class: "list" }, vaults.map((v) => vaultCard(v))) :
        h("p", { class: "muted" }, "No offline vaults on this device. Open one while online to lock value and collateral."),

      h("h3", {}, `Pending receive requests (${requests.length})`),
      requests.length ? h("ul", { class: "list" }, requests.map((r) => h("li", {},
        h("div", { class: "row between" },
          h("strong", {}, `request ${short(r.requestId, 10, 6)}`),
          h("span", { class: "muted small" }, new Date(r.createdAt).toLocaleString())),
        h("div", { class: "muted small" }, `Amount: ${r.amount ?? "any"} ${sym} · address ${short(r.address, 10, 6)}`),
        h("div", { class: "row wrap" },
          btn("Show request", () => openReceiveModal(r), "ghost small-btn"),
          btn("Verify payment", () => openImportModal("", r), "ghost small-btn"))))) :
        h("p", { class: "muted" }, "No pending receive requests."),

      h("h3", {}, `Offline receipts (${receipts.length})`),
      h("p", { class: "muted small" }, "Offline receipts never count as confirmed balance until the claim is mined. Confirmed claims appear in the normal on-chain balance after Refresh."),
      receipts.length ? h("ul", { class: "list" }, receipts.map((r) => receiptCard(r))) :
        h("p", { class: "muted" }, "No offline payments received yet."));
    ctx.root.append(main);
  }

  function vaultCard(v) {
    const caps = (v.caps ?? []).map((c) => formatUnits(BigInt(c)));
    const used = Object.keys(v.usedSlots ?? {}).length;
    const proofs = Object.keys(v.proofs ?? {}).length;
    return h("li", {},
      h("div", { class: "row between" },
        h("strong", {}, `Vault ${short(v.vaultId, 12, 6)}`),
        h("span", { class: "muted small" }, v.noteSlots ? "note slots" : "voucher slots")),
      h("div", { class: "muted small" }, `${caps.length} slot(s): ${caps.join(", ")} ${sym} · collateral ${v.collateralPct}% · TTL ${v.ttlBlocks} blocks`),
      h("div", { class: "muted small" }, `State: ${v.state ?? "?"}${v.fraud ? " (FRAUD)" : ""} · used ${used}/${caps.length} · proofs cached ${proofs}`),
      v.expiresHeight != null && h("div", { class: "muted small" }, `Opened ${v.openedHeight} · expires ${v.expiresHeight}`),
      h("div", { class: "muted small mono" }, short(v.vaultId, 20, 8)),
      h("div", { class: "row wrap" },
        btn("Send from vault", () => guarded(() => openSendModal(v.vaultId)), "ghost small-btn"),
        btn("Reconcile / refund", () => guarded(() => openReconcile(v.vaultId)), "ghost small-btn")));
  }

  function receiptCard(r) {
    const settleable = !r.spentTxid && [STATUS.RECEIVED_OFFLINE, STATUS.CONFIRMED].includes(r.status)
      && (r.kind === "voucher" || r.leafKind === KIND_ADDRESS || r.leafKind === KIND_NOTE);
    return h("li", {},
      h("div", { class: "row between" },
        h("strong", {}, `${formatUnits(BigInt(r.amount))} ${sym}`),
        h("span", { class: statusClass(r.status) }, r.status)),
      h("div", { class: "muted small" },
        `${r.kind === "voucher" ? "voucher" : `note (depth ${r.depth ?? "?"}, ${r.level ?? "?"})`} · vault ${short(r.vaultId, 8, 4)} slot ${r.slot}`),
      h("div", { class: "muted small" }, `request ${short(r.requestId, 10, 6)} · deadline in ~${r.deadlineBlocks ?? "?"} blocks · ${new Date(r.receivedAt).toLocaleString()}`),
      r.spentTxid && h("div", { class: "muted small" }, `passed on offline (tx ${short(r.spentTxid, 12, 6)})`),
      r.claimTxid && h("div", { class: "muted small mono" }, `claim ${short(r.claimTxid, 14, 8)}`),
      r.error && h("div", { class: "muted small" }, `reason: ${r.error}`),
      h("div", { class: "row wrap" },
        settleable && btn("Settle on-chain", () => guarded(() => submitClaim(r)), "primary small-btn"),
        r.claimTxid && [STATUS.SETTLING, STATUS.CONFIRMED].includes(r.status)
          && btn("Update status", () => guarded(updateReceipts), "ghost small-btn")));
  }

  // ------------------------------------------------------------------ frames / scanning
  function scanModal(title, { continuous = false, onPayload = null, onText = null }) {
    const video = h("video", { class: "scan", muted: true, playsinline: true });
    const msg = h("p", { class: "muted small", role: "status", "data-testid": "scan-status" }, "Point the camera at the QR code.");
    const detail = h("p", { class: "muted small", "data-testid": "scan-detail" }, "");
    const logBox = h("div", { class: "muted small mono", "data-testid": "scan-log", style: "max-height:90px;overflow:auto;white-space:pre-wrap" });
    const assembler = new FrameAssembler();
    let lastError = "";
    let stop = () => {}, closed = false, timeoutTimer = null;
    const appendLog = (level, event, fields) => {
      offlineLog(level, event, fields);
      const text = Object.entries(fields).map(([k, v]) => `${k}=${v}`).join(" ");
      logBox.textContent = (`${new Date().toLocaleTimeString()} ${event} ${text}\n` + logBox.textContent).slice(0, 1200);
    };
    const clearTimer = () => { if (timeoutTimer) { clearTimeout(timeoutTimer); timeoutTimer = null; } };
    const armTimeout = () => {
      clearTimer();
      if (assembler.total > 0 && !assembler.complete) {
        timeoutTimer = setTimeout(() => {
          if (closed || assembler.complete || assembler.total === 0) return;
          const missing = assembler.missingIndices().join(",");
          const reason = lastError || "no frame received recently";
          appendLog("warn", "scan_timeout", { have: assembler.have, total: assembler.total, missing, reason });
          msg.textContent = `Incomplete batch: ${assembler.have} of ${assembler.total} frames (timeout ${SCAN_TIMEOUT_MS / 1000}s)`;
          detail.textContent = `Last error: ${reason}. Press Reset scan and scan the sender's animated QR again.`;
        }, SCAN_TIMEOUT_MS);
      }
    };
    const reset = (reason) => {
      assembler.reset();
      lastError = "";
      clearTimer();
      appendLog("info", "scan_reset", { reason });
      msg.textContent = "Point the camera at the QR code (single QR or animated AULN1 frames)";
      detail.textContent = `Scan reset (${reason})`;
    };
    const resetBtn = btn("Reset scan", () => reset("manual reset"), "ghost", { "data-testid": "scan-reset" });
    ctx.openModal(title, h("div", { class: "stack" }, video, msg, detail, resetBtn, logBox),
      [btn("Cancel", () => ctx.closeModal(), "primary")],
      { onClose: () => { closed = true; clearTimer(); stop(); } });
    appendLog("info", "scan_start", { title });
    ctx.startScan(video, (text) => {
      try {
        const t = text.trim();
        if (t.startsWith("{")) {
          appendLog("info", "scan_single_json", { chars: t.length });
          if (onText) { onText(t, detail, () => { clearTimer(); stop(); }); return; }
          const payload = parseJsonBig(t);
          clearTimer(); stop(); ctx.closeModal(); if (onPayload) onPayload(payload); return;
        }
        const res = assembler.add(t);
        if (res.done) {
          appendLog("info", "scan_complete", { have: res.have, total: res.total, duplicates: assembler.duplicates, bytes: res.payload.length });
          const payload = decodeFramePayload(res.payload);
          clearTimer(); stop(); ctx.closeModal();
          if (onPayload) onPayload(payload);
          else if (onText) onText(stringifyPayload(payload), detail, () => {});
          return;
        }
        if (res.duplicate) appendLog("info", "scan_duplicate", { index: res.index + 1, have: res.have, total: res.total, duplicates: assembler.duplicates });
        else appendLog("info", "scan_progress", { index: res.index + 1, have: res.have, total: res.total, duplicates: assembler.duplicates });
        msg.textContent = `Frames ${res.have} of ${res.total}` + (assembler.duplicates ? ` (${assembler.duplicates} duplicate)` : "");
        detail.textContent = res.message || "";
        armTimeout();
      } catch (e) {
        const reason = e?.message || "invalid frame";
        lastError = reason;
        appendLog("warn", "scan_frame_rejected", { reason, have: assembler.have, total: assembler.total });
        msg.textContent = `Invalid frame: ${reason}`;
        detail.textContent = `Received ${assembler.have} of ${assembler.total} frames. Press Reset scan and try again.`;
        if (assembler.total === 0) clearTimer(); else armTimeout();
      }
    }, (err) => {
      appendLog("warn", "scan_camera_error", { error: err });
      msg.textContent = err;
    }, { continuous })
      .then((s) => { stop = s; if (closed) s(); });
  }

  function openFrameScanner(onPayload) {
    scanModal("Scan offline payment", { continuous: true, onPayload });
  }

  function showFramesModal(title, payloadObj, summaryNodes) {
    const frames = encodePayloadFrames(payloadObj);
    let idx = 0, timer = null, closed = false;
    const qrBox = h("div", { class: "qr", "data-testid": "frames-qr" });
    const counter = h("p", { class: "muted small", "data-testid": "frames-counter" });
    const textarea = h("textarea", { rows: 4, readonly: true, spellcheck: "false", class: "mono small", "data-testid": "frames-text" });
    textarea.value = frames.join("\n");
    const draw = () => {
      clear(qrBox);
      qrBox.append(ctx.qrCanvas(frames[idx], 260));
      counter.textContent = `Frame ${idx + 1} of ${frames.length} (${QR_MAX_CHARS} chars max per frame)`;
    };
    draw();
    if (frames.length > 1) timer = setInterval(() => { if (!closed) { idx = (idx + 1) % frames.length; draw(); } }, 700);
    const download = () => {
      try {
        const blob = new Blob([textarea.value + "\n"], { type: "text/plain" });
        const a = h("a", { href: URL.createObjectURL(blob), download: "auln1-frames.txt" });
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        toast("Frames downloaded");
      } catch { toast("Could not download frames: copy them manually", true); }
    };
    ctx.openModal(title, h("div", { class: "stack" },
      ...summaryNodes,
      h("p", { class: "warn" }, "Transport only: the receiver must verify the vault proof, signatures, limits and deadline before accepting. Offline value is PENDING until claimed on-chain."),
      qrBox, counter,
      h("p", { class: "muted small" }, `Animated QR: keep this open while the receiver scans every frame (${frames.length} frame(s)), or copy/download the frames below and paste them on the receiver.`),
      textarea),
      [btn("Copy frames", async () => {
          try { await navigator.clipboard.writeText(textarea.value); toast("Frames copied"); }
          catch { textarea.select(); toast("Could not access clipboard: frames selected, copy manually", true); }
        }, "ghost", { "data-testid": "copy-frames" }),
        btn("Copy JSON", async () => {
          try { await navigator.clipboard.writeText(stringifyPayload(payloadObj)); toast("JSON copied"); }
          catch { toast("Could not copy JSON", true); }
        }, "ghost", { "data-testid": "copy-json" }),
        btn("Download .txt", download, "ghost", { "data-testid": "download-frames" }),
        btn("Close", () => ctx.closeModal(), "primary")],
      { onClose: () => { closed = true; clearInterval(timer); } });
    offlineLog("info", "frames_exported", { frames: frames.length, chars: stringifyPayload(payloadObj).length, maxChars: QR_MAX_CHARS });
  }

  // ------------------------------------------------------------------ receive / verify
  function openReceiveModal(existing = null) {
    const snap = ctx.getSnap();
    if (!snap) return;
    const chainId = store.chainId ?? ctx.getNodeInfo()?.chain_id;
    if (!chainId) return toast("Refresh while online once to learn the network", true);
    let rec = existing;
    if (!rec) {
      const kr = keyring();
      const key = kr.allocate();
      commitKeyring(kr);
      const rid = randomBytes(16);
      rec = {
        id: toHex(rid), chainId, requestId: toHex(rid), keyIndex: key.index,
        ownerCommitment: key.commitment, address: snap.receiveAddress, amount: null,
        createdAt: Date.now(), status: "PENDING",
      };
      store.addOfflineRequest(rec);
    }
    const amount = h("input", { type: "text", inputmode: "decimal", placeholder: "optional amount" });
    amount.value = rec.amount ?? "";
    const qrBox = h("div", { class: "qr" });
    const jsonBox = h("code", { class: "mono break small" });
    const framesBox = h("textarea", { rows: 3, readonly: true, spellcheck: "false", class: "mono small" });
    const requestFor = () => makeOfflineRequest({
      chainId: rec.chainId, address: rec.address, ownerCommitment: rec.ownerCommitment,
      requestId: fromHex(rec.requestId), amount: amount.value.trim() || null,
    });
    const draw = () => {
      const req = requestFor();
      clear(qrBox);
      qrBox.append(ctx.qrCanvas(stringifyPayload(req), 260));
      jsonBox.textContent = stringifyPayload(req);
      framesBox.value = encodePayloadFrames(req).join("\n");
    };
    amount.addEventListener("input", () => {
      rec.amount = amount.value.trim() || null;
      store.updateOfflineRequest(rec.id, { amount: rec.amount });
      draw();
    });
    draw();
    const actions = [btn("Close", () => ctx.closeModal(), "ghost")];
    if (ctx.canScan()) actions.push(btn("Scan payment", () => { ctx.closeModal(); openFrameScanner((p) => guarded(() => verifyIncoming(p, rec))); }, "ghost"));
    actions.push(btn("Paste payment", () => { ctx.closeModal(); openImportModal("", rec); }, "ghost"));
    actions.push(btn("Copy request", async () => { try { await navigator.clipboard.writeText(jsonBox.textContent); toast("Request copied"); } catch { toast("Could not copy: select it manually", true); } }, "primary"));
    ctx.openModal("Receive offline", h("div", { class: "stack" },
      h("p", { class: "warn" }, "Show this request to the payer. It contains a fresh note key commitment and request_id; a payment is accepted only if it verifies against them. Offline value stays PENDING until claimed on-chain."),
      h("div", { class: "card" },
        h("div", { class: "muted small" }, "Request ID"), h("code", { class: "mono break" }, rec.requestId),
        h("div", { class: "muted small" }, "New note key (owner commitment)"), h("code", { class: "mono break small" }, rec.ownerCommitment),
        h("div", { class: "muted small" }, "Receiver address"), h("code", { class: "mono break small" }, rec.address)),
      h("label", {}, "Request an amount (optional)", amount),
      qrBox, jsonBox,
      h("p", { class: "muted small" }, "Frames (for animated QR / paste):"), framesBox), actions);
  }

  function openImportModal(prefill = "", request = null) {
    const ta = h("textarea", { rows: 5, placeholder: "Paste payment JSON or AULN1 frames", class: "mono small", "data-testid": "import-text" });
    ta.value = prefill;
    const errBox = h("p", { class: "muted small", role: "status", "data-testid": "import-status" }, "");
    const actions = [btn("Cancel", () => ctx.closeModal(), "ghost")];
    actions.push(btn("Paste clipboard", async () => {
      try {
        ta.value = await navigator.clipboard.readText();
        errBox.textContent = "Pasted from clipboard.";
        offlineLog("info", "import_clipboard", { chars: ta.value.length });
      } catch { errBox.textContent = "Could not read clipboard: paste manually into the box."; }
    }, "ghost", { "data-testid": "import-paste" }));
    const file = h("input", { type: "file", accept: ".txt,text/plain", "data-testid": "import-file" });
    file.addEventListener("change", async () => {
      const f = file.files?.[0];
      if (!f) return;
      try { ta.value = await f.text(); errBox.textContent = `Loaded ${f.name}`; offlineLog("info", "import_file", { name: f.name, chars: ta.value.length }); }
      catch { errBox.textContent = "Could not read file"; }
    });
    if (ctx.canScan()) actions.push(btn("Scan QR", () => { ctx.closeModal(); openFrameScanner((p) => guarded(() => verifyIncoming(p, request))); }, "ghost"));
    actions.push(btn("Verify", () => guarded(async () => {
      try {
        const obj = importPayloadText(ta.value);
        offlineLog("info", "import_verified_payload", { kind: obj?.kind ?? (obj?.hops ? "note" : "unknown") });
        ctx.closeModal();
        await verifyIncoming(obj, request);
      } catch (e) {
        offlineLog("warn", "import_failed", { reason: e?.message || "invalid payload" });
        errBox.textContent = e?.message || "invalid payload";
        throw e;
      }
    }), "primary", { "data-testid": "import-verify" }));
    ctx.openModal("Import offline payment", h("div", { class: "stack" },
      h("p", { class: "muted small" }, "Paste the payment JSON or all AULN1 frames (one per line), paste from clipboard, load a .txt file, or scan the animated QR."),
      ta, h("label", {}, "Load frames/JSON file", file), errBox), actions);
  }

  async function verifyIncoming(payload, explicitRequest = null) {
    const parsed = parsePaymentPayload(payload);
    const chainId = store.chainId ?? ctx.getNodeInfo()?.chain_id;
    if (!chainId) throw new Error("refresh while online once to learn the network");
    const p = await params();
    const payment = parsed.kind === "note" ? OfflinePayment.fromDict(parsed.payment) : null;
    const voucher = parsed.kind === "voucher" ? Voucher.fromBytes(fromHex(parsed.voucher)) : null;
    const reqIdBytes = payment ? payment.hops[payment.hops.length - 1].tx.requestId : voucher.requestId;
    const reqIdHex = toHex(reqIdBytes);
    const matches = store.offlineRequests.filter((r) => r.chainId === chainId && r.requestId === reqIdHex);
    const req = explicitRequest ?? matches.find((r) => r.status === "PENDING") ?? matches[0];
    if (!req) throw new Error(`no matching receive request on this device for request_id ${reqIdHex.slice(0, 12)}…`);
    const policy = makePolicy();
    const verifier = makeVerifier(p, policy);
    let verified, amount;
    if (parsed.kind === "voucher") {
      const expected = req.amount ? parseUnits(req.amount) : null;
      verified = verifier.verifyVoucher({ voucher: parsed.voucher, proof: parsed.proof },
        { now: nowSec(), myAddress: req.address, requestId: reqIdBytes, expectedAmount: expected });
      amount = verified.value;
    } else {
      const key = keyAt(req.keyIndex);
      const expected = req.amount ? parseUnits(req.amount) : null;
      verified = verifier.verify(payment, {
        now: nowSec(), myKey: { keyType: "mldsa44", pubkey: key.publicKey }, requestId: reqIdBytes,
      });
      if (expected != null && verified.value !== expected) throw new Error("payment value does not match the requested amount");
      amount = verified.value;
    }
    // write-ahead local memory BEFORE adding the receipt / acknowledging
    verifier.accept(verified);
    persistVerifier(verifier, chainId);
    const payloadJson = parsed.kind === "voucher"
      ? stringifyPayload(makeVoucherEnvelope(parsed.voucher, parsed.proof))
      : stringifyPayload(parsed.payment);
    const receiptId = `${verified.kind}:${verified.vaultId}:${verified.slot}:${verified.kind === "voucher" ? verified.voucherHash : verified.txids[0]}`;
    const receipt = {
      id: receiptId, kind: verified.kind, chainId, vaultId: verified.vaultId, slot: verified.slot,
      amount: amount.toString(), requestId: reqIdHex, keyIndex: req.keyIndex, myAddress: req.address,
      payloadJson, leafKind: verified.kind === "note" ? verified.leafKind : null,
      depth: verified.depth, level: verified.level, deadlineBlocks: verified.deadlineBlocks,
      checkpointHeight: verified.checkpointHeight, checkpointHash: verified.checkpointHash,
      status: STATUS.RECEIVED_OFFLINE, receivedAt: Date.now(), claimTxid: null, error: null,
    };
    store.addOfflineReceipt(receipt);
    store.updateOfflineRequest(req.id, { status: "FULFILLED", receiptId });
    toast(`Verified: ${formatUnits(amount)} ${sym} — RECEIVED_OFFLINE (pending, not confirmed)`);
    ctx.render();
  }

  // ------------------------------------------------------------------ open vault
  async function openVaultModal() {
    const p = await params();
    const snap = ctx.getSnap();
    if (!snap) throw new Error("refresh while online first");
    const slotsIn = h("input", { type: "text", inputmode: "numeric", value: "1" });
    const capIn = h("input", { type: "text", inputmode: "decimal", value: "1" });
    const pctIn = h("input", { type: "text", inputmode: "numeric", value: String(Math.max(100, p.vaultCollateralMinPct)) });
    const ttlIn = h("input", { type: "text", inputmode: "numeric", value: String(p.vaultTtlMinBlocks) });
    const modeIn = h("select", {},
      h("option", { value: "note" }, "Transferable notes (own slot keys)"),
      h("option", { value: "voucher" }, "Vouchers (device key only)"));
    const refundIn = h("input", { type: "text", value: snap.receiveAddress, spellcheck: "false" });
    const minVoucher = formatUnits(minVoucherValue(p));
    ctx.openModal("Open offline vault", h("div", { class: "stack" },
      h("p", { class: "muted small" },
        `Locks caps + collateral on-chain. Min slot cap ${minVoucher} ${sym}, collateral min ${p.vaultCollateralMinPct}%, ` +
        `TTL ${p.vaultTtlMinBlocks}–${p.vaultTtlMaxBlocks} blocks, max vault ${formatUnits(p.vaultMaxValue)} ${sym}. ` +
        `Spendable now: ${formatUnits(snap.spendable)} ${sym}.`),
      h("div", { class: "row" }, h("label", {}, "Slots", slotsIn), h("label", {}, "Cap per slot (AULN)", capIn)),
      h("div", { class: "row" }, h("label", {}, "Collateral %", pctIn), h("label", {}, "TTL (blocks)", ttlIn)),
      h("label", {}, "Slot mode", modeIn),
      h("label", {}, "Refund address", refundIn),
      h("p", { class: "warn" }, "There is no early close: the refund is only available after expiry + the claim window.")),
    [btn("Cancel", () => ctx.closeModal(), "ghost"), btn("Open vault", () => guarded(async () => {
      const count = Number(slotsIn.value);
      if (!Number.isInteger(count) || count < 1 || count > Math.min(8, p.vaultMaxSlots)) throw new Error("invalid number of slots");
      const cap = parseUnits(capIn.value);
      if (cap == null || cap < minVoucherValue(p)) throw new Error(`cap per slot must be at least ${minVoucher} ${sym}`);
      const pct = Number(pctIn.value), ttl = Number(ttlIn.value);
      if (!Number.isInteger(pct) || pct < p.vaultCollateralMinPct || pct > 1000) throw new Error("collateral percentage outside the allowed range");
      if (!Number.isInteger(ttl) || ttl < p.vaultTtlMinBlocks || ttl > p.vaultTtlMaxBlocks) throw new Error("TTL outside the allowed range");
      if (!isValidAddress(refundIn.value.trim())) throw new Error("invalid refund address");
      const caps = Array.from({ length: count }, () => cap);
      const slots = buildSlots(caps, pct);
      const locked = slots.reduce((s, x) => s + x.cap + x.collateralLeft, 0n);
      if (locked > p.vaultMaxValue) throw new Error("vault value above the network maximum");
      const kr = keyring();
      const deviceKey = kr.allocate();
      const noteMode = modeIn.value === "note";
      const slotKeys = noteMode ? Array.from({ length: count }, () => kr.allocate()) : [];
      const e = ctx.getEngine();
      const utxos = e.spendableUtxos();
      if (!utxos.length) throw new Error("no spendable coins: refresh while online and wait for confirmations");
      const ownerKeys = (address) => {
        const found = e.scanned.find(([, a]) => a.address === address);
        if (!found) throw new Error("no key for a source address");
        return ctx.getHd().key(found[0]);
      };
      const tx = buildVaultOpen({
        ownerKeys, utxos, deviceKey: deviceKey.signer(), caps, collateralPct: pct, ttlBlocks: ttl,
        refundAddress: refundIn.value.trim(), params: p, slotKeys: slotKeys.map((k) => k.commitment),
      });
      const txid = await ctx.getNode().submit(txToJson(tx));
      if (txid !== txidOfBody(txBody(tx))) throw new Error("node returned an unexpected txid");
      // Only consume offline key indices after the node accepted the vault_open.
      commitKeyring(kr);
      store.addOfflineVault({
        vaultId: txid, chainId: p.chainId, refundAddress: refundIn.value.trim(),
        deviceKeyHex: deviceKey.pubHex, keyType: "mldsa44", deviceKeyIndex: deviceKey.index,
        caps: caps.map((c) => c.toString()), collateralPct: pct, ttlBlocks: ttl, noteSlots: noteMode,
        slotKeyIndices: slotKeys.map((k) => k.index), slotKeys: slotKeys.map((k) => k.commitment),
        usedSlots: {}, proofs: {}, createdAt: Date.now(), state: "OPEN", fraud: false, label: "",
      });
      ctx.closeModal();
      toast("Vault open submitted: " + short(txid, 12, 6));
      ctx.refresh();
    }), "primary")]);
  }

  // ------------------------------------------------------------------ prepare proofs / sync
  async function prepareProofs() {
    const p = await params();
    const node = ctx.getNode();
    const status = await node.status();
    learnAnchor(status, p, p.chainId);
    const height = Number(status.height);
    const policy = makePolicy();
    const k = p.consensus === "pow" ? policy.powConfirmations : POW_MIN_CONFIRMATIONS;
    let prepared = 0, failed = 0;
    const local = store.offlineVaults.filter((v) => v.chainId === p.chainId);
    let replayTried = false, replayView = null;
    // Replay fallback is only allowed for short chains (<= 5000 blocks) and only when the proof endpoint fails.
    const replay = async () => {
      if (!replayTried) {
        replayTried = true;
        if (height <= 5000) {
          try {
            replayView = await fetchChainView(node, {
              maxBlocks: 5000,
              onProgress: (i, total) => { if (i === 1 || i === total || i % 50 === 0) toast(`Reading blocks ${i}/${total}…`); },
            });
          } catch { replayView = null; }
        }
      }
      return replayView;
    };
    for (const rec of local) {
      let meta;
      try { meta = Vault.fromDict(await node.vault(rec.vaultId)); }
      catch { toast(`Vault ${short(rec.vaultId, 8, 4)} not found at height ${height}`, true); continue; }
      const proofs = { ...(rec.proofs ?? {}) };
      const now = nowSec();
      for (let slot = 0; slot < meta.slots.length; slot++) {
        if (rec.usedSlots?.[slot]) continue;
        let proof = null;
        // Preferred path: ask the node for the proof and verify it locally before caching.
        try {
          const raw = await node.vaultProof(rec.vaultId, slot, k);
          if (raw != null) {
            const vs = verifyVaultProof(raw, p, proofOpts(p, p.chainId, now, k));
            if (vs.vaultId === rec.vaultId && vs.slot === slot) proof = raw;
          }
        } catch { /* endpoint failed: short-chain replay fallback below */ }
        if (proof == null) {
          const view = await replay();
          if (view) {
            try {
              const v = view.vaultsAt(view.height).find((x) => x.vaultId === rec.vaultId);
              if (v) {
                const built = buildVaultProof(view, rec.vaultId, slot, k);
                const vs = verifyVaultProof(built, p, proofOpts(p, p.chainId, now, k));
                if (vs.vaultId === rec.vaultId && vs.slot === slot) proof = built;
              }
            } catch { /* invalid replay proof is never cached */ }
          }
        }
        if (proof != null) { proofs[slot] = stringifyJsonBig(proof); prepared++; }
        else failed++;
      }
      store.updateOfflineVault(rec.vaultId, {
        proofs, openedHeight: meta.openedHeight, expiresHeight: meta.expiresHeight, state: meta.state,
        fraud: meta.fraud, caps: meta.slots.map((s) => s.cap.toString()),
        slotKeys: meta.slots.map((s) => s.key), lastSync: { height, time: Date.now() },
      });
    }
    toast(`Chain height ${height}: cached ${prepared} proof(s)` + (failed ? `, ${failed} slot(s) not available` : ""));
    ctx.render();
  }

  // ------------------------------------------------------------------ send offline
  async function openSendModal(preselectVaultId = null) {
    const p = await params();
    const chainId = p.chainId;
    const snap = ctx.getSnap();
    if (!snap) throw new Error("refresh while online first");
    const vaults = store.offlineVaults.filter((v) => v.chainId === chainId);
    const notes = store.offlineReceived.filter((r) => r.chainId === chainId && r.kind === "note"
      && r.leafKind === KIND_NOTE && !r.spentTxid && !r.claimTxid);
    const source = h("select", {});
    let first = null;
    for (const v of vaults) {
      for (let i = 0; i < (v.caps ?? []).length; i++) {
        if (v.usedSlots?.[i]) continue;
        const val = `vault:${v.vaultId}:${i}`;
        const opt = h("option", { value: val },
          `Vault ${short(v.vaultId, 8, 4)} slot ${i} — ${formatUnits(BigInt(v.caps[i]))} ${sym} (${v.noteSlots ? "note" : "voucher"})${v.proofs?.[i] ? "" : " — needs proofs"}`);
        source.append(opt);
        if (!first) first = val;
        if (preselectVaultId === v.vaultId && !first) first = val;
      }
    }
    for (const r of notes) {
      const val = `note:${r.id}`;
      source.append(h("option", { value: val }, `Note ${short(r.id, 12, 4)} — ${formatUnits(BigInt(r.amount))} ${sym} (depth ${r.depth})`));
      if (!first) first = val;
    }
    if (preselectVaultId) {
      const opt = [...source.children].find((o) => o.value.startsWith(`vault:${preselectVaultId}:`));
      if (opt) source.value = opt.value;
    }
    if (!source.children.length) {
      toast("No offline source available: open a vault and cache proofs, or receive a note first", true);
      return;
    }
    const dest = h("textarea", { rows: 2, placeholder: "Receiver's offline request JSON, or auln3… address", class: "mono small" });
    const amount = h("input", { type: "text", inputmode: "decimal", placeholder: "amount in AULN" });
    const sourceValue = () => {
      const v = source.value;
      if (v.startsWith("vault:")) {
        const [, vid, idx] = v.split(":");
        const rec = store.offlineVaults.find((x) => x.vaultId === vid);
        return { kind: "vault", rec, slot: Number(idx), cap: BigInt(rec.caps[Number(idx)]) };
      }
      const rec = store.offlineReceived.find((x) => x.id === v.slice(5));
      const pay = OfflinePayment.fromDict(parsePayloadText(rec.payloadJson));
      return { kind: "note", rec, payment: pay, cap: pay.hops[pay.hops.length - 1].tx.outputs[pay.leaf].value };
    };
    const syncAmount = () => {
      try { amount.value = formatUnits(sourceValue().cap); } catch { /* ignore */ }
    };
    source.addEventListener("change", syncAmount);
    syncAmount();
    const actions = [btn("Cancel", () => ctx.closeModal(), "ghost")];
    if (ctx.canScan()) actions.push(btn("Scan request", () => {
      scanModal("Scan payment request", {
        continuous: true,
        onText: (text, msg, stop) => {
          try {
            const t = text.trim();
            if (!t.startsWith("{")) { msg.textContent = "Not an offline request QR"; return; }
            parseOfflineRequest(t);
            stop(); ctx.closeModal(); dest.value = t;
          } catch (e) { msg.textContent = e.message; }
        },
      });
    }, "ghost"));
    actions.push(btn("Paste request", async () => {
      try { dest.value = await navigator.clipboard.readText(); toast("Request pasted"); }
      catch { toast("Could not read clipboard: paste manually", true); }
    }, "ghost", { "data-testid": "paste-request" }));
    actions.push(btn("Generate", () => guarded(async () => {
      await generateOfflinePayment({ p, chainId, snap, source, dest, amount, sourceValue });
    }), "primary", { "data-testid": "generate-payment" }));
    ctx.openModal("Send offline", h("div", { class: "stack" },
      h("p", { class: "warn" }, "Offline payment: the slot/note is recorded as used BEFORE the QR is shown (write-ahead). Software keys allow only depth 1 / small value under the default receiver policy. The receiver must verify everything offline; value stays PENDING until claimed."),
      h("label", {}, "Source (vault slot or received transferable note)", source),
      h("label", {}, "Destination (receiver request or address)", dest),
      h("label", {}, `Amount in ${sym}`, amount)), actions);
  }

  async function generateOfflinePayment({ p, chainId, snap, source, dest, amount, sourceValue }) {
    const destText = dest.value.trim();
    if (!destText) throw new Error("enter the receiver's request or address");
    let request;
    if (destText.startsWith("{")) {
      request = parseOfflineRequest(destText);
      if (request.chainIdHash !== toHex(chainIdHash(chainId))) throw new Error("the request is for another network");
    } else {
      if (!isValidAddress(destText)) throw new Error("invalid destination address or request");
      request = { address: destText, ownerCommitment: null, requestId: toHex(randomBytes(16)), amount: null };
    }
    const amountUnits = parseUnits(amount.value);
    if (amountUnits == null || amountUnits <= 0n) throw new Error("invalid amount");
    if (request.amount) {
      const requested = parseUnits(request.amount);
      if (requested != null && requested !== amountUnits) throw new Error("amount does not match the receiver's request");
    }
    const src = sourceValue();
    if (amountUnits > src.cap) throw new Error(`amount above the source value (${formatUnits(src.cap)} ${sym})`);
    const requestId = fromHex(request.requestId);
    const now = nowSec();
    let payloadObj, summary, depth, level;

    if (src.kind === "vault") {
      const rec = src.rec, slot = src.slot;
      const proofJson = rec.proofs?.[slot];
      if (!proofJson) throw new Error("no cached vault proof for this slot: run “Refresh chain & proofs” while online first");
      const proof = parseJsonBig(proofJson);
      const vs = verifyVaultProof(proof, p, proofOpts(p, chainId, now, makePolicy().powConfirmations));
      if (vs.vaultId !== rec.vaultId || vs.slot !== slot) throw new Error("cached proof is for another slot");
      if (vs.state !== "OPEN") throw new Error("vault is closed");
      if (vs.fraud) throw new Error("vault is marked fraudulent");
      if (vs.claimed || vs.paid > 0n || vs.compensated > 0n) throw new Error("slot already occupied at the proof checkpoint");
      const deadline = blocksUntilClaimDeadline(vs, now, p);
      if (deadline < makePolicy().marginBlocks(p)) throw new Error("little time left to settle (insufficient margin)");

      if (rec.noteSlots) {
        if (!vs.slotKey) throw new Error("note slot has no slot key commitment");
        const signer = keyAt(rec.slotKeyIndices[slot]).signer();
        const outputs = [];
        if (request.ownerCommitment) outputs.push(new NoteOutput(amountUnits, KIND_NOTE, fromHex(request.ownerCommitment)));
        else outputs.push(new NoteOutput(amountUnits, KIND_ADDRESS, addressOwner(request.address)));
        let changeIndex = null;
        if (amountUnits < src.cap) {
          outputs.push(new NoteOutput(src.cap - amountUnits, KIND_ADDRESS, addressOwner(snap.receiveAddress)));
          changeIndex = 1;
        }
        const hop = spendRoot({ chainHash: chainIdHash(chainId), vaultId: rec.vaultId, slot, cap: src.cap, outputs, requestId, signer });
        // write-ahead: journal + used slot BEFORE the payload leaves this device
        const journal = Journal.fromDict(store.journal);
        journal.recordHop(hop, slot);
        store.journal = journal.toDict();
        store.updateOfflineVault(rec.vaultId, {
          usedSlots: { ...(rec.usedSlots ?? {}), [slot]: { kind: "note", ref: toHex(hop.tx.txid), time: Date.now() } },
        });
        const payment = new OfflinePayment(proof, slot, [hop], 0);
        payloadObj = payment.toDict();
        depth = 1; level = "software";
        summary = [
          h("div", {}, `Amount: ${formatUnits(amountUnits)} ${sym}`),
          h("div", { class: "muted small" }, `To: ${request.address}`),
          h("div", { class: "muted small" }, `Request ID: ${request.requestId}`),
          h("div", { class: "muted small" }, `Vault ${short(rec.vaultId, 12, 6)} slot ${slot} · depth 1 · level software · deadline ~${deadline} blocks`),
        ];
        if (changeIndex != null) {
          const changePayment = new OfflinePayment(proof, slot, [hop], changeIndex);
          store.addOfflineReceipt({
            id: `note:${rec.vaultId}:${slot}:${toHex(hop.tx.txid)}:change`,
            kind: "note", chainId, vaultId: rec.vaultId, slot, amount: (src.cap - amountUnits).toString(),
            requestId: toHex(requestId), keyIndex: null, myAddress: snap.receiveAddress,
            payloadJson: stringifyPayload(changePayment.toDict()), leafKind: KIND_ADDRESS,
            depth: 1, level: "software", deadlineBlocks: deadline,
            checkpointHeight: vs.checkpointHeight, checkpointHash: vs.checkpointHash,
            status: STATUS.RECEIVED_OFFLINE, receivedAt: Date.now(), claimTxid: null, error: null,
          });
          summary.push(h("p", { class: "muted small" }, `Change of ${formatUnits(src.cap - amountUnits)} ${sym} goes to your address (stored as an offline receipt).`));
        }
      } else {
        if (vs.slotKey) throw new Error("voucher slot cannot have a slot key");
        const deviceKey = keyAt(rec.deviceKeyIndex);
        const voucher = Voucher.issue(deviceKey.signer(), chainId, rec.vaultId, slot, amountUnits, request.address, requestId);
        store.updateOfflineVault(rec.vaultId, {
          usedSlots: { ...(rec.usedSlots ?? {}), [slot]: { kind: "voucher", ref: voucher.hash, time: Date.now() } },
        });
        payloadObj = makeVoucherEnvelope(toHex(voucher.toBytes()), proof);
        depth = 1; level = "software";
        summary = [
          h("div", {}, `Voucher amount: ${formatUnits(amountUnits)} ${sym}`),
          h("div", { class: "muted small" }, `To: ${request.address}`),
          h("div", { class: "muted small" }, `Request ID: ${request.requestId}`),
          h("div", { class: "muted small" }, `Voucher hash: ${voucher.hash}`),
          h("div", { class: "muted small" }, `Vault ${short(rec.vaultId, 12, 6)} slot ${slot} · deadline ~${deadline} blocks`),
        ];
      }
    } else {
      const rec = src.rec;
      const payment = src.payment;
      const leafOut = payment.hops[payment.hops.length - 1].tx.outputs[payment.leaf];
      if (leafOut.kind !== KIND_NOTE) throw new Error("this receipt is not a transferable note");
      const signer = keyAt(rec.keyIndex).signer();
      const outputs = [];
      if (request.ownerCommitment) outputs.push(new NoteOutput(amountUnits, KIND_NOTE, fromHex(request.ownerCommitment)));
      else outputs.push(new NoteOutput(amountUnits, KIND_ADDRESS, addressOwner(request.address)));
      let changeIndex = null;
      if (amountUnits < src.cap) {
        outputs.push(new NoteOutput(src.cap - amountUnits, KIND_ADDRESS, addressOwner(snap.receiveAddress)));
        changeIndex = 1;
      }
      const hop = spendOutput(payment.hops[payment.hops.length - 1], payment.leaf, { outputs, requestId, signer });
      const nextPayment = new OfflinePayment(payment.proof, payment.slot, [...payment.hops, hop], 0);
      depth = nextPayment.hops.length;
      if (depth > MAX_HOPS) throw new Error(`depth ${depth} above the consensus maximum of ${MAX_HOPS}`);
      // write-ahead: mark the received note as passed on before showing the payload
      store.updateOfflineReceipt(rec.id, { spentTxid: toHex(hop.tx.txid), spentAt: Date.now() });
      payloadObj = nextPayment.toDict();
      level = "software";
      summary = [
        h("div", {}, `Amount: ${formatUnits(amountUnits)} ${sym}`),
        h("div", { class: "muted small" }, `To: ${request.address}`),
        h("div", { class: "muted small" }, `Request ID: ${request.requestId}`),
        h("div", { class: "muted small" }, `Depth ${depth} · level software (the receiver's default policy rejects depth > ${makePolicy().maxHopsSoftware} without attested hardware)`),
      ];
      if (depth > makePolicy().maxHopsSoftware) {
        summary.push(h("p", { class: "warn" }, `This chained note has depth ${depth}: a receiver using the default software policy will reject it unless they raise max_hops_software in their policy.`));
      }
      if (changeIndex != null) {
        const vs = verifyVaultProof(payment.proof, p, proofOpts(p, chainId, now, makePolicy().powConfirmations));
        const changePayment = new OfflinePayment(payment.proof, payment.slot, nextPayment.hops, changeIndex);
        store.addOfflineReceipt({
          id: `note:${rec.vaultId}:${rec.slot}:${toHex(hop.tx.txid)}:change`,
          kind: "note", chainId, vaultId: rec.vaultId, slot: rec.slot, amount: (src.cap - amountUnits).toString(),
          requestId: toHex(requestId), keyIndex: null, myAddress: snap.receiveAddress,
          payloadJson: stringifyPayload(changePayment.toDict()), leafKind: KIND_ADDRESS,
          depth, level: "software", deadlineBlocks: blocksUntilClaimDeadline(vs, now, p),
          checkpointHeight: vs.checkpointHeight, checkpointHash: vs.checkpointHash,
          status: STATUS.RECEIVED_OFFLINE, receivedAt: Date.now(), claimTxid: null, error: null,
        });
        summary.push(h("p", { class: "muted small" }, `Change of ${formatUnits(src.cap - amountUnits)} ${sym} goes to your address (stored as an offline receipt).`));
      }
    }
    ctx.closeModal();
    showFramesModal("Send offline payment", payloadObj, summary);
    ctx.render();
  }

  // ------------------------------------------------------------------ claims / status
  async function submitClaim(r) {
    try {
      const p = await params();
      const node = ctx.getNode();
      const vraw = await node.vault(r.vaultId);
      const vault = Vault.fromDict(vraw);
      const payload = parsePayloadText(r.payloadJson);
      let tx;
      if (r.kind === "voucher") {
        const voucher = Voucher.fromBytes(fromHex(payload.voucher));
        tx = buildVoucherClaim(voucher, vault, p);
      } else {
        let payment = OfflinePayment.fromDict(payload);
        const lastOut = payment.hops[payment.hops.length - 1].tx.outputs[payment.leaf];
        if (lastOut.kind === KIND_NOTE) {
          const key = keyAt(r.keyIndex);
          const cap = lastOut.value;
          const hop = spendOutput(payment.hops[payment.hops.length - 1], payment.leaf, {
            outputs: [new NoteOutput(cap, KIND_ADDRESS, addressOwner(r.myAddress))],
            requestId: randomBytes(16), signer: key.signer(),
          });
          payment = new OfflinePayment(payment.proof, payment.slot, [...payment.hops, hop], 0);
          store.updateOfflineReceipt(r.id, {
            payloadJson: stringifyPayload(payment.toDict()), leafKind: KIND_ADDRESS,
            amount: cap.toString(), depth: payment.hops.length,
          });
        }
        tx = buildNoteClaim(payment, vault, p);
      }
      const txid = await node.submit(txToJson(tx));
      store.updateOfflineReceipt(r.id, { status: STATUS.SETTLING, claimTxid: txid, error: null });
      toast("Claim submitted: " + short(txid, 12, 6));
      ctx.render();
    } catch (e) {
      const st = classifyClaimError(e.message);
      store.updateOfflineReceipt(r.id, { status: st, error: e.message });
      ctx.render();
      throw e;
    }
  }

  async function updateReceipts() {
    const node = ctx.getNode();
    let changed = 0;
    for (const r of store.offlineReceived) {
      if (!r.claimTxid || ![STATUS.SETTLING, STATUS.CONFIRMED].includes(r.status)) continue;
      try {
        const st = await node.txStatus(r.claimTxid);
        const ns = statusFromClaim(st ? st.confirmations : null, r.status);
        if (ns !== r.status) {
          store.updateOfflineReceipt(r.id, { status: ns, lastChecked: Date.now() });
          changed++;
        }
      } catch { /* offline: keep the current state */ }
    }
    if (changed) toast("Receipt states updated");
    ctx.render();
  }

  // ------------------------------------------------------------------ reconcile / refund
  async function openReconcile(vaultId) {
    const p = await params();
    const node = ctx.getNode();
    const vraw = await node.vault(vaultId);
    const vault = Vault.fromDict(vraw);
    const journal = Journal.fromDict(store.journal);
    const height = Number(vraw.height ?? (await node.status()).height);
    const rep = reconcile(vault, journal, p, height);
    store.updateOfflineVault(vaultId, { state: vault.state, fraud: vault.fraud, openedHeight: vault.openedHeight, expiresHeight: vault.expiresHeight });
    const actions = [btn("Close", () => ctx.closeModal(), "ghost")];
    if (rep.canRefundNow) {
      actions.push(btn("Refund vault", () => guarded(async () => {
        const tx = buildVaultRefund(vault, p);
        const txid = await node.submit(txToJson(tx));
        store.updateOfflineVault(vaultId, { state: "CLOSED" });
        ctx.closeModal();
        toast("Refund submitted: " + short(txid, 12, 6));
        ctx.render();
      }), "primary"));
    }
    ctx.openModal("Reconcile vault", h("div", { class: "stack" },
      h("div", {}, `Vault ${short(vaultId, 16, 8)} · ${rep.state}${rep.fraud ? " FRAUD" : ""} · height ${rep.height}`),
      h("div", { class: "muted small" }, `Claim deadline block ${rep.claimDeadline} · claims ${rep.claimsOpen ? "open" : "closed"} · refund ${rep.canRefundNow ? "available now" : `in ~${rep.blocksUntilRefund} blocks`}`),
      h("div", { class: "muted small" }, `Refund projection: net ${formatUnits(rep.refundNet)} ${sym} (fee ${formatUnits(rep.refundFee)}${rep.burned ? `, burned ${formatUnits(rep.burned)}` : ""})`),
      h("ul", { class: "list" }, rep.slots.map((s) => h("li", {},
        h("div", { class: "row between" }, h("strong", {}, `Slot ${s.slot}: ${s.status}`), h("span", { class: "muted small" }, s.flags.join(", "))),
        h("div", { class: "muted small" }, `paid ${formatUnits(s.paid)} / ${formatUnits(s.cap)} ${sym} · collateral left ${formatUnits(s.collateralLeft)}${s.compensated ? ` · compensated ${formatUnits(s.compensated)}` : ""}${s.issued ? " · issued" : ""}`)))),
      rep.warnings.length && h("div", { class: "stack" }, rep.warnings.map((w) => h("p", { class: "warn" }, w)))), actions);
  }

  // ------------------------------------------------------------------ receiver policy
  function openPolicyModal() {
    const raw = rawPolicy();
    const pol = makePolicy();
    const field = (label, value, type = "text") => {
      const inp = h("input", { type, inputmode: "numeric", value: String(value) });
      return { inp, node: h("label", {}, label, inp) };
    };
    const hs = field("Max hops (software)", pol.maxHopsSoftware);
    const hh = field("Max hops (hardware)", pol.maxHopsHardware);
    const vs = field("Max value AULN (software; blank = no fixed cap)",
      Number(pol.maxValueSoftware) >= VALUE_CAP_NONE ? "" : pol.maxValueSoftware);
    const vh = field("Max value AULN (hardware; blank = no fixed cap)",
      Number(pol.maxValueHardware) >= VALUE_CAP_NONE ? "" : pol.maxValueHardware);
    const mh = field("Margin hours", pol.marginHours);
    const pc = field("PoW confirmations", pol.powConfirmations);
    const rej = h("input", { type: "checkbox" });
    rej.checked = pol.rejectFraudVault;
    const roots = h("textarea", { rows: 2, placeholder: "trusted attestation root pubkeys (hex, comma separated; none = hardware downgrades to software)", class: "mono small" });
    roots.value = (raw.roots ?? []).join(",");
    ctx.openModal("Receiver policy", h("div", { class: "stack" },
      h("p", { class: "warn" }, "No real hardware attestation exists yet. Any attestation problem downgrades a hop to software; software limits are the most restrictive. Raising limits increases the risk you accept offline."),
      hs.node, hh.node, vs.node, vh.node, mh.node, pc.node,
      h("label", { class: "check" }, rej, "Reject vaults marked fraudulent"),
      h("label", {}, "Trusted attestation roots", roots)),
    [btn("Cancel", () => ctx.closeModal(), "ghost"), btn("Save", () => {
      const int = (f, name) => { const n = Number(f.inp.value); if (!Number.isInteger(n) || n < 0) throw new Error(`invalid ${name}`); return n; };
      const capInt = (f, name) => {
        const raw = f.inp.value.trim();
        if (raw === "") return VALUE_CAP_NONE;
        const n = Number(raw);
        if (!Number.isInteger(n) || n < 0 || n > Number.MAX_SAFE_INTEGER) throw new Error(`invalid ${name}`);
        return n;
      };
      try {
        const next = new ReceiverPolicy({
          maxHopsSoftware: int(hs, "max hops software"), maxHopsHardware: int(hh, "max hops hardware"),
          maxValueSoftware: capInt(vs, "max value software"), maxValueHardware: capInt(vh, "max value hardware"),
          marginHours: int(mh, "margin hours"), powConfirmations: int(pc, "pow confirmations"),
          rejectFraudVault: rej.checked,
        });
        const rootList = roots.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
        for (const r of rootList) if (!/^[0-9a-f]{2624}$/.test(r)) throw new Error("trusted root must be a 1312-byte ML-DSA-44 public key in lowercase hex");
        store.receiverPolicy = { ...next.toJSON(), roots: rootList };
        ctx.closeModal(); toast("Receiver policy saved"); ctx.render();
      } catch (e) { toast(e.message, true); }
    }, "primary")]);
  }

  return { render, prepareProofs };
}
