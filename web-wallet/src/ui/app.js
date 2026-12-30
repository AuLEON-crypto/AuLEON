// AuLEØN web wallet (PWA). Keys are generated and used ONLY in this browser; the node never sees a secret.
import { HdWallet } from "../core/hd.js";
import { WalletEngine } from "../core/engine.js";
import { NodeApi } from "../core/api.js";
import { candidateNodes, discoverNode, fetchNodeList, connectionState } from "../core/discover.js";
import { normalizeNodeUrl } from "../core/nodeurl.js";
import { formatUnits, parseUnits } from "../core/units.js";
import { buildPaymentUri, parsePaymentUri } from "../core/uri.js";
import { isValidAddress } from "../core/address.js";
import { decryptSeed, encryptSeed, MIN_PASSWORD_LEN } from "../keystore.js";
import { Store } from "../storage.js";
import { clear, h, short } from "./dom.js";
import { canScan, qrCanvas, startScan } from "./qr.js";
import { createOfflineUi } from "./offline.js";
import { stringifyJsonBig } from "../core/offline_common.js";

const IDLE_LOCK_MS = 5 * 60 * 1000;
const CONFIRMED = 6;
const root = document.getElementById("app");
const store = new Store();

let screen = store.hasWallet() ? "unlock" : "welcome";
let hd = null, engine = null, node = new NodeApi(store.nodeUrl);
let snap = null, busy = false, nodeInfo = null, statuses = new Map(), idleTimer = null, pendingBackup = null;
let conn = connectionState(null), discovering = false, autoAttempted = false;
let masterSeed = null;
let toastTimer = null;

// ------------------------------------------------------------------ helpers
function toast(msg, bad = false) {
  document.querySelector(".toast")?.remove();
  clearTimeout(toastTimer);
  const t = h("div", { class: "toast" + (bad ? " bad" : ""), role: "status" }, msg);
  document.body.append(t);
  toastTimer = setTimeout(() => t.remove(), 5000);
}

const fmt = (u) => formatUnits(u);
const sym = () => "AULN";

async function guarded(fn) {
  if (busy) return;
  busy = true; renderBusy();
  try { return await fn(); }
  catch (e) { toast(e?.message || "error", true); }
  finally { busy = false; renderBusy(); }
}
function renderBusy() { document.body.classList.toggle("busy", busy || refreshing > 0); }

function resetIdle() {
  clearTimeout(idleTimer);
  if (hd) idleTimer = setTimeout(lock, IDLE_LOCK_MS);
}
for (const ev of ["pointerdown", "keydown", "touchstart"]) addEventListener(ev, resetIdle, { passive: true });

function lock() {
  hd = null; engine = null; snap = null; statuses = new Map(); pendingBackup = null; masterSeed = null;
  clearTimeout(idleTimer);
  closeModal();
  screen = store.hasWallet() ? "unlock" : "welcome";
  render();
}

function setNodeUrl(raw) {
  const n = normalizeNodeUrl(raw);
  if (!n) throw new Error("Use https://… (http:// only with localhost or a private IP, e.g. http://192.168.0.10:8080)");
  if (location.protocol === "https:" && n.startsWith("http:")) throw new Error("This page uses https: the browser blocks http nodes. Use an https node or open the wallet over http://localhost.");
  store.nodeUrl = n; node = new NodeApi(n); nodeInfo = null;
  if (hd) { engine = new WalletEngine(hd, node, store.nextIndex); snap = null; }
  return n;
}

function startSession(master) {
  masterSeed = master.slice();
  hd = new HdWallet(master);
  engine = new WalletEngine(hd, node, store.nextIndex);
  screen = "home"; snap = null;
  resetIdle(); render();
  refresh();
}

let refreshing = 0, inflight = null;
/** Refresh is NOT behind the single-flight lock of user actions: changing node mid-refresh must work, and stale results are dropped. */
async function refresh() {
  const e = engine;
  if (!e) return;
  if (inflight?.e === e) return inflight.p;
  const p = (async () => {
    refreshing++; renderBusy();
    try {
      const st = await e.node.status();
      if (e !== engine) return;
      nodeInfo = st; conn = connectionState(st); autoAttempted = false;
      if (store.chainId && store.chainId !== st.chain_id) {
        snap = null; render();
        throw new Error("This node is on a DIFFERENT network (chain_id changed). Switch node, or accept the new network in Settings.");
      }
      store.chainId = st.chain_id;
      const s = await e.refresh();
      if (e !== engine) return;
      if (e.params) {
        try { store.offlineParams = stringifyJsonBig(e.params); } catch { /* cache is best-effort */ }
        // AULN-001: when online, remember the node's tip as the PoW trust anchor and its next_target as target bound.
        if (e.params.consensus === "pow" && st.tip && st.next_target) {
          try {
            const cp = store.checkpointFor(st.chain_id) ?? { height: 0, hash: "", powMaxTarget: null, anchorHeight: null, anchorHash: "" };
            const h = Number(st.height);
            const newer = cp.anchorHeight == null || h >= Number(cp.anchorHeight);
            store.setCheckpoint(st.chain_id, {
              height: cp.height ?? 0, hash: cp.hash ?? "",
              powMaxTarget: BigInt("0x" + st.next_target).toString(),
              anchorHeight: newer ? h : cp.anchorHeight,
              anchorHash: newer ? st.tip : cp.anchorHash,
            });
          } catch { /* malformed status: ignore */ }
        }
      }
      snap = s; store.nextIndex = e.nextIndex;
      render();
      await updateStatuses();
    } catch (err) {
      if (e === engine) {
        conn = connectionState(null, err);
        render();
        if ((err?.kind === "network" || err?.kind === "timeout") && !autoAttempted) {
          autoAttempted = true;
          autoDiscover().catch(() => {});
        } else {
          toast(err?.message || "error", true);
        }
      }
    }
    finally { refreshing--; if (inflight?.p === p) inflight = null; renderBusy(); }
  })();
  inflight = { e, p };
  return p;
}

async function updateStatuses() {
  const recent = store.history.slice(0, 10).filter((e) => (statuses.get(e.txid)?.confirmations ?? -1) < CONFIRMED);
  for (const e of recent) {
    try { statuses.set(e.txid, await node.txStatus(e.txid)); } catch { /* shown as unknown */ }
  }
  render();
}

/** Finds a reachable node without the user typing a URL (stored node, page origin, local ports, same-origin nodes.json). */
async function autoDiscover({ manual = false } = {}) {
  if (discovering) return;
  discovering = true;
  conn = { state: "connecting", label: "searching for a node…", detail: "" };
  if (!hd) render();
  try {
    const origin = location.origin !== "null" ? location.origin : null;
    const listed = origin ? await fetchNodeList(origin).catch(() => []) : [];
    const cands = candidateNodes({ stored: store.nodeUrl, extra: listed });
    const found = await discoverNode(cands, { chainId: store.chainId ?? null });
    if (!found) {
      conn = { state: "offline", label: "no node found", detail: "start a node or set its URL in Settings" };
      if (manual) toast("No AuLEØN node answered. Start a node or enter its URL.", true);
      render();
      return;
    }
    if (found.wrongNetwork) {
      conn = { state: "wrong_network", label: "node on another network", detail: found.status.chain_id };
      render();
      return;
    }
    if (found.url !== store.nodeUrl) {
      store.nodeUrl = found.url; node = new NodeApi(found.url); nodeInfo = found.status;
      if (hd) { engine = new WalletEngine(hd, node, store.nextIndex); snap = null; }
      if (manual) toast(`Connected to ${found.url}`);
    }
    conn = connectionState(found.status);
    autoAttempted = false;
    render();
    if (hd) await refresh();
  } finally { discovering = false; render(); }
}

// ------------------------------------------------------------------ modal
let modalEl = null, onModalClose = null;
function closeModal() { modalEl?.remove(); modalEl = null; onModalClose?.(); onModalClose = null; }
function openModal(title, body, actions = [], { onClose } = {}) {
  closeModal();
  onModalClose = onClose ?? null;
  modalEl = h("div", { class: "overlay", onclick: (e) => { if (e.target === modalEl) closeModal(); } },
    h("div", { class: "sheet", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("h2", {}, title), body, h("div", { class: "row end" }, actions)));
  document.body.append(modalEl);
  modalEl.querySelector("input,textarea")?.focus();
  return modalEl;
}
const btn = (label, onclick, kind = "", extra = {}) => h("button", { type: "button", class: "btn " + kind, onclick, ...extra }, label);

// ------------------------------------------------------------------ screens
function render() {
  clear(root);
  root.append(h("header", {}, h("img", { src: "icon-192.png", alt: "", width: 32, height: 32 }), h("h1", {}, "AuLEØN"),
    h("span", { class: "tag" }, "TESTNET"),
    h("span", { class: `conn ${conn.state}`, title: conn.detail || conn.label, "data-state": conn.state }, conn.label)));
  root.append(h("div", { class: "testnet-banner", role: "note" },
    "TEST NETWORK: these coins have no value and the network may be reset at any time. Offline payments are pending until claimed on-chain; hardware attestation is simulated (software keys only)."));
  ({ welcome, create, backup, restore, unlock: unlockScreen, home, offline: offlineUi.render })[screen]();
  renderBusy();
}

function banner() {
  return h("p", { class: "warn" }, "Test software. The coins have no value. Do not use with real money: the network has not been audited.");
}

function nodeBox() {
  const input = h("input", { type: "url", value: store.nodeUrl, autocomplete: "off", spellcheck: "false" });
  return h("div", { class: "card" },
    h("label", {}, "Node (API)", input),
    h("div", { class: "row" },
      btn("Use this node", () => { try { setNodeUrl(input.value); toast("Node set"); if (hd) refresh(); else render(); } catch (e) { toast(e.message, true); } }, "ghost"),
      btn("Find node automatically", () => autoDiscover({ manual: true }), "ghost")),
    h("p", { class: "muted small", "data-conn": conn.state }, `${conn.label}${conn.detail ? " · " + conn.detail : ""}`),
    nodeInfo && h("p", { class: "muted small" }, `${nodeInfo.symbol} · ${short(nodeInfo.chain_id, 14, 0)} · height ${nodeInfo.height} · peers ${nodeInfo.peers} · v${nodeInfo.version}`));
}

function welcome() {
  root.append(h("main", {},
    banner(),
    btn("Create wallet", () => { screen = "create"; render(); }, "primary block"),
    btn("Restore with recovery key", () => { screen = "restore"; render(); }, "block"),
    nodeBox()));
}

function passwordFields() {
  const p1 = h("input", { type: "password", autocomplete: "new-password" });
  const p2 = h("input", { type: "password", autocomplete: "new-password" });
  const read = () => {
    if (p1.value.length < MIN_PASSWORD_LEN) throw new Error(`Use a password with ${MIN_PASSWORD_LEN} or more characters`);
    if (p1.value !== p2.value) throw new Error("Passwords do not match");
    return p1.value;
  };
  return { read, nodes: [h("label", {}, "Password (encrypts the key on this device)", p1), h("label", {}, "Repeat password", p2)] };
}

function create() {
  const pw = passwordFields();
  root.append(h("main", {},
    h("h2", {}, "Create wallet"),
    h("p", { class: "muted" }, "The password only protects the wallet on THIS device. It cannot recover your funds: the recovery key (next step) can."),
    ...pw.nodes,
    h("div", { class: "row" },
      btn("Back", () => { screen = "welcome"; render(); }, "ghost"),
      btn("Create", () => guarded(async () => {
        const password = pw.read();
        const w = HdWallet.generate();
        store.keystore = await encryptSeed(w.masterCopy(), password);
        store.nextIndex = 0; store.chainId = null;
        pendingBackup = w;
        screen = "backup"; render();
      }), "primary"))));
}

function backup() {
  const key = pendingBackup.recoveryKey();
  const groups = key.split("-");                       // ["aulnk1", g1, g2, …]
  const probe = 3;                                      // asks for one group to prove it was copied
  const check = h("input", { type: "text", autocomplete: "off", spellcheck: "false" });
  const ok = h("input", { type: "checkbox" });
  root.append(h("main", {},
    h("h2", {}, "Write down your recovery key"),
    h("p", {}, "It is the ONLY way to recover your funds if you lose this device or forget the password. Whoever has this key controls the wallet. Write it on paper, keep it offline and never send it by message or photo."),
    h("code", { class: "key", "data-nosel": "" }, key),
    h("label", {}, `To confirm, type group #${probe} of the key (the ${probe}${probe === 3 ? "rd" : "th"} block of 4 letters after "aulnk1")`, check),
    h("label", { class: "check" }, ok, "I wrote the key down in a safe place"),
    btn("Continue", () => {
      if (!ok.checked) return toast("Confirm that you wrote the key down", true);
      if (check.value.trim().toLowerCase() !== groups[probe]) return toast("That group does not match: re-read the key you wrote down", true);
      const m = pendingBackup.masterCopy();
      pendingBackup = null;
      startSession(m);
    }, "primary block")));
}

function restore() {
  const key = h("textarea", { rows: 3, placeholder: "aulnk1-…", spellcheck: "false", autocomplete: "off" });
  const pw = passwordFields();
  root.append(h("main", {},
    h("h2", {}, "Restore wallet"),
    h("label", {}, "Recovery key", key), ...pw.nodes,
    h("div", { class: "row" },
      btn("Back", () => { screen = "welcome"; render(); }, "ghost"),
      btn("Restore", () => guarded(async () => {
        const password = pw.read();
        const w = HdWallet.fromRecoveryKey(key.value);          // throws on typos (checksum)
        store.keystore = await encryptSeed(w.masterCopy(), password);
        store.nextIndex = 0; store.chainId = null;
        key.value = "";
        startSession(w.masterCopy());
      }), "primary"))));
}

function unlockScreen() {
  const pw = h("input", { type: "password", autocomplete: "current-password", autofocus: true });
  const go = () => guarded(async () => {
    const seed = await decryptSeed(store.keystore, pw.value);
    pw.value = "";
    startSession(seed);
  });
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  root.append(h("main", {},
    h("h2", {}, "Unlock"), h("label", {}, "Password", pw), btn("Unlock", go, "primary block"),
    h("details", {}, h("summary", {}, "Forgot the password?"),
      h("p", { class: "muted" }, "Delete the wallet from this device and restore it with your recovery key."),
      btn("Delete wallet from this device", () => confirmDelete(), "danger")),
    nodeBox()));
  queueMicrotask(() => pw.focus());
}

function statusLabel(e) {
  const s = statuses.get(e.txid);
  if (s === undefined) return "checking…";
  if (s === null) return Date.now() - e.time > 3600e3 ? "not found (dropped?)" : "not seen by the node yet";
  if (s.confirmations === 0) return "pending (mempool)";
  return s.confirmations >= CONFIRMED ? `confirmed (${s.confirmations}+)` : `${s.confirmations} confirmation${s.confirmations > 1 ? "s" : ""}`;
}

function home() {
  const s = snap;
  const hist = store.history;
  root.append(h("main", {},
    h("section", { class: "balance" },
      h("div", { class: "muted" }, "Balance"),
      h("div", { class: "amount" }, s ? `${fmt(s.balance)} ${sym()}` : "…"),
      s && s.spendable !== s.balance && h("div", { class: "muted small" }, `Available to spend: ${fmt(s.spendable)} ${sym()} (the rest is pending or maturing)`)),
    h("div", { class: "row wrap" },
      btn("Send", openSend, "primary", { disabled: !s }), btn("Receive", openReceive, "", { disabled: !s }),
      btn("Vaults & Offline", () => { screen = "offline"; render(); }, "", { disabled: !s }),
      btn("Refresh", refresh, "ghost")),
    h("h3", {}, "Activity"),
    hist.length ? h("ul", { class: "list" }, hist.slice(0, 20).map((e) => h("li", {},
      h("div", { class: "row between" }, h("strong", {}, `−${fmt(BigInt(e.amount))} ${sym()}`), h("span", { class: "muted small" }, statusLabel(e))),
      h("div", { class: "muted small mono" }, `to ${short(e.to, 14, 8)}`),
      h("div", { class: "muted small" }, `${new Date(e.time).toLocaleString()} · fee ${fmt(BigInt(e.fee))}`),
      h("div", { class: "muted small mono" }, short(e.txid, 16, 8))))) : h("p", { class: "muted" }, "No payments sent from this device yet."),
    h("p", { class: "muted small" }, "Only payments sent from this device are listed (the node has no per-address history yet). Incoming funds show up in the balance and in “Coins”."),
    s && h("details", {}, h("summary", {}, `Coins (${s.coins.length})`),
      s.coins.length ? h("ul", { class: "list" }, s.coins.map((c) => h("li", {},
        h("div", { class: "row between" }, h("strong", {}, `${fmt(c.value)} ${sym()}`),
          h("span", { class: "muted small" }, engine.pending.has(`${c.txid}:${c.index}`) ? "spending…" : c.spendableAt > s.height + 1n ? `matures at block ${c.spendableAt}` : "spendable")),
        h("div", { class: "muted small mono" }, `${short(c.txid, 12, 6)}:${c.index} · ${short(c.address, 10, 6)}`)))) : h("p", { class: "muted" }, "No coins.")),
    h("h3", {}, "Settings"),
    nodeBox(),
    h("div", { class: "row wrap" },
      btn("Lock", lock, "ghost"),
      btn("Show recovery key", showRecovery, "ghost"),
      btn("Change password", changePassword, "ghost"),
      store.chainId && nodeInfo && store.chainId !== nodeInfo.chain_id && btn("Accept this network", () => { store.chainId = nodeInfo.chain_id; refresh(); }, "ghost")),
    h("p", { class: "muted small" }, `Network: ${store.chainId ? short(store.chainId, 16, 0) : "—"}. Auto-lock after ${IDLE_LOCK_MS / 60000} min idle.`),
    btn("Delete wallet from this device", () => confirmDelete(), "danger")));
}

// ------------------------------------------------------------------ receive
function openReceive() {
  if (!snap) return;
  const addr = snap.receiveAddress;
  const amt = h("input", { type: "text", inputmode: "decimal", placeholder: "optional amount" });
  const qrBox = h("div", { class: "qr" });
  const draw = () => {
    clear(qrBox);
    try { qrBox.append(qrCanvas(buildPaymentUri(addr, amt.value.trim()), 260)); }
    catch { qrBox.append(qrCanvas(buildPaymentUri(addr, ""), 260)); }
  };
  amt.addEventListener("input", draw); draw();
  openModal("Receive", h("div", { class: "stack" },
    qrBox, h("code", { class: "mono break" }, addr), h("label", {}, "Request an amount (optional)", amt),
    h("p", { class: "muted small" }, "Each receipt uses a new address (more privacy). Refresh after being paid to get the next one.")),
  [btn("Copy address", async () => { try { await navigator.clipboard.writeText(addr); toast("Address copied"); } catch { toast("Could not copy: select it manually", true); } }, "ghost"),
    btn("Close", closeModal, "primary")]);
}

// ------------------------------------------------------------------ send
function openSend(prefill = {}) {
  if (!snap) return;
  const to = h("input", { type: "text", value: prefill.address ?? "", placeholder: "auln3…", autocomplete: "off", spellcheck: "false" });
  const amount = h("input", { type: "text", inputmode: "decimal", value: prefill.amount ?? "", placeholder: "0.00000000" });
  const body = h("div", { class: "stack" }, h("label", {}, "To", to), h("label", {}, `Amount in ${sym()}`, amount),
    h("p", { class: "muted small" }, `Available: ${fmt(snap.spendable)} ${sym()}`));
  const actions = [btn("Cancel", closeModal, "ghost")];
  if (canScan()) actions.push(btn("Scan QR", () => openScanner((p) => openSend(p)), "ghost"));
  actions.push(btn("Review", () => guarded(async () => {
    let dest = to.value.trim(), amt = amount.value;
    const pu = parsePaymentUri(dest);
    if (pu) { dest = pu.address; if (pu.amount && !amt.trim()) amt = pu.amount; }
    if (!isValidAddress(dest)) throw new Error("Invalid destination address (check for typos)");
    const units = parseUnits(amt);
    if (units == null || units <= 0n) throw new Error("Invalid amount (up to 8 decimal places)");
    const p = await engine.prepare(dest, units);
    review(p);
  }), "primary"));
  openModal("Send", body, actions);
}

function review(p) {
  openModal("Confirm sending",
    h("div", { class: "stack" },
      h("div", { class: "muted" }, "To"), h("code", { class: "mono break" }, p.to),
      h("div", {}, `Amount: ${fmt(p.amount)} ${sym()}`), h("div", {}, `Fee: ${fmt(p.fee)} ${sym()}`),
      h("strong", {}, `Total: ${fmt(p.amount + p.fee)} ${sym()}`),
      p.change && h("div", { class: "muted small" }, `Change returns to a new address of yours (${short(p.change, 10, 6)}).`),
      h("p", { class: "muted small" }, "Transactions cannot be undone.")),
    [btn("Back", () => openSend({ address: p.to, amount: formatUnits(p.amount).replace(/\.?0+$/, "") }), "ghost"),
      btn("Send", () => guarded(async () => {
        const txid = await engine.send(p);
        store.nextIndex = engine.nextIndex;
        store.addHistory({ txid, to: p.to, amount: p.amount.toString(), fee: p.fee.toString(), time: Date.now(), chainId: store.chainId });
        closeModal(); toast("Sent: " + short(txid, 12, 6));
        snap = await engine.refresh(); store.nextIndex = engine.nextIndex; statuses.delete(txid);
        render(); updateStatuses();
      }), "primary")]);
}

function openScanner(onResult) {
  const video = h("video", { class: "scan", muted: true, playsinline: true });
  let stop = () => {}, closed = false;
  const m = openModal("Scan QR", h("div", { class: "stack" }, video, h("p", { class: "muted small", id: "scanmsg" }, "Point the camera at a AuLEØN address or payment QR.")),
    [btn("Cancel", () => { closeModal(); }, "primary")], { onClose: () => { closed = true; stop(); } });
  startScan(video, (text) => {
    const p = parsePaymentUri(text);
    if (!p) { closeModal(); toast("That QR is not a valid AuLEØN address", true); return; }
    closeModal(); onResult(p);
  }, (err) => { const el = m.querySelector("#scanmsg"); if (el) el.textContent = err; }).then((s) => { stop = s; if (closed) s(); });
}

// ------------------------------------------------------------------ sensitive actions
function askPassword(title, action) {
  const pw = h("input", { type: "password", autocomplete: "current-password" });
  const go = () => guarded(async () => { const seed = await decryptSeed(store.keystore, pw.value); pw.value = ""; closeModal(); action(seed); });
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  openModal(title, h("label", {}, "Password", pw), [btn("Cancel", closeModal, "ghost"), btn("Continue", go, "primary")]);
}

function showRecovery() {
  askPassword("Show recovery key", (seed) => {
    const key = new HdWallet(seed).recoveryKey();
    const timer = setTimeout(closeModal, 60000);
    openModal("Recovery key", h("div", { class: "stack" },
      h("p", { class: "warn" }, "Whoever sees this controls the wallet. It hides itself in 60 seconds."), h("code", { class: "key" }, key)),
    [btn("Close", closeModal, "primary")], { onClose: () => clearTimeout(timer) });
  });
}

function changePassword() {
  const old = h("input", { type: "password", autocomplete: "current-password" });
  const pw = passwordFields();
  openModal("Change password", h("div", { class: "stack" }, h("label", {}, "Current password", old), ...pw.nodes),
    [btn("Cancel", closeModal, "ghost"), btn("Change", () => guarded(async () => {
      const seed = await decryptSeed(store.keystore, old.value);
      store.keystore = await encryptSeed(seed, pw.read());
      closeModal(); toast("Password changed");
    }), "primary")]);
}

function confirmDelete() {
  const t = h("input", { type: "text", autocomplete: "off" });
  openModal("Delete wallet?", h("div", { class: "stack" },
    h("p", {}, "Without the recovery key written down, the funds will be lost forever."), h("label", {}, "Type DELETE to confirm", t)),
  [btn("Cancel", closeModal, "ghost"), btn("Delete", () => {
    if (t.value.trim() !== "DELETE") return toast("Type DELETE to confirm", true);
    store.wipe(); hd = null; engine = null; snap = null; closeModal(); screen = "welcome"; render();
  }, "danger")]);
}

// ------------------------------------------------------------------ boot
const offlineUi = createOfflineUi({
  root, h, clear, short, btn, openModal, closeModal, toast, guarded, store,
  getNode: () => node, getHd: () => hd, getEngine: () => engine, getSnap: () => snap,
  getNodeInfo: () => nodeInfo, getMaster: () => masterSeed, refresh,
  qrCanvas, canScan, startScan, isValidAddress, parsePaymentUri, formatUnits, parseUnits,
  render, goHome: () => { screen = "home"; render(); },
});
if ("serviceWorker" in navigator && /^https?:$/.test(location.protocol)) navigator.serviceWorker.register("sw.js").catch(() => {});
// Keeps balance / confirmations fresh while the wallet is open, visible and idle of dialogs (~25 calls per refresh; the API allows 600/min).
setInterval(() => { if (hd && !document.hidden && !busy && !modalEl) refresh(); }, 20000);
document.addEventListener("visibilitychange", () => { if (document.hidden && hd) resetIdle(); });
render();

(async () => {
  // Automatic connection at startup: probe the stored/default node, and if it does not answer, search local candidates.
  try {
    const st = await node.status();
    nodeInfo = st; conn = connectionState(st); render();
  } catch (err) {
    conn = connectionState(null, err);
    autoAttempted = true;
    await autoDiscover().catch(() => {});
  }
})();
