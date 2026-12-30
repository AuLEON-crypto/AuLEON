// Persistent, NON-secret data (node URL, next address index, sent-transaction history) + the encrypted keystore blob.
// Also holds the offline wallet's non-secret records: vaults, receipts, seen-note memory, journal and receiver policy.
// `storage` is anything localStorage-like (injected so it can be tested).
const K = {
  keystore: "auln.keystore", node: "auln.node", index: "auln.index", history: "auln.history", chain: "auln.chain",
  vaults: "auln.offline.vaults", received: "auln.offline.received", requests: "auln.offline.requests",
  seen: "auln.offline.seen", seenVouchers: "auln.offline.seenVouchers", journal: "auln.offline.journal",
  policy: "auln.offline.policy", keyIndex: "auln.offline.keyIndex", checkpoints: "auln.offline.checkpoints",
  params: "auln.offline.params",
};
export const DEFAULT_NODE = "http://127.0.0.1:8080";
const MAX_HISTORY = 200;
const MAX_RECEIPTS = 500;

export class Store {
  constructor(storage = globalThis.localStorage) { this.s = storage; }
  hasWallet() { return this.s.getItem(K.keystore) !== null; }
  get keystore() { return this.s.getItem(K.keystore); }
  set keystore(v) { this.s.setItem(K.keystore, v); }
  get nodeUrl() { return this.s.getItem(K.node) ?? DEFAULT_NODE; }
  set nodeUrl(v) { this.s.setItem(K.node, v); }
  get nextIndex() { const n = Number(this.s.getItem(K.index)); return Number.isInteger(n) && n >= 0 ? n : 0; }
  set nextIndex(v) { this.s.setItem(K.index, String(v)); }

  /** chain_id the wallet was last used with (detects a node that switched to another network). */
  get chainId() { return this.s.getItem(K.chain); }
  set chainId(v) { if (v == null) this.s.removeItem(K.chain); else this.s.setItem(K.chain, String(v)); }

  /** Sent transactions made by THIS device (the node has no per-address index yet): [{txid, to, amount, fee, time, chainId}] */
  get history() { try { const h = JSON.parse(this.s.getItem(K.history) ?? "[]"); return Array.isArray(h) ? h : []; } catch { return []; } }
  addHistory(entry) { this.s.setItem(K.history, JSON.stringify([entry, ...this.history].slice(0, MAX_HISTORY))); }

  // ------------------------------------------------------------------ offline records (non-secret)
  _json(key, fallback) { try { const v = JSON.parse(this.s.getItem(key) ?? "null"); return v ?? fallback; } catch { return fallback; } }
  _setJson(key, value) { this.s.setItem(key, JSON.stringify(value)); }

  get offlineVaults() { const v = this._json(K.vaults, []); return Array.isArray(v) ? v : []; }
  addOfflineVault(entry) {
    const list = this.offlineVaults.filter((x) => x.vaultId !== entry.vaultId);
    this._setJson(K.vaults, [entry, ...list]);
  }
  updateOfflineVault(vaultId, patch) {
    this._setJson(K.vaults, this.offlineVaults.map((v) => (v.vaultId === vaultId ? { ...v, ...patch } : v)));
  }

  get offlineReceived() { const v = this._json(K.received, []); return Array.isArray(v) ? v : []; }
  addOfflineReceipt(entry) {
    const list = this.offlineReceived.filter((x) => x.id !== entry.id);
    this._setJson(K.received, [entry, ...list].slice(0, MAX_RECEIPTS));
  }
  updateOfflineReceipt(id, patch) {
    this._setJson(K.received, this.offlineReceived.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  }

  get offlineRequests() { const v = this._json(K.requests, []); return Array.isArray(v) ? v : []; }
  addOfflineRequest(entry) { this._setJson(K.requests, [entry, ...this.offlineRequests.filter((x) => x.id !== entry.id)].slice(0, 200)); }
  updateOfflineRequest(id, patch) { this._setJson(K.requests, this.offlineRequests.map((r) => (r.id === id ? { ...r, ...patch } : r))); }
  removeOfflineRequest(id) { this._setJson(K.requests, this.offlineRequests.filter((r) => r.id !== id)); }

  get seenNotes() { const v = this._json(K.seen, {}); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; }
  set seenNotes(v) { this._setJson(K.seen, v); }
  get seenVouchers() { const v = this._json(K.seenVouchers, {}); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; }
  set seenVouchers(v) { this._setJson(K.seenVouchers, v); }

  get journal() { const v = this._json(K.journal, null); return v && typeof v === "object" ? v : { v: 1, entries: [] }; }
  set journal(v) { this._setJson(K.journal, v); }

  get receiverPolicy() { const v = this._json(K.policy, null); return v && typeof v === "object" && !Array.isArray(v) ? v : null; }
  set receiverPolicy(v) { if (v == null) this.s.removeItem(K.policy); else this._setJson(K.policy, v); }

  get offlineKeyIndex() { const n = Number(this.s.getItem(K.keyIndex)); return Number.isInteger(n) && n >= 0 ? n : 0; }
  set offlineKeyIndex(v) { this.s.setItem(K.keyIndex, String(v)); }

  get offlineParams() { return this.s.getItem(K.params); }
  set offlineParams(v) { if (v == null) this.s.removeItem(K.params); else this.s.setItem(K.params, String(v)); }

  get checkpoints() { const v = this._json(K.checkpoints, {}); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; }
  checkpointFor(chainId) {
    const c = this.checkpoints[chainId];
    return c ? { height: Number(c.height) || 0, hash: c.hash ?? "", powMaxTarget: c.powMaxTarget ?? null,
      anchorHeight: c.anchorHeight == null ? null : Number(c.anchorHeight), anchorHash: c.anchorHash ?? "" } : null;
  }
  setCheckpoint(chainId, cp) {
    const all = this.checkpoints;
    all[chainId] = { height: cp.height, hash: cp.hash, powMaxTarget: cp.powMaxTarget == null ? null : String(cp.powMaxTarget),
      anchorHeight: cp.anchorHeight == null ? null : cp.anchorHeight, anchorHash: cp.anchorHash ?? "" };
    this._setJson(K.checkpoints, all);
  }

  wipe() { for (const k of Object.values(K)) this.s.removeItem(k); }
}
