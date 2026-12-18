// Owner's reconciliation: journal × chain state (auleon/wallet/reconcile.py). Pure layer, no network I/O.
import { rootNoteId } from "./offline_note.js";
import { claimDeadline, planRefund } from "./offline_vault.js";
import { OfflineError, toBigIntStrict, toHex } from "./offline_common.js";
import { formatUnits } from "./units.js";

export const UNUSED = "UNUSED", OUTSTANDING = "OUTSTANDING", PARTIAL = "PARTIAL", SETTLED = "SETTLED", LAPSED = "LAPSED";
export const DIVERGENT = "DIVERGENT", CONFLICT = "CONFLICT", DOUBLE_ISSUED = "DOUBLE_ISSUED";
const HEX64 = /^[0-9a-f]{64}$/;

export class Journal {
  constructor(entries = []) {
    this._e = new Map();
    for (const [vid, slot, txid] of entries) this.add(vid, slot, txid);
  }
  add(vaultId, slot, rootTxid) {
    if (!(typeof vaultId === "string" && HEX64.test(vaultId) && typeof rootTxid === "string" && HEX64.test(rootTxid))) {
      throw new OfflineError("invalid journal entry");
    }
    if (!(typeof slot === "number" && Number.isInteger(slot) && slot >= 0 && slot < 65536)) throw new OfflineError("invalid slot");
    const key = `${vaultId}:${slot}:${rootTxid}`;
    const isNew = !this._e.has(key);
    this._e.set(key, { vaultId, slot, rootTxid });
    return isNew;
  }
  recordHop(hop, slot) {
    const tx = hop.tx;
    const root = rootNoteId(tx.vaultId, slot);
    if (toHex(tx.inputNote) !== toHex(root)) throw new OfflineError("this hop does not spend the root note of the given slot");
    return this.add(tx.vaultId, slot, toHex(tx.txid));
  }
  roots(vaultId, slot) {
    return new Set([...this._e.values()].filter((e) => e.vaultId === vaultId && e.slot === slot).map((e) => e.rootTxid));
  }
  get length() { return this._e.size; }
  toDict() {
    const entries = [...this._e.values()].sort((a, b) =>
      (a.vaultId + String(a.slot).padStart(5, "0") + a.rootTxid).localeCompare(b.vaultId + String(b.slot).padStart(5, "0") + b.rootTxid))
      .map((e) => ({ vault_id: e.vaultId, slot: e.slot, root_txid: e.rootTxid }));
    return { v: 1, entries };
  }
  static fromDict(d) {
    if (d === null || typeof d !== "object" || Array.isArray(d)
      || Object.keys(d).length !== 2 || d.v !== 1 || !Array.isArray(d.entries)) throw new OfflineError("invalid journal");
    const j = new Journal();
    for (const e of d.entries) {
      if (e === null || typeof e !== "object" || Array.isArray(e)
        || Object.keys(e).length !== 3 || !("vault_id" in e) || !("slot" in e) || !("root_txid" in e)) throw new OfflineError("invalid journal");
      j.add(e.vault_id, e.slot, e.root_txid);
    }
    return j;
  }
}

export function reconcile(vault, journal, params, height) {
  const deadline = claimDeadline(vault, params);
  const claimsOpen = height + 1 <= deadline;
  const closed = vault.state !== "OPEN";
  const reports = [], warnings = [];
  for (let i = 0; i < vault.slots.length; i++) {
    const s = vault.slots[i];
    const roots = journal.roots(vault.vaultId, i);
    const onchain = s.spends.get(toHex(rootNoteId(vault.vaultId, i)));
    const flags = [];
    if (roots.size > 1) flags.push(DOUBLE_ISSUED);
    if (s.compensated > 0n || s.compLeaves.length) flags.push(CONFLICT);
    if (onchain !== undefined && !roots.has(onchain)) flags.push(DIVERGENT);
    let status;
    if (onchain === undefined && s.paid === 0n) status = roots.size ? (claimsOpen ? OUTSTANDING : LAPSED) : UNUSED;
    else if (s.paid >= s.cap) status = SETTLED;
    else status = claimsOpen ? PARTIAL : LAPSED;
    const unsettled = roots.size && !(s.compensated > 0n) ? (s.cap - s.paid) : 0n;
    reports.push({ slot: i, status, flags, cap: s.cap, paid: s.paid, compensated: s.compensated,
      collateralLeft: s.collateralLeft, issued: roots.size > 0, unsettledIssued: unsettled });
  }
  let total = 0n, fee = 0n, net = 0n, burn = 0n;
  if (!closed) {
    const plan = planRefund(vault, params, null);
    total = plan.total; fee = plan.fee; net = plan.payout; burn = plan.burn;
  }
  const canRefund = !closed && !claimsOpen;
  const sym = "AULN";
  if (closed) warnings.push("Vault already closed: the refund has been made.");
  const openWithIssue = reports.filter((r) => r.issued && (r.status === OUTSTANDING || r.status === PARTIAL)).map((r) => r.slot);
  if (openWithIssue.length) warnings.push(`Slots ${openWithIssue} have issued payments that recipients can still settle until block ${deadline}. The refund is only possible after that.`);
  const lost = reports.filter((r) => r.status === LAPSED && r.unsettledIssued > 0n);
  if (lost.length && !closed) warnings.push("Payments issued in slots " + lost.map((r) => `${r.slot} (${formatUnits(r.unsettledIssued)} ${sym})`).join(", ")
    + " were not settled in time: whoever received them lost the right; the value comes back to you on the refund.");
  const bad = reports.filter((r) => r.flags.includes(DIVERGENT)).map((r) => r.slot);
  if (bad.length) warnings.push(`Slots ${bad}: the chain shows a spend that your journal does NOT record. The slot key may have been exposed/cloned, or the journal is incomplete. Treat it as a possible compromise.`);
  const dbl = reports.filter((r) => r.flags.includes(DOUBLE_ISSUED)).map((r) => r.slot);
  if (dbl.length) warnings.push(`Slots ${dbl}: your journal has more than one root note (you issued the same slot twice).`);
  const conf = reports.filter((r) => r.flags.includes(CONFLICT)).map((r) => r.slot);
  if (conf.length) {
    const used = reports.reduce((s, r) => s + r.compensated, 0n);
    warnings.push(`Double spend detected in slots ${conf}: ${formatUnits(used)} ${sym} of the collateral already compensated recipients; the vault is marked as fraudulent`
      + (burn > 0n && !closed ? ` and the remaining collateral (${formatUnits(burn)} ${sym}) will be BURNED on refund.` : "."));
  }
  return { vaultId: vault.vaultId, height, state: vault.state, fraud: vault.fraud, claimDeadline: deadline,
    claimsOpen, canRefundNow: canRefund, blocksUntilRefund: Math.max(0, deadline - height), slots: reports,
    refundTotal: total, refundFee: fee, refundNet: net, burned: burn, warnings,
    clean: !reports.some((r) => r.flags.length) };
}
