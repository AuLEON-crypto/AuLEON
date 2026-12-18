// Offline vault consensus state, claims and refunds (auleon/blockchain/vaults.py, exposure.py, wallet/vault_builder helpers).
import { addressFromHash, addressToHash, isValidAddress } from "./address.js";
import { verify as verifySig } from "./pq.js";
import {
  KIND_ADDRESS, MAX_HOPS, MAX_OUTPUTS, Hop, addressOwner, ownerCommitment, verifyDeviceSignature,
  verifyHopChain,
} from "./offline_note.js";
import { chainIdHash, TOTAL_LEN, Voucher } from "./offline_voucher.js";
import {
  OfflineError, ascii, canonicalJson, concat, fromHex, requireHex, sha256Bytes, sha256Hex, toBigIntStrict, toHex,
} from "./offline_common.js";

export const KEY_TYPES = { mldsa44: 1312 };
export const COMMITMENT_HEX_LEN = 64;
export const POP_DOMAIN = ascii("AULN-VAULT-POP-V2");
export const MAX_SETTLED_PER_SLOT = 64;
const NOTE_STATE_TAG = ascii("AULN-NOTESTATE-V1");
const HEX64 = /^[0-9a-f]{64}$/;
const HEX_ANY = /^[0-9a-f]+$/;

const pget = (p, camel, snake, fallback) => p?.[camel] ?? p?.[snake] ?? fallback;

export function minVoucherValue(params) {
  const mv = pget(params, "minVoucher", "min_voucher", 0);
  if (typeof mv === "bigint" ? mv !== 0n : mv !== 0) return BigInt(mv);
  return 10n * BigInt(pget(params, "minFee", "min_fee", 0));
}

function isInt(v) { return typeof v === "bigint" || (typeof v === "number" && Number.isInteger(v)); }

export class Slot {
  constructor({ cap, collateralLeft, paid = 0n, claimedBy = null, key = "", compensated = 0n,
    compLeaves = [], spends = new Map(), settled = [] }) {
    this.cap = cap; this.collateralLeft = collateralLeft; this.paid = paid; this.claimedBy = claimedBy;
    this.key = key; this.compensated = compensated; this.compLeaves = compLeaves;
    this.spends = spends; this.settled = settled;
  }
  locked() { return (this.cap - this.paid) + this.collateralLeft; }
  noteStateDigest() {
    const spends = [...this.spends.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const settled = [...this.settled].sort();
    return sha256Hex(concat(NOTE_STATE_TAG, ascii(canonicalJson([spends, settled]))));
  }
  clone() {
    return new Slot({
      cap: this.cap, collateralLeft: this.collateralLeft, paid: this.paid, claimedBy: this.claimedBy,
      key: this.key, compensated: this.compensated, compLeaves: [...this.compLeaves],
      spends: new Map(this.spends), settled: [...this.settled],
    });
  }
}

export class Vault {
  constructor({ vaultId, refundAddress, deviceKey, keyType, openedHeight, expiresHeight,
    slots = [], state = "OPEN", fraud = false }) {
    this.vaultId = vaultId; this.refundAddress = refundAddress; this.deviceKey = deviceKey;
    this.keyType = keyType; this.openedHeight = openedHeight; this.expiresHeight = expiresHeight;
    this.slots = slots; this.state = state; this.fraud = fraud;
  }
  locked() { return this.state === "CLOSED" ? 0n : this.slots.reduce((s, x) => s + x.locked(), 0n); }
  clone() {
    return new Vault({
      vaultId: this.vaultId, refundAddress: this.refundAddress, deviceKey: this.deviceKey,
      keyType: this.keyType, openedHeight: this.openedHeight, expiresHeight: this.expiresHeight,
      slots: this.slots.map((s) => s.clone()), state: this.state, fraud: this.fraud,
    });
  }
  toDict() {
    return {
      vault_id: this.vaultId, refund_address: this.refundAddress, device_key: this.deviceKey,
      key_type: this.keyType, opened_height: this.openedHeight, expires_height: this.expiresHeight,
      state: this.state, fraud: this.fraud,
      slots: this.slots.map((s) => [s.cap, s.collateralLeft, s.paid, s.claimedBy, s.compensated,
        [...s.compLeaves], s.key,
        [...s.spends.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)), [...s.settled]]),
    };
  }
  static fromDict(d) {
    const keys = ["vault_id", "refund_address", "device_key", "key_type", "opened_height", "expires_height", "state", "fraud", "slots"];
    if (d === null || typeof d !== "object" || Array.isArray(d) || !keys.every((k) => k in d)) throw new OfflineError("malformed vault");
    if (!Array.isArray(d.slots)) throw new OfflineError("malformed vault");
    const slots = d.slots.map((r) => {
      if (!Array.isArray(r) || r.length !== 9) throw new OfflineError("malformed slot");
      const [cap, col, paid, cb, comp, leaves, key, spends, settled] = r;
      const big = (x) => {
        try { return toBigIntStrict(typeof x === "string" && /^[0-9]+$/.test(x) ? BigInt(x) : x, 0n, (1n << 63n) - 1n, "slot"); }
        catch { throw new OfflineError("malformed slot"); }
      };
      if (!Array.isArray(leaves) || !Array.isArray(settled) || !Array.isArray(spends)
        || !spends.every((p) => Array.isArray(p) && p.length === 2)) throw new OfflineError("malformed slot");
      return new Slot({
        cap: big(cap), collateralLeft: big(col), paid: big(paid), claimedBy: cb, key,
        compensated: big(comp), compLeaves: [...leaves],
        spends: new Map(spends.map(([a, b]) => [a, b])), settled: [...settled],
      });
    });
    if (!(d.state === "OPEN" || d.state === "CLOSED") || typeof d.fraud !== "boolean") throw new OfflineError("malformed vault");
    return new Vault({
      vaultId: d.vault_id, refundAddress: d.refund_address, deviceKey: d.device_key, keyType: d.key_type,
      openedHeight: Number(d.opened_height), expiresHeight: Number(d.expires_height), slots, state: d.state, fraud: d.fraud,
    });
  }
}

export class VaultRegistry {
  constructor() { this._v = new Map(); this.totalLocked = 0n; }
  get(vaultId) { return this._v.get(vaultId) ?? null; }
  put(vault) {
    const prev = this._v.get(vault.vaultId);
    this.totalLocked += vault.locked() - (prev ? prev.locked() : 0n);
    this._v.set(vault.vaultId, vault);
  }
  sortedIds() { return [...this._v.keys()].sort(); }
  valuesSorted() { return this.sortedIds().map((k) => this._v.get(k)); }
  get size() { return this._v.size; }
}

// ------------------------------------------------------------------ opening
export function buildSlots(caps, collateralPct, slotKeys = []) {
  return caps.map((cap, i) => {
    const c = BigInt(cap);
    const col = (c * BigInt(collateralPct) + 99n) / 100n;
    return new Slot({ cap: c, collateralLeft: col, key: slotKeys.length ? slotKeys[i] : "" });
  });
}

export function parseVaultOpen(payload, params) {
  const baseKeys = ["device_key", "key_type", "slots", "collateral_pct", "ttl_blocks", "refund_address", "pop"];
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) throw new OfflineError("invalid vault_open payload");
  const keys = Object.keys(payload);
  const withKeys = baseKeys.concat(["slot_keys"]);
  const sameSet = (want) => keys.length === want.length && want.every((k) => k in payload);
  if (!sameSet(baseKeys) && !sameSet(withKeys)) throw new OfflineError("invalid vault_open payload");
  const kt = payload.key_type;
  if (!(typeof kt === "string" && kt in KEY_TYPES)) throw new OfflineError("unsupported device key type");
  const dk = payload.device_key;
  if (!(typeof dk === "string" && dk.length === 2 * KEY_TYPES[kt] && HEX_ANY.test(dk))) throw new OfflineError("invalid device key");
  const caps = payload.slots;
  const maxSlots = Number(pget(params, "vaultMaxSlots", "vault_max_slots", 64));
  if (!Array.isArray(caps) || caps.length < 1 || caps.length > maxSlots) throw new OfflineError("number of slots out of range");
  const mv = minVoucherValue(params);
  const capsB = caps.map((c) => {
    let v;
    try { v = toBigIntStrict(c, 0n, (1n << 63n) - 1n, "slot cap"); } catch { throw new OfflineError("slot cap below the minimum voucher"); }
    if (v < mv) throw new OfflineError("slot cap below the minimum voucher");
    return v;
  });
  const pct = payload.collateral_pct;
  const pctMin = Number(pget(params, "vaultCollateralMinPct", "vault_collateral_min_pct", 100));
  if (!(isInt(pct) && Number(pct) >= pctMin && Number(pct) <= 1000)) throw new OfflineError("collateral below the network minimum");
  const ttl = payload.ttl_blocks;
  const ttlMin = Number(pget(params, "vaultTtlMinBlocks", "vault_ttl_min_blocks", 0));
  const ttlMax = Number(pget(params, "vaultTtlMaxBlocks", "vault_ttl_max_blocks", 0));
  if (!(isInt(ttl) && Number(ttl) >= ttlMin && Number(ttl) <= ttlMax)) throw new OfflineError("vault TTL outside the allowed range");
  if (!isValidAddress(payload.refund_address)) throw new OfflineError("invalid refund address");
  if (!(typeof payload.pop === "string" && payload.pop.length === 4840 && HEX_ANY.test(payload.pop))) throw new OfflineError("malformed proof of possession");
  let slotKeys = [];
  if ("slot_keys" in payload) {
    const sk = payload.slot_keys;
    if (!Array.isArray(sk) || sk.length !== caps.length) throw new OfflineError("slot_keys must have one key per slot");
    for (const k of sk) {
      if (!(typeof k === "string" && k.length === COMMITMENT_HEX_LEN && HEX_ANY.test(k))) throw new OfflineError("invalid slot key commitment");
    }
    if (new Set(sk).size !== sk.length) throw new OfflineError("repeated slot keys");
    slotKeys = [...sk];
  }
  const slots = buildSlots(capsB, Number(pct), slotKeys);
  const locked = slots.reduce((s, x) => s + x.cap + x.collateralLeft, 0n);
  if (locked > BigInt(pget(params, "vaultMaxValue", "vault_max_value", 0))) throw new OfflineError("vault value above the maximum allowed");
  return {
    deviceKey: dk, keyType: kt, caps: capsB, collateralPct: Number(pct), ttlBlocks: Number(ttl),
    refundAddress: payload.refund_address, pop: payload.pop, slotKeys,
  };
}

export function popMessage(body) {
  const payload = { ...body.payload };
  delete payload.pop;
  const b = { ...body, payload };
  return concat(POP_DOMAIN, sha256Bytes(ascii(canonicalJson(b))));
}

// ------------------------------------------------------------------ claim (voucher)
export function claimDeadline(vault, params) {
  return vault.expiresHeight + Number(pget(params, "claimWindowBlocks", "claim_window_blocks", 0));
}

export function parseClaimPayload(payload) {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)
    || Object.keys(payload).length !== 1 || !("voucher" in payload)) throw new OfflineError("invalid voucher_claim payload");
  const h = payload.voucher;
  if (!(typeof h === "string" && h.length === 2 * TOTAL_LEN && HEX_ANY.test(h))) throw new OfflineError("malformed voucher");
  return Voucher.fromBytes(fromHex(h));
}

export function planCompensation({ collateralLeft, compensatedTotal, contestedValue, paidLeaves, maxEvents,
  leafId, leafValue, minPayout }) {
  if (leafValue <= 0n || contestedValue <= 0n) throw new OfflineError("invalid compensation values");
  if (paidLeaves.includes(leafId)) throw new OfflineError("claim already compensated");
  if (paidLeaves.length >= maxEvents) throw new OfflineError("slot compensation limit reached");
  if (collateralLeft <= 0n) throw new OfflineError("slot collateral exhausted");
  const room = contestedValue - compensatedTotal;
  if (room <= 0n) throw new OfflineError("compensation limit for the contested value reached");
  const payout = [leafValue, collateralLeft, room].reduce((a, b) => (a < b ? a : b));
  if (payout < minPayout) throw new OfflineError("compensation below the minimum");
  return payout;
}

export function planClaim(vault, v, params, height = null) {
  if (toHex(v.chainIdHash) !== toHex(chainIdHash(params.chainId ?? params.chain_id))) throw new OfflineError("voucher from another network");
  if (vault.state !== "OPEN") throw new OfflineError("vault already closed");
  if (height != null && height > claimDeadline(vault, params)) throw new OfflineError("claim deadline passed");
  if (v.slot >= vault.slots.length) throw new OfflineError("nonexistent slot");
  const slot = vault.slots[v.slot];
  if (slot.key) throw new OfflineError("a slot with its own key can only be settled by note (note_claim)");
  const minV = minVoucherValue(params);
  if (!(v.amount >= minV && v.amount <= slot.cap)) throw new OfflineError("voucher value outside the slot's limits");
  if (!verifyDeviceSignature(vault.keyType, fromHex(vault.deviceKey), v.signature, v.signingMessage())) {
    throw new OfflineError("invalid voucher signature");
  }
  const vh = v.hash;
  if (slot.claimedBy === null) return { slot: v.slot, payout: v.amount, fromCollateral: false, voucherHash: vh };
  if (slot.claimedBy === vh) throw new OfflineError("voucher already settled");
  const minPayout = minV > BigInt(pget(params, "minFee", "min_fee", 0)) + 1n ? minV : BigInt(pget(params, "minFee", "min_fee", 0)) + 1n;
  const payout = planCompensation({
    collateralLeft: slot.collateralLeft, compensatedTotal: slot.compensated, contestedValue: slot.cap,
    paidLeaves: slot.compLeaves, maxEvents: Number(pget(params, "maxCompensationsPerSlot", "max_compensations_per_slot", 16)),
    leafId: vh, leafValue: v.amount, minPayout,
  });
  return { slot: v.slot, payout, fromCollateral: true, voucherHash: vh };
}

export function applyClaim(vault, plan) {
  const next = vault.clone();
  const slot = next.slots[plan.slot];
  if (plan.fromCollateral) {
    slot.collateralLeft -= plan.payout;
    slot.compensated += plan.payout;
    slot.compLeaves.push(plan.voucherHash);
    next.fraud = true;
  } else {
    slot.paid = plan.payout;
    slot.claimedBy = plan.voucherHash;
  }
  return next;
}

// ------------------------------------------------------------------ note_claim
export function parseNoteClaim(payload) {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)
    || Object.keys(payload).length !== 4
    || !["vault_id", "slot", "leaf", "hops"].every((k) => k in payload)) throw new OfflineError("invalid note_claim payload");
  const vid = payload.vault_id;
  if (!(typeof vid === "string" && vid.length === 64 && HEX_ANY.test(vid))) throw new OfflineError("invalid vault_id");
  if (!(isInt(payload.slot) && Number(payload.slot) >= 0 && Number(payload.slot) < 65536)) throw new OfflineError("invalid slot");
  if (!(isInt(payload.leaf) && Number(payload.leaf) >= 0 && Number(payload.leaf) < MAX_OUTPUTS)) throw new OfflineError("invalid leaf");
  const raw = payload.hops;
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > MAX_HOPS) throw new OfflineError("invalid chain of hops");
  const hops = raw.map((h) => {
    if (h === null || typeof h !== "object" || Array.isArray(h)
      || Object.keys(h).length !== 4 || !["tx", "key_type", "pubkey", "sig"].every((k) => k in h)) {
      throw new OfflineError("malformed hop");
    }
    return Hop.fromDict({ ...h, att: null });
  });
  return { vaultId: vid, slot: Number(payload.slot), leaf: Number(payload.leaf), hops };
}

export function planNoteClaim(vault, spec, params, height = null) {
  if (vault.state !== "OPEN") throw new OfflineError("vault already closed");
  if (height != null && height > claimDeadline(vault, params)) throw new OfflineError("claim deadline passed");
  if (spec.slot >= vault.slots.length) throw new OfflineError("nonexistent slot");
  const slot = vault.slots[spec.slot];
  if (!slot.key) throw new OfflineError("slot without its own key: use voucher_claim");
  const chk = verifyHopChain(spec.hops, {
    chainHash: chainIdHash(params.chainId ?? params.chain_id), vaultId: vault.vaultId, slot: spec.slot, cap: slot.cap,
    rootKeyType: vault.keyType, rootKeyCommitment: slot.key, leaf: spec.leaf,
  });
  if (chk.leaf.kind !== KIND_ADDRESS) throw new OfflineError("only an address-type leaf can be settled");
  const minFee = BigInt(pget(params, "minFee", "min_fee", 0));
  const minV = minVoucherValue(params);
  const floor = minV > minFee + 1n ? minV : minFee + 1n;
  if (chk.leaf.value < floor) throw new OfflineError("leaf value below the minimum settleable amount");
  const lid = toHex(chk.leafId);
  if (slot.settled.includes(lid) || slot.compLeaves.includes(lid)) throw new OfflineError("leaf already settled");
  const address = addressFromHash(chk.leaf.owner);
  const conflict = chk.links.some(([note, txid]) => slot.spends.has(note) && slot.spends.get(note) !== txid);
  if (!conflict) {
    if (slot.settled.length >= MAX_SETTLED_PER_SLOT) throw new OfflineError("slot limit of settled leaves reached");
    if (slot.paid + chk.leaf.value > slot.cap) throw new OfflineError("settlement exceeds the slot's value");
    const newSpends = chk.links.filter(([note]) => !slot.spends.has(note));
    return { vaultId: vault.vaultId, slot: spec.slot, leafId: lid, leafValue: chk.leaf.value,
      payout: chk.leaf.value, address, fromCollateral: false, newSpends };
  }
  const payout = planCompensation({
    collateralLeft: slot.collateralLeft, compensatedTotal: slot.compensated, contestedValue: slot.cap,
    paidLeaves: slot.compLeaves, maxEvents: Number(pget(params, "maxCompensationsPerSlot", "max_compensations_per_slot", 16)),
    leafId: lid, leafValue: chk.leaf.value, minPayout: floor,
  });
  return { vaultId: vault.vaultId, slot: spec.slot, leafId: lid, leafValue: chk.leaf.value,
    payout, address, fromCollateral: true, newSpends: [] };
}

export function applyNoteClaim(vault, plan) {
  const next = vault.clone();
  const slot = next.slots[plan.slot];
  if (plan.fromCollateral) {
    slot.collateralLeft -= plan.payout;
    slot.compensated += plan.payout;
    slot.compLeaves.push(plan.leafId);
    next.fraud = true;
  } else {
    slot.paid += plan.payout;
    slot.settled.push(plan.leafId);
    for (const [note, txid] of plan.newSpends) slot.spends.set(note, txid);
    slot.claimedBy = slot.noteStateDigest();
  }
  return next;
}

// ------------------------------------------------------------------ refund
export function planRefund(vault, params, height = null) {
  if (vault.state !== "OPEN") throw new OfflineError("vault already closed");
  if (height != null && height <= claimDeadline(vault, params)) throw new OfflineError("claims window still open");
  const capLeft = vault.slots.reduce((s, x) => s + (x.cap - x.paid), 0n);
  const col = vault.slots.reduce((s, x) => s + x.collateralLeft, 0n);
  const burn = vault.fraud ? col : 0n;
  const total = capLeft + (vault.fraud ? 0n : col);
  const minFee = BigInt(pget(params, "minFee", "min_fee", 0));
  const fee = total < minFee ? total : minFee;
  return { total, fee, payout: total - fee, burn };
}

export function parseRefundPayload(payload) {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)
    || Object.keys(payload).length !== 1 || !("vault_id" in payload)) throw new OfflineError("invalid vault_refund payload");
  const vid = payload.vault_id;
  if (!(typeof vid === "string" && vid.length === 64 && HEX_ANY.test(vid))) throw new OfflineError("invalid vault_id");
  return vid;
}

export function slotKeyCommitment(keyType, keyHex) {
  if (keyHex.length === 2624) return toHex(ownerCommitment(keyType, fromHex(keyHex)));
  return keyHex;
}

export { addressOwner, addressToHash };
