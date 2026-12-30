// Checkpoints and vault proofs (auleon/offline/proofs.py, auleon/blockchain/state_root.py, block.py, consensus).
import { isValidAddress } from "./address.js";
import { verify as verifySig } from "./pq.js";
import { chainIdHash } from "./offline_voucher.js";
import { normalizeParams } from "./offline_params.js";
import {
  OfflineError, ascii, concat, equalBytes, fromHex, requireHex, requireInt, requireKeys, sha256Bytes, sha256Hex,
  toBigIntStrict, toHex, u64be,
} from "./offline_common.js";

export const PROOF_VERSION = 2;
export const POW_MIN_CONFIRMATIONS = 6;
export const POW_MAX_HEADERS = 64;
export const MAX_PATH = 40;
export const MAX_NONCE = (1n << 63n) - 1n;

const LEAF = Uint8Array.of(0x00), NODE = Uint8Array.of(0x01);
const PAD = sha256Bytes(ascii("AULN-PAD-V1"));
const EMPTY_TOP = sha256Bytes(ascii("AULN-EMPTY-TREE-V1"));
const VAULT_TAG = ascii("AULN-VAULT-ROOT-V1"), SLOTS_TAG = ascii("AULN-SLOTS-V1");
export const STATE_CODES = { OPEN: 1, CLOSED: 2 };
const HEADER_DOMAIN = ascii("AULN-BLOCK-HEADER-V3");
const BLOCK_SIG_DOMAIN = ascii("AULN-BLOCK-SIG-V3");
const HEADER_KEYS = ["height", "prev_hash", "timestamp", "merkle_root", "producer", "nonce", "meta", "state_root"];
const KEY_TYPES = { mldsa44: 1312 };

const leafHash = (data) => sha256Bytes(concat(LEAF, data));
const nodeHash = (l, r) => sha256Bytes(concat(NODE, l, r));

export function depthFor(count) {
  if (count <= 1) return 0;
  let d = 0, n = count - 1;
  while (n > 0) { d++; n >>= 1; }
  return d;
}

export function merkleTop(leaves) {
  const n = leaves.length;
  if (n === 0) return EMPTY_TOP;
  let level = [...leaves];
  while (level.length < (1 << depthFor(n))) level.push(PAD);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(nodeHash(level[i], level[i + 1]));
    level = next;
  }
  return level[0];
}

export function merklePath(leaves, index) {
  const n = leaves.length;
  if (!(index >= 0 && index < n)) throw new OfflineError("index outside the tree");
  let level = [...leaves];
  while (level.length < (1 << depthFor(n))) level.push(PAD);
  const path = [];
  let i = index;
  while (level.length > 1) {
    path.push(level[i ^ 1]);
    const next = [];
    for (let j = 0; j < level.length; j += 2) next.push(nodeHash(level[j], level[j + 1]));
    level = next;
    i >>= 1;
  }
  return path;
}

export function topFromPath(leaf, index, count, path) {
  if (!(index >= 0 && index < count) || path.length !== depthFor(count) || path.length > MAX_PATH) return null;
  let cur = leaf;
  for (let level = 0; level < path.length; level++) {
    const sib = path[level];
    cur = ((index >> level) & 1) ? nodeHash(sib, cur) : nodeHash(cur, sib);
  }
  return cur;
}

export const bind = (tag, count, top) => sha256Bytes(concat(tag, u64be(count), top));
export const bindSlots = (count, top) => bind(SLOTS_TAG, count, top);
export const bindVaults = (count, top) => bind(VAULT_TAG, count, top);

export function slotRecord(slot) {
  const compLeaves = slot.compLeaves ?? slot.comp_leaves ?? [];
  return {
    cap: slot.cap, collateral_left: slot.collateralLeft ?? slot.collateral_left, paid: slot.paid,
    claimed_by: slot.claimedBy ?? slot.claimed_by ?? "", compensated: slot.compensated,
    comp_digest: sha256Hex(concat(ascii(JSON.stringify(compLeaves)))), key: slot.key ?? "",
  };
}

// canonical_json of the comp_leaves array (always strings -> JSON.stringify == canonicalJson)
function slotLeafFromRecord(index, r) {
  return leafHash(concat(ascii(JSON.stringify([index, String(r.cap), String(r.collateral_left), String(r.paid),
    r.claimed_by, String(r.compensated), r.comp_digest, r.key]))));
}

export function slotLeaf(index, record) {
  const arr = [index, bigNum(record.cap), bigNum(record.collateral_left), bigNum(record.paid),
    record.claimed_by, bigNum(record.compensated), record.comp_digest, record.key];
  return leafHash(ascii(canonicalOf(arr)));
}

function bigNum(v) {
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isSafeInteger(v)) return BigInt(v);
  throw new OfflineError("invalid integer field in the proof");
}

function canonicalOf(v) {
  // import here to keep the module graph small; canonicalJson handles BigInt as raw JSON integers
  return canonicalJsonLazy(v);
}
import { canonicalJson as canonicalJsonLazy } from "./canonical.js";

export function slotsRoot(slots) {
  return bindSlots(slots.length, merkleTop(slots.map((s, i) => slotLeaf(i, slotRecord(s)))));
}

export function staticFields(vault) {
  return {
    refund_address: vault.refundAddress ?? vault.refund_address,
    device_key: vault.deviceKey ?? vault.device_key,
    key_type: vault.keyType ?? vault.key_type,
    opened_height: vault.openedHeight ?? vault.opened_height,
    expires_height: vault.expiresHeight ?? vault.expires_height,
  };
}

export function vaultLeafFromParts(chainHash, vaultId, staticF, state, fraud, slotsRootBytes) {
  const staticHash = sha256Bytes(ascii(canonicalJsonLazy(staticF)));
  return leafHash(concat(chainHash, fromHex(vaultId), staticHash,
    Uint8Array.of(STATE_CODES[state], fraud ? 1 : 0), slotsRootBytes));
}

export function vaultLeaf(chainHash, vault) {
  return vaultLeafFromParts(chainHash, vault.vaultId ?? vault.vault_id, staticFields(vault), vault.state,
    vault.fraud, slotsRoot(vault.slots));
}

export function vaultStateRoot(chainHash, vaultsSorted) {
  return toHex(bindVaults(vaultsSorted.length, merkleTop(vaultsSorted.map((v) => vaultLeaf(chainHash, v)))));
}

export const EMPTY_VAULT_ROOT = toHex(bindVaults(0, EMPTY_TOP));

export function registryRoot(chainId, registry) {
  return vaultStateRoot(chainIdHash(chainId), registry.valuesSorted());
}

// ------------------------------------------------------------------ headers / checkpoints
export function headerOf(block) {
  if (typeof block.header === "function") return block.header();
  if (block.header && typeof block.header === "object") return block.header;
  return {
    height: block.height, prev_hash: block.prev_hash, timestamp: block.timestamp,
    merkle_root: block.merkle_root, producer: block.producer, nonce: block.nonce,
    meta: block.meta, state_root: block.state_root,
  };
}

export function blockHash(header) {
  return sha256Hex(concat(HEADER_DOMAIN, ascii(canonicalJsonLazy(header))));
}

function checkHeaderShape(h) {
  requireKeys(h, HEADER_KEYS, "invalid header");
  if (!(typeof h.meta === "string" && h.meta.length <= 128)) throw new OfflineError("invalid header");
  requireInt(h.height, 0, 2 ** 63);
  requireHex(h.prev_hash, 64);
  requireInt(h.timestamp, 0, 2 ** 63);
  requireHex(h.merkle_root, 64);
  requireInt(h.nonce, 0, 2 ** 63);
  requireHex(h.state_root, 64);
  return h;
}

function blockFromCheckpoint(cp) {
  requireKeys(cp, ["header", "signature"], "invalid proof structure");
  const h = checkHeaderShape(cp.header);
  requireHex(h.producer, 2624);
  requireHex(cp.signature, 4840);
  const header = {
    height: h.height, prev_hash: h.prev_hash, timestamp: h.timestamp, merkle_root: h.merkle_root,
    producer: h.producer, nonce: h.nonce, meta: h.meta, state_root: h.state_root,
  };
  return { ...header, signature: cp.signature, hash: blockHash(header) };
}

export function makeCheckpoint(block) {
  const sig = block.signature;
  if (!sig) throw new OfflineError("a block without a signature is not a checkpoint");
  return { header: headerOf(block), signature: sig };
}

export function verifyCheckpoint(cp, params) {
  params = normalizeParams(params);
  if (params.consensus !== "poa") throw new OfflineError("this network uses proof of work: its checkpoint is a header chain");
  const block = blockFromCheckpoint(cp);
  if (!params.authorities || !params.authorities.length) throw new OfflineError("network without configured authorities");
  const expected = params.authorities[(block.height - 1) % params.authorities.length];
  if (block.height < 1 || block.producer !== expected) throw new OfflineError("producer is not the one whose turn it is");
  if (!verifySig(fromHex(block.signature), concat(BLOCK_SIG_DOMAIN, fromHex(block.hash)), fromHex(block.producer))) {
    throw new OfflineError("invalid block signature");
  }
  return block;
}

export function makePowCheckpoint(blocks) {
  const arr = [...blocks];
  if (!(arr.length >= 2 && arr.length <= POW_MAX_HEADERS)) throw new OfflineError(`a PoW checkpoint needs between 2 and ${POW_MAX_HEADERS} headers`);
  return { headers: arr.map(headerOf) };
}

function powHeaderBlock(h) {
  requireKeys(h, HEADER_KEYS, "invalid proof structure");
  if (!(typeof h.meta === "string" && h.meta.length <= 128)) throw new OfflineError("invalid header");
  if (h.producer !== "") throw new OfflineError("a PoW header has no producer");
  requireInt(h.height, 0, 2 ** 63);
  requireHex(h.prev_hash, 64);
  requireInt(h.timestamp, 0, 2 ** 63);
  requireHex(h.merkle_root, 64);
  const nonce = requireInt(h.nonce, 0, 2 ** 63 - 1);
  if (nonce > Number(MAX_NONCE)) throw new OfflineError("invalid integer field in the proof");
  requireHex(h.state_root, 64);
  const header = {
    height: h.height, prev_hash: h.prev_hash, timestamp: h.timestamp, merkle_root: h.merkle_root,
    producer: "", nonce, meta: h.meta, state_root: h.state_root,
  };
  return { ...header, signature: "", hash: blockHash(header) };
}

function parseAnchor(anchor) {
  let h, hash;
  if (anchor && typeof anchor === "object" && !Array.isArray(anchor)) {
    if (Object.keys(anchor).length !== 2 || !("height" in anchor) || !("hash" in anchor)) {
      throw new OfflineError("invalid checkpoint anchor");
    }
    h = anchor.height; hash = anchor.hash;
  } else if (Array.isArray(anchor) && anchor.length === 2) {
    [h, hash] = anchor;
  } else {
    throw new OfflineError("invalid checkpoint anchor");
  }
  if (typeof h !== "number" || !Number.isInteger(h) || h < 0) throw new OfflineError("invalid checkpoint anchor");
  if (!(typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash))) throw new OfflineError("invalid checkpoint anchor");
  return { height: h, hash };
}

export function verifyPowCheckpoint(cp, params, { maxTarget = null, minConfirmations = POW_MIN_CONFIRMATIONS, now = null,
  anchor = null } = {}) {
  params = normalizeParams(params);
  if (params.consensus !== "pow") throw new OfflineError("this network does not use proof of work");
  requireKeys(cp, ["headers"], "invalid proof structure");
  const hs = cp.headers;
  if (!Array.isArray(hs) || hs.length < minConfirmations + 1 || hs.length > POW_MAX_HEADERS) {
    throw new OfflineError(`the checkpoint needs at least ${minConfirmations + 1} headers (and at most ${POW_MAX_HEADERS})`);
  }
  const limit = BigInt("0x" + (params.powLimit ?? params.pow_limit));
  // Trust anchor (AULN-001): an explicit target from a trusted node is required, and a target equal to the
  // network pow_limit is refused without an anchor.
  if (maxTarget == null && anchor == null) {
    throw new OfflineError("untrusted PoW checkpoint: an explicit target (from a trusted node) or an anchor is required");
  }
  let target = limit;
  if (maxTarget != null) {
    const mt = typeof maxTarget === "bigint" ? maxTarget : BigInt(maxTarget);
    if (mt < limit) target = mt;
  }
  if (target < 1n) throw new OfflineError("invalid target");
  if (anchor == null && target >= limit) {
    throw new OfflineError("untrusted PoW checkpoint: a target equal to the network pow_limit requires an anchor");
  }
  const anc = anchor == null ? null : parseAnchor(anchor);
  const blocks = [];
  let prev = null;
  for (const raw of hs) {
    const b = powHeaderBlock(raw);
    const hInt = BigInt("0x" + b.hash);
    if (b.nonce > MAX_NONCE || hInt > target) throw new OfflineError("insufficient proof of work in the checkpoint");
    if (prev && (b.prev_hash !== prev.hash || b.height !== prev.height + 1 || b.timestamp <= prev.timestamp)) {
      throw new OfflineError("the checkpoint headers do not form a chain");
    }
    blocks.push(b);
    prev = b;
  }
  if (anc) {
    const inside = blocks.some((b) => b.height === anc.height && b.hash === anc.hash);
    const continues = blocks[0].height === anc.height + 1 && blocks[0].prev_hash === anc.hash;
    if (!(inside || continues)) throw new OfflineError("the checkpoint does not connect to the trusted anchor");
  }
  if (now != null && blocks[blocks.length - 1].timestamp > now + (params.maxFutureDrift ?? params.max_future_drift)) {
    throw new OfflineError("checkpoint from the future");
  }
  return { stateBlock: blocks[0], tipBlock: blocks[blocks.length - 1] };
}

// ------------------------------------------------------------------ proof verification
export class VerifiedSlot {
  constructor(fields) {
    Object.assign(this, fields);
    if (this.tipHeight == null) this.tipHeight = this.checkpointHeight;
    if (this.tipTimestamp == null) this.tipTimestamp = this.checkpointTimestamp;
  }
}

function proofPath(p) {
  if (!Array.isArray(p) || p.length > MAX_PATH) throw new OfflineError("invalid Merkle path");
  return p.map((x) => fromHex(requireHex(x, 64)));
}

export function verifyVaultProof(proof, params, { minCheckpointHeight = 0, powMaxTarget = null,
  powConfirmations = POW_MIN_CONFIRMATIONS, now = null, anchor = null } = {}) {
  params = normalizeParams(params);
  const p = requireKeys(proof, ["v", "checkpoint", "vault", "slot"], "invalid proof structure");
  if (p.v !== PROOF_VERSION) throw new OfflineError("unsupported proof version");
  let block, tip;
  if (params.consensus === "pow") {
    const r = verifyPowCheckpoint(p.checkpoint, params, { maxTarget: powMaxTarget, minConfirmations: powConfirmations, now, anchor });
    block = r.stateBlock; tip = r.tipBlock;
  } else {
    block = tip = verifyCheckpoint(p.checkpoint, params);
  }
  if (block.height < minCheckpointHeight) throw new OfflineError("checkpoint older than the one already known to the receiver");

  const v = requireKeys(p.vault, ["id", "static", "state", "fraud", "index", "count", "path"], "invalid proof structure");
  const vid = requireHex(v.id, 64);
  const st = requireKeys(v.static, ["refund_address", "device_key", "key_type", "opened_height", "expires_height"], "invalid proof structure");
  if (!(typeof st.key_type === "string" && st.key_type in KEY_TYPES)) throw new OfflineError("invalid key type in the proof");
  requireHex(st.device_key, 2 * KEY_TYPES[st.key_type]);
  if (!isValidAddress(st.refund_address)) throw new OfflineError("invalid address in the proof");
  requireInt(st.opened_height, 0, 2 ** 63);
  requireInt(st.expires_height, 0, 2 ** 63);
  if (!(typeof v.state === "string" && v.state in STATE_CODES && typeof v.fraud === "boolean")) {
    throw new OfflineError("invalid vault state in the proof");
  }
  const vIndex = requireInt(v.index, 0, 2 ** 63), vCount = requireInt(v.count, 1, 2 ** 63);

  const s = requireKeys(p.slot, ["index", "count", "record", "path"], "invalid proof structure");
  const sIndex = requireInt(s.index, 0, 2 ** 63), sCount = requireInt(s.count, 1, 65535);
  const r = requireKeys(s.record, ["cap", "collateral_left", "paid", "claimed_by", "compensated", "comp_digest", "key"], "invalid proof structure");
  for (const k of ["cap", "collateral_left", "paid", "compensated"]) requireInt(r[k], 0, 2 ** 63);
  requireHex(r.claimed_by, 64, { allowEmpty: true });
  requireHex(r.comp_digest, 64);
  requireHex(r.key, 64, { allowEmpty: true });

  const slotsTop = topFromPath(slotLeaf(sIndex, r), sIndex, sCount, proofPath(s.path));
  if (slotsTop === null) throw new OfflineError("inconsistent slot path");
  const leaf = vaultLeafFromParts(chainIdHash(params.chainId), vid, st, v.state, v.fraud, bindSlots(sCount, slotsTop));
  const vaultTop = topFromPath(leaf, vIndex, vCount, proofPath(v.path));
  if (vaultTop === null || toHex(bindVaults(vCount, vaultTop)) !== block.state_root) {
    throw new OfflineError("the proof does not match the checkpoint's state_root");
  }
  const cap = bigNum(r.cap), collateralLeft = bigNum(r.collateral_left), paid = bigNum(r.paid), compensated = bigNum(r.compensated);
  return new VerifiedSlot({
    vaultId: vid, slot: sIndex, cap, collateralLeft, paid, claimed: r.claimed_by !== "", compensated,
    slotKey: r.key, deviceKey: st.device_key, keyType: st.key_type, refundAddress: st.refund_address,
    openedHeight: st.opened_height, expiresHeight: st.expires_height, state: v.state, fraud: v.fraud,
    checkpointHeight: block.height, checkpointHash: block.hash, checkpointTimestamp: block.timestamp,
    tipHeight: tip.height, tipTimestamp: tip.timestamp, confirmations: tip.height - block.height,
  });
}

export function estimatedHeight(checkpointHeight, checkpointTimestamp, now, targetBlockTime) {
  return checkpointHeight + Math.max(0, Math.floor((now - checkpointTimestamp) / targetBlockTime));
}

export function blocksUntilClaimDeadline(vs, now, params) {
  const est = estimatedHeight(vs.tipHeight, vs.tipTimestamp, now, params.targetBlockTime ?? params.target_block_time);
  return vs.expiresHeight + (params.claimWindowBlocks ?? params.claim_window_blocks) - est;
}

export class CheckpointStore {
  constructor({ height = 0, hash = "", powMaxTarget = null, anchorHeight = null, anchorHash = "" } = {}) {
    this.height = height; this.hash = hash; this.powMaxTarget = powMaxTarget == null ? null : BigInt(powMaxTarget);
    this.anchorHeight = anchorHeight == null ? null : Number(anchorHeight);
    this.anchorHash = anchorHash ?? "";
  }
  observeAnchor(height, blockHash, target = null) {
    if (typeof height !== "number" || !Number.isInteger(height) || height < 0) throw new OfflineError("invalid anchor height");
    if (!(typeof blockHash === "string" && /^[0-9a-f]{64}$/.test(blockHash))) throw new OfflineError("invalid anchor hash");
    if (this.anchorHeight == null || height >= this.anchorHeight) {
      this.anchorHeight = height; this.anchorHash = blockHash;
    }
    if (target != null) this.observeTarget(target);
  }
  anchor() {
    return this.anchorHeight == null ? null : { height: this.anchorHeight, hash: this.anchorHash };
  }
  observe(height, blockHash, strict = true) {
    if (strict && height === this.height && this.hash && blockHash !== this.hash) {
      throw new OfflineError("conflicting checkpoints at the same height (possible fork or fraud)");
    }
    if (height > this.height) { this.height = height; this.hash = blockHash; }
  }
  observeTarget(target) {
    let t;
    try { t = typeof target === "bigint" ? target : BigInt(target); } catch { throw new OfflineError("invalid target"); }
    if (typeof target === "boolean" || t < 1n) throw new OfflineError("invalid target");
    this.powMaxTarget = t;
  }
  minHeight() { return this.height; }
  toJSON() { return { height: this.height, hash: this.hash, powMaxTarget: this.powMaxTarget == null ? null : this.powMaxTarget.toString(),
    anchorHeight: this.anchorHeight, anchorHash: this.anchorHash }; }
}

// ------------------------------------------------------------------ proof construction (payer's side, online)
export function buildVaultProof(view, vaultId, slotIndex, confirmations = POW_MIN_CONFIRMATIONS) {
  const params = normalizeParams(view.params);
  let vaults, checkpoint;
  if (params.consensus === "pow") {
    if (!(confirmations >= 1 && confirmations <= POW_MAX_HEADERS - 1)) throw new OfflineError("invalid number of confirmations");
    const stateHeight = view.height - confirmations;
    if (stateHeight < 0) throw new OfflineError(`the chain is too short for a PoW checkpoint with ${confirmations} confirmations`);
    vaults = view.vaultsAt(stateHeight);
    const blocks = [];
    for (let h = stateHeight; h <= view.height; h++) blocks.push(view.blockAt(h));
    checkpoint = makePowCheckpoint(blocks);
  } else {
    const tip = view.blockAt(view.height);
    if (!tip.signature) throw new OfflineError("there is no signed block yet to serve as a checkpoint");
    vaults = view.vaultsAt(view.height);
    checkpoint = makeCheckpoint(tip);
  }
  const vault = vaults.find((v) => v.vaultId === vaultId);
  if (!vault) {
    if (view.vaultsAt(view.height).some((v) => v.vaultId === vaultId)) {
      throw new OfflineError("the vault is not yet confirmed deep enough for a PoW checkpoint");
    }
    throw new OfflineError("nonexistent vault");
  }
  if (!(slotIndex >= 0 && slotIndex < vault.slots.length)) throw new OfflineError("nonexistent slot");
  const chash = chainIdHash(params.chainId);
  const vidx = vaults.findIndex((v) => v.vaultId === vaultId);
  const vpath = merklePath(vaults.map((v) => vaultLeaf(chash, v)), vidx);
  const records = vault.slots.map((s, i) => slotRecord(s));
  const spath = merklePath(records.map((r, i) => slotLeaf(i, r)), slotIndex);
  return {
    v: PROOF_VERSION,
    checkpoint,
    vault: { id: vaultId, static: staticFields(vault), state: vault.state, fraud: vault.fraud,
      index: vidx, count: vaults.length, path: vpath.map(toHex) },
    slot: { index: slotIndex, count: vault.slots.length, record: records[slotIndex], path: spath.map(toHex) },
  };
}
