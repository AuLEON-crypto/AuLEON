// Transferable notes and offline transactions v2 (auleon/offline/note.py), byte-identical to the Python reference.
import { addressToHash, isValidAddress } from "./address.js";
import { sign as pqSign, verify } from "./pq.js";
import {
  OfflineError, assert, ascii, concat, fromHex, readU64, requireHex, requireKeys, sha256Bytes, sha256Hex,
  toBigIntStrict, toHex, u16be, u64be,
} from "./offline_common.js";

export const VERSION = 2;
export const KIND_NOTE = 1, KIND_ADDRESS = 2;
export const MAX_OUTPUTS = 4;
export const MAX_HOPS = 8;
export const KEY_CODES = { mldsa44: 1 };
export const KEY_LENGTHS = { mldsa44: 1312 };
export const SIG_LEN = 2420;
export const MAX_VALUE = (1n << 63n) - 1n;
const HEAD_LEN = 106;
const OUT_LEN = 41;
const TX_MAX_BYTES = HEAD_LEN + MAX_OUTPUTS * OUT_LEN + 16;

const ROOT_TAG = ascii("AULN-NOTE-ROOT-V1");
const CHILD_TAG = ascii("AULN-NOTE-V1");
const OWNER_TAG = ascii("AULN-NOTE-OWNER-V2");
const TXID_TAG = ascii("AULN-OTX-ID-V2");
const SIG_TAG = ascii("AULN-OTX-SIG-V2");

export function rootNoteId(vaultId, slot) {
  if (!(typeof vaultId === "string" && /^[0-9a-f]{64}$/.test(vaultId))) throw new OfflineError("invalid vault_id");
  if (!Number.isInteger(slot) || slot < 0 || slot > 65535) throw new OfflineError("invalid slot");
  return sha256Bytes(concat(ROOT_TAG, fromHex(vaultId), u16be(slot)));
}

export function childNoteId(txid, index) {
  if (!(txid instanceof Uint8Array) || txid.length !== 32) throw new OfflineError("invalid txid");
  if (!Number.isInteger(index) || index < 0 || index > 255) throw new OfflineError("invalid output index");
  return sha256Bytes(concat(CHILD_TAG, txid, Uint8Array.of(index)));
}

export function ownerCommitment(keyType, pubkey) {
  if (!(keyType in KEY_CODES) || !(pubkey instanceof Uint8Array) || pubkey.length !== KEY_LENGTHS[keyType]) {
    throw new OfflineError("invalid key for an owner commitment");
  }
  return sha256Bytes(concat(OWNER_TAG, Uint8Array.of(KEY_CODES[keyType]), pubkey));
}

export function addressOwner(address) {
  if (!isValidAddress(address)) throw new OfflineError("invalid address");
  return addressToHash(address);
}

export class NoteOutput {
  constructor(value, kind, owner) { this.value = value; this.kind = kind; this.owner = owner; }
  toDict() { return { value: this.value, kind: this.kind, owner: this.owner }; }
}

export class OfflineTx {
  constructor({ chainHash, vaultId, inputNote, inputValue, outputs, requestId, version = VERSION }) {
    this.version = version; this.chainHash = chainHash; this.vaultId = vaultId;
    this.inputNote = inputNote; this.inputValue = inputValue; this.outputs = outputs; this.requestId = requestId;
  }

  body() {
    try {
      if (this.version !== VERSION) throw new OfflineError("unsupported offline transaction version");
      if (!(this.chainHash instanceof Uint8Array) || this.chainHash.length !== 32) throw new OfflineError("invalid offline transaction fields");
      if (!(typeof this.vaultId === "string" && /^[0-9a-f]{64}$/.test(this.vaultId))) throw new OfflineError("invalid offline transaction fields");
      if (!(this.inputNote instanceof Uint8Array) || this.inputNote.length !== 32) throw new OfflineError("invalid offline transaction fields");
      if (!(this.requestId instanceof Uint8Array) || this.requestId.length !== 16) throw new OfflineError("invalid offline transaction fields");
      if (!Array.isArray(this.outputs) || this.outputs.length < 1 || this.outputs.length > MAX_OUTPUTS) throw new OfflineError("invalid offline transaction fields");
      const value = toBigIntStrict(this.inputValue, 0n, MAX_VALUE, "input value");
      const head = concat(Uint8Array.of(this.version), this.chainHash, fromHex(this.vaultId), this.inputNote,
        u64be(value), Uint8Array.of(this.outputs.length));
      const outs = this.outputs.map((o) => concat(
        u64be(toBigIntStrict(o.value, 0n, MAX_VALUE, "output value")),
        Uint8Array.of(o.kind), o.owner));
      return concat(head, ...outs, this.requestId);
    } catch (e) {
      if (e instanceof OfflineError) throw new OfflineError(`offline transaction with invalid fields: ${e.message}`);
      throw new OfflineError("offline transaction with invalid fields");
    }
  }

  get txid() { return sha256Bytes(concat(TXID_TAG, this.body())); }
  signingMessage() { return concat(SIG_TAG, this.body()); }
  toBytes() { return this.body(); }

  static fromBytes(raw) {
    if (!(raw instanceof Uint8Array) || raw.length < HEAD_LEN + OUT_LEN + 16) throw new OfflineError("offline transaction too short");
    const ver = raw[0];
    if (ver !== VERSION) throw new OfflineError("unsupported offline transaction version");
    const ch = raw.slice(1, 33);
    const vid = toHex(raw.slice(33, 65));
    const note = raw.slice(65, 97);
    const value = readU64(raw, 97);
    const n = raw[105];
    if (!(n >= 1 && n <= MAX_OUTPUTS) || raw.length !== HEAD_LEN + n * OUT_LEN + 16) {
      throw new OfflineError("offline transaction with invalid size/outputs");
    }
    const outs = [];
    for (let i = 0; i < n; i++) {
      const off = HEAD_LEN + i * OUT_LEN;
      const v = readU64(raw, off);
      const kind = raw[off + 8];
      const owner = raw.slice(off + 9, off + 41);
      if (v <= 0n || v > MAX_VALUE || (kind !== KIND_NOTE && kind !== KIND_ADDRESS)) throw new OfflineError("invalid offline output");
      outs.push(new NoteOutput(v, kind, owner));
    }
    const tx = new OfflineTx({ chainHash: ch, vaultId: vid, inputNote: note, inputValue: value, outputs: outs,
      requestId: raw.slice(raw.length - 16), version: ver });
    if (tx.inputValue <= 0n || tx.inputValue > MAX_VALUE) throw new OfflineError("invalid input value");
    return tx;
  }
}

export function verifyDeviceSignature(keyType, pubkey, signature, message) {
  return keyType === "mldsa44" && verify(signature, message, pubkey);
}

export class Hop {
  constructor(tx, keyType, pubkey, signature, attestation = null) {
    this.tx = tx; this.keyType = keyType; this.pubkey = pubkey; this.signature = signature; this.attestation = attestation;
  }

  toDict() {
    return { tx: toHex(this.tx.toBytes()), key_type: this.keyType, pubkey: toHex(this.pubkey),
      sig: toHex(this.signature), att: this.attestation };
  }

  static fromDict(d) {
    requireKeys(d, ["tx", "key_type", "pubkey", "sig", "att"], "malformed hop");
    if (!(typeof d.key_type === "string" && d.key_type in KEY_CODES)) throw new OfflineError("invalid key type in the hop");
    if (!(typeof d.tx === "string" && /^[0-9a-f]*$/.test(d.tx))) throw new OfflineError("invalid hexadecimal field in the hop");
    if (!(typeof d.pubkey === "string" && /^[0-9a-f]*$/.test(d.pubkey) && d.pubkey.length === 2 * KEY_LENGTHS[d.key_type])) {
      throw new OfflineError("invalid hexadecimal field in the hop");
    }
    if (!(typeof d.sig === "string" && /^[0-9a-f]*$/.test(d.sig) && d.sig.length === 2 * SIG_LEN)) {
      throw new OfflineError("invalid hexadecimal field in the hop");
    }
    if (d.tx.length > 2 * TX_MAX_BYTES) throw new OfflineError("offline transaction too large");
    if (d.att !== null && (typeof d.att !== "object" || Array.isArray(d.att))) throw new OfflineError("malformed attestation");
    return new Hop(OfflineTx.fromBytes(fromHex(d.tx)), d.key_type, fromHex(d.pubkey), fromHex(d.sig), d.att);
  }
}

export class OfflinePayment {
  constructor(proof, slot, hops, leaf) { this.proof = proof; this.slot = slot; this.hops = hops; this.leaf = leaf; }

  toDict() { return { v: 2, proof: this.proof, slot: this.slot, hops: this.hops.map((h) => h.toDict()), leaf: this.leaf }; }
  toJSON() { return this.toDict(); }

  static fromDict(d) {
    requireKeys(d, ["v", "proof", "slot", "hops", "leaf"], "malformed offline payment");
    if (d.v !== 2) throw new OfflineError("malformed offline payment");
    for (const k of ["slot", "leaf"]) {
      if (typeof d[k] !== "number" || !Number.isInteger(d[k]) || d[k] < 0 || d[k] >= 65536) {
        throw new OfflineError("invalid index in the payment");
      }
    }
    if (!Array.isArray(d.hops) || d.hops.length < 1 || d.hops.length > MAX_HOPS
      || d.proof === null || typeof d.proof !== "object" || Array.isArray(d.proof)) {
      throw new OfflineError("invalid chain of hops");
    }
    return new OfflinePayment(d.proof, d.slot, d.hops.map(Hop.fromDict), d.leaf);
  }
}

export class SoftwareSigner {
  constructor(key, attestation = null) {
    this._key = key;
    this.keyType = "mldsa44";
    this.publicKey = key.pub ?? key.publicKey;
    this.attestation = attestation;
  }
  get publicHex() { return toHex(this.publicKey); }
  sign(message) { return this._key.sign ? this._key.sign(message) : pqSign(message, this._key.secretKey); }
}

function signWith(signer, message) {
  const sig = signer.sign(message);
  if (!(sig instanceof Uint8Array) || sig.length !== SIG_LEN) throw new OfflineError("invalid hop signature");
  return sig;
}

export function makeHop({ chainHash, vaultId, inputNote, inputValue, outputs, requestId, signer }) {
  const tx = new OfflineTx({ chainHash, vaultId, inputNote, inputValue, outputs, requestId });
  return new Hop(tx, signer.keyType, signer.publicKey, signWith(signer, tx.signingMessage()), signer.attestation ?? null);
}

export function spendRoot({ chainHash, vaultId, slot, cap, outputs, requestId, signer }) {
  return makeHop({ chainHash, vaultId, inputNote: rootNoteId(vaultId, slot), inputValue: cap, outputs, requestId, signer });
}

export function spendOutput(prevHop, index, { outputs, requestId, signer }) {
  const out = prevHop.tx.outputs[index];
  if (!out) throw new OfflineError("output index outside the previous hop");
  return makeHop({ chainHash: prevHop.tx.chainHash, vaultId: prevHop.tx.vaultId,
    inputNote: childNoteId(prevHop.tx.txid, index), inputValue: out.value, outputs, requestId, signer });
}

/** Chain verification used by consensus (`note_claim`) and by the offline verifier. */
export function verifyHopChain(hops, { chainHash, vaultId, slot, cap, rootKeyType, rootKeyCommitment, leaf }) {
  if (!Array.isArray(hops) || hops.length < 1 || hops.length > MAX_HOPS) throw new OfflineError("number of hops out of range");
  let expectedNote = rootNoteId(vaultId, slot);
  let expectedValue = cap;
  let ownerCommit = null;
  const links = [];
  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i], tx = hop.tx;
    if (toHex(tx.chainHash) !== toHex(chainHash) || tx.vaultId !== vaultId) throw new OfflineError("hop from another network or another vault");
    if (toHex(tx.inputNote) !== toHex(expectedNote) || tx.inputValue !== expectedValue) {
      throw new OfflineError("hop does not spend the expected note (broken chain or different value)");
    }
    if (tx.outputs.reduce((s, o) => s + o.value, 0n) !== tx.inputValue) throw new OfflineError("value is not conserved in the hop");
    let ownerOk;
    if (i === 0) {
      ownerOk = hop.keyType === rootKeyType && hop.keyType in KEY_CODES
        && hop.pubkey.length === KEY_LENGTHS[hop.keyType]
        && toHex(ownerCommitment(hop.keyType, hop.pubkey)) === rootKeyCommitment;
    } else {
      ownerOk = toHex(ownerCommitment(hop.keyType, hop.pubkey)) === toHex(ownerCommit);
    }
    if (!ownerOk) throw new OfflineError("the key that signed is not the owner of the spent note");
    if (!verifyDeviceSignature(hop.keyType, hop.pubkey, hop.signature, tx.signingMessage())) throw new OfflineError("invalid hop signature");
    links.push([toHex(tx.inputNote), toHex(tx.txid)]);
    if (i + 1 < hops.length) {
      const nxt = hops[i + 1].tx;
      let j = -1;
      for (let k = 0; k < tx.outputs.length; k++) {
        if (toHex(childNoteId(tx.txid, k)) === toHex(nxt.inputNote)) { j = k; break; }
      }
      if (j < 0 || tx.outputs[j].kind !== KIND_NOTE || tx.outputs[j].value !== nxt.inputValue) {
        throw new OfflineError("the next hop does not spend a note output of the previous hop");
      }
      expectedNote = nxt.inputNote; expectedValue = nxt.inputValue; ownerCommit = tx.outputs[j].owner;
    }
  }
  const last = hops[hops.length - 1].tx;
  if (typeof leaf !== "number" || !Number.isInteger(leaf) || leaf < 0 || leaf >= last.outputs.length) {
    throw new OfflineError("leaf index outside the last hop");
  }
  return { leaf: last.outputs[leaf], leafId: childNoteId(last.txid, leaf), links };
}
