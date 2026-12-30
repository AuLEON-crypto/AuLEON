// Deterministic HD wallet, compatible with auleon/wallet/hd.py (same recovery key, same addresses).
import { sha256 } from "@noble/hashes/sha256";
import { hkdf } from "@noble/hashes/hkdf";
import { keygen, sign } from "./pq.js";
import { ascii, concat, equalBytes, randomBytes, toHex } from "./bytes.js";
import { b32decode, b32encode } from "./base32.js";
import { addressFromPubkey } from "./address.js";

export const RECOVERY_PREFIX = "aulnk1-";
const tag = (seed) => sha256(concat(ascii("AULN-RECOVERY-V1"), seed)).slice(0, 4);

export function encodeRecoveryKey(seed) {
  if (seed.length !== 32) throw new Error("seed must be 32 bytes");
  const b32 = b32encode(concat(seed, tag(seed)));
  return RECOVERY_PREFIX + b32.match(/.{1,4}/g).join("-");
}

/** Tolerates hyphens, spaces and uppercase. Throws Error if invalid (typo etc.). */
export function decodeRecoveryKey(text) {
  const t = String(text).toLowerCase().replace(/[\s-]+/g, "");
  const prefix = RECOVERY_PREFIX.replace(/-+$/, "");
  if (!t.startsWith(prefix)) throw new Error("recovery key with invalid prefix");
  const body = t.slice(prefix.length);
  const raw = b32decode(body);
  if (!raw) throw new Error("malformed recovery key");
  if (raw.length !== 36 || b32encode(raw) !== body || !equalBytes(raw.slice(32), tag(raw.slice(0, 32)))) {
    throw new Error("invalid recovery key (typo?)");
  }
  return raw.slice(0, 32);
}

export class HdWallet {
  #master;
  #cache = new Map();

  constructor(master) {
    if (!(master instanceof Uint8Array) || master.length !== 32) throw new Error("master seed must be 32 bytes");
    this.#master = master.slice();
  }

  static generate() { return new HdWallet(randomBytes(32)); }
  static fromRecoveryKey(text) { return new HdWallet(decodeRecoveryKey(text)); }

  key(index) {
    if (!Number.isInteger(index) || index < 0 || index >= 2 ** 31) throw new Error("index out of range");
    let k = this.#cache.get(index);
    if (!k) {
      const idx = new Uint8Array(4);
      new DataView(idx.buffer).setUint32(0, index, false);
      const seed = hkdf(sha256, this.#master, ascii("AULN-HD-SALT-V1"), concat(ascii("AULN-HD-V1/"), idx), 32);
      const { publicKey: pub, secretKey } = keygen(seed);     // ML-DSA-44 key derived from the 32-byte seed
      k = { index, seed, secretKey, pub, pubHex: toHex(pub), address: addressFromPubkey(pub) };
      this.#cache.set(index, k);
    }
    return k;
  }

  address(index) { return this.key(index).address; }
  sign(index, message) { return sign(message, this.key(index).secretKey); }
  recoveryKey() { return encodeRecoveryKey(this.#master); }
  masterCopy() { return this.#master.slice(); }
}
