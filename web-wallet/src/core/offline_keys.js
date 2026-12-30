// Offline keys derived deterministically from the wallet master seed (recovery key restores them),
// in a dedicated namespace that never collides with online HD addresses.
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { keygen, sign as pqSign } from "./pq.js";
import { addressFromPubkey } from "./address.js";
import { ascii, concat, toHex, u32be } from "./offline_common.js";
import { SoftwareSigner, ownerCommitment } from "./offline_note.js";

export const KEY_TYPE = "mldsa44";
const SALT = ascii("AULN-HD-SALT-V1");
const INFO = ascii("AULN-OFFLINE-V1/");

export function deriveOfflineKey(master, index) {
  if (!(master instanceof Uint8Array) || master.length !== 32) throw new Error("master seed must be 32 bytes");
  if (!Number.isInteger(index) || index < 0 || index >= 2 ** 31) throw new Error("offline key index out of range");
  const seed = hkdf(sha256, master, SALT, concat(INFO, u32be(index)), 32);
  const { publicKey, secretKey } = keygen(seed);
  const key = {
    index, seed, secretKey, publicKey, pub: publicKey, keyType: KEY_TYPE,
    pubHex: toHex(publicKey), address: addressFromPubkey(publicKey),
    sign(message) { return pqSign(message, secretKey); },
  };
  key.commitment = toHex(ownerCommitment(KEY_TYPE, publicKey));
  key.signer = (attestation = null) => new SoftwareSigner(key, attestation);
  return key;
}

export class OfflineKeyring {
  constructor(master, nextIndex = 0) {
    this.master = master.slice();
    this.nextIndex = Number.isInteger(nextIndex) && nextIndex >= 0 ? nextIndex : 0;
    this._cache = new Map();
  }
  key(index) {
    if (!this._cache.has(index)) this._cache.set(index, deriveOfflineKey(this.master, index));
    return this._cache.get(index);
  }
  allocate() {
    const index = this.nextIndex++;
    return this.key(index);
  }
}
