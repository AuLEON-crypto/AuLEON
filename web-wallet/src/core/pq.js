// ML-DSA-44 (FIPS 204), the only signature scheme of protocol v3 (auleon/crypto/keys.py). @noble/post-quantum, pinned.
// keygen(seed32) is the FIPS 204 ML-DSA.KeyGen_internal(xi) and yields the same key as Python's MLDSA44PrivateKey.from_seed_bytes.
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

export const PUBKEY_LEN = 1312;
export const SIG_LEN = 2420;

export const keygen = (seed) => ml_dsa44.keygen(seed);                 // -> { publicKey, secretKey }
export const sign = (message, secretKey) => ml_dsa44.sign(message, secretKey);

/** Never throws: wrong lengths, malformed keys and bad signatures all give false (like keys.py verify_signature). */
export function verify(signature, message, publicKey) {
  if (publicKey.length !== PUBKEY_LEN || signature.length !== SIG_LEN) return false;
  try { return ml_dsa44.verify(signature, message, publicKey); } catch { return false; }
}
