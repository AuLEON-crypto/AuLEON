// auln3… addresses (auleon/crypto/address.py): base32(SHA-256("AULN-PK-V3" ‖ scheme ‖ pubkey) ‖ checksum(4)).
// The address commits to the FULL 256-bit hash (v2 truncated it to 160 bits).
import { sha256 } from "@noble/hashes/sha256";
import { ascii, concat, equalBytes } from "./bytes.js";
import { b32decode, b32encode } from "./base32.js";
import { PUBKEY_LEN } from "./pq.js";

export const PREFIX = "auln3";
const HASH_LEN = 32, SCHEME_MLDSA44 = 1;

const checksum = (h) => sha256(concat(ascii("AULN-ADDR-V3"), h)).slice(0, 4);
const encode = (h) => PREFIX + b32encode(concat(h, checksum(h)));

export function addressFromPubkey(pub) {
  if (pub.length !== PUBKEY_LEN) throw new Error("public key must be 1312 bytes (ML-DSA-44)");
  return encode(sha256(concat(ascii("AULN-PK-V3"), Uint8Array.of(SCHEME_MLDSA44), pub)));
}

/** 32-byte address hash -> canonical auln3 address (auleon/crypto/address.py address_from_hash). */
export function addressFromHash(h) {
  if (!(h instanceof Uint8Array) || h.length !== HASH_LEN) throw new Error("hash must be 32 bytes");
  return encode(h);
}

/** Canonical auln3 address -> its 32-byte hash. Throws on an invalid address. */
export function addressToHash(addr) {
  if (!isValidAddress(addr)) throw new Error("invalid address");
  return b32decode(addr.slice(PREFIX.length)).slice(0, HASH_LEN);
}

/** Only the canonical form is valid (lowercase, correct checksum, no leftover bits). */
export function isValidAddress(addr) {
  if (typeof addr !== "string" || !addr.startsWith(PREFIX)) return false;
  const raw = b32decode(addr.slice(PREFIX.length));
  if (!raw || raw.length !== HASH_LEN + 4) return false;
  const h = raw.slice(0, HASH_LEN);
  if (!equalBytes(raw.slice(HASH_LEN), checksum(h))) return false;
  return encode(h) === addr;
}
