// Password-encrypted seed (scrypt N=2^16 + AES-256-GCM; keystores written with N=2^15 by rc1 still open).
// The seed only exists in memory while the wallet is unlocked; localStorage only ever holds the encrypted blob.
import { scryptAsync } from "@noble/hashes/scrypt";
import { ascii } from "./core/bytes.js";

const AAD = ascii("AULN-WEB-KEYSTORE-V1");
export const MIN_PASSWORD_LEN = 8;
const KDF = { n: 2 ** 16, r: 8, p: 1 };      // browser budget (~1-2 s); the CLI uses 2^17
const KDF_MAX_N = 2 ** 18;           // a crafted keystore cannot demand more than ~256 MiB

const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function aesKey(password, salt, { n, r, p }) {
  const raw = await scryptAsync(ascii(password.normalize("NFKC")), salt, { N: n, r, p, dkLen: 32, maxmem: 256 * n * r + (1 << 20) });
  return globalThis.crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function encryptSeed(seed, password) {
  if (password.length < MIN_PASSWORD_LEN) throw new Error(`use a password with ${MIN_PASSWORD_LEN} or more characters`);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(password, salt, KDF);
  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, key, seed));
  return JSON.stringify({ v: 1, kdf: "scrypt", ...KDF, salt: b64(salt), iv: b64(iv), ct: b64(ct) });
}

/** Throws Error("wrong password or corrupted keystore") on any failure (GCM authenticates the data). */
export async function decryptSeed(blob, password) {
  let o;
  try { o = JSON.parse(blob); } catch { throw new Error("corrupted keystore"); }
  if (o?.v !== 1 || o.kdf !== "scrypt" || !Number.isInteger(o.n) || o.n < 2 ** 12 || o.n > KDF_MAX_N || o.r !== 8 || o.p !== 1) throw new Error("unsupported keystore");
  try {
    const key = await aesKey(password, unb64(o.salt), o);
    const seed = new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(o.iv), additionalData: AAD }, key, unb64(o.ct)));
    if (seed.length !== 32) throw new Error("bad length");
    return seed;
  } catch { throw new Error("wrong password or corrupted keystore"); }
}
