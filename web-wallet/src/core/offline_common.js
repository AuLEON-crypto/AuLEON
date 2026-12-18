// Shared helpers for the offline protocol modules (binary codecs, strict validation, big-endian integers).
import { sha256 } from "@noble/hashes/sha256";
import { ascii, concat, equalBytes, fromHex, toHex } from "./bytes.js";
import { canonicalJson } from "./canonical.js";

export class OfflineError extends Error {
  constructor(message) { super(message); this.name = "OfflineError"; }
}

export const fail = (msg) => { throw new OfflineError(msg); };
export const assert = (cond, msg) => { if (!cond) fail(msg); };

export const sha256Bytes = (data) => sha256(data);
export const sha256Hex = (data) => toHex(sha256(data));
export const sha256OfJson = (obj) => sha256(concat(ascii(canonicalJson(obj))));

export const HEX_RE = /^[0-9a-f]*$/;
export const isHex = (s, len = null) => typeof s === "string" && HEX_RE.test(s) && (len == null || s.length === len);

export function requireHex(x, n, { allowEmpty = false, what = "hexadecimal field" } = {}) {
  if (allowEmpty && x === "") return x;
  if (!(typeof x === "string" && x.length === n && HEX_RE.test(x))) fail(`invalid ${what}`);
  return x;
}

export function requireInt(x, lo = 0, hi = 2 ** 63, what = "integer field") {
  if (typeof x === "bigint") {
    if (x < BigInt(lo) || x > BigInt(hi)) fail(`invalid ${what}`);
    return x;
  }
  if (typeof x !== "number" || !Number.isInteger(x) || x < lo || x > hi) fail(`invalid ${what}`);
  return x;
}

export function requireKeys(d, keys, what = "invalid structure") {
  if (d === null || typeof d !== "object" || Array.isArray(d)) fail(what);
  const got = Object.keys(d), want = [...keys];
  if (got.length !== want.length || !want.every((k) => Object.prototype.hasOwnProperty.call(d, k))) fail(what);
  return d;
}

/** Strict integer conversion used by binary formats and consensus math (BigInt). */
export function toBigIntStrict(v, lo = 0n, hi = (1n << 64n) - 1n, what = "integer") {
  let n;
  if (typeof v === "bigint") n = v;
  else if (typeof v === "number" && Number.isSafeInteger(v)) n = BigInt(v);
  else fail(`invalid ${what}`);
  if (n < lo || n > hi) fail(`invalid ${what}`);
  return n;
}

/** Accepts decimal strings from the API's parseJsonSafe (16+ digit integers) as well as numbers/BigInt. */
export function toBigIntApi(v, lo = 0n, hi = (1n << 64n) - 1n, what = "integer") {
  if (typeof v === "string" && /^[0-9]+$/.test(v)) v = BigInt(v);
  return toBigIntStrict(v, lo, hi, what);
}

export function toNumberStrict(v, lo = 0, hi = 2 ** 63, what = "integer") {
  if (typeof v === "bigint") {
    if (v < BigInt(lo) || v > BigInt(hi)) fail(`invalid ${what}`);
    return Number(v);
  }
  if (typeof v !== "number" || !Number.isInteger(v) || v < lo || v > hi) fail(`invalid ${what}`);
  return v;
}

export const u16be = (n) => {
  if (!Number.isInteger(n) || n < 0 || n > 65535) fail("invalid u16");
  return Uint8Array.of((n >>> 8) & 255, n & 255);
};
export const u32be = (n) => {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) fail("invalid u32");
  return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
};
export const u64be = (n) => {
  const v = toBigIntStrict(n, 0n, (1n << 64n) - 1n, "u64");
  const out = new Uint8Array(8);
  let x = v;
  for (let i = 7; i >= 0; i--) { out[i] = Number(x & 255n); x >>= 8n; }
  return out;
};
export const readU16 = (b, off = 0) => (b[off] << 8) | b[off + 1];
export const readU64 = (b, off = 0) => {
  let n = 0n;
  for (let i = 0; i < 8; i++) n = (n << 8n) | BigInt(b[off + i]);
  return n;
};

export { ascii, concat, equalBytes, fromHex, toHex, canonicalJson };

/** UTF-8 helpers for offline JSON payloads (frames, requests, payments). */
export const utf8Encode = (s) => new TextEncoder().encode(s);
export const utf8Decode = (b) => new TextDecoder("utf-8", { fatal: true }).decode(b);

/** JSON serializer that keeps BigInt values as raw JSON integers (used for proof/payment transport). */
export function stringifyJsonBig(v) {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean": return v ? "true" : "false";
    case "bigint": return v.toString();
    case "number":
      if (!Number.isFinite(v)) fail("invalid number");
      return Number.isInteger(v) ? String(v) : JSON.stringify(v);
    case "string": return JSON.stringify(v);
    case "object": {
      if (Array.isArray(v)) return "[" + v.map(stringifyJsonBig).join(",") + "]";
      return "{" + Object.keys(v).filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + stringifyJsonBig(v[k])).join(",") + "}";
    }
    default: fail("unsupported JSON type");
  }
}

/** JSON parser that keeps integers with more than 15 digits exact (as BigInt). */
export function parseJsonBig(text) {
  let i = 0;
  const s = String(text);
  const ws = () => { while (i < s.length && /\s/.test(s[i])) i++; };
  const parseString = () => {
    const start = i;
    i++;
    while (i < s.length) {
      if (s[i] === "\\") { i += 2; continue; }
      if (s[i] === '"') { i++; return JSON.parse(s.slice(start, i)); }
      i++;
    }
    fail("unterminated string");
  };
  const parseValue = () => {
    ws();
    const c = s[i];
    if (c === "{") {
      i++; const o = {}; ws();
      if (s[i] === "}") { i++; return o; }
      for (;;) {
        ws(); const k = parseString(); ws();
        if (s[i++] !== ":") fail("malformed JSON");
        o[k] = parseValue(); ws();
        if (s[i] === ",") { i++; continue; }
        if (s[i] === "}") { i++; return o; }
        fail("malformed JSON");
      }
    }
    if (c === "[") {
      i++; const a = []; ws();
      if (s[i] === "]") { i++; return a; }
      for (;;) {
        a.push(parseValue()); ws();
        if (s[i] === ",") { i++; continue; }
        if (s[i] === "]") { i++; return a; }
        fail("malformed JSON");
      }
    }
    if (c === '"') return parseString();
    if (s.startsWith("true", i)) { i += 4; return true; }
    if (s.startsWith("false", i)) { i += 5; return false; }
    if (s.startsWith("null", i)) { i += 4; return null; }
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(s.slice(i));
    if (!m) fail("malformed JSON");
    i += m[0].length;
    if (m[2] || m[3]) return Number(m[0]);
    return m[0].replace("-", "").length > 15 ? BigInt(m[0]) : Number(m[0]);
  };
  const out = parseValue();
  ws();
  if (i !== s.length) fail("trailing data in JSON");
  return out;
}
