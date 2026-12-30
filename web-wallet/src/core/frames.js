// Framing for payloads that do not fit in ONE QR code (a vault proof alone is ~5-12 KB): split into numbered frames for an
// animated QR, or for BLE/NFC chunks, and reassemble them in any order, with duplicates and a corrupted-frame check.
// Pure functions, no dependencies. This is TRANSPORT ONLY: the payload is verified by the offline verifier, never trusted here.
//
// frame text  = "AULN1" (legacy "WFX1" is still accepted on parse) "." <id:8 hex> "." <index> "." <total> "." <crc32:8 hex of the whole payload> "." <base64url chunk>
// A frame is plain ASCII, so it fits QR alphanumeric/byte mode and BLE writes alike.
const PREFIX = "AULN1";
const LEGACY_PREFIX = "WFX1";
export const MAX_FRAMES = 512;
// QR chunk size in characters. 480-char byte-mode QRs are very dense and hard to scan from a phone
// screen; 320 chars keeps each QR around version 13-14 while adding only a few frames (the 32-char
// header is fixed, so the per-frame overhead stays ~10%). Readers accept any chunk size.
export const DEFAULT_MAX_CHARS = 320;
const B64 = /^[A-Za-z0-9_-]*$/;

const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
export function crc32(bytes) { let c = 0xffffffff; for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

export function b64urlEncode(bytes) { return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
export function b64urlDecode(s) {
  if (!B64.test(s) || s.length % 4 === 1) throw new Error("invalid frame data");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const hex8 = (n) => (n >>> 0).toString(16).padStart(8, "0");

/** Splits `payload` (Uint8Array) into frames of at most `maxChars` characters each (QR: ~300-600 per frame reads fast; BLE: use the MTU). */
export function encodeFrames(payload, { maxChars = DEFAULT_MAX_CHARS, id } = {}) {
  if (!(payload instanceof Uint8Array) || payload.length === 0) throw new Error("empty payload");
  const crc = hex8(crc32(payload));
  const fid = id ?? crc;                                   // the id groups frames of one payload; the CRC makes collisions harmless
  if (!/^[0-9a-f]{8}$/.test(fid)) throw new Error("invalid id");
  const overhead = `${PREFIX}.${fid}.${MAX_FRAMES}.${MAX_FRAMES}.${crc}.`.length;
  const room = Math.floor(((maxChars - overhead) * 3) / 4);        // payload bytes per frame
  if (room < 16) throw new Error("frames too small");
  const total = Math.ceil(payload.length / room);
  if (total > MAX_FRAMES) throw new Error(`payload needs ${total} frames (max ${MAX_FRAMES}): send it over BLE/NFC`);
  return Array.from({ length: total }, (_, i) => `${PREFIX}.${fid}.${i}.${total}.${crc}.${b64urlEncode(payload.subarray(i * room, (i + 1) * room))}`);
}

export function parseFrame(text) {
  const raw = String(text).trim();
  const p = raw.split(".");
  if (p.length !== 6) throw new Error("not a AuLEØN frame (expected 6 dot-separated fields)");
  if (p[0] !== PREFIX && p[0] !== LEGACY_PREFIX) throw new Error("not a AuLEØN frame (unknown prefix)");
  if (!/^[0-9a-f]{8}$/.test(p[1])) throw new Error("not a AuLEØN frame (invalid batch id)");
  if (!/^[0-9a-f]{8}$/.test(p[4])) throw new Error("not a AuLEØN frame (invalid CRC field)");
  const index = Number(p[2]), total = Number(p[3]);
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || total > MAX_FRAMES || index < 0 || index >= total) throw new Error("invalid frame numbering");
  return { id: p[1], index, total, crc: p[4], data: b64urlDecode(p[5]) };
}

/** Collects frames (any order, repeats allowed). Bad frames are rejected without discarding progress. */
export class FrameAssembler {
  constructor() { this.reset(); }
  reset() {
    this.id = null; this.total = 0; this.crc = null; this.parts = new Map();
    this.duplicates = 0; this.rejectedCount = 0; this.lastIndex = -1; this.lastError = null;
    this.expectedChunkSize = -1;
  }
  get progress() { return this.total ? this.parts.size / this.total : 0; }
  get complete() { return this.total > 0 && this.parts.size === this.total; }
  get have() { return this.parts.size; }
  missingIndices() {
    if (!this.total) return [];
    const out = [];
    for (let i = 0; i < this.total; i++) if (!this.parts.has(i)) out.push(i);
    return out;
  }
  reject(index, reason) {
    this.rejectedCount++;
    this.lastError = reason;
    return { done: false, rejected: true, have: this.parts.size, total: this.total, index,
      message: reason, reason };
  }
  finish(duplicate, index) {
    const size = [...this.parts.values()].reduce((n, d) => n + d.length, 0);
    const out = new Uint8Array(size);
    let o = 0;
    for (let i = 0; i < this.total; i++) { out.set(this.parts.get(i), o); o += this.parts.get(i).length; }
    const got = hex8(crc32(out));
    if (got !== this.crc) {
      return this.reject(index,
        `the received payload is corrupted (checksum CRC32 mismatch: expected ${this.crc}, got ${got}): press Reset and scan again`);
    }
    return { done: true, have: this.parts.size, total: this.total, duplicate, rejected: false, index, payload: out,
      message: "batch complete" };
  }
  /** Returns `{ done, rejected, have, total, duplicate, index, message }` or `{ done: true, payload }`. Never throws for bad input. */
  add(text) {
    let f;
    try { f = parseFrame(text); } catch (e) { return this.reject(-1, e?.message || "invalid frame"); }
    this.lastIndex = f.index;
    if (f.data.length === 0) return this.reject(f.index, `frame ${f.index + 1}/${f.total} has empty data`);
    if (this.id === null) {
      this.id = f.id; this.total = f.total; this.crc = f.crc; this.parts = new Map();
      this.duplicates = 0; this.rejectedCount = 0; this.lastError = null; this.expectedChunkSize = -1;
    } else if (f.id !== this.id || f.total !== this.total || f.crc !== this.crc) {
      return this.reject(f.index,
        `ignored frame from another payload (batch ${f.id}/${f.total} vs active ${this.id}/${this.total})`);
    }
    const isLast = f.index === this.total - 1;
    if (!isLast) {
      if (this.expectedChunkSize > 0 && f.data.length !== this.expectedChunkSize) {
        return this.reject(f.index,
          `inconsistent chunk size at frame ${f.index + 1}/${this.total}: expected ${this.expectedChunkSize} bytes, got ${f.data.length}`);
      }
      if (this.expectedChunkSize < 0) {
        const last = this.parts.get(this.total - 1);
        if (last && last.length > f.data.length) {
          return this.reject(f.index,
            `inconsistent chunk size at frame ${f.index + 1}/${this.total}: ${f.data.length} bytes is smaller than the already received last frame (${last.length} bytes)`);
        }
        this.expectedChunkSize = f.data.length;
      }
    } else if (this.expectedChunkSize > 0 && f.data.length > this.expectedChunkSize) {
      return this.reject(f.index,
        `inconsistent chunk size at last frame ${f.index + 1}/${this.total}: expected at most ${this.expectedChunkSize} bytes, got ${f.data.length}`);
    }
    const prev = this.parts.get(f.index);
    let duplicate = false;
    if (prev) {
      if (prev.length !== f.data.length || prev.some((b, i) => b !== f.data[i])) {
        return this.reject(f.index,
          `conflicting copy of frame ${f.index + 1}/${this.total} ignored (keeping the first received copy)`);
      }
      this.duplicates++;
      duplicate = true;
    } else {
      this.parts.set(f.index, f.data);
    }
    if (!this.complete) {
      return { done: false, rejected: false, have: this.parts.size, total: this.total, duplicate, index: f.index,
        message: duplicate ? `duplicate frame ${f.index + 1}/${this.total} (${this.parts.size}/${this.total} received)`
          : `frame ${f.index + 1}/${this.total} received (${this.parts.size}/${this.total})` };
    }
    return this.finish(duplicate, f.index);
  }
}
