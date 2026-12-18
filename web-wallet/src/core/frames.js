// Framing for payloads that do not fit in ONE QR code (a vault proof alone is ~5-12 KB): split into numbered frames for an
// animated QR, or for BLE/NFC chunks, and reassemble them in any order, with duplicates and a corrupted-frame check.
// Pure functions, no dependencies. This is TRANSPORT ONLY: the payload is verified by the offline verifier, never trusted here.
//
// frame text  = "WFX1" "." <id:8 hex> "." <index> "." <total> "." <crc32:8 hex of the whole payload> "." <base64url chunk>
// A frame is plain ASCII, so it fits QR alphanumeric/byte mode and BLE writes alike.
const PREFIX = "WFX1";
export const MAX_FRAMES = 512;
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
export function encodeFrames(payload, { maxChars = 400, id } = {}) {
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
  const p = String(text).trim().split(".");
  if (p.length !== 6 || p[0] !== PREFIX || !/^[0-9a-f]{8}$/.test(p[1]) || !/^[0-9a-f]{8}$/.test(p[4])) throw new Error("not a AuLEØN frame");
  const index = Number(p[2]), total = Number(p[3]);
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || total > MAX_FRAMES || index < 0 || index >= total) throw new Error("invalid frame numbering");
  return { id: p[1], index, total, crc: p[4], data: b64urlDecode(p[5]) };
}

/** Collects frames (any order, repeats allowed). Frames of a different payload are rejected, never mixed. */
export class FrameAssembler {
  constructor() { this.reset(); }
  reset() { this.id = null; this.total = 0; this.crc = null; this.parts = new Map(); }
  get progress() { return this.total ? this.parts.size / this.total : 0; }
  get complete() { return this.total > 0 && this.parts.size === this.total; }
  /** Returns `{ done: false, have, total }` or `{ done: true, payload }`. Throws on a frame that conflicts with the payload in progress or on a CRC failure. */
  add(text) {
    const f = parseFrame(text);
    if (this.id === null) { this.id = f.id; this.total = f.total; this.crc = f.crc; }
    else if (f.id !== this.id || f.total !== this.total || f.crc !== this.crc) throw new Error("this frame belongs to a different payload: reset to start over");
    const prev = this.parts.get(f.index);
    if (prev && (prev.length !== f.data.length || prev.some((b, i) => b !== f.data[i]))) throw new Error("conflicting copies of the same frame");
    this.parts.set(f.index, f.data);
    if (!this.complete) return { done: false, have: this.parts.size, total: this.total };
    const size = [...this.parts.values()].reduce((n, d) => n + d.length, 0);
    const out = new Uint8Array(size);
    let o = 0;
    for (let i = 0; i < this.total; i++) { out.set(this.parts.get(i), o); o += this.parts.get(i).length; }
    if (hex8(crc32(out)) !== this.crc) { this.reset(); throw new Error("the received payload is corrupted (checksum): scan again"); }
    return { done: true, payload: out };
  }
}
