// Web-wallet transport formats for offline requests/payments (JSON over QR frames, camera or paste).
// Transport only: nothing is trusted until the offline verifier checks it.
import { isValidAddress } from "./address.js";
import { chainIdHash } from "./offline_voucher.js";
import { OfflineError, parseJsonBig, stringifyJsonBig, utf8Decode, utf8Encode } from "./offline_common.js";
import { encodeFrames, FrameAssembler, DEFAULT_MAX_CHARS as QR_MAX_CHARS } from "./frames.js";
export { QR_MAX_CHARS };

export const REQUEST_KIND = "offline-request";
export const VOUCHER_KIND = "offline-voucher";

export function makeOfflineRequest({ chainId, address, ownerCommitment, requestId, amount = null }) {
  if (!isValidAddress(address)) throw new OfflineError("invalid receiver address");
  if (!/^[0-9a-f]{64}$/.test(ownerCommitment ?? "")) throw new OfflineError("invalid owner commitment");
  if (!(requestId instanceof Uint8Array) || requestId.length !== 16) throw new OfflineError("invalid request_id");
  const req = {
    v: 2, kind: REQUEST_KIND, chain_id_hash: Array.from(chainIdHash(chainId), (b) => b.toString(16).padStart(2, "0")).join(""),
    address, owner_commitment: ownerCommitment, request_id: Array.from(requestId, (b) => b.toString(16).padStart(2, "0")).join(""),
  };
  if (amount != null && String(amount).trim()) req.amount = String(amount).trim();
  return req;
}

export function parseOfflineRequest(input) {
  const o = typeof input === "string" ? parseJsonBig(input) : input;
  if (!o || typeof o !== "object" || Array.isArray(o) || o.v !== 2 || o.kind !== REQUEST_KIND) {
    throw new OfflineError("not an offline payment request");
  }
  if (!(typeof o.chain_id_hash === "string" && /^[0-9a-f]{64}$/.test(o.chain_id_hash))) throw new OfflineError("invalid request chain hash");
  if (!isValidAddress(o.address)) throw new OfflineError("invalid request address");
  if (!(typeof o.owner_commitment === "string" && /^[0-9a-f]{64}$/.test(o.owner_commitment))) throw new OfflineError("invalid request key commitment");
  if (!(typeof o.request_id === "string" && /^[0-9a-f]{32}$/.test(o.request_id))) throw new OfflineError("invalid request_id");
  if (o.amount != null && typeof o.amount !== "string") throw new OfflineError("invalid request amount");
  return {
    chainIdHash: o.chain_id_hash, address: o.address, ownerCommitment: o.owner_commitment,
    requestId: o.request_id, amount: o.amount ?? null,
  };
}

export function makeVoucherEnvelope(voucher, proof) {
  return { v: 2, kind: VOUCHER_KIND, voucher: voucher, proof };
}

/** Parses a JSON payment payload (note OfflinePayment dict or voucher envelope). */
export function parsePaymentPayload(input) {
  const o = typeof input === "string" ? parseJsonBig(input) : input;
  if (!o || typeof o !== "object" || Array.isArray(o)) throw new OfflineError("not an offline payment");
  if (o.kind === VOUCHER_KIND) {
    if (o.v !== 2 || typeof o.voucher !== "string" || !o.proof || typeof o.proof !== "object") {
      throw new OfflineError("malformed voucher payment");
    }
    return { kind: "voucher", voucher: o.voucher, proof: o.proof };
  }
  if ("hops" in o && "proof" in o && "slot" in o && "leaf" in o) {
    return { kind: "note", payment: o };
  }
  throw new OfflineError("unrecognised offline payment payload");
}

export function stringifyPayload(obj) { return stringifyJsonBig(obj); }
export function parsePayloadText(text) { return parseJsonBig(text); }

export function encodePayloadFrames(obj, { maxChars = QR_MAX_CHARS, id } = {}) {
  return encodeFrames(utf8Encode(stringifyJsonBig(obj)), { maxChars, id });
}

/** Structured diagnostic log for the browser console (tag AulnOffline). */
export function offlineLog(level, event, fields = {}) {
  const text = Object.entries(fields).map(([k, v]) => `${k}=${v}`).join(" ");
  const line = `[AulnOffline] ${event}${text ? " " + text : ""}`;
  try { (level === "warn" ? console.warn : console.info).call(console, line); } catch { /* ignore */ }
}

/** Reassembles pasted AULN1 frames (legacy WFX1 accepted) (one per line or whitespace separated) into the parsed JSON payload. */
export function decodeFramesText(text) {
  const lines = String(text).split(/\s+/).map((s) => s.trim()).filter(Boolean);
  if (!lines.length) throw new OfflineError("no frames to import");
  const a = new FrameAssembler();
  let res;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    res = a.add(line);
    if (res.rejected) {
      offlineLog("warn", "frames_import_rejected", { line: i + 1, reason: res.reason,
        have: res.have, total: res.total, rejected: a.rejectedCount });
      continue;
    }
    if (res.done || (i + 1) % 10 === 0 || i === lines.length - 1) {
      offlineLog("info", res.duplicate ? "frames_import_duplicate" : "frames_import_progress",
        { line: i + 1, index: res.index + 1, have: res.have, total: res.total, duplicates: a.duplicates });
    }
  }
  if (!res || !res.done) {
    const missing = a.missingIndices().join(",");
    const reason = a.lastError ? ` — ${a.lastError}` : "";
    offlineLog("warn", "frames_import_incomplete", { have: a.have, total: a.total, missing, reason: a.lastError || "incomplete" });
    throw new OfflineError(`incomplete frames: have ${a.have} of ${a.total}${missing ? ` (missing: ${missing})` : ""}${reason}`);
  }
  return parseJsonBig(utf8Decode(res.payload));
}

export function decodeFramePayload(payloadBytes) {
  return parseJsonBig(utf8Decode(payloadBytes));
}

/** Imports either a single JSON payload or a block of AULN1/WFX1 frames. */
export function importPayloadText(text) {
  const t = String(text ?? "").trim();
  if (!t) throw new OfflineError("paste a payment JSON or AULN1 frames");
  if (t.startsWith("AULN1.") || t.startsWith("WFX1.")) return decodeFramesText(t);
  return parseJsonBig(t);
}
