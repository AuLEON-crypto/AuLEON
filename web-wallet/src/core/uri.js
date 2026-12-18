// Payment links: "auleon:<address>?amount=<AULN>" (the QR code of a request). A bare address is also accepted.
import { isValidAddress } from "./address.js";
import { parseUnits } from "./units.js";

export function buildPaymentUri(address, amountText) {
  if (!isValidAddress(address)) throw new Error("invalid address");
  const a = amountText ? parseUnits(amountText) : null;
  if (amountText && (a == null || a <= 0n)) throw new Error("invalid amount");
  return `auleon:${address}` + (amountText ? `?amount=${String(amountText).trim().replace(",", ".")}` : "");
}

/** -> { address, amount: string|null } or null if it is not a valid address / payment link. Never throws. */
export function parsePaymentUri(text) {
  const t = String(text ?? "").trim();
  const m = /^(?:auleon:)?(auln3[a-z2-7]+)(?:\?(.*))?$/.exec(t);
  if (!m || !isValidAddress(m[1])) return null;
  let amount = null;
  if (m[2]) {
    for (const part of m[2].split("&")) {
      const [k, v = ""] = part.split("=");
      if (k === "amount") {
        const u = parseUnits(v);
        if (u == null || u <= 0n) return null;                 // a link with a garbled amount is rejected, never guessed
        amount = v.replace(",", ".");
      }
    }
  }
  return { address: m[1], amount };
}
