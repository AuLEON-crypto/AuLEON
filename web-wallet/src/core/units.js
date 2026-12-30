// 1 AULN = 10^8 units. Values are ALWAYS BigInt (max supply 10^16 exceeds Number.MAX_SAFE_INTEGER).
export const DECIMALS = 8;
export const ONE = 100_000_000n;
const MAX_I64 = (1n << 63n) - 1n;

/** "1,5" or "1.5" -> units (BigInt). null if invalid, negative, more than 8 decimals or above int64. */
export function parseUnits(text) {
  const t = String(text).trim().replace(",", ".");
  if (!/^[0-9]+(\.[0-9]{1,8})?$/.test(t)) return null;
  const [whole, frac = ""] = t.split(".");
  const v = BigInt(whole) * ONE + BigInt(frac.padEnd(DECIMALS, "0"));
  return v > MAX_I64 ? null : v;
}

export function formatUnits(units) {
  const u = BigInt(units);
  const neg = u < 0n;
  const a = neg ? -u : u;
  return (neg ? "-" : "") + `${a / ONE}.` + (a % ONE).toString().padStart(DECIMALS, "0");
}
