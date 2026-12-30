// Base32 RFC 4648, lowercase, no padding (like Python's base64.b32encode(...).lower().rstrip("=")).
const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

export function b32encode(data) {
  let out = "", buffer = 0, bits = 0;
  for (const b of data) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) { out += ALPHABET[(buffer >> (bits - 5)) & 31]; bits -= 5; }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}

/** null if there is a character outside the alphabet or an impossible length. The caller checks the canonical form. */
export function b32decode(s) {
  for (const c of s) if (!ALPHABET.includes(c)) return null;
  if ((s.length * 5) % 8 >= 5) return null;
  const out = [];
  let buffer = 0, bits = 0;
  for (const c of s) {
    buffer = (buffer << 5) | ALPHABET.indexOf(c);
    bits += 5;
    if (bits >= 8) { out.push((buffer >> (bits - 8)) & 0xff); bits -= 8; }
    buffer &= (1 << bits) - 1;
  }
  return Uint8Array.from(out);
}
