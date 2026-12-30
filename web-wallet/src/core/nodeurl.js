// Node address policy: https for any host; http only for localhost/private IP (test nodes).
export function isPrivateHost(host) {
  if (host === "localhost") return true;
  const parts = host.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p))) return false;
  const p = parts.map(Number);
  if (p.some((x) => x > 255)) return false;
  return p[0] === 10 || p[0] === 127 || (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31);
}

export function normalizeNodeUrl(raw) {
  const t = String(raw).trim().replace(/\/+$/, "");
  const m = /^(https?):\/\/([A-Za-z0-9.-]+)(:[0-9]{1,5})?$/.exec(t);
  if (!m) return null;
  if (m[1] === "http" && !isPrivateHost(m[2].toLowerCase())) return null;
  return t;
}
