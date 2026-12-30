// Automatic node discovery for the web wallet.
// A browser cannot send UDP beacons, so the wallet probes the places where a node can be without the user typing a URL:
// the address stored in this browser, the page's own origin (when the wallet is served by a node), the usual local
// ports on the current host / localhost, and an optional same-origin `nodes.json` list published by the operator.
// No public host name is hard-coded here: no domain is invented.
import { normalizeNodeUrl } from "./nodeurl.js";

const LOCAL_PORTS = [8080, 8081];

function isLoopbackName(h) {
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

function looksPrivateHost(h) {
  if (isLoopbackName(h)) return true;
  const p = h.split(".");
  if (p.length !== 4 || !p.every((x) => /^\d{1,3}$/.test(x))) return false;
  const n = p.map(Number);
  if (n.some((x) => x > 255)) return false;
  return n[0] === 10 || n[0] === 127 || (n[0] === 192 && n[1] === 168) || (n[0] === 172 && n[1] >= 16 && n[1] <= 31);
}

/** Candidate node URLs, most specific first, without duplicates. `loc` defaults to the browser location. */
export function candidateNodes({ stored, loc = globalThis.location, extra = [] } = {}) {
  const out = [];
  const add = (u) => {
    if (!u) return;
    const n = normalizeNodeUrl(String(u));
    if (n && !out.includes(n)) out.push(n);
  };
  add(stored);
  for (const e of extra) add(e);
  if (loc && typeof loc === "object" && loc.origin && loc.origin !== "null") add(loc.origin);
  const host = loc?.hostname;
  if (host) {
    const scheme = loc.protocol === "https:" ? "https:" : "http:";
    if (isLoopbackName(host) || looksPrivateHost(host)) {
      for (const port of LOCAL_PORTS) add(`${scheme}//${host}:${port}`);
    }
    // if the page is served over https by a node, its origin is already above; a sibling port is not guessed on public hosts
  }
  for (const port of LOCAL_PORTS) add(`http://127.0.0.1:${port}`);
  for (const port of LOCAL_PORTS) add(`http://localhost:${port}`);
  add("http://[::1]:8080");
  return out;
}

/** Optional operator-provided list of node URLs at `<origin>/nodes.json` (same origin only). Failures are ignored. */
export async function fetchNodeList(origin, { fetchImpl = (...a) => globalThis.fetch(...a), timeoutMs = 2000 } = {}) {
  if (!origin || origin === "null") return [];
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${origin}/nodes.json`, { signal: ctl.signal, cache: "no-store" });
    if (!res.ok) return [];
    const arr = await res.json();
    return Array.isArray(arr) ? arr.filter((x) => typeof x === "string").slice(0, 20) : [];
  } catch {
    return [];
  } finally { clearTimeout(timer); }
}

/** Probes one URL: returns { url, status } when it is a AuLEØN node with a compatible chain_id, else null. */
export async function probeNode(url, { fetchImpl = (...a) => globalThis.fetch(...a), timeoutMs = 2500, chainId = null } = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${url}/api/status`, { signal: ctl.signal, cache: "no-store" });
    if (!res.ok) return null;
    const st = await res.json();
    if (!st || typeof st !== "object" || typeof st.chain_id !== "string" || typeof st.height !== "number") return null;
    if (chainId && st.chain_id !== chainId) return { url, status: st, wrongNetwork: true };
    return { url, status: st };
  } catch {
    return null;
  } finally { clearTimeout(timer); }
}

/** Probes candidates in parallel and returns the first compatible node (preferring `chainId` when known), or null. */
export async function discoverNode(candidates, { fetchImpl, timeoutMs = 2500, chainId = null } = {}) {
  const list = [...new Set(candidates)];
  const results = await Promise.all(list.map((u) => probeNode(u, { fetchImpl, timeoutMs, chainId })));
  const ok = results.filter(Boolean);
  const compatible = ok.find((r) => !r.wrongNetwork);
  if (compatible) return compatible;
  if (ok.length) return ok[0];                     // reachable, but on another network: caller decides (chain mismatch guard)
  return null;
}

/** Real connection/sync state shown in the UI, derived from the node status and the last error. */
export function connectionState(status, error = null) {
  if (error) {
    const kind = error.kind ?? (error.name === "AbortError" ? "timeout" : "network");
    return { state: "offline", label: kind === "timeout" ? "node timeout" : "node unreachable", detail: error.message ?? String(error) };
  }
  if (!status) return { state: "connecting", label: "connecting…", detail: "" };
  const syncing = status.syncing === true || status.sync_state === "syncing";
  const peers = Number(status.peers ?? status.network?.outbound ?? 0) + Number(status.network?.inbound ?? 0);
  if (syncing) return { state: "syncing", label: `syncing · height ${status.height}`, detail: `${peers} peer(s)` };
  if (status.sync_state === "isolated" || (status.peers === 0 && peers === 0)) {
    return { state: "isolated", label: `no peers · height ${status.height}`, detail: "waiting for the network" };
  }
  return { state: "online", label: `online · synced · height ${status.height}`, detail: `${peers} peer(s)` };
}
