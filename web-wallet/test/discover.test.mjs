import { test } from "node:test";
import assert from "node:assert/strict";
import { candidateNodes, discoverNode, probeNode, connectionState, fetchNodeList } from "../src/core/discover.js";

const status = (over = {}) => ({ chain_id: "auleon-test", symbol: "AULN", height: 12, peers: 2, version: "1.0.0",
  syncing: false, sync_state: "synced", network: { outbound: 1, inbound: 1 }, ...over });

function fakeFetch(map, calls = []) {
  return async (url) => {
    calls.push(url);
    const u = url.replace(/\/api\/status$/, "").replace(/\/nodes\.json$/, "");
    if (!(u in map)) throw new Error("unreachable");
    if (url.endsWith("nodes.json")) return { ok: true, json: async () => map[u] };
    const v = map[u];
    if (v === "timeout") { const e = new Error("aborted"); e.name = "AbortError"; throw e; }
    return { ok: true, json: async () => v };
  };
}

test("candidate nodes: stored first, no invented domains, local ports only on private/loopback hosts", () => {
  const loc = { origin: "https://wallet.example.org", hostname: "wallet.example.org", protocol: "https:" };
  const c = candidateNodes({ stored: "https://node.example.org", loc });
  assert.equal(c[0], "https://node.example.org");
  assert.ok(c.includes("https://wallet.example.org"));
  assert.ok(!c.some((u) => /\.example\.org:8080/.test(u)), "must not guess sibling ports on a public host");
  assert.ok(c.includes("http://127.0.0.1:8080"));
  const lan = candidateNodes({ stored: null, loc: { origin: "http://192.168.0.10:8080", hostname: "192.168.0.10", protocol: "http:" } });
  assert.ok(lan.includes("http://192.168.0.10:8081"));
  assert.ok(lan.includes("http://127.0.0.1:8080"));
  assert.equal(new Set(c).size, c.length);
});

test("discoverNode picks the first reachable compatible node and honours the expected chain_id", async () => {
  const calls = [];
  const f = fakeFetch({ "http://a": "timeout", "http://b": status(), "http://c": status({ chain_id: "other" }) }, calls);
  const r = await discoverNode(["http://a", "http://b", "http://c"], { fetchImpl: f, timeoutMs: 50, chainId: "auleon-test" });
  assert.equal(r.url, "http://b");
  assert.equal(r.status.chain_id, "auleon-test");
  assert.ok(calls.some((u) => u === "http://a/api/status"));
});

test("discoverNode returns null when nothing is reachable, and a wrong-network node when only that answers", async () => {
  assert.equal(await discoverNode(["http://x"], { fetchImpl: fakeFetch({}), timeoutMs: 50 }), null);
  const r = await discoverNode(["http://x"], { fetchImpl: fakeFetch({ "http://x": status({ chain_id: "other" }) }), timeoutMs: 50, chainId: "auleon-test" });
  assert.equal(r.wrongNetwork, true);
  assert.equal(r.url, "http://x");
});

test("probeNode rejects non-node responses", async () => {
  const f = async () => ({ ok: true, json: async () => ({ hello: "world" }) });
  assert.equal(await probeNode("http://z", { fetchImpl: f, timeoutMs: 50 }), null);
  const g = async () => ({ ok: false, json: async () => ({}) });
  assert.equal(await probeNode("http://z", { fetchImpl: g, timeoutMs: 50 }), null);
});

test("connectionState reports real states: connecting, online, syncing, isolated, offline", () => {
  assert.equal(connectionState(null).state, "connecting");
  assert.equal(connectionState(status()).state, "online");
  assert.equal(connectionState(status({ syncing: true, sync_state: "syncing" })).state, "syncing");
  assert.equal(connectionState(status({ peers: 0, sync_state: "isolated", network: { outbound: 0, inbound: 0 } })).state, "isolated");
  const off = connectionState(null, { kind: "network", message: "unreachable" });
  assert.equal(off.state, "offline");
  assert.match(off.label, /unreachable/);
  assert.match(connectionState(null, { name: "AbortError" }).label, /timeout/);
});

test("fetchNodeList reads an operator-provided same-origin list and ignores failures", async () => {
  const f = async (url) => ({ ok: true, json: async () => ["https://n1.example.org", 5, "https://n2.example.org"] });
  assert.deepEqual(await fetchNodeList("https://wallet.example.org", { fetchImpl: f }), ["https://n1.example.org", "https://n2.example.org"]);
  assert.deepEqual(await fetchNodeList("https://wallet.example.org", { fetchImpl: async () => { throw new Error("no"); } }), []);
  assert.deepEqual(await fetchNodeList(null, { fetchImpl: f }), []);
});
