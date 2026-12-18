import { test } from "node:test";
import assert from "node:assert/strict";
import { encryptSeed, decryptSeed } from "../src/keystore.js";
import { Store } from "../src/storage.js";
import { buildPaymentUri, parsePaymentUri } from "../src/core/uri.js";
import { randomBytes, toHex } from "../src/core/bytes.js";

import { readFileSync } from "node:fs";
const ADDR = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url))).keys[0].addr;

test("keystore round trip, wrong password, tampering", async () => {
  const seed = randomBytes(32);
  const blob = await encryptSeed(seed, "correct horse battery");
  assert.ok(!blob.includes(toHex(seed)));
  assert.equal(toHex(await decryptSeed(blob, "correct horse battery")), toHex(seed));
  await assert.rejects(decryptSeed(blob, "wrong password!!"), /wrong password/);
  const o = JSON.parse(blob); o.ct = o.ct.replace(/^./, (c) => (c === "A" ? "B" : "A"));
  await assert.rejects(decryptSeed(JSON.stringify(o), "correct horse battery"), /wrong password/);
  await assert.rejects(decryptSeed("not json", "x"), /corrupted/);
  await assert.rejects(decryptSeed(JSON.stringify({ ...JSON.parse(blob), n: 2 ** 30 }), "x"), /unsupported/);   // KDF cost cannot be inflated
  await assert.rejects(encryptSeed(seed, "short"), /8 or more/);
});

test("every encryption uses a fresh salt and iv", async () => {
  const seed = randomBytes(32), a = JSON.parse(await encryptSeed(seed, "password123")), b = JSON.parse(await encryptSeed(seed, "password123"));
  assert.notEqual(a.salt, b.salt); assert.notEqual(a.iv, b.iv); assert.notEqual(a.ct, b.ct);
});

test("store persists and wipes", () => {
  const mem = new Map();
  const s = new Store({ getItem: (k) => mem.get(k) ?? null, setItem: (k, v) => mem.set(k, v), removeItem: (k) => mem.delete(k) });
  assert.equal(s.hasWallet(), false); assert.equal(s.nextIndex, 0);
  s.keystore = "x"; s.nextIndex = 3; s.nodeUrl = "http://10.0.0.1:8080";
  s.addHistory({ txid: "a" }); s.addHistory({ txid: "b" });
  assert.equal(s.hasWallet(), true); assert.equal(s.nextIndex, 3); assert.deepEqual(s.history.map((h) => h.txid), ["b", "a"]);
  assert.equal(s.chainId, null); s.chainId = "net-1"; assert.equal(s.chainId, "net-1"); s.chainId = null; assert.equal(s.chainId, null);   // null must not become the string "null"
  s.chainId = "net-2";
  s.wipe(); assert.equal(s.hasWallet(), false); assert.deepEqual(s.history, []); assert.equal(mem.size, 0);
  mem.set("auln.history", "{broken"); assert.deepEqual(s.history, []);
});

test("payment URIs", () => {
  assert.deepEqual(parsePaymentUri(ADDR), { address: ADDR, amount: null });
  assert.deepEqual(parsePaymentUri(`auleon:${ADDR}?amount=1.5`), { address: ADDR, amount: "1.5" });
  assert.deepEqual(parsePaymentUri(`  auleon:${ADDR}?amount=2,25 `), { address: ADDR, amount: "2.25" });
  assert.equal(buildPaymentUri(ADDR, "1.5"), `auleon:${ADDR}?amount=1.5`);
  assert.equal(buildPaymentUri(ADDR, ""), `auleon:${ADDR}`);
  for (const bad of ["", "hello", "auleon:auln3abc", `auleon:${ADDR}?amount=abc`, `auleon:${ADDR}?amount=-1`, `auleon:${ADDR}?amount=0`, ADDR.slice(0, -1), null])
    assert.equal(parsePaymentUri(bad), null, String(bad));
  assert.throws(() => buildPaymentUri("bad", "1")); assert.throws(() => buildPaymentUri(ADDR, "x"));
});

import { NodeApi, NodeError, parseJsonSafe } from "../src/core/api.js";

const resp = (status, body, headers = {}) => ({ status, ok: status >= 200 && status < 300, headers: { get: (k) => headers[k] ?? null }, text: async () => JSON.stringify(body) });

test("API client retries on 429 and gives a clear error when it never recovers", async () => {
  let n = 0;
  const api = new NodeApi("http://x", async () => (++n < 3 ? resp(429, { error: "request limit" }, { "Retry-After": "0" }) : resp(200, { ok: 1 })));
  assert.deepEqual(await api.call("GET", "/a", undefined, async () => {}), { ok: 1 });
  assert.equal(n, 3);
  const always = new NodeApi("http://x", async () => resp(429, { error: "request limit" }));
  await assert.rejects(always.call("GET", "/a", undefined, async () => {}), /rate-limiting/);
});

test("API client: node errors, bad JSON, big integers", async () => {
  await assert.rejects(new NodeApi("http://x", async () => resp(400, { error: "invalid address" })).call("GET", "/a"), /invalid address/);
  await assert.rejects(new NodeApi("http://x", async () => ({ status: 200, ok: true, headers: { get: () => null }, text: async () => "<html>" })).call("GET", "/a"), NodeError);
  await assert.rejects(new NodeApi("http://x", async () => { throw new TypeError("fetch failed"); }).call("GET", "/a"), /could not reach/);
  const addr = new NodeApi("http://x", async () => ({ status: 200, ok: true, headers: { get: () => null },
    text: async () => '{"address":"a","balance":10000000000000001,"seen":true,"height":5,"utxos":[{"txid":"' + "a".repeat(64) + '","index":0,"value":10000000000000001,"spendable_at_height":0}]}' }));
  const info = await addr.address("a");
  assert.equal(info.balance, 10_000_000_000_000_001n); assert.equal(info.utxos[0].value, 10_000_000_000_000_001n);
  assert.equal(parseJsonSafe('{"s":"12345678901234567890"}').s, "12345678901234567890");
});
