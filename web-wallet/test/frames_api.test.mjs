import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { FrameAssembler, crc32, encodeFrames, parseFrame, MAX_FRAMES } from "../src/core/frames.js";
import { NodeApi, NodeError, unreachableMessage } from "../src/core/api.js";

const rnd = (n, seed = 1) => { const a = new Uint8Array(n); let x = seed; for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) & 0x7fffffff; a[i] = x >> 8; } return a; };

test("crc32 known value", () => assert.equal(crc32(new TextEncoder().encode("123456789")), 0xcbf43926));

test("frames round-trip in any order with duplicates", () => {
  const payload = rnd(12000);
  const frames = encodeFrames(payload, { maxChars: 500 });
  assert.ok(frames.length > 20 && frames.every((f) => f.length <= 500 && /^[\x20-\x7e]+$/.test(f)));
  const shuffled = [...frames, frames[3], frames[0]].sort(() => 0.5 - Math.sin(frames.length));
  const a = new FrameAssembler();
  let res;
  for (const f of shuffled) { res = a.add(f); if (res.done) break; }
  assert.ok(res.done);
  assert.deepEqual(res.payload, payload);
});

test("corruption, mixing payloads, conflicts and garbage are rejected", () => {
  const p1 = rnd(3000, 1), p2 = rnd(3000, 2);
  const f1 = encodeFrames(p1, { maxChars: 600 }), f2 = encodeFrames(p2, { maxChars: 600 });
  const a = new FrameAssembler();
  a.add(f1[0]);
  assert.throws(() => a.add(f2[1]), /different payload/);
  const bad = f1.slice(); const last = bad[bad.length - 1];
  bad[bad.length - 1] = last.slice(0, -3) + (last.endsWith("AAA") ? "BBB" : "AAA");
  const b = new FrameAssembler();
  assert.throws(() => bad.forEach((f) => b.add(f)), /corrupted|invalid/);
  const c = new FrameAssembler(); c.add(f1[0]);
  const forged = f1[0].slice(0, -4) + (f1[0].endsWith("AAAA") ? "BBBB" : "AAAA");
  assert.throws(() => c.add(forged), /conflicting/);
  for (const g of ["", "x", "WFX1.zz.0.1.00000000.AA", "WFX1.00000000.5.2.00000000.AA", "WFX1.00000000.0.1.00000000.@@", `WFX1.00000000.0.${MAX_FRAMES + 1}.00000000.AA`]) assert.throws(() => parseFrame(g));
  assert.throws(() => encodeFrames(new Uint8Array(0)));
  assert.throws(() => encodeFrames(rnd(2_000_000), { maxChars: 400 }), /BLE\/NFC/);
});

async function withServer(handler, fn) {
  const srv = createServer(handler);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try { await fn(`http://127.0.0.1:${srv.address().port}`); } finally { srv.close(); }
}
const noSleep = () => Promise.resolve();

test("api: errors are classified, GETs retry on network failure, 429 backs off", async () => {
  await withServer((req, res) => { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify({ chain_id: "c", height: 3 })); }, async (base) => {
    assert.equal((await new NodeApi(base).call("GET", "/api/status", undefined, noSleep)).height, 3);
  });
  let n = 0;
  const flaky = (...a) => (++n < 3 ? Promise.reject(new TypeError("fetch failed")) : fetch(...a));
  await withServer((req, res) => res.end("{\"ok\":1}"), async (base) => {
    assert.equal((await new NodeApi(base, flaky).call("GET", "/x", undefined, noSleep)).ok, 1);
    assert.equal(n, 3);
  });
  n = 0;
  const dead = () => { n++; return Promise.reject(new TypeError("fetch failed")); };
  await assert.rejects(new NodeApi("http://127.0.0.1:9", dead).call("GET", "/x", undefined, noSleep), (e) => e instanceof NodeError && e.kind === "network" && /could not reach/.test(e.message));
  assert.equal(n, 3);
  n = 0;
  await assert.rejects(new NodeApi("http://127.0.0.1:9", dead).call("POST", "/api/tx", "{}", noSleep), (e) => e.kind === "network");
  assert.equal(n, 1);                                             // a submission is never silently retried
  let hits = 0;
  await withServer((req, res) => { hits++; res.statusCode = hits < 3 ? 429 : 200; res.setHeader("Retry-After", "1"); res.end(hits < 3 ? "{\"error\":\"request limit\"}" : "{\"ok\":2}"); }, async (base) => {
    assert.equal((await new NodeApi(base).call("GET", "/x", undefined, noSleep)).ok, 2);
  });
  await withServer((req, res) => { res.statusCode = 400; res.end("{\"error\":\"insufficient funds\"}"); }, async (base) => {
    await assert.rejects(new NodeApi(base).call("POST", "/api/tx", "{}", noSleep), (e) => e.kind === "http" && e.message === "insufficient funds");
  });
  await withServer((req, res) => { res.statusCode = 502; res.end("<html>bad gateway</html>"); }, async (base) => {
    await assert.rejects(new NodeApi(base).call("GET", "/x", undefined, noSleep), (e) => e.kind === "invalid" && /having problems/.test(e.message));
  });
  await withServer((req, res) => res.end("<html>hello</html>"), async (base) => {
    await assert.rejects(new NodeApi(base).call("GET", "/x", undefined, noSleep), (e) => /does not look like a AuLEØN node/.test(e.message));
  });
});

test("unreachable message explains mixed content and offline", () => {
  assert.match(unreachableMessage("http://node.example.org:8080", "https:", true), /https node URL/);
  assert.match(unreachableMessage("http://127.0.0.1:8080", "https:", true), /could not reach/);
  assert.match(unreachableMessage("https://n", "https:", false), /offline/);
});
