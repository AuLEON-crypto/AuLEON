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

test("corruption, mixing payloads, conflicts and garbage are rejected without losing progress", () => {
  const p1 = rnd(3000, 1), p2 = rnd(3000, 2);
  const f1 = encodeFrames(p1, { maxChars: 600 }), f2 = encodeFrames(p2, { maxChars: 600 });
  const a = new FrameAssembler();
  a.add(f1[0]);
  let r = a.add(f2[1]);
  assert.equal(r.rejected, true); assert.match(r.reason, /another payload/);
  assert.equal(a.have, 1); assert.equal(a.total, f1.length); assert.equal(a.rejectedCount, 1);
  // conflicting copy of a stored frame is ignored; first copy kept
  const forged = f1[0].slice(0, -4) + (f1[0].endsWith("AAAA") ? "BBBB" : "AAAA");
  r = a.add(forged);
  assert.equal(r.rejected, true); assert.match(r.reason, /conflicting copy/);
  assert.equal(a.have, 1); assert.equal(a.rejectedCount, 2);
  // invalid frame text / invalid base64 are rejected with a reason and keep progress
  r = a.add("garbage");
  assert.equal(r.rejected, true); assert.ok(r.reason.length > 0);
  r = a.add("AULN1.00000000.0.1.00000000.@@");
  assert.equal(r.rejected, true);
  assert.equal(a.have, 1);
  // inconsistent chunk size rejected (after a non-last frame fixed the expected size)
  const f3 = encodeFrames(rnd(2000, 3), { maxChars: 200 });
  const c = new FrameAssembler();
  c.add(f3[1]);                                            // sets expected chunk size
  const parts = f3[0].split(".");
  const short = `${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]}.${parts[4]}.${parts[5].slice(0, -2)}`;
  r = c.add(short);
  assert.equal(r.rejected, true); assert.match(r.reason, /inconsistent chunk size/);
  assert.equal(c.have, 1);
  // corrupted payload fails CRC but does not reset the collected parts
  const bad = f1.slice();
  const last = bad[bad.length - 1];
  bad[bad.length - 1] = last.slice(0, -4) + (last.endsWith("AAAA") ? "BBBB" : "AAAA");
  const b = new FrameAssembler();
  for (const f of bad) r = b.add(f);
  assert.equal(r.rejected, true); assert.match(r.reason, /checksum CRC32 mismatch/);
  assert.equal(b.complete, true); assert.equal(b.have, f1.length);
  b.reset(); assert.equal(b.have, 0); assert.equal(b.rejectedCount, 0);
  for (const g of ["", "x", "AULN1.zz.0.1.00000000.AA", "AULN1.00000000.5.2.00000000.AA", "AULN1.00000000.0.1.00000000.@@", `AULN1.00000000.0.${MAX_FRAMES + 1}.00000000.AA`]) assert.throws(() => parseFrame(g));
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

test("api: vaultProof hits the proof endpoint with confirmations and keeps large integers exact", async () => {
  const vid = "ab".repeat(32);
  let seenUrl = "";
  await withServer((req, res) => {
    seenUrl = req.url;
    res.setHeader("Content-Type", "application/json");
    res.end(`{"v":2,"slot":{"record":{"cap":123456789012345678}},"confirmations":6}`);
  }, async (base) => {
    const proof = await new NodeApi(base).vaultProof(vid, 1, 6);
    assert.equal(seenUrl, `/api/vault/${vid}/proof/1?confirmations=6`);
    assert.equal(typeof proof.slot.record.cap, "bigint");
    assert.equal(proof.slot.record.cap, 123456789012345678n);
  });
  const api = new NodeApi("http://127.0.0.1:9", () => Promise.reject(new Error("should not fetch")));
  await assert.rejects(api.vaultProof("xyz", 0), (e) => e instanceof NodeError && e.kind === "invalid");
  await assert.rejects(api.vaultProof(vid, -1), (e) => e instanceof NodeError && e.kind === "invalid");
  await assert.rejects(api.vaultProof(vid, 0, 64), (e) => e instanceof NodeError && e.kind === "invalid");
});

test("frames: legacy WFX1 is still accepted on parse and import; AULN1 is canonical", async () => {
  const { decodeFramesText, importPayloadText, encodePayloadFrames, offlineLog } = await import("../src/core/offline_transport.js");
  const obj = { v: 2, kind: "offline-request", address: "auln3test" };
  const frames = encodePayloadFrames(obj, { maxChars: 160 });
  assert.ok(frames.every((f) => f.startsWith("AULN1.")));
  const legacy = frames.map((f) => f.replace(/^AULN1\./, "WFX1."));
  assert.deepEqual(decodeFramesText(legacy.join("\n")), obj);
  assert.deepEqual(importPayloadText(legacy.join(" ")), obj);
});

test("frames: progress, duplicates, missing frames, conflicts and CRC failures are explained", async () => {
  const { encodePayloadFrames, decodeFramesText } = await import("../src/core/offline_transport.js");
  const obj = { v: 2, kind: "offline-request", hello: "world".repeat(80) };
  const frames = encodePayloadFrames(obj, { maxChars: 160 });
  assert.ok(frames.length >= 3);
  const a = new FrameAssembler();
  let r = a.add(frames[0]);
  assert.equal(r.have, 1); assert.equal(r.total, frames.length); assert.equal(r.duplicate, false); assert.equal(r.rejected, false);
  r = a.add(frames[0]);
  assert.equal(r.duplicate, true); assert.equal(a.duplicates, 1);
  assert.deepEqual(a.missingIndices(), Array.from({ length: frames.length - 1 }, (_, i) => i + 1));
  assert.throws(() => decodeFramesText(frames.slice(0, -1).join("\n")), /incomplete frames: have \d+ of \d+ \(missing: \d+\)/);
  // conflicting copy: rejected, first copy kept, progress intact
  const badCopy = frames[0].slice(0, -2) + (frames[0].endsWith("AA") ? "BB" : "AA");
  const b = new FrameAssembler(); b.add(frames[0]);
  r = b.add(badCopy);
  assert.equal(r.rejected, true); assert.match(r.reason, /conflicting copy/);
  assert.equal(b.total, frames.length); assert.equal(b.have, 1); assert.equal(b.rejectedCount, 1);
  // different payload ignored, active batch intact
  const other = encodePayloadFrames({ other: true }, { maxChars: 160 });
  const c = new FrameAssembler(); c.add(frames[0]);
  r = c.add(other[0]);
  assert.equal(r.rejected, true); assert.match(r.reason, /another payload/);
  assert.equal(c.total, frames.length); assert.equal(c.have, 1);
  // corrupted copy at an already-received index + missing frame + later correct frame still completes
  const d = new FrameAssembler();
  for (const f of frames.slice(0, -1)) d.add(f);
  const last = frames[frames.length - 1];
  const corruptedLast = last.slice(0, -4) + (last.endsWith("AAAA") ? "BBBB" : "AAAA");
  r = d.add(corruptedLast);
  assert.equal(r.rejected, true); assert.match(r.reason, /checksum CRC32 mismatch/);
  assert.equal(d.complete, true); assert.equal(d.have, frames.length);
  d.reset(); assert.equal(d.total, 0);
  // paste import skips rejected lines and completes when the correct copy appears later
  const mixed = [frames[0], frames[1], badCopy, ...frames.slice(1)];
  assert.deepEqual(decodeFramesText(mixed.join("\n")), obj);
});

test("frames: 62-frame batch survives out-of-order, duplicates, corruption, foreign frames and bad chunks", () => {
  // 13,300 bytes at 320 chars/frame (216 payload bytes per frame) => 62 frames.
  const payload = rnd(13_300, 42);
  const frames = encodeFrames(payload);
  assert.equal(frames.length, 62);
  assert.ok(frames.every((f) => f.startsWith("AULN1.") && f.length <= 320));
  const a = new FrameAssembler();
  const other = encodeFrames(rnd(500, 7), { maxChars: 160 });
  let res;
  const order = [...frames.keys()].reverse();
  order.forEach((i, n) => {
    if (n === 10) {
      const f = frames[61];
      const corrupt = f.slice(0, -2) + (f.endsWith("AA") ? "BB" : "AA");
      const r = a.add(corrupt);
      assert.equal(r.rejected, true); assert.match(r.reason, /conflicting copy/);
    }
    if (n === 20) {
      const r = a.add(other[0]);
      assert.equal(r.rejected, true); assert.match(r.reason, /another payload/);
    }
    if (n === 30) {
      const p = frames[i].split(".");
      const bad = `${p[0]}.${p[1]}.${p[2]}.${p[3]}.${p[4]}.@@@`;
      const r = a.add(bad);
      assert.equal(r.rejected, true);
    }
    res = a.add(frames[i]);
    if (n % 7 === 0) a.add(frames[i]);
  });
  assert.equal(res.done, true);
  assert.deepEqual(res.payload, payload);
  assert.equal(a.missingIndices().length, 0);
  assert.ok(a.rejectedCount >= 3);
  assert.ok(a.duplicates > 0);
});
