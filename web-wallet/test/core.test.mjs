import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fromHex, toHex } from "../src/core/bytes.js";
import { HdWallet, decodeRecoveryKey } from "../src/core/hd.js";
import { isValidAddress } from "../src/core/address.js";
import { canonicalJson } from "../src/core/canonical.js";
import { buildPayment, feeOf, signingMessage, txidOf } from "../src/core/tx.js";
import { WalletEngine } from "../src/core/engine.js";
import { parseUnits, formatUnits } from "../src/core/units.js";
import { normalizeNodeUrl } from "../src/core/nodeurl.js";
import { verify } from "../src/core/pq.js";

const V = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url)));
const hd = () => new HdWallet(fromHex(V.master));
/** ML-DSA signatures are randomized: the reproducible part is the tx WITHOUT signatures (json_unsigned, txid, size, fee). */
const unsignedJson = (tx) => canonicalJson({ ...tx.toObject(), inputs: tx.toObject().inputs.map((i) => ({ ...i, signature: "" })) });
const unsignedFromJson = (j) => { const o = JSON.parse(j); return canonicalJson({ ...o, inputs: o.inputs.map((i) => ({ ...i, signature: "" })) }); };
const fails = (f) => assert.throws(f);

test("HD keys and addresses match Python", () => {
  const w = hd();
  V.keys.forEach((k, i) => { assert.equal(w.key(i).pubHex, k.pub); assert.equal(w.address(i), k.addr); assert.ok(isValidAddress(k.addr)); });
});

test("recovery key matches Python and tolerates formatting", () => {
  assert.equal(hd().recoveryKey(), V.recovery);
  assert.equal(toHex(decodeRecoveryKey(V.recovery)), V.master);
  assert.equal(toHex(decodeRecoveryKey(V.recovery.toUpperCase())), V.master);
  assert.equal(toHex(decodeRecoveryKey(V.recovery.replaceAll("-", " "))), V.master);
  assert.equal(HdWallet.fromRecoveryKey(V.recovery).address(5), V.keys[5].addr);
});

test("recovery key rejects typos and garbage", () => {
  const r = V.recovery, i = r.length - 3;
  fails(() => decodeRecoveryKey(r.slice(0, i) + (r[i] === "a" ? "b" : "a") + r.slice(i + 1)));
  fails(() => decodeRecoveryKey(r.slice(0, -1)));
  fails(() => decodeRecoveryKey("xxxx" + r));
  fails(() => decodeRecoveryKey("aulnk1-!!!!"));
  fails(() => decodeRecoveryKey(""));
});

test("address validation is strict (including every single-character corruption)", () => {
  for (const bad of V.bad_addresses) assert.equal(isValidAddress(bad), false, bad);
  assert.equal(isValidAddress(undefined), false);
});

test("canonical JSON matches Python", () => {
  const v = { b: [1n, null, true], a: V.escape.input.a };
  v.b[0] = 1;
  assert.equal(canonicalJson(v), V.escape.expected);
});

const utxos = V.utxos.map((u) => ({ txid: u.txid, index: u.index, value: BigInt(u.value), address: V.keys[u.addr_index].addr }));
const rules = (perByte = 1n) => ({ minFee: 1000n, minFeePerByte: perByte, maxTxSize: 400000, maxInputs: 256, maxOutputs: 256 });
function build(r, list = utxos, amount = BigInt(V.send_amount)) {
  const w = hd();
  const owner = new Map([0, 1, 2, 3, 4].map((i) => [w.address(i), i]));
  return buildPayment(w, (a) => owner.get(a) ?? null, list, V.dest, amount, w.address(V.change_index), V.chain_id, r);
}

test("transfer matches Python byte for byte (everything except the randomized signatures)", () => {
  const tx = build(rules());
  assert.equal(unsignedJson(tx), V.txs.default.json_unsigned);
  assert.equal(tx.txid, V.txs.default.txid);
  assert.equal(toHex(signingMessage(tx.txid)), V.txs.default.signing_message);
  assert.equal(tx.size(), V.txs.default.size);
  assert.equal(feeOf(tx, utxos), BigInt(V.txs.default.fee));
});

test("signatures committed by the Python reference verify under the JS verifier", () => {
  for (const t of Object.values(V.txs)) {
    const msg = fromHex(t.signing_message);
    assert.ok(t.signatures.length > 0);
    for (const s of t.signatures) {
      assert.equal(s.signature.length, 4840); assert.equal(s.pubkey.length, 2624);
      assert.ok(verify(fromHex(s.signature), msg, fromHex(s.pubkey)));
      assert.equal(verify(fromHex(s.signature), concatX(msg), fromHex(s.pubkey)), false);
    }
  }
});
const concatX = (m) => Uint8Array.of(...m, 0x78);

test("per-byte fee loop matches Python", () => {
  const tx = build(rules(3n));
  assert.equal(unsignedJson(tx), V.txs.per_byte3.json_unsigned);
  assert.equal(tx.size(), V.txs.per_byte3.size);
  assert.equal(tx.txid, V.txs.per_byte3.txid);
  assert.equal(feeOf(tx, utxos), BigInt(V.txs.per_byte3.fee));
  assert.ok(feeOf(tx, utxos) >= 3n * BigInt(tx.size()));
});

test("builder rejects bad requests", () => {
  fails(() => build(rules(), utxos, 0n));
  fails(() => build(rules(), utxos, 10_000_000_000n));
  fails(() => build(rules(), []));
  fails(() => build({ ...rules(), maxInputs: 1 }));
  const w = hd();
  fails(() => buildPayment(w, () => 0, utxos, "auln1invalido", 1n, w.address(2), "c", rules()));
  fails(() => buildPayment(w, () => null, utxos, V.dest, 600_000_000n, w.address(2), "c", rules()));
  fails(() => buildPayment(w, () => 0, utxos, V.dest, 600_000_000, w.address(2), "c", rules()));    // Number instead of BigInt
});

test("signatures are valid ML-DSA-44 over the txid, and the txid ignores signatures", () => {
  const tx = build(rules());
  const msg = signingMessage(tx.txid);
  for (const i of tx.inputs) { assert.equal(i.signature.length, 4840); assert.equal(i.pubkey.length, 2624); assert.ok(verify(fromHex(i.signature), msg, fromHex(i.pubkey))); }
  assert.equal(tx.txid, txidOf(tx.chainId, tx.inputs.map((i) => ({ ...i, signature: "" })), tx.outputs));
});

// ------------------------------------------------------------------ engine (fake node)
class FakeNode {
  constructor(height = 100n) { this.height = height; this.by = new Map(); this.submitted = []; this.mem = new Set(); }
  async params() { return { chainId: V.chain_id, symbol: "AULN", decimals: 8, minFee: 1000n, minFeePerByte: 1n, maxTxSize: 400000, maxTxInputs: 256, maxTxOutputs: 256, coinbaseMaturity: 0 }; }
  async address(a) { const l = this.by.get(a) ?? []; return { address: a, balance: l.reduce((s, u) => s + u.value, 0n), seen: l.length > 0, height: this.height, utxos: l }; }
  async submit(j) { this.submitted.push(j); return "ab".repeat(32); }
  async mempoolSpends() { return this.mem; }
}
const fake = () => {
  const n = new FakeNode();
  for (const u of utxos) { const l = n.by.get(u.address) ?? []; l.push({ txid: u.txid, index: u.index, value: u.value, spendableAt: 0n }); n.by.set(u.address, l); }
  return n;
};

test("engine discovers balance and a fresh receive address", async () => {
  const s = await new WalletEngine(hd(), fake()).refresh();
  assert.equal(s.balance, 900_000_000n); assert.equal(s.spendable, 900_000_000n);
  assert.equal(s.nextIndex, 2); assert.equal(s.receiveAddress, hd().address(2));
});

test("engine prepares the same tx as Python and never reuses coins", async () => {
  const node = fake(), e = new WalletEngine(hd(), node);
  await e.refresh();
  const p = await e.prepare(V.dest, 600_000_000n);
  assert.equal(p.tx.txid, V.txs.default.txid); assert.equal(unsignedJson(p.tx), V.txs.default.json_unsigned); assert.equal(p.fee, BigInt(V.txs.default.fee));
  await e.send(p);
  assert.equal(unsignedFromJson(node.submitted[0]), V.txs.default.json_unsigned);
  await assert.rejects(e.prepare(V.dest, 600_000_000n));
  const small = await e.prepare(V.dest, 50_000_000n);
  assert.equal(small.tx.inputs.length, 1);
});

test("coins spent by txs in the node's mempool are treated as pending after a restart", async () => {
  const node = fake(); node.mem = new Set([`${utxos[0].txid}:0`, `${utxos[1].txid}:1`]);
  const e = new WalletEngine(hd(), node);
  const s = await e.refresh();
  assert.equal(s.balance, 900_000_000n); assert.equal(s.spendable, 100_000_000n);
});

test("immature outputs are not spent", async () => {
  const node = new FakeNode(100n), a0 = hd().address(0);
  node.by.set(a0, [{ txid: "11".repeat(32), index: 0, value: 500_000_000n, spendableAt: 150n }, { txid: "22".repeat(32), index: 0, value: 100_000_000n, spendableAt: 101n }]);
  const e = new WalletEngine(hd(), node);
  const s = await e.refresh();
  assert.equal(s.balance, 600_000_000n); assert.equal(s.spendable, 100_000_000n);
  await assert.rejects(e.prepare(V.dest, 200_000_000n));
});

test("restoring finds funds within the gap of 20 but not beyond", async () => {
  const w = hd(), node = new FakeNode();
  node.by.set(w.address(17), [{ txid: "44".repeat(32), index: 0, value: 700_000_000n, spendableAt: 0n }]);
  const e = new WalletEngine(HdWallet.fromRecoveryKey(V.recovery), node);
  assert.equal((await e.refresh()).balance, 700_000_000n); assert.equal(e.nextIndex, 18);
  const n2 = new FakeNode(); n2.by.set(w.address(25), [{ txid: "55".repeat(32), index: 0, value: 1n, spendableAt: 0n }]);
  assert.equal((await new WalletEngine(hd(), n2).refresh()).balance, 0n);
});

test("large values above 2^53 stay exact", () => {
  const v = 10_000_000_000_000_001n;
  assert.equal(formatUnits(v), "100000000.00000001");
  assert.equal(parseUnits("100000000.00000001"), v);
});

test("units are integer only", () => {
  assert.equal(parseUnits("1,5"), 150_000_000n); assert.equal(parseUnits("0.00000001"), 1n); assert.equal(parseUnits(" 1 "), 100_000_000n);
  for (const bad of ["", "-1", "1.123456789", "1e3", "abc", "1..2", ".5", "92233720368547758079"]) assert.equal(parseUnits(bad), null, bad);
  assert.equal(formatUnits(150_000_000n), "1.50000000"); assert.equal(formatUnits(0n), "0.00000000");
});

test("node URL policy", () => {
  assert.equal(normalizeNodeUrl("http://192.168.0.10:8081/"), "http://192.168.0.10:8081");
  assert.equal(normalizeNodeUrl("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
  assert.equal(normalizeNodeUrl("https://node.example.org"), "https://node.example.org");
  for (const bad of ["http://node.example.org", "http://8.8.8.8:8081", "http://172.32.0.1", "ftp://10.0.0.1", "10.0.0.1", "http://", "http://a b", "http://192.168.0.256"])
    assert.equal(normalizeNodeUrl(bad), null, bad);
});

test("red team: address look-alikes, whitespace and unicode never validate (JS)", () => {
  const a = V.keys[0].addr;
  for (const bad of [a.toUpperCase(), a + "\n", "\n" + a, a + " ", a + "\0", a.slice(0, 7) + "\u200b" + a.slice(7), a.replaceAll("a", "\u0430"),
    a.slice(0, -1) + "\uff41", a + "=", "AULN3" + a.slice(5), "auln2" + a.slice(5), "auln1" + a.slice(5), "wflx3" + a.slice(5)]) assert.equal(isValidAddress(bad), false, JSON.stringify(bad));
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  assert.deepEqual([...alphabet].filter((c) => isValidAddress(a.slice(0, -1) + c)), [a.at(-1)]);       // no alias via padding bits
  for (let i = 5; i < a.length; i++) for (const c of alphabet) if (c !== a[i]) assert.equal(isValidAddress(a.slice(0, i) + c + a.slice(i + 1)), false);
});

test("red team: every single-character typo in the recovery key is detected (JS)", () => {
  const r = V.recovery, alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let tried = 0;
  for (let i = 7; i < r.length; i++) {
    if (r[i] === "-") continue;
    for (const c of alphabet) if (c !== r[i]) { tried++; assert.throws(() => decodeRecoveryKey(r.slice(0, i) + c + r.slice(i + 1))); }
  }
  assert.ok(tried > 1500);
});

test("red team: a tampered or relabelled transaction does not keep a valid signature (JS)", () => {
  const tx = build(rules());
  const msg = signingMessage(tx.txid);
  const other = txidOf("another-chain", tx.inputs.map((i) => ({ ...i, signature: "" })), tx.outputs);      // replay on another network
  assert.notEqual(other, tx.txid);
  for (const i of tx.inputs) assert.equal(verify(fromHex(i.signature), signingMessage(other), fromHex(i.pubkey)), false);
  const moved = txidOf(tx.chainId, tx.inputs.map((i) => ({ ...i, signature: "" })), [{ ...tx.outputs[0], value: tx.outputs[0].value + 1n }, ...tx.outputs.slice(1)]);
  for (const i of tx.inputs) assert.equal(verify(fromHex(i.signature), signingMessage(moved), fromHex(i.pubkey)), false);
  assert.ok(msg.length === 15 + 32);
});
