// End-to-end against a REAL local testnet:   node test/e2e.mjs <node-api> <miner-wallet.json> <repo-root>
// (not part of `npm test`: it needs the running network; scripts/smoke_test.py style)
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { HdWallet } from "../src/core/hd.js";
import { WalletEngine } from "../src/core/engine.js";
import { NodeApi } from "../src/core/api.js";
import { formatUnits, parseUnits } from "../src/core/units.js";

const [apiUrl, minerWallet, repo] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const node = new NodeApi(apiUrl);
const cli = (...args) => execFileSync("python", ["-m", "auleon.cli", "--node", apiUrl, "--wallet", minerWallet, ...args],
  { cwd: repo, env: { ...process.env, PYTHONPATH: repo, AULEON_WALLET_PASSWORD: "devnet-only-password" }, encoding: "utf8" });
async function until(what, fn, ms = 90000) {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error("timeout: " + what); await sleep(1000); }
}

async function fund(addr, amount) {                  // the miner's rewards mature gradually: retry until it can pay
  for (let i = 0; i < 60; i++) {
    try { return /sent: (\w+)/.exec(cli("send", addr, amount))[1]; } catch (e) { if (!/insufficient|request limit/.test(String(e.stderr))) throw e; await sleep(2000); }
  }
  throw new Error("miner could not fund");
}

const hd = HdWallet.generate();
let engine = new WalletEngine(hd, node);
console.log("1. new wallet", hd.address(0));
console.log("   status:", (await node.status()).chain_id);

console.log("2. fund it from the Python miner wallet (2 AULN)");
const fundTx = await fund(hd.address(0), "2");
await until("funding confirmed", async () => ((await node.txStatus(fundTx))?.confirmations ?? 0) >= 1);
let s = await engine.refresh();
assert.equal(s.balance, parseUnits("2"));
assert.equal(s.spendable, parseUnits("2"));
assert.equal(s.nextIndex, 1);
console.log("   balance", formatUnits(s.balance));

console.log("3. JS wallet pays 0.75 AULN (change must go to a NEW address)");
const dest = cli("address").trim();
const p = await engine.prepare(dest, parseUnits("0.75"));
assert.ok(p.change && p.change === hd.address(1), "change goes to index 1");
const txid = await engine.send(p);
assert.equal(txid, p.tx.txid, "node txid == locally computed txid");
console.log("   txid", txid, "fee", formatUnits(p.fee));

console.log("4. double spend of the same coin is blocked locally and by the node");
await assert.rejects(engine.prepare(dest, parseUnits("1.9")), /insufficient/);          // the only coin is pending
await assert.rejects(node.submit(p.tx.toJson()), /./);                               // re-submitting the same tx is refused

console.log("5. a restarted wallet sees the coin as pending through the node's mempool");
const st0 = await node.txStatus(txid);
if (st0 && st0.confirmations === 0) {
  const e2 = new WalletEngine(new HdWallet(hd.masterCopy()), node);
  const s2 = await e2.refresh();
  assert.equal(s2.spendable, 0n, "spendable should be 0 while the tx is in the mempool");
} else console.log("   (tx already mined: skipped)");

await until("payment confirmed", async () => ((await node.txStatus(txid))?.confirmations ?? 0) >= 1);
s = await engine.refresh();
assert.equal(s.balance, parseUnits("2") - parseUnits("0.75") - p.fee);
assert.equal(s.nextIndex, 2);
assert.equal(s.receiveAddress, hd.address(2));
console.log("   balance after", formatUnits(s.balance));

console.log("6. restore from the recovery key finds the same funds (discovery)");
const restored = new WalletEngine(HdWallet.fromRecoveryKey(hd.recoveryKey()), node);
const rs = await restored.refresh();
assert.equal(rs.balance, s.balance); assert.equal(restored.nextIndex, 2);

console.log("7. sweep: spend everything-but-fee using several addresses, verify the node accepts multi-address inputs");
const fund2 = await fund(hd.address(2), "1");                                         // second coin on another address
await until("2nd funding", async () => ((await node.txStatus(fund2))?.confirmations ?? 0) >= 1);
await engine.refresh();
const big = await engine.prepare(dest, parseUnits("2"));
assert.ok(big.tx.inputs.length >= 2, "uses coins from different addresses");
await engine.send(big);
await until("multi-input confirmed", async () => ((await node.txStatus(big.tx.txid))?.confirmations ?? 0) >= 1);

console.log("\nE2E OK");
