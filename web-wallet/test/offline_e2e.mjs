// End-to-end offline flow against a REAL local testnet:
//   node test/offline_e2e.mjs <node-api> <miner-wallet.json> <repo-root>
// (not part of `npm test`: it needs the running network; same style as test/e2e.mjs)
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { fromHex, toHex, randomBytes } from "../src/core/bytes.js";
import { HdWallet } from "../src/core/hd.js";
import { WalletEngine } from "../src/core/engine.js";
import { NodeApi } from "../src/core/api.js";
import { formatUnits, parseUnits } from "../src/core/units.js";
import { addressToHash, addressFromPubkey } from "../src/core/address.js";
import { keygen, sign as pqSign } from "../src/core/pq.js";
import { Voucher } from "../src/core/offline_voucher.js";
import { OfflinePayment, NoteOutput, KIND_ADDRESS, KIND_NOTE, SoftwareSigner, ownerCommitment, addressOwner } from "../src/core/offline_note.js";
import { buildVaultProof, verifyVaultProof, CheckpointStore } from "../src/core/offline_proofs.js";
import { OfflineVerifier, ReceiverPolicy, SeenNotes } from "../src/core/offline_verifier.js";
import { Vault, parseNoteClaim, planNoteClaim } from "../src/core/offline_vault.js";
import { buildVaultOpen, buildVoucherClaim, buildNoteClaim, txToJson, txidOfBody, txBody } from "../src/core/offline_tx.js";
import { fetchChainView } from "../src/core/offline_chain.js";
import { normalizeParams } from "../src/core/offline_params.js";
import { encodePayloadFrames, importPayloadText, makeVoucherEnvelope, parsePaymentPayload, stringifyPayload, decodeFramePayload, QR_MAX_CHARS } from "../src/core/offline_transport.js";
import { FrameAssembler } from "../src/core/frames.js";

const [apiUrl, minerWallet, repo] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const node = new NodeApi(apiUrl);
const cli = (...args) => execFileSync("python3", ["-m", "auleon.cli", "--node", apiUrl, "--wallet", minerWallet, ...args],
  { cwd: repo, env: { ...process.env, PYTHONPATH: repo, AULEON_WALLET_PASSWORD: "devnet-only-password" }, encoding: "utf8" });
async function until(what, fn, ms = 120000) {
  const t0 = Date.now();
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error("timeout: " + what); await sleep(1000); }
}
async function fund(addr, amount) {
  for (let i = 0; i < 90; i++) {
    try { return /sent: (\w+)/.exec(cli("send", addr, amount))[1]; }
    catch (e) { if (!/insufficient|request limit|maturity/i.test(String(e.stderr))) throw e; await sleep(2000); }
  }
  throw new Error("miner could not fund");
}
function keyFromSeed(seed) {
  const { publicKey, secretKey } = keygen(seed);
  return { seed, publicKey, secretKey, pubKey: publicKey, pubHex: toHex(publicKey), keyType: "mldsa44",
    sign: (m) => pqSign(m, secretKey) };
}

const hd = HdWallet.generate();
const engine = new WalletEngine(hd, node);
const status = await node.status();
const params = await node.params();
console.log("1. network", status.chain_id, "height", status.height, "consensus", params.consensus);
const txFund = await fund(hd.address(0), "20");
await until("funding confirmed", async () => ((await node.txStatus(txFund))?.confirmations ?? 0) >= 1);
let snap = await engine.refresh();
console.log("   funded", formatUnits(snap.balance), "AULN");

// 2. open a note vault (1 slot of 5 AULN + 100% collateral)
const device = keyFromSeed(randomBytes(32));
const slotKey = keyFromSeed(randomBytes(32));
const cap = parseUnits("5");
const txOpen = buildVaultOpen({
  ownerKeys: (addr) => {
    const found = engine.scanned.find(([, a]) => a.address === addr);
    if (!found) throw new Error("no key");
    return hd.key(found[0]);
  },
  utxos: engine.spendableUtxos(), deviceKey: new SoftwareSigner(device), caps: [cap],
  collateralPct: Math.max(100, params.vaultCollateralMinPct), ttlBlocks: params.vaultTtlMinBlocks,
  refundAddress: hd.address(0), params, slotKeys: [toHex(ownerCommitment("mldsa44", slotKey.publicKey))],
});
const vaultId = await node.submit(txToJson(txOpen));
assert.equal(vaultId, txidOfBody(txBody(txOpen)));
console.log("2. vault_open submitted", vaultId.slice(0, 12));
const confirmations = params.consensus === "pow" ? 6 : 0;
const deepEnough = async (id) => {
  const v = await node.vault(id).catch(() => null);
  if (!v) return false;
  const h = Number((await node.status()).height);
  return h - Number(v.opened_height) >= confirmations;
};
await until("vault deep enough", () => deepEnough(vaultId));

// 3. build a vault proof from a chain replay and verify it offline
const view = await fetchChainView(node, { maxBlocks: 1000 });
const proof = buildVaultProof(view, vaultId, 0, confirmations || 6);
const vs = verifyVaultProof(proof, params, { now: Math.floor(Date.now() / 1000), powConfirmations: confirmations || 6 });
assert.equal(vs.vaultId, vaultId); assert.equal(vs.cap, cap);
console.log("3. proof verified offline at height", vs.checkpointHeight, "confirmations", vs.confirmations);

// 4. receiver request + offline note payment + receiver verification
const receiver = keyFromSeed(randomBytes(32));
const requestId = randomBytes(16);
const payment = new OfflinePayment(proof, 0, [null], 0);
const hop = (await import("../src/core/offline_note.js")).spendRoot({
  chainHash: (await import("../src/core/offline_voucher.js")).chainIdHash(params.chainId),
  vaultId, slot: 0, cap, requestId, signer: new SoftwareSigner(slotKey),
  outputs: [new NoteOutput(cap, KIND_ADDRESS, addressOwner(addressFromPubkey(receiver.publicKey)))],
});
const pay = new OfflinePayment(proof, 0, [hop], 0);
// No-camera transport: serialize to AULN1 frames, reassemble through the receiver parser and verify that payload.
const payFrames = encodePayloadFrames(pay.toDict());
assert.equal(payFrames.length, 62);
assert.ok(payFrames.every((f) => f.startsWith("AULN1.") && f.length <= QR_MAX_CHARS));
// Simulate the no-camera receiver: out-of-order frames, duplicates, a corrupted copy of an already
// received frame, a frame from a foreign batch and a bad chunk; progress must never be reset.
const asm = new FrameAssembler();
const foreign = encodePayloadFrames({ v: 2, kind: "offline-request", address: "auln3foreign" }, { maxChars: 160 });
let asmRes = null;
[...payFrames.keys()].reverse().forEach((i, n) => {
  if (n === 10) {
    const f = payFrames[61];
    const bad = f.slice(0, -2) + (f.endsWith("AA") ? "BB" : "AA");
    const r = asm.add(bad);
    assert.equal(r.rejected, true); assert.match(r.reason, /conflicting copy/);
  }
  if (n === 20) {
    const r = asm.add(foreign[0]);
    assert.equal(r.rejected, true); assert.match(r.reason, /another payload/);
  }
  if (n === 30) {
    const p = payFrames[i].split(".");
    const r = asm.add(`${p[0]}.${p[1]}.${p[2]}.${p[3]}.${p[4]}.@@@`);
    assert.equal(r.rejected, true);
  }
  asmRes = asm.add(payFrames[i]);
  if (n % 9 === 0) asm.add(payFrames[i]);
});
assert.equal(asmRes.done, true);
assert.ok(asm.rejectedCount >= 3 && asm.duplicates > 0);
const payWireObj = decodeFramePayload(asmRes.payload);
assert.equal(stringifyPayload(payWireObj), stringifyPayload(pay.toDict()));
const payWire = OfflinePayment.fromDict(payWireObj);
console.log(`3b. note payment serialized in ${payFrames.length} AULN1 frame(s) (<= ${QR_MAX_CHARS} chars), reassembled with corruption/duplicates and verified`);
const verifier = new OfflineVerifier(params, {
  policy: new ReceiverPolicy({ marginHours: 0, maxValueSoftware: 100, powConfirmations: params.powConfirmations ?? 6 }),
  seen: new SeenNotes(), checkpoints: new CheckpointStore(),
});
const verified = verifier.verify(payWire, {
  now: Math.floor(Date.now() / 1000),
  myAddress: addressFromPubkey(receiver.publicKey), requestId,
});
verifier.accept(verified);
assert.equal(verified.status, "RECEIVED_OFFLINE"); assert.equal(verified.value, cap);
console.log("4. receiver verified note payment: RECEIVED_OFFLINE", formatUnits(verified.value), "AULN");

// 5. receiver settles on-chain with note_claim
const vault = Vault.fromDict(await node.vault(vaultId));
const txClaim = buildNoteClaim(payWire, vault, params);
const claimTxid = await node.submit(txToJson(txClaim));
console.log("5. note_claim submitted", claimTxid.slice(0, 12));
await until("claim confirmed", async () => ((await node.txStatus(claimTxid))?.confirmations ?? 0) >= 1);
const recvAddr = addressFromPubkey(receiver.publicKey);
const recvInfo = await node.address(recvAddr);
assert.equal(recvInfo.balance, cap - params.minFee);
console.log("   receiver balance", formatUnits(recvInfo.balance), "AULN");

// 6. voucher vault + offline voucher + claim
snap = await engine.refresh();
const cap2 = parseUnits("2");
const txOpen2 = buildVaultOpen({
  ownerKeys: (addr) => hd.key(engine.scanned.find(([, a]) => a.address === addr)[0]),
  utxos: engine.spendableUtxos(), deviceKey: new SoftwareSigner(device), caps: [cap2],
  collateralPct: Math.max(100, params.vaultCollateralMinPct), ttlBlocks: params.vaultTtlMinBlocks,
  refundAddress: hd.address(0), params,
});
const vault2 = await node.submit(txToJson(txOpen2));
await until("voucher vault deep enough", () => deepEnough(vault2));
const view2 = await fetchChainView(node, { maxBlocks: 1000 });
const proof2 = buildVaultProof(view2, vault2, 0, confirmations || 6);
const recv2 = addressFromPubkey(keyFromSeed(randomBytes(32)).publicKey);
const req2 = randomBytes(16);
const voucher = Voucher.issue(new SoftwareSigner(device), params.chainId, vault2, 0, cap2, recv2, req2);
const voucherEnv = makeVoucherEnvelope(toHex(voucher.toBytes()), proof2);
const voucherFrames = encodePayloadFrames(voucherEnv);
const voucherWire = parsePaymentPayload(importPayloadText(voucherFrames.join("\n")));
assert.equal(voucherWire.kind, "voucher");
assert.equal(voucherWire.voucher, voucherEnv.voucher);
console.log(`5b. voucher payment serialized in ${voucherFrames.length} AULN1 frame(s) and reassembled`);
const verifier2 = new OfflineVerifier(params, {
  policy: new ReceiverPolicy({ marginHours: 0, maxValueSoftware: 100, powConfirmations: params.powConfirmations ?? 6 }),
  checkpoints: new CheckpointStore(),
});
const vv = verifier2.verifyVoucher({ voucher: voucherWire.voucher, proof: voucherWire.proof },
  { now: Math.floor(Date.now() / 1000), myAddress: recv2, requestId: req2, expectedAmount: cap2 });
verifier2.accept(vv);
assert.equal(vv.status, "RECEIVED_OFFLINE");
const vaultState2 = Vault.fromDict(await node.vault(vault2));
const txClaim2 = buildVoucherClaim(voucher, vaultState2, params);
const claim2 = await node.submit(txToJson(txClaim2));
await until("voucher claim confirmed", async () => ((await node.txStatus(claim2))?.confirmations ?? 0) >= 1);
assert.equal((await node.address(recv2)).balance, cap2 - params.minFee);
console.log("6. voucher verified offline and claimed", claim2.slice(0, 12));
console.log("\nOFFLINE E2E OK");
