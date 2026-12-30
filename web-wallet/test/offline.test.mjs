import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fromHex, toHex, concat, ascii } from "../src/core/bytes.js";
import { canonicalJson } from "../src/core/canonical.js";
import { keygen, sign as pqSign, verify as pqVerify } from "../src/core/pq.js";
import { addressFromPubkey, addressToHash, addressFromHash } from "../src/core/address.js";
import { Voucher, chainIdHash, BODY_LEN, TOTAL_LEN } from "../src/core/offline_voucher.js";
import {
  OfflinePayment, OfflineTx, NoteOutput, Hop, SoftwareSigner, KIND_NOTE, KIND_ADDRESS, MAX_HOPS,
  rootNoteId, childNoteId, ownerCommitment, addressOwner, spendRoot, spendOutput, verifyHopChain,
} from "../src/core/offline_note.js";
import {
  buildVaultProof, verifyVaultProof, verifyCheckpoint, verifyPowCheckpoint, CheckpointStore,
  merkleTop, merklePath, topFromPath, slotRecord, slotLeaf, bindSlots, vaultLeafFromParts, vaultStateRoot,
  blocksUntilClaimDeadline, EMPTY_VAULT_ROOT, blockHash,
} from "../src/core/offline_proofs.js";
import { verifyAttestation } from "../src/core/offline_attestation.js";
import { OfflineVerifier, ReceiverPolicy, SeenNotes, SeenVouchers } from "../src/core/offline_verifier.js";
import { Vault, VaultRegistry, Slot, buildSlots, parseVaultOpen, planClaim, applyClaim, planNoteClaim,
  applyNoteClaim, planRefund, parseNoteClaim, parseRefundPayload, parseClaimPayload, popMessage } from "../src/core/offline_vault.js";
import { buildVaultOpen, buildVoucherClaim, buildNoteClaim, buildVaultRefund, txBody, txidOfBody,
  signingMessageForTxid, txToJson, requiredFee, txSize } from "../src/core/offline_tx.js";
import { ChainView, replayRegistry } from "../src/core/offline_chain.js";
import { Journal, reconcile, UNUSED, OUTSTANDING, SETTLED, DIVERGENT, CONFLICT, DOUBLE_ISSUED } from "../src/core/offline_reconcile.js";
import { STATUS, statusFromClaim, classifyClaimError } from "../src/core/offline_state.js";
import { normalizeParams } from "../src/core/offline_params.js";
import { Store } from "../src/storage.js";

const V = JSON.parse(readFileSync(new URL("./offline_vectors.json", import.meta.url)));
const ONE = 100_000_000n;
const P = normalizeParams(V.params);

function keyFromSeed(seedHex) {
  const seed = fromHex(seedHex);
  const { publicKey, secretKey } = keygen(seed);
  return {
    seed, publicKey, pub: publicKey, secretKey, keyType: "mldsa44",
    pubHex: toHex(publicKey), address: addressFromPubkey(publicKey),
    sign(m) { return pqSign(m, secretKey); },
    commitment: toHex(ownerCommitment("mldsa44", publicKey)),
  };
}
const KEYS = Object.fromEntries(Object.entries(V.keys).map(([k, v]) => [k, keyFromSeed(v.seed)]));
const signer = (k) => new SoftwareSigner(k);
const clone = (x) => JSON.parse(JSON.stringify(x));

function makeVerifier({ policy = {}, roots = [], seen, seenVouchers, checkpoints } = {}) {
  return new OfflineVerifier(P, {
    roots, seen, seenVouchers, checkpoints: checkpoints ?? new CheckpointStore(),
    policy: new ReceiverPolicy({ minMarginBlocks: 1, ...policy }),
  });
}
const bobKey = { keyType: "mldsa44", pubkey: fromHex(V.keys.bob.pub) };
const carolKey = { keyType: "mldsa44", pubkey: fromHex(V.keys.carol.pub) };

// ------------------------------------------------------------------ formats vs Python
test("offline formats: chain hash, voucher bytes/hash/body/signature match Python", () => {
  assert.equal(toHex(chainIdHash(V.chain_id)), V.chain_id_hash);
  const v = Voucher.fromBytes(fromHex(V.voucher.hex));
  assert.equal(toHex(v.body()), V.voucher.body);
  assert.equal(v.hash, V.voucher.hash);
  assert.equal(toHex(v.signingMessage()), V.voucher.signing_message);
  assert.equal(v.receiverAddress, V.voucher.receiver_address);
  assert.equal(toHex(v.receiverHash), V.voucher.receiver_hash);
  assert.equal(toHex(v.requestId), V.voucher.request_id);
  assert.equal(v.amount, BigInt(V.voucher.amount));
  assert.equal(v.toBytes().length, TOTAL_LEN);
  assert.equal(v.body().length, BODY_LEN);
  assert.ok(pqVerify(v.signature, v.signingMessage(), fromHex(V.keys.device.pub)));

  // issuing with the same fields reproduces body/hash (signature is randomized) and verifies
  const issued = Voucher.issue(signer(KEYS.device), V.chain_id, V.voucher.vault_id, V.voucher.slot,
    BigInt(V.voucher.amount), V.voucher.receiver_address, fromHex(V.voucher.request_id));
  assert.equal(toHex(issued.body()), V.voucher.body);
  assert.equal(issued.hash, V.voucher.hash);
  assert.ok(pqVerify(issued.signature, issued.signingMessage(), fromHex(V.keys.device.pub)));

  // strict parsing
  for (const bad of [new Uint8Array(0), fromHex(V.voucher.hex).slice(0, -1), concat(fromHex(V.voucher.hex), Uint8Array.of(0))]) {
    assert.throws(() => Voucher.fromBytes(bad));
  }
  const badVer = fromHex(V.voucher.hex); badVer[0] = 1;
  assert.throws(() => Voucher.fromBytes(badVer), /version/);
});

test("offline note format: tx bytes/txid/signing message match Python; ids match payment hops", () => {
  const tx = new OfflineTx({
    chainHash: fromHex(V.note_tx.chain_hash), vaultId: V.note_tx.vault_id,
    inputNote: fromHex(V.note_tx.input_note), inputValue: BigInt(V.note_tx.input_value),
    outputs: V.note_tx.outputs.map(([v, k, o]) => new NoteOutput(BigInt(v), k, fromHex(o))),
    requestId: fromHex(V.note_tx.request_id),
  });
  assert.equal(toHex(tx.toBytes()), V.note_tx.hex);
  assert.equal(toHex(tx.txid), V.note_tx.txid);
  assert.equal(toHex(tx.signingMessage()), V.note_tx.signing_message);
  const parsed = OfflineTx.fromBytes(fromHex(V.note_tx.hex));
  assert.equal(toHex(parsed.txid), V.note_tx.txid);
  assert.equal(parsed.outputs.length, 2);
  for (const bad of [new Uint8Array(0), fromHex(V.note_tx.hex).slice(0, -1), concat(fromHex(V.note_tx.hex), Uint8Array.of(0))]) {
    assert.throws(() => OfflineTx.fromBytes(bad));
  }
  const badVer = fromHex(V.note_tx.hex); badVer[0] = 1;
  assert.throws(() => OfflineTx.fromBytes(badVer), /version/);

  const pay = OfflinePayment.fromDict(V.note_payment_1hop.payment);
  assert.equal(toHex(rootNoteId(V.vaults.note.vault_id, 0)), toHex(pay.hops[0].tx.inputNote));
  assert.equal(toHex(ownerCommitment("mldsa44", KEYS.slot0.publicKey)), pay.proof.slot.record.key);
  const pay2 = OfflinePayment.fromDict(V.note_payment_2hop.payment);
  assert.equal(toHex(childNoteId(pay2.hops[0].tx.txid, 0)), toHex(pay2.hops[1].tx.inputNote));
  assert.equal(toHex(addressOwner(V.keys.bob.address)), toHex(addressToHash(V.keys.bob.address)));
  assert.equal(addressFromHash(addressToHash(V.keys.bob.address)), V.keys.bob.address);
});

test("proof verification matches Python (PoA and PoW) and proof construction matches byte for byte", () => {
  const vs = verifyVaultProof(V.proofs.note, V.params, { now: V.now });
  const e = V.proofs.expected_note;
  assert.equal(vs.vaultId, e.vault_id); assert.equal(vs.slot, e.slot); assert.equal(vs.cap, BigInt(e.cap));
  assert.equal(vs.collateralLeft, BigInt(e.collateral_left)); assert.equal(vs.slotKey, e.slot_key);
  assert.equal(vs.deviceKey, e.device_key); assert.equal(vs.keyType, e.key_type);
  assert.equal(vs.refundAddress, e.refund_address); assert.equal(vs.openedHeight, e.opened_height);
  assert.equal(vs.expiresHeight, e.expires_height); assert.equal(vs.state, e.state);
  assert.equal(vs.fraud, e.fraud); assert.equal(vs.checkpointHeight, e.checkpoint_height);
  assert.equal(vs.checkpointHash, e.checkpoint_hash); assert.equal(vs.checkpointTimestamp, e.checkpoint_timestamp);
  assert.equal(vs.tipHeight, e.tip_height); assert.equal(vs.confirmations, e.confirmations);

  const view = new ChainView(V.chain_view.params, V.chain_view.blocks);
  assert.equal(view.vaultsAt(4).length, 3);
  assert.equal(view.vaultsAt(4).map((v) => v.vaultId).join(","), [V.vaults.note.vault_id, V.vaults.voucher.vault_id, V.vaults.hw.vault_id].sort().join(","));
  const built = buildVaultProof(view, V.vaults.note.vault_id, 0);
  assert.equal(canonicalJson(built), canonicalJson(V.proofs.note));
  const builtVoucher = buildVaultProof(view, V.vaults.voucher.vault_id, 0);
  assert.equal(canonicalJson(builtVoucher), canonicalJson(V.proofs.voucher));

  const powTarget = BigInt("0x" + V.pow.params.pow_limit);
  const powOpts = { powConfirmations: 3, now: V.pow.now, powMaxTarget: powTarget, anchor: V.pow.anchor };
  const pow = verifyVaultProof(V.pow.proof, V.pow.params, powOpts);
  assert.equal(pow.vaultId, V.pow.expected.vault_id);
  assert.equal(pow.confirmations, 3);
  assert.equal(pow.checkpointHeight, V.pow.expected.checkpoint_height);
  assert.equal(pow.tipHeight, V.pow.expected.tip_height);
  const pview = new ChainView(V.pow.chain_view.params, V.pow.chain_view.blocks);
  assert.equal(canonicalJson(buildVaultProof(pview, V.pow.vault_id, 0, 3)), canonicalJson(V.pow.proof));

  // tampering
  const badRoot = clone(V.proofs.note); badRoot.checkpoint.header.state_root = "ab".repeat(32);
  assert.throws(() => verifyVaultProof(badRoot, V.params), /state_root|signature|proof/);
  const badSig = clone(V.proofs.note); badSig.checkpoint.signature = badSig.checkpoint.signature.slice(0, -2) + "00";
  assert.throws(() => verifyVaultProof(badSig, V.params), /signature|proof|signature/);
  const badPath = clone(V.proofs.note); badPath.slot.path[0] = "00".repeat(32);
  assert.throws(() => verifyVaultProof(badPath, V.params), /state_root/);
  const badKey = clone(V.proofs.note); badKey.slot.record.key = "00".repeat(32);
  assert.throws(() => verifyVaultProof(badKey, V.params), /state_root/);
  const badVer = clone(V.proofs.note); badVer.v = 1;
  assert.throws(() => verifyVaultProof(badVer, V.params), /version/);

  // PoW tampering
  const powBad = clone(V.pow.proof); powBad.checkpoint.headers[0].state_root = "ab".repeat(32);
  assert.throws(() => verifyVaultProof(powBad, V.pow.params, powOpts), /proof of work|chain|state_root/);
  const powShort = clone(V.pow.proof); powShort.checkpoint.headers = powShort.checkpoint.headers.slice(0, 2);
  assert.throws(() => verifyVaultProof(powShort, V.pow.params, powOpts), /headers/);
  assert.throws(() => verifyVaultProof(V.pow.proof, V.pow.params, { ...powOpts, powMaxTarget: 1n }), /proof of work/);
  const lastTs = V.pow.proof.checkpoint.headers.at(-1).timestamp;
  assert.throws(() => verifyVaultProof(V.pow.proof, V.pow.params, { ...powOpts, now: lastTs - V.pow.params.max_future_drift - 1 }), /future/);
  // AULN-001: no target and no anchor -> rejected; target == pow_limit without anchor -> rejected
  assert.throws(() => verifyVaultProof(V.pow.proof, V.pow.params, { powConfirmations: 3, now: V.pow.now }), /untrusted/);
  assert.throws(() => verifyVaultProof(V.pow.proof, V.pow.params, { powConfirmations: 3, now: V.pow.now, powMaxTarget: powTarget }), /pow_limit|untrusted/);
  const badAnchor = clone(V.pow.proof); badAnchor.checkpoint.headers = clone(V.pow.proof.checkpoint.headers).map((h) => ({ ...h, prev_hash: h.prev_hash }));
  assert.throws(() => verifyVaultProof(V.pow.proof, V.pow.params, { ...powOpts, anchor: { height: 0, hash: "00".repeat(32) } }), /anchor/);

  // merkle helpers
  for (let n = 1; n <= 12; n++) {
    const leaves = Array.from({ length: n }, (_, i) => slotLeaf(i, { cap: 1n, collateral_left: 1n, paid: 0n, claimed_by: "", compensated: 0n, comp_digest: "00".repeat(32), key: "" }));
    const top = merkleTop(leaves);
    for (let i = 0; i < n; i++) assert.deepEqual(topFromPath(leaves[i], i, n, merklePath(leaves, i)), top);
  }
  assert.equal(toHex(topFromPath(new Uint8Array(32), 0, 2, [new Uint8Array(32)])), toHex(topFromPath(new Uint8Array(32), 0, 2, [new Uint8Array(32)])));
  assert.equal(topFromPath(new Uint8Array(32), 0, 2, [new Uint8Array(32), new Uint8Array(32)]), null);
});

// ------------------------------------------------------------------ verifier vectors + adversarial
test("offline verifier matches Python vectors (notes 1-hop, 2-hop, hardware attestation, voucher)", () => {
  const v1 = makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(V.note_payment_1hop.payment, {
    now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id),
  });
  const e1 = V.note_payment_1hop.expected;
  assert.equal(v1.status, e1.status); assert.equal(v1.vaultId, e1.vault_id); assert.equal(v1.slot, e1.slot);
  assert.equal(v1.depth, e1.depth); assert.equal(v1.level, e1.level);
  assert.deepEqual(v1.hopLevels, e1.hop_levels); assert.equal(v1.value, BigInt(e1.value));
  assert.equal(v1.leafKind, e1.leaf_kind); assert.equal(v1.requestId, e1.request_id);
  assert.deepEqual(v1.txids, e1.txids); assert.equal(v1.deadlineBlocks, e1.deadline_blocks);
  assert.equal(v1.checkpointHeight, e1.checkpoint_height); assert.equal(v1.checkpointHash, e1.checkpoint_hash);

  const v2 = makeVerifier({ policy: { maxHopsSoftware: 2, maxValueSoftware: 100 } }).verify(V.note_payment_2hop.payment, {
    now: V.now, myKey: carolKey, requestId: fromHex(V.note_payment_2hop.request_id),
  });
  const e2 = V.note_payment_2hop.expected;
  assert.equal(v2.depth, 2); assert.equal(v2.level, "software"); assert.equal(v2.value, BigInt(e2.value));
  assert.deepEqual(v2.txids, e2.txids); assert.equal(v2.deadlineBlocks, e2.deadline_blocks);

  const vhw = makeVerifier({ roots: [V.attestation.root_pubkey] }).verify(V.note_payment_hardware.payment, {
    now: V.now, myKey: carolKey, requestId: fromHex(V.note_payment_hardware.request_id),
  });
  const eh = V.note_payment_hardware.expected;
  assert.equal(vhw.depth, 2); assert.equal(vhw.level, "hardware"); assert.deepEqual(vhw.hopLevels, ["hardware", "hardware"]);
  assert.equal(vhw.value, BigInt(eh.value)); assert.equal(vhw.deadlineBlocks, eh.deadline_blocks);

  const vv = makeVerifier({ roots: [V.attestation.root_pubkey] }).verifyVoucher(
    { voucher: V.voucher_payment.voucher, proof: V.voucher_payment.proof },
    { now: V.now, myAddress: V.voucher_payment.my_address, requestId: fromHex(V.voucher_payment.request_id), expectedAmount: BigInt(V.voucher_payment.expected_amount) });
  const ev = V.voucher_payment.expected;
  assert.equal(vv.status, ev.status); assert.equal(vv.vaultId, ev.vault_id); assert.equal(vv.slot, ev.slot);
  assert.equal(vv.level, ev.level); assert.equal(vv.value, BigInt(ev.value));
  assert.equal(vv.voucherHash, ev.voucher_hash); assert.equal(vv.requestId, ev.request_id);
  assert.equal(vv.deadlineBlocks, ev.deadline_blocks); assert.equal(vv.checkpointHash, ev.checkpoint_hash);
});

test("adversarial verifier: depth, value cap, margin, wrong leaf/request/network, conservation, signature, stale checkpoint", () => {
  const pay1 = V.note_payment_1hop.payment;
  const pay2 = V.note_payment_2hop.payment;

  // default software policy: depth 1, no fixed value cap, margin 48h
  assert.equal(makeVerifier().verify(pay1, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) }).value, 30n * ONE);
  // an explicit lower cap still rejects the 30 AULN software payment
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 5 } }).verify(pay1, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) }), /value above the software level cap/);
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay2, { now: V.now, myKey: carolKey, requestId: fromHex(V.note_payment_2hop.request_id) }), /depth 2 above the maximum of 1/);
  assert.throws(() => new OfflineVerifier(P, { policy: new ReceiverPolicy() }).verify(pay1, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) }), /margin/);

  // expired / too close to deadline
  const future = V.now + 10_000_000;
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay1, { now: future, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) }), /margin/);

  // wrong recipient key / wrong request / wrong network
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay1, { now: V.now, myKey: carolKey, requestId: fromHex(V.note_payment_1hop.request_id) }), /not a note of my key/);
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay1, { now: V.now, myKey: bobKey, requestId: fromHex("ff".repeat(16)) }), /request_id/);
  const otherParams = { ...V.params, chain_id: "other-network" };
  assert.throws(() => new OfflineVerifier(otherParams, { policy: new ReceiverPolicy({ minMarginBlocks: 1, maxValueSoftware: 100 }) }).verify(pay1, { now: V.now, myKey: bobKey }), /proof|network|checkpoint/);
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay1, { now: V.now }), /exactly one/);
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay1, { now: V.now, myKey: bobKey, myAddress: V.keys.bob.address }), /exactly one/);

  // tampered signature / proof
  const badSig = clone(pay1);
  const sigHex = badSig.hops[0].sig;
  badSig.hops[0].sig = sigHex.slice(0, -2) + (sigHex.endsWith("00") ? "01" : "00");
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(badSig, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) }), /invalid hop signature/);
  const badProof = clone(pay1); badProof.proof.slot.record.cap = 1;
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(badProof, { now: V.now, myKey: bobKey }), /state_root|proof/);

  // conservation broken but correctly signed
  const chash = chainIdHash(V.chain_id);
  const badHop = spendRoot({
    chainHash: chash, vaultId: V.vaults.note.vault_id, slot: 0, cap: 30n * ONE,
    outputs: [new NoteOutput(29n * ONE, KIND_NOTE, ownerCommitment("mldsa44", KEYS.bob.publicKey))],
    requestId: fromHex("01".repeat(16)), signer: signer(KEYS.slot0),
  });
  const badPay = { v: 2, proof: V.proofs.note, slot: 0, hops: [badHop.toDict()], leaf: 0 };
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(badPay, { now: V.now, myKey: bobKey }), /conserved/);

  // stale checkpoint memory + conflicting checkpoint
  const cp = new CheckpointStore();
  cp.observe(100, "ab".repeat(32));
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 }, checkpoints: cp }).verify(pay1, { now: V.now, myKey: bobKey }), /older/);
  const cp2 = new CheckpointStore();
  cp2.observe(10, "aa".repeat(32));
  assert.throws(() => cp2.observe(10, "bb".repeat(32)), /conflicting/);
  cp2.observe(10, "bb".repeat(32), false); // PoW stale blocks are not fraud
  assert.equal(cp2.hash, "aa".repeat(32));
  for (const bad of [0, -1, true, 1.5]) assert.throws(() => cp2.observeTarget(bad));
});

test("local memory rejects a second spend of the same note, accepts idempotent resubmission", () => {
  const verifier = makeVerifier({ policy: { maxValueSoftware: 100 } });
  const vp = verifier.verify(V.note_payment_1hop.payment, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) });
  verifier.accept(vp);
  assert.equal(verifier.checkpoints.minHeight(), vp.checkpointHeight);
  // same payment again: idempotent
  verifier.verify(V.note_payment_1hop.payment, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) });
  // same slot spent to another key: rejected by local memory
  const malloryKey = { keyType: "mldsa44", pubkey: KEYS.mallory.publicKey };
  const hop = spendRoot({
    chainHash: chainIdHash(V.chain_id), vaultId: V.vaults.note.vault_id, slot: 0, cap: 30n * ONE,
    outputs: [new NoteOutput(30n * ONE, KIND_NOTE, ownerCommitment("mldsa44", KEYS.mallory.publicKey))],
    requestId: fromHex("09".repeat(16)), signer: signer(KEYS.slot0),
  });
  const payB = { v: 2, proof: V.proofs.note, slot: 0, hops: [hop.toDict()], leaf: 0 };
  assert.throws(() => verifier.verify(payB, { now: V.now, myKey: malloryKey }), /already been seen spent/);
  const fresh = makeVerifier({ policy: { maxValueSoftware: 100 } });
  fresh.verify(payB, { now: V.now, myKey: malloryKey }); // a different receiver cannot see the conflict offline
  const seen = new SeenNotes(verifier.seen.toObject());
  assert.equal(Object.keys(seen.toObject()).length, 1);
});

function syntheticProof({ vaultId, slotKey, cap, fraud = false, claimedBy = "", paid = 0n, compensated = 0n,
  expiresHeight = 1000, producerKey = KEYS.producer, slotIndex = 0, slotCount = 1, extraSlots = [] }) {
  const slots = Array.from({ length: slotCount }, (_, i) => new Slot({
    cap, collateralLeft: cap, paid: i === slotIndex ? paid : 0n,
    claimedBy: i === slotIndex ? (claimedBy || null) : null, key: i === slotIndex ? slotKey : "",
    compensated: i === slotIndex ? compensated : 0n,
  }));
  const vault = new Vault({
    vaultId, refundAddress: V.keys.alice.address, deviceKey: V.keys.device.pub, keyType: "mldsa44",
    openedHeight: 1, expiresHeight, slots, state: "OPEN", fraud,
  });
  const chash = chainIdHash(V.chain_id);
  const stateRoot = vaultStateRoot(chash, [vault]);
  const header = { height: 1, prev_hash: "00".repeat(32), timestamp: 1000, merkle_root: "11".repeat(32),
    producer: producerKey.pubHex, nonce: 0, meta: "", state_root: stateRoot };
  const hash = blockHash(header);
  const signature = toHex(producerKey.sign(concat(ascii("AULN-BLOCK-SIG-V3"), fromHex(hash))));
  const record = slotRecord(vault.slots[slotIndex]);
  return {
    v: 2, checkpoint: { header, signature },
    vault: { id: vaultId, static: { refund_address: vault.refundAddress, device_key: vault.deviceKey,
      key_type: vault.keyType, opened_height: 1, expires_height: expiresHeight },
      state: "OPEN", fraud, index: 0, count: 1, path: [] },
    slot: { index: slotIndex, count: slotCount, record, path: [] },
  };
}

test("adversarial verifier: fraudulent vault, occupied slot, keyed/unkeyed slot rules, synthetic proofs", () => {
  const slotKey = V.proofs.note.slot.record.key;
  const fraudProof = syntheticProof({ vaultId: V.vaults.note.vault_id, slotKey, cap: 30n * ONE, fraud: true, slotCount: 1 });
  const pay = clone(V.note_payment_1hop.payment); pay.proof = fraudProof;
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(pay, { now: 1000, myKey: bobKey }), /fraudulent/);
  assert.equal(makeVerifier({ policy: { maxValueSoftware: 100, rejectFraudVault: false } }).verify(pay, { now: 1000, myKey: bobKey }).depth, 1);

  const occupiedProof = syntheticProof({ vaultId: V.vaults.note.vault_id, slotKey, cap: 30n * ONE, claimedBy: "ab".repeat(32), paid: 5n, slotCount: 1 });
  const payOcc = clone(V.note_payment_1hop.payment); payOcc.proof = occupiedProof;
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(payOcc, { now: 1000, myKey: bobKey }), /occupied/);

  // voucher proof on a keyed slot is rejected by verifyVoucher; note payment on an unkeyed slot is rejected
  assert.throws(() => makeVerifier().verifyVoucher({ voucher: V.voucher.hex, proof: V.proofs.note },
    { now: V.now, myAddress: V.keys.bob.address }), /own key|vault|slot|signature/);
  const unkeyedProof = syntheticProof({ vaultId: V.vaults.voucher.vault_id, slotKey: "", cap: 10n * ONE });
  const payUnkeyed = { v: 2, proof: unkeyedProof, slot: 0, hops: V.note_payment_1hop.payment.hops, leaf: 0 };
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 100 } }).verify(payUnkeyed, { now: 1000, myKey: bobKey }), /without its own key/);
});

test("default policy accepts 20 and 1,000 AULN software notes; an explicit cap still rejects", () => {
  const slotKey = V.proofs.note.slot.record.key;
  const make = (amount) => {
    const value = BigInt(amount) * ONE;
    const proof = syntheticProof({ vaultId: V.vaults.note.vault_id, slotKey, cap: value, expiresHeight: 10 ** 9, slotCount: 1 });
    const hop = spendRoot({
      chainHash: chainIdHash(V.chain_id), vaultId: V.vaults.note.vault_id, slot: 0, cap: value,
      outputs: [new NoteOutput(value, KIND_NOTE, ownerCommitment("mldsa44", KEYS.bob.publicKey))],
      requestId: fromHex(V.note_payment_1hop.request_id), signer: signer(KEYS.slot0),
    });
    return { v: 2, proof, slot: 0, hops: [hop.toDict()], leaf: 0 };
  };
  for (const amount of [20, 1000]) {
    const pay = make(amount);
    const vp = makeVerifier().verify(pay, { now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id) });
    assert.equal(vp.value, BigInt(amount) * ONE);
    assert.equal(vp.level, "software");
    assert.equal(new ReceiverPolicy().maxValueSoftware, Number.MAX_SAFE_INTEGER);
    assert.equal(new ReceiverPolicy().maxValueHardware, Number.MAX_SAFE_INTEGER);
  }
  assert.throws(() => makeVerifier({ policy: { maxValueSoftware: 5 } }).verify(make(20), {
    now: V.now, myKey: bobKey, requestId: fromHex(V.note_payment_1hop.request_id),
  }), /value above the software level cap/);
});

test("attestation: valid hardware, expired, revoked, wrong root/key/challenge all behave", () => {
  const roots = [fromHex(V.attestation.root_pubkey)];
  const ok = verifyAttestation(V.attestation.attestation, { roots, now: V.attestation.now });
  assert.equal(ok.isHardware, true); assert.equal(ok.level, "strongbox"); assert.equal(ok.deviceId, V.attestation.device_id);
  assert.throws(() => verifyAttestation(V.attestation.attestation, { roots, now: 10 ** 12 }), /outside validity/);
  assert.throws(() => verifyAttestation(V.attestation.attestation, { roots, now: V.attestation.now, revoked: new Set([V.attestation.device_id]) }), /revoked/);
  assert.throws(() => verifyAttestation(V.attestation.attestation, { roots: [fromHex(V.keys.bob.pub)], now: V.attestation.now }), /untrusted/);
  assert.throws(() => verifyAttestation(V.attestation.attestation, { roots, now: V.attestation.now, expectPubkey: V.keys.bob.pub }), /another key/);
  assert.throws(() => verifyAttestation(V.attestation.attestation, { roots, now: V.attestation.now, expectChallenge: "ff".repeat(16) }), /challenge/);
  const bad = clone(V.attestation.attestation);
  bad.key_sig = bad.key_sig.slice(0, -2) + (bad.key_sig.endsWith("00") ? "01" : "00");
  assert.throws(() => verifyAttestation(bad, { roots, now: V.attestation.now }), /key statement/);

  // verifier: no trusted root => hardware downgrades to software (depth 2 rejected under default policy)
  const hw = V.note_payment_hardware.payment;
  const req = fromHex(V.note_payment_hardware.request_id);
  assert.throws(() => makeVerifier().verify(hw, { now: V.now, myKey: carolKey, requestId: req }), /depth 2 above the maximum of 1/);
  const downgraded = makeVerifier({ policy: { maxHopsSoftware: 2, maxValueSoftware: 100 } }).verify(hw, { now: V.now, myKey: carolKey, requestId: req });
  assert.equal(downgraded.level, "software");
  assert.deepEqual(downgraded.hopLevels, ["software", "software"]);
  // revoked device downgrades too
  const revoked = makeVerifier({ roots: [V.attestation.root_pubkey], policy: { maxHopsSoftware: 2, maxValueSoftware: 100 } });
  revoked.revoked.add(V.attestation.device_id);
  assert.equal(revoked.verify(hw, { now: V.now, myKey: carolKey, requestId: req }).level, "software");

  // expired attestation downgrades (synthetic proof with a long expiry so the margin still passes)
  const hwSlotKey = V.proofs.hw.slot.record.key;
  const longProof = syntheticProof({ vaultId: V.vaults.hw.vault_id, slotKey: hwSlotKey, cap: 20n * ONE, expiresHeight: 10 ** 9 });
  const expPay = clone(hw); expPay.proof = longProof;
  const later = 10 ** 7 + V.now + 1000;
  const expVer = makeVerifier({ roots: [V.attestation.root_pubkey], policy: { maxHopsSoftware: 2, maxValueSoftware: 100 } });
  const res = expVer.verify(expPay, { now: later, myKey: carolKey, requestId: req });
  assert.equal(res.level, "software");
});

test("voucher adversarial: wrong recipient/request/amount, reuse, keyed slot, invalid signature", () => {
  const env = { voucher: V.voucher_payment.voucher, proof: V.voucher_payment.proof };
  const req = fromHex(V.voucher_payment.request_id);
  const verifier = makeVerifier();
  assert.throws(() => verifier.verifyVoucher(env, { now: V.now, myAddress: V.keys.carol.address, requestId: req }), /another receiver/);
  assert.throws(() => verifier.verifyVoucher(env, { now: V.now, myAddress: V.keys.bob.address, requestId: fromHex("ff".repeat(16)) }), /request_id/);
  assert.throws(() => verifier.verifyVoucher(env, { now: V.now, myAddress: V.keys.bob.address, expectedAmount: 1n }), /agreed amount/);
  const badVoucher = fromHex(V.voucher.hex); badVoucher[badVoucher.length - 1] ^= 1;
  assert.throws(() => verifier.verifyVoucher({ voucher: toHex(badVoucher), proof: env.proof }, { now: V.now, myAddress: V.keys.bob.address, requestId: req }), /signature/);
  const vv = verifier.verifyVoucher(env, { now: V.now, myAddress: V.keys.bob.address, requestId: req });
  verifier.accept(vv);
  verifier.verifyVoucher(env, { now: V.now, myAddress: V.keys.bob.address, requestId: req }); // idempotent
  // second distinct voucher for the same slot is a local double spend
  const v2 = Voucher.issue(signer(KEYS.device), V.chain_id, V.voucher.vault_id, 0, BigInt(V.voucher.amount),
    V.keys.carol.address, fromHex("22".repeat(16)));
  assert.throws(() => verifier.verifyVoucher({ voucher: toHex(v2.toBytes()), proof: env.proof },
    { now: V.now, myAddress: V.keys.carol.address, requestId: fromHex("22".repeat(16)) }), /already been seen spent/);
});

// ------------------------------------------------------------------ vault builders, claims, reconcile
test("vault_open builder: slots/collateral/change/pop/input signatures are valid", () => {
  const alice = KEYS.alice, device = KEYS.device;
  const utxos = [
    { txid: "11".repeat(32), index: 0, value: 100n * ONE, address: alice.address },
    { txid: "22".repeat(32), index: 1, value: 50n * ONE, address: alice.address },
  ];
  const ownerKeys = new Map([[alice.address, alice]]);
  const caps = [10n * ONE, 5n * ONE];
  const slotKeys = [KEYS.slot0.commitment, KEYS.slot1.commitment];
  const tx = buildVaultOpen({ ownerKeys, utxos, deviceKey: signer(device), caps, collateralPct: 100, ttlBlocks: 8,
    refundAddress: alice.address, params: P, slotKeys });
  assert.equal(tx.kind, "vault_open");
  assert.equal(tx.payload.slots.length, 2);
  assert.deepEqual(tx.payload.slots, caps);
  assert.deepEqual(tx.payload.slot_keys, slotKeys);
  assert.equal(tx.payload.device_key, device.pubHex);
  const locked = 30n * ONE; // 2 slots with 100% collateral
  const fee = requiredFee(tx, P);
  assert.equal(tx.inputs.length, 1); // largest coin covers it
  assert.equal(tx.outputs.length, 1);
  assert.equal(tx.outputs[0].value, 100n * ONE - locked - fee);
  assert.equal(tx.outputs[0].address, alice.address);
  assert.equal(txSize(tx), txToJson(tx).length);
  // txid excludes signatures
  const txid = txidOfBody(txBody(tx));
  const msg = signingMessageForTxid(txid);
  for (const inp of tx.inputs) assert.ok(pqVerify(fromHex(inp.signature), msg, fromHex(inp.pubkey)));
  // proof of possession covers the body without `pop`
  assert.ok(pqVerify(fromHex(tx.payload.pop), popMessage(txBody(tx)), fromHex(device.pubHex)));
  const spec = parseVaultOpen(tx.payload, P);
  assert.deepEqual(spec.caps, caps); assert.deepEqual(spec.slotKeys, slotKeys);

  // fee loop with per-byte fee and insufficient funds
  const p2 = { ...P, minFeePerByte: 1n };
  const tx2 = buildVaultOpen({ ownerKeys, utxos, deviceKey: signer(device), caps, collateralPct: 100, ttlBlocks: 8,
    refundAddress: alice.address, params: p2, slotKeys });
  assert.ok(requiredFee(tx2, p2) >= BigInt(txSize(tx2)));
  assert.throws(() => buildVaultOpen({ ownerKeys, utxos: [utxos[0]], deviceKey: signer(device), caps: [80n * ONE], collateralPct: 100,
    ttlBlocks: 8, refundAddress: alice.address, params: P, slotKeys: [KEYS.slot0.commitment] }), /insufficient funds/);
  assert.throws(() => buildVaultOpen({ ownerKeys, utxos, deviceKey: signer(device), caps, collateralPct: 100, ttlBlocks: 8,
    refundAddress: "bad", params: P }), /refund address/);
});

test("claim/refund builders and consensus plans match the Python rules", () => {
  const view = new ChainView(V.chain_view.params, V.chain_view.blocks);
  const vaults = view.vaultsAt(4);
  const noteVault = vaults.find((v) => v.vaultId === V.vaults.note.vault_id);
  const voucherVault = vaults.find((v) => v.vaultId === V.vaults.voucher.vault_id);

  // voucher_claim
  const voucher = Voucher.fromBytes(fromHex(V.voucher.hex));
  const vtx = buildVoucherClaim(voucher, voucherVault, P);
  assert.equal(vtx.kind, "voucher_claim");
  assert.equal(vtx.outputs.length, 1);
  assert.equal(vtx.outputs[0].value, BigInt(V.voucher.amount) - P.minFee);
  assert.equal(vtx.outputs[0].address, V.keys.bob.address);
  assert.equal(vtx.payload.voucher, V.voucher.hex);
  const applied = applyClaim(voucherVault, planClaim(voucherVault, voucher, P, 4));
  assert.equal(applied.slots[0].paid, BigInt(V.voucher.amount));
  assert.equal(applied.slots[0].claimedBy, V.voucher.hash);
  assert.throws(() => planClaim(applied, voucher, P, 4), /already settled/);
  // conflict pays from collateral and marks fraud
  const v2 = Voucher.issue(signer(KEYS.device), V.chain_id, V.voucher.vault_id, 0, 6n * ONE, V.keys.carol.address, fromHex("33".repeat(16)));
  const conflictPlan = planClaim(applied, v2, P, 4);
  assert.equal(conflictPlan.fromCollateral, true);
  assert.equal(conflictPlan.payout, 6n * ONE);
  const applied2 = applyClaim(applied, conflictPlan);
  assert.equal(applied2.fraud, true);
  assert.equal(applied2.slots[0].collateralLeft, 4n * ONE);
  assert.throws(() => planClaim(applied2, v2, P, 4), /already compensated/);
  assert.throws(() => planClaim(voucherVault, voucher, P, 100), /deadline/);

  // note_claim: build an address-leaf payment from the vector proof and settle it
  const chash = chainIdHash(V.chain_id);
  const addrHop = spendRoot({ chainHash: chash, vaultId: V.vaults.note.vault_id, slot: 0, cap: 30n * ONE,
    outputs: [new NoteOutput(30n * ONE, KIND_ADDRESS, addressOwner(V.keys.carol.address))],
    requestId: fromHex("44".repeat(16)), signer: signer(KEYS.slot0) });
  const payment = { v: 2, proof: V.proofs.note, slot: 0, hops: [addrHop.toDict()], leaf: 0 };
  const ntx = buildNoteClaim(payment, noteVault, P);
  assert.equal(ntx.kind, "note_claim");
  assert.equal(ntx.outputs[0].value, 30n * ONE - P.minFee);
  assert.equal(ntx.outputs[0].address, V.keys.carol.address);
  assert.deepEqual(Object.keys(ntx.payload), ["vault_id", "slot", "leaf", "hops"]);
  assert.equal(Object.keys(ntx.payload.hops[0]).includes("att"), false);
  const spec = parseNoteClaim(ntx.payload);
  const plan = planNoteClaim(noteVault, spec, P, 4);
  assert.equal(plan.payout, 30n * ONE);
  assert.equal(plan.fromCollateral, false);
  const settled = applyNoteClaim(noteVault, plan);
  assert.equal(settled.slots[0].paid, 30n * ONE);
  assert.equal(settled.slots[0].settled.length, 1);
  // replaying the same leaf is rejected
  assert.throws(() => planNoteClaim(settled, spec, P, 4), /already settled/);
  // a conflicting root branch is compensated from collateral
  const evilHop = spendRoot({ chainHash: chash, vaultId: V.vaults.note.vault_id, slot: 0, cap: 30n * ONE,
    outputs: [new NoteOutput(30n * ONE, KIND_ADDRESS, addressOwner(V.keys.mallory.address))],
    requestId: fromHex("55".repeat(16)), signer: signer(KEYS.slot0) });
  const evilSpec = parseNoteClaim({ vault_id: V.vaults.note.vault_id, slot: 0, leaf: 0,
    hops: [{ tx: toHex(evilHop.tx.toBytes()), key_type: evilHop.keyType, pubkey: toHex(evilHop.pubkey), sig: toHex(evilHop.signature) }] });
  const conflict = planNoteClaim(settled, evilSpec, P, 4);
  assert.equal(conflict.fromCollateral, true);
  assert.equal(conflict.payout, 30n * ONE);
  const settled2 = applyNoteClaim(settled, conflict);
  assert.equal(settled2.fraud, true);
  assert.equal(settled2.slots[0].collateralLeft, 0n);

  // vault_refund
  const rtx = buildVaultRefund(noteVault, P);
  assert.equal(rtx.kind, "vault_refund");
  assert.equal(rtx.outputs[0].address, V.keys.alice.address);
  assert.equal(rtx.outputs[0].value, 80n * ONE - P.minFee); // 2 caps 40 + collateral 40 - fee
  assert.equal(parseRefundPayload(rtx.payload), V.vaults.note.vault_id);
  const rplan = planRefund(noteVault, P, null);
  assert.equal(rplan.burn, 0n);
  assert.throws(() => planRefund(noteVault, P, 4), /window still open/);
});

test("journal and reconciliation flags match consensus states", () => {
  const view = new ChainView(V.chain_view.params, V.chain_view.blocks);
  const noteVault = view.vaultsAt(4).find((v) => v.vaultId === V.vaults.note.vault_id);
  const pay = OfflinePayment.fromDict(V.note_payment_1hop.payment);
  const j = new Journal();
  assert.equal(j.recordHop(pay.hops[0], 0), true);
  assert.equal(j.recordHop(pay.hops[0], 0), false);
  assert.equal(j.length, 1);
  assert.throws(() => j.recordHop(pay.hops[0], 1), /root/);
  const j2 = Journal.fromDict(JSON.parse(JSON.stringify(j.toDict())));
  assert.equal(j2.length, 1);

  const r = reconcile(noteVault, j, P, 4);
  assert.equal(r.slots[0].status, OUTSTANDING);
  assert.equal(r.slots[0].unsettledIssued, 30n * ONE);
  assert.equal(r.slots[1].status, UNUSED);
  assert.equal(r.canRefundNow, false);
  assert.equal(r.claimsOpen, true);
  assert.ok(r.warnings.some((w) => /can still settle/.test(w)));

  // settle leaf -> SETTLED and clean with the journal, DIVERGENT without it
  const chash = chainIdHash(V.chain_id);
  const hop = spendRoot({ chainHash: chash, vaultId: V.vaults.note.vault_id, slot: 0, cap: 30n * ONE,
    outputs: [new NoteOutput(30n * ONE, KIND_ADDRESS, addressOwner(V.keys.carol.address))],
    requestId: fromHex("44".repeat(16)), signer: signer(KEYS.slot0) });
  const payload = { vault_id: V.vaults.note.vault_id, slot: 0, leaf: 0,
    hops: [{ tx: toHex(hop.tx.toBytes()), key_type: hop.keyType, pubkey: toHex(hop.pubkey), sig: toHex(hop.signature) }] };
  const settled = applyNoteClaim(noteVault, planNoteClaim(noteVault, parseNoteClaim(payload), P, 4));
  const jSettled = new Journal();
  jSettled.recordHop(hop, 0);
  const r2 = reconcile(settled, jSettled, P, 4);
  assert.equal(r2.slots[0].status, SETTLED);
  assert.equal(r2.clean, true);
  const r3 = reconcile(settled, new Journal(), P, 4);
  assert.ok(r3.slots[0].flags.includes(DIVERGENT));
  assert.ok(r3.warnings.some((w) => /does NOT record/.test(w)));

  // double issued + conflict flags
  const jd = new Journal();
  jd.recordHop(pay.hops[0], 0);
  jd.recordHop(hop, 0);
  const r4 = reconcile(settled, jd, P, 4);
  assert.ok(r4.slots[0].flags.includes(DOUBLE_ISSUED));
  const r5 = reconcile(settled2Fraud(), jd, P, 4);
  assert.ok(r5.slots[0].flags.includes(CONFLICT));
  assert.ok(r5.warnings.some((w) => /Double spend/.test(w)));

  function settled2Fraud() {
    const evilHop = spendRoot({ chainHash: chash, vaultId: V.vaults.note.vault_id, slot: 0, cap: 30n * ONE,
      outputs: [new NoteOutput(30n * ONE, KIND_ADDRESS, addressOwner(V.keys.mallory.address))],
      requestId: fromHex("55".repeat(16)), signer: signer(KEYS.slot0) });
    const evilPayload = { vault_id: V.vaults.note.vault_id, slot: 0, leaf: 0,
      hops: [{ tx: toHex(evilHop.tx.toBytes()), key_type: evilHop.keyType, pubkey: toHex(evilHop.pubkey), sig: toHex(evilHop.signature) }] };
    const c = applyNoteClaim(settled, planNoteClaim(settled, parseNoteClaim(evilPayload), P, 4));
    return c;
  }
});

// ------------------------------------------------------------------ storage, state machine, chain replay
test("storage persists offline vaults, receipts, seen memory, journal, policy, checkpoints; wipe clears", () => {
  const mem = new Map();
  const storage = { getItem: (k) => mem.get(k) ?? null, setItem: (k, v) => mem.set(k, v), removeItem: (k) => mem.delete(k) };
  const s = new Store(storage);
  s.addOfflineVault({ vaultId: "aa".repeat(32), chainId: "c", slots: [], usedSlots: {} });
  s.updateOfflineVault("aa".repeat(32), { label: "main" });
  assert.equal(s.offlineVaults[0].label, "main");
  s.addOfflineReceipt({ id: "r1", status: STATUS.RECEIVED_OFFLINE, amount: "100" });
  s.updateOfflineReceipt("r1", { status: STATUS.SETTLING, claimTxid: "tx" });
  assert.equal(s.offlineReceived[0].status, STATUS.SETTLING);
  s.seenNotes = { ["ab".repeat(32)]: "cd".repeat(32) };
  assert.equal(s.seenNotes["ab".repeat(32)], "cd".repeat(32));
  s.seenVouchers = { "v:0": "ef".repeat(32) };
  assert.equal(s.seenVouchers["v:0"], "ef".repeat(32));
  s.journal = new Journal().toDict();
  assert.equal(s.journal.v, 1);
  s.receiverPolicy = { maxHopsSoftware: 1, maxValueSoftware: 5 };
  assert.equal(s.receiverPolicy.maxValueSoftware, 5);
  s.offlineKeyIndex = 7;
  assert.equal(s.offlineKeyIndex, 7);
  s.setCheckpoint("c", { height: 10, hash: "ab".repeat(32), powMaxTarget: "123" });
  assert.equal(s.checkpointFor("c").height, 10);
  assert.equal(s.checkpointFor("c").powMaxTarget, "123");
  s.addOfflineRequest({ id: "req1", requestId: "00".repeat(16) });
  assert.equal(s.offlineRequests[0].id, "req1");
  s.removeOfflineRequest("req1");
  assert.equal(s.offlineRequests.length, 0);
  s.wipe();
  assert.equal(mem.size, 0);
  assert.deepEqual(s.offlineVaults, []);
});

test("receipt state machine: pending never becomes confirmed before the claim confirms; reorg returns to pending", () => {
  assert.equal(statusFromClaim(0, STATUS.SETTLING), STATUS.SETTLING);
  assert.equal(statusFromClaim(1, STATUS.SETTLING), STATUS.CONFIRMED);
  assert.equal(statusFromClaim(5, STATUS.SETTLING), STATUS.CONFIRMED);
  assert.equal(statusFromClaim(6, STATUS.SETTLING), STATUS.FINAL);
  assert.equal(statusFromClaim(null, STATUS.CONFIRMED), STATUS.RECEIVED_OFFLINE);
  assert.equal(statusFromClaim(null, STATUS.SETTLING), STATUS.RECEIVED_OFFLINE);
  assert.equal(classifyClaimError("claim deadline passed"), STATUS.EXPIRED);
  assert.equal(classifyClaimError("claim already compensated"), STATUS.CONFLICT_REJECTED);
  assert.equal(classifyClaimError("leaf value below the minimum settleable amount"), STATUS.LOSS);
  assert.equal(classifyClaimError("voucher already settled"), STATUS.CONFLICT_REJECTED);
});

test("chain replay rejects a block whose state_root does not match the replayed registry", () => {
  const blocks = clone(V.chain_view.blocks);
  blocks[2].state_root = "ab".repeat(32);
  assert.throws(() => replayRegistry(V.chain_view.params, blocks, 4), /state_root mismatch/);
  assert.equal(EMPTY_VAULT_ROOT, vaultStateRoot(chainIdHash(V.chain_id), []));
});
