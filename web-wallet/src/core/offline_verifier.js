// Recipient's OFFLINE verifier (auleon/offline/verifier.py) + voucher verification rules from docs/offline-payments.md.
// The result is always RECEIVED_OFFLINE (pending), never confirmed. accept() writes local memory before acknowledging.
import { addressToHash } from "./address.js";
import { verifyAttestation } from "./offline_attestation.js";
import {
  KIND_ADDRESS, KIND_NOTE, KEY_CODES, KEY_LENGTHS, MAX_HOPS, OfflinePayment, addressOwner, childNoteId,
  ownerCommitment, rootNoteId, verifyDeviceSignature,
} from "./offline_note.js";
import { CheckpointStore, blocksUntilClaimDeadline, verifyVaultProof } from "./offline_proofs.js";
import { normalizeParams } from "./offline_params.js";
import { chainIdHash, Voucher } from "./offline_voucher.js";
import { OfflineError, fromHex, toBigIntStrict, toHex } from "./offline_common.js";

export const STATUS_PENDING = "RECEIVED_OFFLINE";
/** Sentinel: no fixed value cap (bounded only by the vault slot's real value). */
export const VALUE_CAP_NONE = Number.MAX_SAFE_INTEGER;

export class ReceiverPolicy {
  constructor(opts = {}) {
    this.maxHopsSoftware = opts.maxHopsSoftware ?? opts.max_hops_software ?? 1;
    this.maxHopsHardware = opts.maxHopsHardware ?? opts.max_hops_hardware ?? 3;
    this.maxValueSoftware = opts.maxValueSoftware ?? opts.max_value_software ?? VALUE_CAP_NONE;
    this.maxValueHardware = opts.maxValueHardware ?? opts.max_value_hardware ?? VALUE_CAP_NONE;
    this.marginHours = opts.marginHours ?? opts.margin_hours ?? 48;
    this.minMarginBlocks = opts.minMarginBlocks ?? opts.min_margin_blocks ?? null;
    this.rejectFraudVault = opts.rejectFraudVault ?? opts.reject_fraud_vault ?? true;
    this.powConfirmations = opts.powConfirmations ?? opts.pow_confirmations ?? 6;
  }
  marginBlocks(params) {
    if (this.minMarginBlocks != null) return this.minMarginBlocks;
    const tbt = params.targetBlockTime ?? params.target_block_time;
    return Math.ceil((this.marginHours * 3600) / tbt);
  }
  toJSON() {
    return {
      maxHopsSoftware: this.maxHopsSoftware, maxHopsHardware: this.maxHopsHardware,
      maxValueSoftware: this.maxValueSoftware, maxValueHardware: this.maxValueHardware,
      marginHours: this.marginHours, minMarginBlocks: this.minMarginBlocks,
      rejectFraudVault: this.rejectFraudVault, powConfirmations: this.powConfirmations,
    };
  }
}

export class SeenNotes {
  constructor(entries = {}) {
    this.spent = new Map();
    for (const [note, txid] of Object.entries(entries)) this.spent.set(note, txid);
  }
  check(hops) {
    for (const h of hops) {
      const prev = this.spent.get(toHex(h.tx.inputNote));
      if (prev !== undefined && prev !== toHex(h.tx.txid)) {
        throw new OfflineError("this note has already been seen spent in another way (possible double spend)");
      }
    }
  }
  record(hops) {
    for (const h of hops) {
      const note = toHex(h.tx.inputNote);
      if (!this.spent.has(note)) this.spent.set(note, toHex(h.tx.txid));
    }
  }
  toObject() { return Object.fromEntries(this.spent); }
}

export class SeenVouchers {
  constructor(entries = {}) { this.seen = new Map(Object.entries(entries)); }
  check(vaultId, slot, hash) {
    const prev = this.seen.get(`${vaultId}:${slot}`);
    if (prev !== undefined && prev !== hash) {
      throw new OfflineError("this slot has already been seen spent in another way (possible double spend)");
    }
  }
  record(vaultId, slot, hash) { this.seen.set(`${vaultId}:${slot}`, hash); }
  toObject() { return Object.fromEntries(this.seen); }
}

export class VerifiedPayment {
  constructor(fields) { Object.assign(this, fields); }
}

export class VerifiedVoucher {
  constructor(fields) { Object.assign(this, fields); }
}

export class OfflineVerifier {
  constructor(params, { roots = [], revoked = [], policy = null, seen = null, seenVouchers = null, checkpoints = null } = {}) {
    this.params = normalizeParams(params);
    this.roots = roots.map((r) => (typeof r === "string" ? fromHex(r) : r));
    this.revoked = new Set(revoked);
    this.policy = policy ?? new ReceiverPolicy();
    this.seen = seen ?? new SeenNotes();
    this.seenVouchers = seenVouchers ?? new SeenVouchers();
    this.checkpoints = checkpoints ?? new CheckpointStore();
  }

  _hopLevel(hop, expectedChallenge, now) {
    if (hop.attestation == null) return "software";
    try {
      const res = verifyAttestation(hop.attestation, {
        roots: this.roots, now, revoked: this.revoked, expectPubkey: toHex(hop.pubkey),
        expectKeyType: hop.keyType, expectChallenge: expectedChallenge == null ? null : toHex(expectedChallenge),
      });
      return res.isHardware ? "hardware" : "software";
    } catch (e) {
      if (e instanceof OfflineError) return "software";
      throw e;
    }
  }

  verify(payment, { now, myKey = null, myAddress = null, requestId = null } = {}) {
    if ((myKey == null) === (myAddress == null)) {
      throw new OfflineError("provide exactly one: note key or the recipient's address");
    }
    const pay = payment instanceof OfflinePayment ? payment : OfflinePayment.fromDict(payment);
    const p = this.params, pol = this.policy;
    const consensus = p.consensus;

    // 1. vault and slot (proof + policy)
    const vs = verifyVaultProof(pay.proof, p, {
      minCheckpointHeight: this.checkpoints.minHeight(),
      powMaxTarget: this.checkpoints.powMaxTarget,
      powConfirmations: pol.powConfirmations, now, anchor: this.checkpoints.anchor(),
    });
    if (vs.state !== "OPEN") throw new OfflineError("vault closed");
    if (vs.fraud && pol.rejectFraudVault) throw new OfflineError("vault marked as fraudulent");
    if (vs.slot !== pay.slot) throw new OfflineError("the proof is for another slot");
    if (vs.claimed || vs.paid > 0n || vs.compensated > 0n) throw new OfflineError("the slot was already occupied at the checkpoint");
    if (!vs.slotKey) throw new OfflineError("slot without its own key: notes require a vault with slot_keys (use voucher)");
    const deadline = blocksUntilClaimDeadline(vs, now, p);
    if (deadline < pol.marginBlocks(p)) throw new OfflineError("little time left to settle (insufficient margin)");

    // 2. chain of hops
    const chash = chainIdHash(p.chainId);
    let expectedNote = rootNoteId(vs.vaultId, vs.slot), expectedValue = vs.cap;
    let ownerCommit = null;
    const levels = [];
    let prevHop = null;
    for (let i = 0; i < pay.hops.length; i++) {
      const hop = pay.hops[i], tx = hop.tx;
      if (toHex(tx.chainHash) !== toHex(chash) || tx.vaultId !== vs.vaultId) {
        throw new OfflineError("hop from another network or another vault");
      }
      if (toHex(tx.inputNote) !== toHex(expectedNote) || tx.inputValue !== expectedValue) {
        throw new OfflineError("hop does not spend the expected note (broken chain or different value)");
      }
      if (tx.outputs.reduce((s, o) => s + o.value, 0n) !== tx.inputValue) {
        throw new OfflineError("value is not conserved in the hop");
      }
      let ownerOk;
      if (i === 0) {
        ownerOk = hop.keyType === vs.keyType && hop.keyType in KEY_CODES
          && hop.pubkey.length === KEY_LENGTHS[hop.keyType]
          && toHex(ownerCommitment(hop.keyType, hop.pubkey)) === vs.slotKey;
      } else {
        ownerOk = toHex(ownerCommitment(hop.keyType, hop.pubkey)) === toHex(ownerCommit);
      }
      if (!ownerOk) throw new OfflineError("the key that signed is not the owner of the spent note");
      if (!verifyDeviceSignature(hop.keyType, hop.pubkey, hop.signature, tx.signingMessage())) {
        throw new OfflineError("invalid hop signature");
      }
      levels.push(this._hopLevel(hop, prevHop == null ? null : prevHop.tx.requestId, now));
      if (i + 1 < pay.hops.length) {
        const nxt = pay.hops[i + 1].tx;
        let j = -1;
        for (let k = 0; k < tx.outputs.length; k++) {
          if (toHex(childNoteId(tx.txid, k)) === toHex(nxt.inputNote)) { j = k; break; }
        }
        if (j < 0 || tx.outputs[j].kind !== KIND_NOTE || tx.outputs[j].value !== nxt.inputValue) {
          throw new OfflineError("the next hop does not spend a note output of the previous hop");
        }
        expectedNote = nxt.inputNote; expectedValue = nxt.inputValue; ownerCommit = tx.outputs[j].owner;
      }
      prevHop = hop;
    }

    // 3. the leaf is MINE
    const last = pay.hops[pay.hops.length - 1].tx;
    if (!(pay.leaf >= 0 && pay.leaf < last.outputs.length)) throw new OfflineError("leaf index outside the last hop");
    const leaf = last.outputs[pay.leaf];
    if (myKey != null) {
      if (leaf.kind !== KIND_NOTE || toHex(leaf.owner) !== toHex(ownerCommitment(myKey.keyType, myKey.pubkey))) {
        throw new OfflineError("the leaf is not a note of my key");
      }
    } else if (leaf.kind !== KIND_ADDRESS || toHex(leaf.owner) !== toHex(addressOwner(myAddress))) {
      throw new OfflineError("the leaf is not an output to my address");
    }
    if (requestId != null && toHex(last.requestId) !== toHex(requestId)) {
      throw new OfflineError("request_id does not match my request");
    }

    // 4. effective level, depth and cap
    const level = levels.every((l) => l === "hardware") ? "hardware" : "software";
    const depth = pay.hops.length;
    const maxHops = level === "hardware" ? pol.maxHopsHardware : pol.maxHopsSoftware;
    if (depth > maxHops) throw new OfflineError(`depth ${depth} above the maximum of ${maxHops} for ${level} level`);
    const scale = 10n ** BigInt(p.decimals);
    const cap = level === "hardware" ? pol.maxValueHardware : pol.maxValueSoftware;
    if (cap < VALUE_CAP_NONE) {
      const maxValue = BigInt(cap) * scale;
      if (leaf.value > maxValue) throw new OfflineError(`value above the ${level} level cap`);
    }

    // 5. local memory (double spend seen by this receiver)
    this.seen.check(pay.hops);
    return new VerifiedPayment({
      status: STATUS_PENDING, kind: "note", vaultId: vs.vaultId, slot: vs.slot, depth, level,
      hopLevels: levels, value: leaf.value, leafKind: leaf.kind, requestId: toHex(last.requestId),
      txids: pay.hops.map((h) => toHex(h.tx.txid)), deadlineBlocks: deadline,
      checkpointHeight: vs.checkpointHeight, checkpointHash: vs.checkpointHash, hops: pay.hops,
      leaf: pay.leaf,
    });
  }

  accept(verified) {
    if (verified.kind === "voucher") {
      this.seenVouchers.record(verified.vaultId, verified.slot, verified.voucherHash);
    } else {
      this.seen.record(verified.hops);
    }
    this.checkpoints.observe(verified.checkpointHeight, verified.checkpointHash,
      (this.params.consensus ?? this.params.consensus) === "poa");
  }

  /** Offline verification of a voucher payment (voucher + vault proof), mirroring docs/offline-payments.md §8. */
  verifyVoucher({ voucher, proof }, { now, myAddress, requestId = null, expectedAmount = null } = {}) {
    if (myAddress == null) throw new OfflineError("provide the recipient's address");
    const v = voucher instanceof Voucher ? voucher : Voucher.fromBytes(fromHex(voucher));
    const p = this.params, pol = this.policy;
    const vs = verifyVaultProof(proof, p, {
      minCheckpointHeight: this.checkpoints.minHeight(),
      powMaxTarget: this.checkpoints.powMaxTarget,
      powConfirmations: pol.powConfirmations, now, anchor: this.checkpoints.anchor(),
    });
    if (vs.state !== "OPEN") throw new OfflineError("vault closed");
    if (vs.fraud && pol.rejectFraudVault) throw new OfflineError("vault marked as fraudulent");
    if (vs.slot !== v.slot) throw new OfflineError("the proof is for another slot");
    if (vs.claimed || vs.paid > 0n || vs.compensated > 0n) throw new OfflineError("the slot was already occupied at the checkpoint");
    if (vs.slotKey) throw new OfflineError("a slot with its own key can only be settled by note (note_claim)");
    const deadline = blocksUntilClaimDeadline(vs, now, p);
    if (deadline < pol.marginBlocks(p)) throw new OfflineError("little time left to settle (insufficient margin)");
    if (toHex(v.chainIdHash) !== toHex(chainIdHash(p.chainId))) throw new OfflineError("voucher from another network");
    if (v.vaultId !== vs.vaultId) throw new OfflineError("voucher is for another vault");
    if (toHex(v.receiverHash) !== toHex(addressToHash(myAddress))) throw new OfflineError("voucher is for another receiver");
    if (requestId != null && toHex(v.requestId) !== toHex(requestId)) throw new OfflineError("request_id does not match my request");
    if (expectedAmount != null && v.amount !== toBigIntStrict(expectedAmount, 0n, (1n << 63n) - 1n, "amount")) {
      throw new OfflineError("voucher value does not match the agreed amount");
    }
    const minVoucher = p.minVoucher != null && p.minVoucher !== 0n ? p.minVoucher : 10n * p.minFee;
    if (v.amount < minVoucher || v.amount > vs.cap) throw new OfflineError("voucher value outside the slot's limits");
    if (!verifyDeviceSignature(vs.keyType, fromHex(vs.deviceKey), v.signature, v.signingMessage())) {
      throw new OfflineError("invalid voucher signature");
    }
    const vh = v.hash;
    this.seenVouchers.check(vs.vaultId, vs.slot, vh);
    return new VerifiedVoucher({
      status: STATUS_PENDING, kind: "voucher", vaultId: vs.vaultId, slot: vs.slot, depth: 1, level: "software",
      value: v.amount, requestId: toHex(v.requestId), voucherHash: vh, deadlineBlocks: deadline,
      checkpointHeight: vs.checkpointHeight, checkpointHash: vs.checkpointHash,
    });
  }
}
