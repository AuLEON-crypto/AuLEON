// Transaction builders for offline vault operations (auleon/wallet/vault_builder.py, blockchain/transaction.py).
// Values are BigInt; canonicalJson emits them as raw JSON integers, which the node parses exactly.
import { isValidAddress } from "./address.js";
import {
  buildSlots, parseClaimPayload, parseNoteClaim, parseRefundPayload, planClaim, planNoteClaim, planRefund,
  popMessage, slotKeyCommitment,
} from "./offline_vault.js";
import { OfflineError, ascii, canonicalJson, concat, fromHex, sha256Hex, toBigIntStrict, toHex } from "./offline_common.js";
import { addressFromHash } from "./address.js";
import { normalizeParams } from "./offline_params.js";
import { OfflinePayment } from "./offline_note.js";

export const TX_VERSION = 3;
const TXID_DOMAIN = ascii("AULN-TXID-V3");
const SIGN_DOMAIN = ascii("AULN-TX-SIGN-V3");

export function txBody(tx) {
  return {
    version: tx.version ?? TX_VERSION,
    chain_id: tx.chainId,
    coinbase_height: tx.coinbaseHeight ?? null,
    kind: tx.kind ?? "transfer",
    payload: tx.payload ?? null,
    inputs: tx.inputs.map((i) => ({ txid: i.txid, index: i.index, pubkey: i.pubkey })),
    outputs: tx.outputs.map((o) => ({ value: o.value, address: o.address })),
  };
}

export const txidOfBody = (body) => sha256Hex(concat(TXID_DOMAIN, ascii(canonicalJson(body))));
export const signingMessageForTxid = (txid) => concat(SIGN_DOMAIN, fromHex(txid));

export function txToDict(tx) {
  const b = txBody(tx);
  b.inputs = tx.inputs.map((i) => ({ txid: i.txid, index: i.index, pubkey: i.pubkey, signature: i.signature ?? "" }));
  return b;
}
export function txToJson(tx) { return canonicalJson(txToDict(tx)); }
export function txSize(tx) { return txToJson(tx).length; }
export function requiredFee(tx, params) {
  const minFee = BigInt(params.minFee ?? params.min_fee);
  const perByte = BigInt(params.minFeePerByte ?? params.min_fee_per_byte ?? 0);
  const sized = perByte * BigInt(txSize(tx));
  return sized > minFee ? sized : minFee;
}

function keyFor(ownerKeys, address) {
  const key = typeof ownerKeys === "function" ? ownerKeys(address) : ownerKeys?.get?.(address);
  if (!key) throw new OfflineError("no key for one of the source addresses");
  return key;
}

function signerPublicHex(key) {
  return key.pubHex ?? key.publicHex ?? toHex(key.pub ?? key.publicKey);
}

function signerSign(key, message) {
  if (typeof key.sign === "function") return key.sign(message);
  if (key.secretKey) {
    // import lazily to avoid a cycle at module load
    return signLazy(message, key.secretKey);
  }
  throw new OfflineError("signer has no sign method");
}
import { sign as signLazy } from "./pq.js";

function assembleOpen(ownerKeys, utxos, deviceKey, caps, collateralPct, ttlBlocks, refundAddress, changeAddress,
  chainId, fee, maxInputs, slotKeys, params) {
  const capsB = caps.map((c) => toBigIntStrict(c, 0n, (1n << 63n) - 1n, "slot cap"));
  const slots = buildSlots(capsB, collateralPct, slotKeys.length ? slotKeys.map((k) => slotKeyCommitment(deviceKey.keyType, k)) : []);
  const locked = slots.reduce((s, x) => s + x.cap + x.collateralLeft, 0n);
  const need = locked + fee;
  const sorted = [...utxos].sort((a, b) => {
    if (a.value !== b.value) return a.value > b.value ? -1 : 1;
    if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
    return a.index - b.index;
  });
  const chosen = [];
  let total = 0n;
  for (const u of sorted) { chosen.push(u); total += u.value; if (total >= need) break; }
  if (total < need) throw new OfflineError(`insufficient funds: have ${total}, need ${need}`);
  if (chosen.length > maxInputs) throw new OfflineError("too many inputs: consolidate the coins first");
  const outputs = [];
  if (total - need > 0n) outputs.push({ value: total - need, address: changeAddress });
  const inputs = chosen.map((u) => ({ txid: u.txid, index: u.index, pubkey: signerPublicHex(keyFor(ownerKeys, u.address)), signature: "" }));
  const payload = {
    device_key: deviceKey.publicHex ?? toHex(deviceKey.publicKey),
    key_type: deviceKey.keyType ?? "mldsa44",
    slots: capsB, collateral_pct: collateralPct, ttl_blocks: ttlBlocks, refund_address: refundAddress,
  };
  if (slotKeys.length) payload.slot_keys = slotKeys.map((k) => slotKeyCommitment(deviceKey.keyType, k));
  const draft = { version: TX_VERSION, chainId, inputs, outputs, coinbaseHeight: null, kind: "vault_open", payload };
  const pop = deviceKey.sign(popMessage(txBody(draft)));
  const finalPayload = { ...payload, pop: toHex(pop) };
  const tx = { ...draft, payload: finalPayload };
  const txid = txidOfBody(txBody(tx));
  const msg = signingMessageForTxid(txid);
  const signedInputs = chosen.map((u) => ({
    txid: u.txid, index: u.index, pubkey: signerPublicHex(keyFor(ownerKeys, u.address)),
    signature: toHex(signerSign(keyFor(ownerKeys, u.address), msg)),
  }));
  return { tx: { ...tx, inputs: signedInputs }, txid };
}

export function buildVaultOpen({ ownerKeys, utxos, deviceKey, caps, collateralPct, ttlBlocks, refundAddress,
  params, fee = null, changeAddress = null, maxInputs = 256, slotKeys = [] }) {
  params = normalizeParams(params);
  if (!isValidAddress(refundAddress)) throw new OfflineError("invalid refund address");
  const change = changeAddress ?? utxos[0]?.address;
  if (!isValidAddress(change)) throw new OfflineError("invalid change address");
  if (!Array.isArray(caps) || caps.length === 0) throw new OfflineError("invalid slot caps");
  if (slotKeys.length && slotKeys.length !== caps.length) throw new OfflineError("slot_keys must have one key per slot");
  const chainId = params.chainId ?? params.chain_id;
  const minFee = BigInt(params.minFee ?? params.min_fee);
  if (fee != null) {
    const f = BigInt(fee);
    return assembleOpen(ownerKeys, utxos, deviceKey, caps, collateralPct, ttlBlocks, refundAddress, change,
      chainId, f, maxInputs, slotKeys, params).tx;
  }
  let trial = minFee;
  for (let n = 0; n < 8; n++) {
    const { tx } = assembleOpen(ownerKeys, utxos, deviceKey, caps, collateralPct, ttlBlocks, refundAddress, change,
      chainId, trial, maxInputs, slotKeys, params);
    const need = requiredFee(tx, params);
    if (trial >= need) return tx;
    trial = need;
  }
  throw new OfflineError("could not estimate the fee");
}

export function buildVoucherClaim(voucher, vault, params) {
  params = normalizeParams(params);
  const plan = planClaim(vault, voucher, params, null);
  const minFee = BigInt(params.minFee ?? params.min_fee);
  const out = { value: plan.payout - minFee, address: voucher.receiverAddress };
  return {
    version: TX_VERSION, chainId: params.chainId ?? params.chain_id, inputs: [], outputs: [out],
    coinbaseHeight: null, kind: "voucher_claim", payload: { voucher: toHex(voucher.toBytes()) },
  };
}

export function buildNoteClaim(payment, vault, params) {
  params = normalizeParams(params);
  if (!(payment instanceof OfflinePayment)) payment = OfflinePayment.fromDict(payment);
  const payload = {
    vault_id: vault.vaultId, slot: payment.slot, leaf: payment.leaf,
    hops: payment.hops.map((h) => ({ tx: toHex(h.tx.toBytes()), key_type: h.keyType, pubkey: toHex(h.pubkey), sig: toHex(h.signature) })),
  };
  const plan = planNoteClaim(vault, parseNoteClaim(payload), params, null);
  const minFee = BigInt(params.minFee ?? params.min_fee);
  return {
    version: TX_VERSION, chainId: params.chainId ?? params.chain_id, inputs: [],
    outputs: [{ value: plan.payout - minFee, address: plan.address }],
    coinbaseHeight: null, kind: "note_claim", payload,
  };
}

export function buildVaultRefund(vault, params) {
  params = normalizeParams(params);
  const plan = planRefund(vault, params, null);
  const outputs = plan.payout > 0n ? [{ value: plan.payout, address: vault.refundAddress }] : [];
  return {
    version: TX_VERSION, chainId: params.chainId ?? params.chain_id, inputs: [], outputs,
    coinbaseHeight: null, kind: "vault_refund", payload: { vault_id: vault.vaultId },
  };
}

export { parseClaimPayload, parseNoteClaim, parseRefundPayload, addressFromHash };
