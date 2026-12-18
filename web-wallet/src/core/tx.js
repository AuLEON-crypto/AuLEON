// Plain signed transfer (kind = "transfer"). Format and txid identical to auleon/blockchain/transaction.py.
import { sha256 } from "@noble/hashes/sha256";
import { ascii, concat, fromHex, toHex } from "./bytes.js";
import { canonicalJson } from "./canonical.js";
import { isValidAddress } from "./address.js";

export class WalletError extends Error {}
export class InsufficientFunds extends WalletError {}

const body = (chainId, inputs, outputs) => ({
  version: 3, chain_id: chainId, coinbase_height: null, kind: "transfer", payload: null,
  inputs: inputs.map((i) => ({ txid: i.txid, index: i.index, pubkey: i.pubkey })),
  outputs: outputs.map((o) => ({ value: o.value, address: o.address })),
});

export const txidOf = (chainId, inputs, outputs) =>
  toHex(sha256(concat(ascii("AULN-TXID-V3"), ascii(canonicalJson(body(chainId, inputs, outputs))))));

export const signingMessage = (txid) => concat(ascii("AULN-TX-SIGN-V3"), fromHex(txid));

export class SignedTx {
  constructor(chainId, inputs, outputs) { this.chainId = chainId; this.inputs = inputs; this.outputs = outputs; }
  get txid() { return txidOf(this.chainId, this.inputs, this.outputs); }
  toObject() {
    const o = body(this.chainId, this.inputs, this.outputs);
    o.inputs = this.inputs.map((i) => ({ txid: i.txid, index: i.index, pubkey: i.pubkey, signature: i.signature }));
    return o;
  }
  toJson() { return canonicalJson(this.toObject()); }
  /** Size used by the per-byte fee: canonical JSON WITH signatures (ASCII => 1 byte per character). */
  size() { return this.toJson().length; }
}

const max = (a, b) => (a > b ? a : b);

function assemble(wallet, owner, utxos, to, amount, change, chainId, fee, rules) {
  const need = amount + fee;
  const sorted = [...utxos].sort((a, b) =>
    a.value !== b.value ? (a.value > b.value ? -1 : 1) : a.txid !== b.txid ? (a.txid < b.txid ? -1 : 1) : a.index - b.index);
  const chosen = [];
  let total = 0n;
  for (const u of sorted) {
    chosen.push(u); total += u.value;
    if (total >= need) break;
  }
  if (total < need) throw new InsufficientFunds(`insufficient funds: have ${total}, need ${need}`);
  if (chosen.length > rules.maxInputs) throw new WalletError("too many inputs: consolidate the coins first");
  const outputs = [{ value: amount, address: to }];
  if (total - need > 0n) outputs.push({ value: total - need, address: change });
  if (outputs.length > rules.maxOutputs) throw new WalletError("too many outputs");
  const idx = chosen.map((u) => {
    const i = owner(u.address);
    if (i == null) throw new WalletError("no key for one of the source addresses");
    return i;
  });
  const unsigned = chosen.map((u, n) => ({ txid: u.txid, index: u.index, pubkey: wallet.key(idx[n]).pubHex, signature: "" }));
  const msg = signingMessage(txidOf(chainId, unsigned, outputs));
  const signed = unsigned.map((inp, n) => ({ ...inp, signature: toHex(wallet.sign(idx[n], msg)) }));
  return new SignedTx(chainId, signed, outputs);
}

/** Coin selection (largest first) and signing, like the reference node's build_payment. `owner(address)` -> HD index | null. */
export function buildPayment(wallet, owner, utxos, to, amount, change, chainId, rules) {
  if (!isValidAddress(to) || !isValidAddress(change)) throw new WalletError("invalid address");
  if (typeof amount !== "bigint" || amount <= 0n) throw new WalletError("invalid amount");
  let trial = rules.minFee;
  for (let n = 0; n < 8; n++) {
    const tx = assemble(wallet, owner, utxos, to, amount, change, chainId, trial, rules);
    if (tx.size() > rules.maxTxSize) throw new WalletError("transaction too large: consolidate the coins");
    const need = max(rules.minFee, rules.minFeePerByte * BigInt(tx.size()));
    if (trial >= need) return tx;
    trial = need;
  }
  throw new WalletError("could not estimate the fee");
}

export function feeOf(tx, utxos) {
  const by = new Map(utxos.map((u) => [`${u.txid}:${u.index}`, u]));
  const inn = tx.inputs.reduce((s, i) => s + by.get(`${i.txid}:${i.index}`).value, 0n);
  return inn - tx.outputs.reduce((s, o) => s + o.value, 0n);
}
