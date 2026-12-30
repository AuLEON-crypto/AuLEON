// Wallet logic on top of a node: address discovery (gap 20), balance, preparation and sending. No DOM, no storage.
import { buildPayment, feeOf, WalletError } from "./tx.js";

export const GAP_LIMIT = 20;

/**
 * `node` must provide (all async): params(), address(addr), submit(txJson), mempoolSpends() -> Set("txid:index").
 * Values are BigInt.
 */
export class WalletEngine {
  constructor(hd, node, nextIndex = 0) {
    this.hd = hd; this.node = node; this.nextIndex = nextIndex;
    this.params = null; this.scanned = []; this.pending = new Set(); this.height = 0n;
  }

  async getParams() { return (this.params ??= await this.node.params()); }

  /** Scans addresses until `gap` empty ones in a row AND past the ones already handed out. */
  async refresh(gap = GAP_LIMIT) {
    this.params = await this.node.params();
    const scanned = [];
    let i = 0, misses = 0, lastUsed = -1;
    while (misses < gap || i < this.nextIndex) {
      const info = await this.node.address(this.hd.address(i));
      scanned.push([i, info]);
      if (info.seen) { lastUsed = i; misses = 0; } else misses++;
      i++;
    }
    this.scanned = scanned;
    this.nextIndex = Math.max(this.nextIndex, lastUsed + 1);
    this.height = scanned.reduce((m, [, a]) => (a.height > m ? a.height : m), 0n);
    const live = new Set(scanned.flatMap(([, a]) => a.utxos.map((u) => `${u.txid}:${u.index}`)));
    for (const k of this.pending) if (!live.has(k)) this.pending.delete(k);    // already mined: no longer "pending"
    try {                                                                       // coins spent by txs still in the mempool (e.g. after a restart)
      for (const k of await this.node.mempoolSpends()) if (live.has(k)) this.pending.add(k);
    } catch { /* optional: older nodes / rate limit */ }
    return this.snapshot();
  }

  snapshot() {
    const balance = this.scanned.reduce((s, [, a]) => s + a.balance, 0n);
    const spendable = this.spendableUtxos().reduce((s, u) => s + u.value, 0n);
    const coins = this.scanned.flatMap(([i, a]) => a.utxos.map((u) => ({ ...u, address: a.address, index_hd: i })));
    return { balance, spendable, height: this.height, receiveAddress: this.receiveAddress(), nextIndex: this.nextIndex, coins };
  }

  /** First address (>= nextIndex) not yet seen on the chain: never reuses. */
  receiveAddress() {
    let i = this.nextIndex;
    while (this.scanned.some(([n, a]) => n === i && a.seen)) i++;
    return this.hd.address(i);
  }

  spendableUtxos() {
    const next = this.height + 1n;                  // height of the next block (reward maturity)
    return this.scanned.flatMap(([, a]) => a.utxos
      .filter((u) => u.spendableAt <= next && !this.pending.has(`${u.txid}:${u.index}`))
      .map((u) => ({ txid: u.txid, index: u.index, value: u.value, address: a.address })));
  }

  async prepare(to, amount) {
    if (!this.scanned.length) await this.refresh();
    const p = await this.getParams();
    const owner = new Map(this.scanned.map(([i, a]) => [a.address, i]));
    let ci = this.nextIndex;
    while (this.scanned.some(([n, a]) => n === ci && a.seen)) ci++;
    const change = this.hd.address(ci);
    const utxos = this.spendableUtxos();
    const rules = { minFee: p.minFee, minFeePerByte: p.minFeePerByte, maxTxSize: p.maxTxSize, maxInputs: p.maxTxInputs, maxOutputs: p.maxTxOutputs };
    const tx = buildPayment(this.hd, (a) => owner.get(a) ?? null, utxos, to, amount, change, p.chainId, rules);
    const usesChange = tx.outputs.some((o) => o.address === change);
    return { tx, fee: feeOf(tx, utxos), amount, to, change: usesChange ? change : null, nextIndexAfter: usesChange ? ci + 1 : this.nextIndex };
  }

  /** Sends and marks the coins as pending (avoids reusing them before inclusion in a block). */
  async send(prepared) {
    const txid = await this.node.submit(prepared.tx.toJson());
    for (const i of prepared.tx.inputs) this.pending.add(`${i.txid}:${i.index}`);
    this.nextIndex = Math.max(this.nextIndex, prepared.nextIndexAfter);
    return txid;
  }
}

export { WalletError };
