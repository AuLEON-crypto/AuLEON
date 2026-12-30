// HTTP/JSON client for the node API (auleon/api/server.py). The API sends CORS "*", so any page can talk to any node.
import { isValidAddress } from "./address.js";
import { parseJsonBig } from "./offline_common.js";

/** `kind`: "network" | "timeout" | "rate_limit" | "invalid" | "http" (the node answered with an error). Only `network`/`timeout` are worth retrying. */
export class NodeError extends Error {
  constructor(message, kind = "http") { super(message); this.kind = kind; }
}

/** Explains the usual cause: an https page cannot call an http node (mixed content), and a wrong URL looks the same as an offline node. */
export function unreachableMessage(base, pageProtocol = globalThis.location?.protocol, online = globalThis.navigator?.onLine) {
  if (online === false) return "you are offline: check your internet connection";
  if (pageProtocol === "https:" && /^http:\/\//i.test(base) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(base)) {
    return "the browser blocks this wallet (https) from calling an http node: use an https node URL (docs/testnet.md, TLS)";
  }
  return `could not reach the node ${base} (is it running? is the URL right? does it allow CORS?)`;
}

/** JSON.parse that keeps integers with 16+ digits exact (values up to 10^16 exceed 2^53): they come back as strings. */
export function parseJsonSafe(text) {
  return JSON.parse(text.replace(/("[^"\\]*"\s*:\s*|[[,]\s*)(-?\d{16,})(?=\s*[,}\]])/g, '$1"$2"'));
}

const big = (v) => BigInt(v);

export class NodeApi {
  constructor(baseUrl, fetchImpl = (...a) => globalThis.fetch(...a)) { this.base = baseUrl; this.fetch = fetchImpl; }

  /** One HTTP call. A 429 (rate limit; address discovery makes many calls) waits and retries, up to 5 times. */
  async call(method, path, body, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), parse = parseJsonSafe) {
    let netTries = 0;                                    // idempotent GETs survive a flaky connection; POST /api/tx is never retried blindly
    for (let attempt = 1; ; attempt++) {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 15000);
      let res, text;
      try {
        res = await this.fetch(this.base + path, {
          method, signal: ctl.signal, cache: "no-store",
          headers: body ? { "Content-Type": "application/json" } : undefined, body,
        });
        text = await res.text();
      } catch (e) {
        const timeout = e.name === "AbortError";
        if (method === "GET" && netTries < 2) { netTries++; await sleep(netTries * 700); continue; }
        throw new NodeError(timeout ? "the node took too long to answer: try again, or pick another node" : unreachableMessage(this.base),
          timeout ? "timeout" : "network");
      } finally { clearTimeout(timer); }
      if (res.status === 429 && attempt < 5) {
        const ra = Number(res.headers?.get?.("Retry-After"));
        await sleep(Math.min(Number.isFinite(ra) && ra > 0 ? ra : 2, 3) * 1000 * (attempt > 2 ? 2 : 1));
        continue;
      }
      let obj;
      try { obj = parse(text); } catch {
        throw new NodeError(res.status >= 500 ? `the node is having problems (HTTP ${res.status}): try again later or pick another node`
          : `that address does not look like a AuLEØN node (invalid response, HTTP ${res.status})`, "invalid");
      }
      if (!res.ok) {
        throw new NodeError(res.status === 429 ? "the node is rate-limiting this wallet: wait a minute and refresh" : (obj?.error ?? `HTTP error ${res.status}`),
          res.status === 429 ? "rate_limit" : "http");
      }
      return obj;
    }
  }

  async status() { return this.call("GET", "/api/status"); }

  async params() {
    const o = await this.call("GET", "/api/params");
    const optBig = (v) => (v == null ? null : big(v));
    return {
      chainId: o.chain_id, symbol: o.symbol, decimals: Number(o.decimals), minFee: big(o.min_fee), minFeePerByte: big(o.min_fee_per_byte),
      maxTxSize: Number(o.max_tx_size), maxTxInputs: Number(o.max_tx_inputs), maxTxOutputs: Number(o.max_tx_outputs),
      coinbaseMaturity: Number(o.coinbase_maturity),
      // full protocol parameters needed by the offline verifier/builders
      name: o.name, maxSupply: optBig(o.max_supply), blockReward: optBig(o.block_reward),
      halvingInterval: Number(o.halving_interval), authorities: [...(o.authorities ?? [])],
      maxFutureDrift: Number(o.max_future_drift), maxBlockBytes: Number(o.max_block_bytes),
      targetBlockTime: Number(o.target_block_time), vaultMaxSlots: Number(o.vault_max_slots),
      vaultCollateralMinPct: Number(o.vault_collateral_min_pct), vaultTtlMinBlocks: Number(o.vault_ttl_min_blocks),
      vaultTtlMaxBlocks: Number(o.vault_ttl_max_blocks), claimWindowBlocks: Number(o.claim_window_blocks),
      minVoucher: optBig(o.min_voucher), vaultMaxValue: optBig(o.vault_max_value),
      maxCompensationsPerSlot: Number(o.max_compensations_per_slot), consensus: o.consensus,
      powLimit: o.pow_limit, powRetargetInterval: Number(o.pow_retarget_interval),
    };
  }

  /** Full vault state from GET /api/vault/<id> (values kept as BigInt by Vault.fromDict). */
  async vault(vaultId) {
    return this.call("GET", `/api/vault/${vaultId}`);
  }

  /** Offline vault proof from GET /api/vault/<id>/proof/<slot>?confirmations=<k>. */
  async vaultProof(vaultId, slot, confirmations = 6) {
    if (!/^[0-9a-f]{64}$/.test(vaultId)) throw new NodeError("invalid vault_id", "invalid");
    if (!Number.isInteger(slot) || slot < 0) throw new NodeError("invalid slot", "invalid");
    if (!Number.isInteger(confirmations) || confirmations < 1 || confirmations > 63) {
      throw new NodeError("invalid number of confirmations", "invalid");
    }
    return this.call("GET", `/api/vault/${vaultId}/proof/${slot}?confirmations=${confirmations}`,
      undefined, undefined, parseJsonBig);
  }

  /** Summary list of vaults whose refund address is `address`. */
  async vaults(address) {
    return this.call("GET", `/api/vaults/${address}`);
  }

  async address(address) {
    const o = await this.call("GET", `/api/address/${address}`);
    return {
      address: o.address, balance: big(o.balance), seen: !!o.seen, height: big(o.height),
      utxos: o.utxos.map((u) => ({ txid: u.txid, index: Number(u.index), value: big(u.value), spendableAt: big(u.spendable_at_height) })),
    };
  }

  async submit(txJson) { return (await this.call("POST", "/api/tx", txJson)).txid; }

  /** Confirmations of a tx (0 = mempool); null if the node does not know it. */
  async txStatus(txid) {
    try { const o = await this.call("GET", `/api/tx/${txid}`); return { confirmations: Number(o.confirmations), height: o.height }; }
    catch (e) { if (/not found/i.test(e.message)) return null; throw e; }
  }

  /** Outpoints spent by transactions that are still in the node's mempool. */
  async mempoolSpends(limit = 50) {
    const m = await this.call("GET", "/api/mempool");
    const out = new Set();
    for (const id of m.txids.slice(0, limit)) {
      const t = await this.call("GET", `/api/tx/${id}`);
      for (const i of t.tx.inputs) out.add(`${i.txid}:${i.index}`);
    }
    return out;
  }
}

export { isValidAddress };
