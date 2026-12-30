// Chain view built from the node API (blocks) for building vault proofs and replaying the vault registry.
// The node API has no "all vaults" endpoint, so the wallet replays blocks 1..height and checks every state_root.
// Documented limitation: this is practical for local testnets / short chains; for long chains use a cached proof.
import { Vault, VaultRegistry, applyClaim, applyNoteClaim, buildSlots, parseClaimPayload, parseNoteClaim,
  parseRefundPayload, parseVaultOpen, planClaim, planNoteClaim, planRefund } from "./offline_vault.js";
import { blockHash, headerOf, registryRoot } from "./offline_proofs.js";
import { normalizeParams } from "./offline_params.js";
import { OfflineError, canonicalJson, sha256Hex, toBigIntApi, toHex } from "./offline_common.js";
import { ascii, concat } from "./offline_common.js";

const TXID_DOMAIN = ascii("AULN-TXID-V3");

export function normalizeHeader(block) {
  return {
    height: Number(block.height), prev_hash: block.prev_hash, timestamp: Number(block.timestamp),
    merkle_root: block.merkle_root, producer: block.producer, nonce: Number(block.nonce),
    meta: block.meta, state_root: block.state_root,
  };
}

function normalizeTxPayload(kind, payload) {
  if (payload === null || typeof payload !== "object") return payload;
  if (kind === "vault_open") {
    const p = { ...payload };
    p.slots = payload.slots.map((v) => toBigIntApi(v, 0n, (1n << 63n) - 1n, "slot cap"));
    p.collateral_pct = Number(payload.collateral_pct);
    p.ttl_blocks = Number(payload.ttl_blocks);
    return p;
  }
  if (kind === "voucher_claim") return { voucher: payload.voucher };
  if (kind === "note_claim") {
    return {
      vault_id: payload.vault_id, slot: Number(payload.slot), leaf: Number(payload.leaf),
      hops: payload.hops.map((h) => ({ tx: h.tx, key_type: h.key_type, pubkey: h.pubkey, sig: h.sig })),
    };
  }
  if (kind === "vault_refund") return { vault_id: payload.vault_id };
  return payload;
}

function normalizeApiTx(tx, chainId) {
  const kind = tx.kind ?? "transfer";
  const body = {
    version: Number(tx.version),
    chain_id: tx.chain_id ?? chainId,
    coinbase_height: tx.coinbase_height == null ? null : Number(tx.coinbase_height),
    kind,
    payload: normalizeTxPayload(kind, tx.payload),
    inputs: (tx.inputs ?? []).map((i) => ({ txid: i.txid, index: Number(i.index), pubkey: i.pubkey })),
    outputs: (tx.outputs ?? []).map((o) => ({ value: toBigIntApi(o.value, 0n, (1n << 64n) - 1n, "output value"), address: o.address })),
  };
  return { kind, body, txid: sha256Hex(concat(TXID_DOMAIN, ascii(canonicalJson(body)))) };
}

export function replayRegistry(params, blocks, uptoHeight) {
  params = normalizeParams(params);
  const registry = new VaultRegistry();
  const max = Math.min(uptoHeight, blocks.length - 1);
  for (let h = 1; h <= max; h++) {
    const block = blocks[h];
    if (!block) throw new OfflineError(`missing block ${h}`);
    for (const rawTx of block.transactions ?? []) {
      const tx = normalizeApiTx(rawTx, params.chainId);
      if (tx.kind === "transfer") continue;
      if (tx.kind === "vault_open") {
        const spec = parseVaultOpen(tx.body.payload, params);
        const slots = buildSlots(spec.caps, spec.collateralPct, spec.slotKeys);
        registry.put(new Vault({
          vaultId: tx.txid, refundAddress: spec.refundAddress, deviceKey: spec.deviceKey, keyType: spec.keyType,
          openedHeight: h, expiresHeight: h + spec.ttlBlocks, slots,
        }));
      } else if (tx.kind === "voucher_claim") {
        const voucher = parseClaimPayload(tx.body.payload);
        const vault = registry.get(voucher.vaultId);
        if (!vault) throw new OfflineError(`voucher_claim at height ${h}: nonexistent vault`);
        registry.put(applyClaim(vault, planClaim(vault, voucher, params, h)));
      } else if (tx.kind === "note_claim") {
        const spec = parseNoteClaim(tx.body.payload);
        const vault = registry.get(spec.vaultId);
        if (!vault) throw new OfflineError(`note_claim at height ${h}: nonexistent vault`);
        registry.put(applyNoteClaim(vault, planNoteClaim(vault, spec, params, h)));
      } else if (tx.kind === "vault_refund") {
        const vid = parseRefundPayload(tx.body.payload);
        const vault = registry.get(vid);
        if (!vault) throw new OfflineError(`vault_refund at height ${h}: nonexistent vault`);
        planRefund(vault, params, h);
        const next = vault.clone(); next.state = "CLOSED"; registry.put(next);
      } else {
        throw new OfflineError(`unknown transaction kind at height ${h}: ${tx.kind}`);
      }
    }
    const header = normalizeHeader(block);
    const expected = registryRoot(params.chainId, registry);
    if (header.state_root !== expected) {
      throw new OfflineError(`block ${h} state_root mismatch (node chain does not replay cleanly: ${header.state_root} != ${expected})`);
    }
  }
  return registry;
}

export class ChainView {
  constructor(params, blocks) {
    this.params = normalizeParams(params);
    this.blocks = blocks.map((b) => ({ ...b, height: Number(b.height), transactions: b.transactions ?? [] }));
    if (!this.blocks.length) throw new OfflineError("empty chain");
    this.height = Math.max(...this.blocks.map((b) => b.height));
    this._cache = new Map();
  }
  blockAt(h) {
    const b = this.blocks.find((x) => x.height === h);
    if (!b) throw new OfflineError(`missing block ${h}`);
    const header = normalizeHeader(b);
    return { ...b, header: () => header, signature: b.signature ?? "", hash: b.hash ?? blockHash(header) };
  }
  vaultsAt(h) {
    if (!this._cache.has(h)) {
      const reg = replayRegistry(this.params, this.blocks, h);
      this._cache.set(h, reg.valuesSorted().map((v) => v.clone()));
    }
    return this._cache.get(h).map((v) => v.clone());
  }
}

export async function fetchChainView(node, { onProgress = null, maxBlocks = 5000 } = {}) {
  const status = await node.status();
  const height = Number(status.height);
  if (height > maxBlocks) {
    throw new OfflineError(`chain has ${height} blocks (limit ${maxBlocks} for in-browser replay): use a cached vault proof or a dedicated proof endpoint`);
  }
  const params = await node.params();
  const blocks = [];
  for (let h = 0; h <= height; h++) {
    const b = await node.call("GET", `/api/block/${h}`);
    blocks.push(b);
    if (onProgress) onProgress(h + 1, height + 1);
  }
  return new ChainView(params, blocks);
}
