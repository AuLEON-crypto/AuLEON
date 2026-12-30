// Normalizes the node's /api/params (or the Python ChainParams.to_dict() test vectors) to camelCase + BigInt values.
const b = (v, d = 0n) => (v == null ? d : typeof v === "bigint" ? v : BigInt(v));
const n = (v, d = 0) => (v == null ? d : Number(v));

export function normalizeParams(o) {
  if (!o) throw new Error("missing network parameters");
  return {
    ...o,
    chainId: o.chainId ?? o.chain_id,
    name: o.name, symbol: o.symbol,
    decimals: n(o.decimals, 8),
    maxSupply: b(o.maxSupply ?? o.max_supply),
    blockReward: b(o.blockReward ?? o.block_reward),
    halvingInterval: n(o.halvingInterval ?? o.halving_interval),
    minFee: b(o.minFee ?? o.min_fee),
    minFeePerByte: b(o.minFeePerByte ?? o.min_fee_per_byte),
    authorities: [...(o.authorities ?? [])],
    maxTxSize: n(o.maxTxSize ?? o.max_tx_size, 400_000),
    maxTxInputs: n(o.maxTxInputs ?? o.max_tx_inputs, 256),
    maxTxOutputs: n(o.maxTxOutputs ?? o.max_tx_outputs, 256),
    maxFutureDrift: n(o.maxFutureDrift ?? o.max_future_drift, 7200),
    maxBlockBytes: n(o.maxBlockBytes ?? o.max_block_bytes, 3_000_000),
    targetBlockTime: n(o.targetBlockTime ?? o.target_block_time, 5),
    vaultMaxSlots: n(o.vaultMaxSlots ?? o.vault_max_slots, 64),
    vaultCollateralMinPct: n(o.vaultCollateralMinPct ?? o.vault_collateral_min_pct, 100),
    vaultTtlMinBlocks: n(o.vaultTtlMinBlocks ?? o.vault_ttl_min_blocks, 17280),
    vaultTtlMaxBlocks: n(o.vaultTtlMaxBlocks ?? o.vault_ttl_max_blocks, 518400),
    claimWindowBlocks: n(o.claimWindowBlocks ?? o.claim_window_blocks, 120960),
    minVoucher: b(o.minVoucher ?? o.min_voucher),
    vaultMaxValue: b(o.vaultMaxValue ?? o.vault_max_value, 10_000_000_000_000_000n),
    maxCompensationsPerSlot: n(o.maxCompensationsPerSlot ?? o.max_compensations_per_slot, 16),
    consensus: o.consensus ?? "poa",
    powLimit: o.powLimit ?? o.pow_limit ?? "f".repeat(64),
    powRetargetInterval: n(o.powRetargetInterval ?? o.pow_retarget_interval, 144),
    coinbaseMaturity: n(o.coinbaseMaturity ?? o.coinbase_maturity, 0),
  };
}
