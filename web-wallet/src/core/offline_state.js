// Receiver-side state machine for offline receipts. An offline receipt is NEVER confirmed balance until the claim
// transaction is mined; the states mirror docs/offline-payments.md §9.
export const STATUS = {
  RECEIVED_OFFLINE: "RECEIVED_OFFLINE",
  SETTLING: "SETTLING",
  CONFIRMED: "CONFIRMED",
  FINAL: "FINAL",
  CONFLICT_REJECTED: "CONFLICT_REJECTED",
  COMPENSATED: "COMPENSATED",
  LOSS: "LOSS",
  EXPIRED: "EXPIRED",
};

export const FINAL_CONFIRMATIONS = 6;

/** Maps an on-chain claim status (confirmations or null) to the receipt state. */
export function statusFromClaim(confirmations, previous = STATUS.RECEIVED_OFFLINE) {
  if (confirmations == null) {
    // Reorg/drop: a confirmed claim that disappeared returns to pending with the same deadline.
    if (previous === STATUS.CONFIRMED || previous === STATUS.FINAL || previous === STATUS.SETTLING) return STATUS.RECEIVED_OFFLINE;
    return previous;
  }
  if (confirmations <= 0) return STATUS.SETTLING;
  if (confirmations < FINAL_CONFIRMATIONS) return STATUS.CONFIRMED;
  return STATUS.FINAL;
}

/** Classifies a node rejection when submitting a claim. */
export function classifyClaimError(message) {
  const m = String(message ?? "");
  if (/deadline|expired|window/i.test(m)) return STATUS.EXPIRED;
  if (/compensation|compensated|collateral|limit/i.test(m)) return STATUS.CONFLICT_REJECTED;
  if (/already settled|nonexistent vault|vault already closed|closed/i.test(m)) return STATUS.CONFLICT_REJECTED;
  if (/minimum|dust|outside the slot|below/i.test(m)) return STATUS.LOSS;
  return STATUS.CONFLICT_REJECTED;
}

export function isOfflinePending(status) {
  return status === STATUS.RECEIVED_OFFLINE || status === STATUS.SETTLING || status === STATUS.CONFIRMED;
}
