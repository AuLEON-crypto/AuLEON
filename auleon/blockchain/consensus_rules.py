"""Formal consensus-rule activation schedule.

Rule `timestamp_equal_parent_v1` (protocol update after AULN-003):

* Before activation (legacy rule): a block's timestamp must be **strictly greater** than its
  parent's timestamp AND strictly greater than the median-time-past (MTP).  Fast mining with a
  frozen clock then forces +1 s per block, which makes the chain's internal clock run ahead of
  real time and eventually produces `timestamp too far in the future` rejections.
* From the activation height on: the parent-monotonicity rule is replaced by the Bitcoin-style
  MTP rule only: `block.timestamp > MTP(last up to 11 blocks)`.  Equal timestamps (and a
  timestamp lower than the parent, as long as it is above MTP) become valid.  The future bound
  `block.timestamp <= now + max_future_drift` and the MTP rule itself are preserved.

Activation is deterministic: it depends only on `chain_id` (or an explicit genesis parameter
`timestamp_rule_height`) and the block height.  It is never switched on automatically on Mainnet:
the Mainnet entry stays `None` (legacy rule) until a coordinated release documents the height
and announces it.  New networks (Testnet, devnet, private/local chains) default to height 0.
"""
from __future__ import annotations

RULE_TIMESTAMP_EQUAL_PARENT = "timestamp_equal_parent_v1"
RULE_VERSION = "1.0.0"

# Formal activation table: chain_id -> activation height (None = not activated; legacy rule).
# Mainnet is a DRAFT and has no published chain: the new rule is deliberately NOT activated there
# automatically.  A future coordinated release must set the height and announce it before use.
CONSENSUS_ACTIVATIONS = {
    "auleon-mainnet-8b475eda": None,
    "auleon-testnet-b951ad1a": 0,
}
DEFAULT_TIMESTAMP_RULE_HEIGHT = 0        # any other network (custom/private/devnet/local): active from genesis


def timestamp_rule_height(params) -> int | None:
    """Activation height for `params`' chain, or None when the legacy rule stays in force."""
    explicit = getattr(params, "timestamp_rule_height", None)
    if explicit is not None:
        return int(explicit)
    chain_id = getattr(params, "chain_id", None)
    if chain_id in CONSENSUS_ACTIVATIONS:
        return CONSENSUS_ACTIVATIONS[chain_id]
    return DEFAULT_TIMESTAMP_RULE_HEIGHT


def timestamp_equal_parent_active(params, height: int) -> bool:
    """True when the MTP-only timestamp rule applies to a block at `height` on this chain."""
    h = timestamp_rule_height(params)
    return h is not None and int(height) >= h


def activation_summary() -> dict:
    return {"rule": RULE_TIMESTAMP_EQUAL_PARENT, "version": RULE_VERSION,
            "activations": dict(CONSENSUS_ACTIVATIONS),
            "default_height": DEFAULT_TIMESTAMP_RULE_HEIGHT}
