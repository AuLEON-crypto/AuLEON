"""Adversarial regression tests for AULN-003 (miner-controlled timestamps / difficulty adjustment).

These tests verify the *difficulty rules*, not only timestamp acceptance:
  * old timestamps at or below the median-time-past are rejected; under the legacy rule timestamps
    <= parent are rejected too, while under the activated MTP-only rule equal timestamps are valid;
  * future timestamps beyond max_future_drift are rejected;
  * fast (accelerated) timestamps can only make the target harder or keep it, never easier;
  * slow/future timestamps can ease the target by at most the protocol clamp (4x per retarget) and never above pow_limit;
  * a backward time-warp (lowering the first timestamp of a window) is rejected by MTP.
"""
from dataclasses import replace

import pytest

from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig
from auleon.blockchain.params import ChainParams
from auleon.consensus.pow import ProofOfWork, hash_to_int
from auleon.crypto.keys import KeyPair
from auleon.errors import ValidationError

AULN = 10**8
T0 = 1_700_000_000
NOW = T0 + 10_000
LIMIT_HEX = "0000" + "f" * 60
LIMIT = int(LIMIT_HEX, 16)
INTERVAL = 4
BLOCK_TIME = 10


def kp(n):
    return KeyPair(bytes([n]) * 32)


def params(**over):
    base = dict(chain_id="auln-audit-auln003", name="AuLEON", symbol="AULN", decimals=8,
                max_supply=100_000_000 * AULN, block_reward=50 * AULN, halving_interval=210_000,
                min_fee=1000, min_fee_per_byte=0, authorities=(), consensus="pow",
                pow_limit=LIMIT_HEX, pow_retarget_interval=INTERVAL, target_block_time=BLOCK_TIME,
                max_future_drift=7200, coinbase_maturity=0)
    base.update(over)
    return ChainParams(**base)


def new_chain(clock=NOW, **over):
    return Chain(GenesisConfig(params(**over), T0, ()), ProofOfWork(), clock=lambda: clock)


def try_mine(chain, ts):
    """Builds and mines a block with the given timestamp. Returns the block (not added) or raises ValidationError."""
    b = chain.create_block("", kp(2).address, [], timestamp=ts)
    assert ProofOfWork.mine(b, chain.next_target()) is not None
    chain.add_block(b)
    return b


def mine_ok(chain, ts):
    return try_mine(chain, ts)


# ------------------------------------------------------------------ old timestamps
def test_old_and_manipulated_timestamps_are_rejected():
    c = new_chain()
    t = T0
    for _ in range(12):
        t += 10
        mine_ok(c, t)
    parent = c.tip
    mtp = c.median_time_past(parent)
    assert mtp < parent.timestamp
    # at or below the median: rejected by MTP (both rules)
    for bad in (T0, mtp):
        with pytest.raises(ValidationError):
            try_mine(c, bad)
    # under the activated MTP-only rule, equal to parent (and below parent while above MTP) is valid
    mine_ok(c, parent.timestamp)                       # equal timestamp, above MTP
    mine_ok(c, c.median_time_past(c.tip) + 1)
    # a timestamp <= the new MTP is still rejected
    with pytest.raises(ValidationError):
        try_mine(c, c.median_time_past(c.tip))


def test_legacy_rule_still_rejects_equal_and_earlier_timestamps():
    # mainnet stays on the legacy rule (activation not automatic): strict monotonicity is preserved there
    c = new_chain(chain_id="auleon-mainnet-8b475eda")
    t = T0
    for _ in range(12):
        t += 10
        mine_ok(c, t)
    parent = c.tip
    assert not c.timestamp_rule_active(parent.height + 1)
    for bad in (parent.timestamp, parent.timestamp - 1):
        with pytest.raises(ValidationError, match="later"):
            try_mine(c, bad)
    mine_ok(c, parent.timestamp + 1)


# ------------------------------------------------------------------ future timestamps
def test_future_timestamps_beyond_drift_and_repeated_future_are_rejected():
    c = new_chain(clock=NOW)
    top = NOW + c.params.max_future_drift
    b1 = mine_ok(c, top)                      # exactly at the drift bound: accepted
    assert b1.timestamp == top
    # repeated identical future timestamp: rejected by MTP (the parent is the median at height 1)
    with pytest.raises(ValidationError, match="later"):
        try_mine(c, top)
    # one second beyond the bound: rejected
    with pytest.raises(ValidationError, match="future"):
        try_mine(c, top + 1)
    # the chain cannot be pushed further ahead with repeated future timestamps
    assert c.tip.timestamp == top


# ------------------------------------------------------------------ acceleration (fast timestamps)
def test_fast_timestamps_only_tighten_or_keep_target_never_ease():
    c = new_chain(clock=NOW + 10**6)
    t = T0
    prev_target = c.next_target()
    for i in range(INTERVAL - 1):
        t += 1
        mine_ok(c, t)
    # retarget now happens on the next block (height == INTERVAL)
    new_target = c.next_target()
    assert new_target < prev_target                 # fast blocks: difficulty rises (target falls)
    assert new_target <= prev_target
    # actual time is clamped to expected//4 = 7 s (expected = (4-1)*10 = 30 s) -> ratio 7/30
    expected = (INTERVAL - 1) * BLOCK_TIME
    assert new_target == prev_target * (expected // 4) // expected
    assert new_target <= LIMIT
    # continue fast: target never becomes easier
    t += 1
    mine_ok(c, t)
    assert c.next_target() <= new_target


# ------------------------------------------------------------------ ease via future timestamps (bounded)
def test_future_timestamps_cannot_ease_beyond_the_4x_clamp_or_pow_limit():
    # start with a hard target (fast blocks), then try to ease it with future timestamps
    c = new_chain(clock=NOW + 10**6)
    t = T0
    for _ in range(INTERVAL - 1):
        t += 1
        mine_ok(c, t)
    hard = c.next_target()
    assert hard < LIMIT
    # fill the next window with timestamps as late as allowed (max_future_drift ahead of the node clock)
    clock = NOW + 10**6
    top = clock + c.params.max_future_drift
    base = top - INTERVAL * 1000
    for i in range(INTERVAL):
        # keep strictly increasing and within the future bound
        mine_ok(c, base + i * 1000)
    eased = c.next_target()
    assert eased >= hard                            # slow window may ease the target...
    assert eased <= min(LIMIT, hard * 4)            # ...but never more than 4x and never above pow_limit
    assert eased <= LIMIT
    # verify the actual elapsed time was clamped: expected = (INTERVAL-1)*BLOCK_TIME = 30 s, max 120 s
    # the window span is 3000 s, so the target must be exactly 4x hard (unless capped by pow_limit)
    assert eased == min(LIMIT, hard * 4)


def test_attempt_to_warp_time_backwards_is_rejected():
    c = new_chain(clock=NOW + 10**6)
    t = T0
    for _ in range(INTERVAL - 1):
        t += 100
        mine_ok(c, t)
    # try to lower the next timestamp far below the previous blocks (classic time-warp setup)
    with pytest.raises(ValidationError):
        try_mine(c, t - 10_000)
    # and lowering just below the median is rejected too
    with pytest.raises(ValidationError):
        try_mine(c, c.median_time_past(c.tip))


# ------------------------------------------------------------------ invariants across many retargets
def test_target_bounds_hold_under_adversarial_timestamp_patterns():
    c = new_chain(clock=NOW + 10**6)
    t = T0
    patterns = [1, 1, 1000, 1, 5000, 2, 7200, 1]
    for i, step in enumerate(patterns):
        t += step
        mine_ok(c, t)
        assert 1 <= c.next_target() <= LIMIT
        assert hash_to_int(c.tip.hash) <= c.next_target() or c.height % INTERVAL != 0
    # every accepted block satisfies the PoW target that was required for it
    for b in c.blocks[1:]:
        # target required for b is stored in the chain index
        assert hash_to_int(b.hash) <= c.target_of(b.hash)


# ------------------------------------------------------------------ PoW checkpoint needs strictly increasing timestamps
def test_pow_checkpoint_headers_must_be_strictly_increasing_only_on_legacy_rule():
    from auleon.offline import proofs as P
    from auleon.blockchain.block import Block

    def build(chain, ts_step=10):
        t = T0
        headers = []
        for _ in range(4):
            t += ts_step
            b = chain.create_block("", kp(2).address, [], timestamp=t)
            ProofOfWork.mine(b, chain.next_target())
            chain.add_block(b)
            headers.append(b.header())
        return headers

    def equalize_last(chain, headers):
        h = dict(headers[-1])
        h["timestamp"] = headers[-2]["timestamp"]
        blk = Block(h["height"], h["prev_hash"], h["timestamp"], h["merkle_root"], "", 0, h["meta"], (), "",
                    h["state_root"])
        assert ProofOfWork.mine(blk, chain.next_target()) is not None
        h["nonce"] = blk.nonce
        return {"headers": [dict(x) for x in headers[:-1]] + [h]}

    from auleon.blockchain.block import HEADER_DOMAIN
    from auleon.crypto.hashing import canonical_json, sha256_hex
    hdr_hash = lambda h: sha256_hex(HEADER_DOMAIN + canonical_json(h))

    # legacy (mainnet): equal timestamps in a checkpoint header chain are rejected
    legacy = new_chain(chain_id="auleon-mainnet-8b475eda", clock=NOW + 10**6)
    headers = build(legacy)
    P.verify_pow_checkpoint({"headers": headers}, legacy.params, max_target=legacy.next_target(),
                            min_confirmations=3, anchor=(legacy.height, legacy.tip.hash))
    with pytest.raises(ValidationError, match="chain"):
        P.verify_pow_checkpoint(equalize_last(legacy, headers), legacy.params, max_target=legacy.next_target(),
                                min_confirmations=3, anchor=(3, hdr_hash(headers[-2])))

    # activated MTP-only rule: equal timestamps are valid in a checkpoint too
    c = new_chain(clock=NOW + 10**6)
    headers = build(c)
    P.verify_pow_checkpoint({"headers": headers}, c.params, max_target=c.next_target(),
                            min_confirmations=3, anchor=(c.height, c.tip.hash))
    cp_equal = equalize_last(c, headers)
    P.verify_pow_checkpoint(cp_equal, c.params, max_target=c.next_target(), min_confirmations=3,
                            anchor=(3, hdr_hash(headers[-2])))
