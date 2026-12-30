"""Timestamp consensus fix: fast mining no longer advances the chain clock artificially.

Covers the MTP-only rule (`timestamp_equal_parent_v1`), its formal activation per network,
future-drift enforcement, persistence/reorg compatibility and P2P propagation of rapid blocks.
"""
import asyncio
import json
import os

import pytest

from auleon.blockchain.block import Block
from auleon.blockchain.chain import Chain
from auleon.blockchain.consensus_rules import (
    CONSENSUS_ACTIVATIONS,
    timestamp_equal_parent_active,
    timestamp_rule_height,
)
from auleon.blockchain.genesis import GenesisConfig, build_genesis_block
from auleon.consensus.pow import ProofOfWork
from auleon.errors import ValidationError
from auleon.networks import get_network, load_official_genesis
from auleon.node.node import Node
from auleon.node.storage import BlockStorage

from .conftest import AULN, T0, kp
from .test_network import genesis as net_genesis, run, start, wait_for
from .test_pow_reorg import EASY, Clock, make_pow_chain, mine_on, pow_params

NOW = T0 + 10_000


def mine_tip(chain, clock, reward_to=None):
    """Mines one block using the chain's own next-block timestamp rule."""
    now = clock() if callable(clock) else clock
    blk = chain.create_block("", reward_to or kp(2).address, [], timestamp=chain.next_block_timestamp(now))
    assert ProofOfWork.mine(blk, chain.next_target()) is not None
    return chain.add_block(blk), blk


# ------------------------------------------------------------------ activation schedule and compatibility
def test_activation_schedule_mainnet_is_not_activated_and_testnet_is_active():
    assert CONSENSUS_ACTIVATIONS["auleon-mainnet-8b475eda"] is None
    assert CONSENSUS_ACTIVATIONS["auleon-testnet-b951ad1a"] == 0
    mainnet = load_official_genesis("mainnet")
    testnet = load_official_genesis("testnet")
    assert not timestamp_equal_parent_active(mainnet.params, 1)
    assert not timestamp_equal_parent_active(mainnet.params, 10_000_000)
    assert timestamp_rule_height(mainnet.params) is None
    assert timestamp_equal_parent_active(testnet.params, 0)
    assert timestamp_equal_parent_active(testnet.params, 1)
    # official genesis bytes/hashes/chain_ids are unchanged by the rule (no genesis parameter added)
    assert build_genesis_block(mainnet).hash == get_network("mainnet").genesis_block_hash
    assert build_genesis_block(testnet).hash == get_network("testnet").genesis_block_hash
    assert "timestamp_rule_height" not in mainnet.params.to_dict()
    assert "timestamp_rule_height" not in testnet.params.to_dict()


def test_explicit_activation_height_for_custom_networks_and_legacy_genesis_compat():
    base = pow_params()
    d = base.to_dict()
    assert "timestamp_rule_height" not in d                     # omitted when None: old commitment/hash kept
    # a legacy genesis file (without the field) parses with None and keeps its exact serialization
    from auleon.blockchain.params import ChainParams
    legacy = ChainParams.from_dict(d)
    assert legacy.timestamp_rule_height is None and legacy.to_dict() == d
    # explicit height on a custom network: legacy below it, MTP-only from it on
    c = make_pow_chain(clock=lambda: NOW, timestamp_rule_height=5)
    assert not c.timestamp_rule_active(1) and not c.timestamp_rule_active(4)
    assert c.timestamp_rule_active(5) and c.timestamp_rule_active(6)
    t = T0 + 10
    for h in range(1, 4):
        c.add_block(mine_on(c, kp(2).address, ts=t))
        t += 10
    parent = c.tip
    # next block is height 4 (still legacy): equal to parent rejected
    with pytest.raises(ValidationError, match="later"):
        c.add_block(mine_on(c, kp(2).address, ts=parent.timestamp))
    c.add_block(mine_on(c, kp(2).address, ts=parent.timestamp + 10))
    assert c.height == 4
    # height 5 (new rule): equal to parent, above MTP, accepted
    parent = c.tip
    c.add_block(mine_on(c, kp(2).address, ts=parent.timestamp))
    assert c.height == 5
    # the explicit height changes the params commitment (so it is committed in the genesis)
    assert pow_params(timestamp_rule_height=5).to_dict()["timestamp_rule_height"] == 5
    assert pow_params(timestamp_rule_height=5).commitment() != base.commitment()


# ------------------------------------------------------------------ MTP and future bound
def test_mtp_is_preserved_and_equal_timestamps_are_valid_only_above_mtp():
    c = make_pow_chain(clock=lambda: NOW)
    t = T0 + 10
    for _ in range(12):
        c.add_block(mine_on(c, kp(2).address, ts=t))
        t += 10
    parent = c.tip
    mtp = c.median_time_past(parent)
    assert mtp < parent.timestamp
    # at or below MTP: rejected by MTP
    for bad in (mtp, mtp - 1, T0):
        with pytest.raises(ValidationError, match="later"):
            c.add_block(mine_on(c, kp(2).address, ts=bad))
    # equal to parent is valid (parent > MTP)
    c.add_block(mine_on(c, kp(2).address, ts=parent.timestamp))
    assert c.tip.timestamp == parent.timestamp
    # a timestamp below the parent but above MTP is valid too (Bitcoin-style MTP rule)
    c.add_block(mine_on(c, kp(2).address, ts=c.median_time_past(c.tip) + 1))
    assert c.tip.timestamp < parent.timestamp


def test_future_drift_limit_still_applies_under_new_rule():
    c = make_pow_chain(clock=lambda: NOW)
    top = NOW + c.params.max_future_drift
    c.add_block(mine_on(c, kp(2).address, ts=top))
    with pytest.raises(ValidationError, match="future"):
        c.add_block(mine_on(c, kp(2).address, ts=top + 1))
    # MTP is still enforced even at a future timestamp (repeated top is at/above MTP here)
    with pytest.raises(ValidationError, match="later"):
        c.add_block(mine_on(c, kp(2).address, ts=top))


# ------------------------------------------------------------------ fast mining: no artificial advance
def test_many_blocks_mined_in_the_same_second_do_not_advance_the_chain_clock():
    clock = Clock(NOW)
    c = make_pow_chain(clock=clock)
    timestamps = []
    for _ in range(60):
        res, blk = mine_tip(c, clock)
        assert res.status == "extended"
        timestamps.append(blk.timestamp)
    # blocks share timestamps and the chain clock stays near real time instead of +1 s per block
    assert len(set(timestamps)) < len(timestamps)
    assert any(b == a for a, b in zip(timestamps, timestamps[1:]))
    assert c.tip.timestamp - NOW <= 12, f"clock advanced artificially: {c.tip.timestamp - NOW}s over 60 blocks"
    assert c.height == 60
    # every accepted block satisfies MTP and the future bound
    for b in c.blocks[1:]:
        parent = c.get_any_block(b.prev_hash)
        assert b.timestamp > c.median_time_past(parent)
        assert b.timestamp <= NOW + c.params.max_future_drift
    # legacy rule would have advanced 1 s per block (60 s) with the same frozen clock
    legacy = make_pow_chain(chain_id="auleon-mainnet-8b475eda", clock=clock)
    for _ in range(10):
        _, blk = mine_tip(legacy, clock)
    assert legacy.tip.timestamp == NOW + 9          # +1 s per block: the old bug, kept only where not activated


def test_legacy_drifted_chain_recovers_under_new_rule_without_future_rejection():
    # a chain whose timestamps were pushed 100 s ahead by legacy fast mining
    c = make_pow_chain(clock=lambda: NOW + 500, timestamp_rule_height=3)
    t = NOW + 100
    for _ in range(3):
        c.add_block(mine_on(c, kp(2).address, ts=t))
        t += 1
    # now the new rule is active: the miner uses max(now, MTP+1), not parent+1
    clock = Clock(NOW + 500)
    for _ in range(10):
        res, blk = mine_tip(c, clock)
        assert res.status == "extended"
        assert blk.timestamp <= clock() + c.params.max_future_drift
    assert c.tip.timestamp <= NOW + 505              # it stepped back toward real time


def test_node_build_template_uses_mtp_rule_and_node_mines_fast():
    async def go():
        clock = Clock(NOW)
        node = Node(net_genesis(), clock=clock)
        await node.start()
        try:
            for _ in range(12):
                await node.mine_one(kp(4).address)
            assert node.chain.height == 12
            ts = [b.timestamp for b in node.chain.blocks[1:]]
            assert len(set(ts)) < len(ts)                      # equal timestamps occurred
            assert node.chain.tip.timestamp - NOW <= 4
            assert node.status()["height"] == 12
        finally:
            await node.stop()
    run(go())


# ------------------------------------------------------------------ persistence and reorg
def test_equal_timestamps_persist_and_reload_and_reorg(tmp_path):
    clock = Clock(NOW)
    db = str(tmp_path / "chain.db")
    storage = BlockStorage(db)
    c = make_pow_chain(storage=storage, clock=clock)
    for _ in range(20):
        mine_tip(c, clock)
    tip_hash, tip_ts, height = c.tip.hash, c.tip.timestamp, c.height
    assert any(a.timestamp == b.timestamp for a, b in zip(c.blocks[1:], c.blocks[2:]))
    storage.close()
    # reload from disk: revalidates every block under the same rule
    storage2 = BlockStorage(db)
    reloaded = Chain(GenesisConfig(c.params, T0, ()), ProofOfWork(), storage=storage2, clock=clock)
    assert reloaded.height == height and reloaded.tip.hash == tip_hash and reloaded.tip.timestamp == tip_ts
    storage2.close()

    # a heavier side branch with equal timestamps reorganizes cleanly
    a = make_pow_chain(alloc=((kp(2).address, 1000 * AULN),), clock=clock)
    b = make_pow_chain(alloc=((kp(2).address, 1000 * AULN),), clock=clock)
    assert a.genesis_block.hash == b.genesis_block.hash
    for _ in range(10):
        mine_tip(a, clock, reward_to=kp(4).address)
    for _ in range(12):
        mine_tip(b, clock, reward_to=kp(5).address)
    assert any(x.timestamp == y.timestamp for x, y in zip(b.blocks[1:], b.blocks[2:]))
    statuses = []
    for blk in b.blocks[1:]:
        statuses.append(a.add_block(blk).status)
    assert a.tip.hash == b.tip.hash and a.height == 12
    assert "reorg" in statuses
    assert a.balance(kp(4).address) == 0 and a.balance(kp(5).address) == 12 * 50 * AULN


# ------------------------------------------------------------------ P2P sync with rapid mining
def test_two_nodes_fast_mining_sync_without_future_rejections():
    async def go():
        cfg = net_genesis()
        clock = Clock(NOW)
        a = await start(cfg, clock=clock)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], clock=clock)
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 15)
            for _ in range(25):
                await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b.chain.height == 25, 30)
            assert a.chain.tip.hash == b.chain.tip.hash
            assert a.chain.tip.timestamp - NOW <= 8
            assert b.chain.tip.timestamp == a.chain.tip.timestamp
            # no block was rejected for being too far in the future on either side
            assert a.status()["height"] == 25 and b.status()["height"] == 25
            assert b.status()["total_work"] == a.status()["total_work"]
        finally:
            await a.stop(); await b.stop()
    run(go())
