"""Continuous P2P chain-state refresh and sync correctness.

Covers: periodic height/work announcements over ping/pong, validation of announced values, automatic
re-evaluation of sync when a peer announces more work, continuation of `blocks` batches when `more=True`
even without tip movement, loop/duplicate protection, truthful sync_state, and two independent node
processes with continuous mining, late connection and reconnect.
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from auleon.blockchain.block import Block
from auleon.network import p2p as p2p_mod
from auleon.node.node import MAX_NO_PROGRESS_BATCHES, Node

from .conftest import AULN, T0, kp
from .test_network import genesis, run, start, wait_for


class DummyPeer:
    def __init__(self):
        self.ready = True
        self.closed = False
        self.addr = ("127.0.0.1", 1)
        self.node_id = "dummy"
        self.height = 0
        self.work = 0
        self.ping_nonce = None
        self.ping_sent_at = 0.0
        self.last_stat_at = 0.0
        self.stat_updates = 0
        self.last_batch_sig = None
        self.no_progress_batches = 0
        self.last_sync_request_at = 0.0
        self.sync_inflight = False
        self.sent = []
        self.score = 0.0
        self.misbehaved = []

    async def send(self, t, d=None):
        self.sent.append((t, d))

    def remember(self, h):
        pass

    def misbehave(self, points, why):
        self.misbehaved.append((points, why))


def _fake_node(chain, peer=None):
    """A Node without network, with a dummy peer attached for protocol-level unit tests."""
    n = Node(genesis(), discover=False)
    return n


# ------------------------------------------------------------------ announced height/work validation
def test_announced_values_validation_rejects_garbage():
    p = p2p_mod.P2P.__new__(p2p_mod.P2P)
    good = p._valid_announced({"h": 5, "w": "ff"})
    assert good == (5, 255)
    assert p._valid_announced({"h": 0, "w": "0"}) == (0, 0)
    for bad in (
        None, [], "x", {}, {"h": 5}, {"w": "ff"}, {"h": "5", "w": "ff"},
        {"h": True, "w": "ff"}, {"h": -1, "w": "ff"}, {"h": 10**13, "w": "ff"},
        {"h": 1.5, "w": "ff"}, {"h": 5, "w": 255}, {"h": 5, "w": ""}, {"h": 5, "w": "zz"},
        {"h": 5, "w": "f" * 129}, {"h": 5, "w": "-1"}, {"h": None, "w": "ff"},
    ):
        assert p._valid_announced(bad) is None, bad


def test_invalid_or_stale_pong_never_changes_peer_state_and_valid_pong_triggers_sync():
    async def go():
        a = await start(genesis())
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            peer = b.p2p.ready_peers()[0]
            before = (peer.height, peer.work, peer.stat_updates)
            inv_before = b.p2p.stats["stat_invalid"]
            # wrong nonce / unsolicited / malformed / huge values: all ignored
            peer.ping_nonce = 1234
            peer.ping_sent_at = time.time()
            for bad in (
                {"n": 9999, "h": 500, "w": "ff" * 8},
                {"h": 500, "w": "ff" * 8},
                {"n": 1234, "h": "500", "w": "ff"},
                {"n": 1234, "h": -5, "w": "ff"},
                {"n": 1234, "h": 500, "w": "nothex"},
                {"n": 1234, "h": 10**15, "w": "ff"},
                {"n": 1234, "h": 500, "w": "f" * 200},
            ):
                await b.p2p._on_pong(peer, bad)
            assert (peer.height, peer.work, peer.stat_updates) == before
            assert b.p2p.stats["stat_invalid"] > inv_before
            # stale pong (after TTL) ignored even with matching nonce
            peer.ping_sent_at = time.time() - p2p_mod.PONG_STAT_TTL - 5
            await b.p2p._on_pong(peer, {"n": 1234, "h": 500, "w": "ff"})
            assert (peer.height, peer.work) == before[:2]
            # valid pong for a higher announced chain updates state and re-evaluates sync
            peer.ping_nonce = 777
            peer.ping_sent_at = time.time()
            peer.sync_inflight = False
            b.p2p.stats["sync_requests"] = 0
            await b.p2p._on_pong(peer, {"n": 777, "h": 10**6, "w": format(10**30, "x")})
            assert peer.height == 10**6 and peer.work == 10**30
            assert peer.stat_updates == before[2] + 1
            assert b.p2p.stats["sync_requests"] == 1
            assert peer.sync_inflight is True
            # the same pong replayed does not apply again (nonce consumed)
            upd = peer.stat_updates
            await b.p2p._on_pong(peer, {"n": 777, "h": 10**6, "w": format(10**30, "x")})
            assert peer.stat_updates == upd
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_ping_gets_pong_with_current_chain_state_and_legacy_ping_still_echoes():
    async def go():
        a = await start(genesis())
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 15)
            for _ in range(3):
                await a.mine_one(kp(4).address)
            r, w = await asyncio.open_connection("127.0.0.1", a.port)
            async def send(t, d=None):
                raw = json.dumps({"t": t, "d": d}).encode()
                w.write(len(raw).to_bytes(4, "big") + raw)
                await w.drain()
            async def recv():
                n = int.from_bytes(await r.readexactly(4), "big")
                return json.loads(await r.readexactly(n))
            await send("version", a.version_payload() | {"nonce": "cd" * 8, "port": 0})
            await send("verack")
            # stats ping
            await send("ping", {"n": 42, "q": 1})
            got = None
            for _ in range(10):
                m = await asyncio.wait_for(recv(), 5)
                if m["t"] == "pong":
                    got = m["d"]
                    break
            assert got == {"n": 42, "h": 3, "w": format(a.chain.total_work, "x")}
            # legacy ping: exact echo, no h/w
            await send("ping", {"n": 43})
            got = None
            for _ in range(10):
                m = await asyncio.wait_for(recv(), 5)
                if m["t"] == "pong":
                    got = m["d"]
                    break
            assert got == {"n": 43}
            w.close()
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ sync_state truthfulness
def test_sync_state_reflects_peer_ahead_not_just_inflight():
    async def go():
        a = await start(genesis())
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            assert await wait_for(lambda: b.status()["sync_state"] == "synced", 10)
            peer = b.p2p.ready_peers()[0]
            assert peer.sync_inflight is False and b.status()["behind"] is False
            # peer announces a heavier chain, no request in flight: not "synced" anymore
            peer.work = b.chain.total_work + 10**9
            peer.height = b.chain.height + 100
            assert b.status()["behind"] is True and b.status()["peers_ahead"] == 1
            assert b.status()["syncing"] is True and b.status()["sync_state"] == "syncing"
            assert b.status()["best_peer_work"] == format(peer.work, "x")
            # equal work and equal height: synced only when nothing pending
            peer.work = b.chain.total_work
            peer.height = b.chain.height
            assert b.status()["sync_state"] == "synced"
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ duplicate request protection
def test_duplicate_getblocks_are_not_sent_while_inflight():
    async def go():
        a = await start(genesis())
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            peer = b.p2p.ready_peers()[0]
            peer.sync_inflight = False
            before = b.p2p.stats["sync_requests"]
            await asyncio.gather(b.maybe_sync(peer), b.maybe_sync(peer), b.request_blocks(peer), b.request_blocks(peer))
            assert b.p2p.stats["sync_requests"] - before == 1
            # a stale inflight (no reply) may be retried
            peer.last_sync_request_at = time.time() - 60
            b.p2p.stats["sync_requests"] = before
            await b.request_blocks(peer)
            assert b.p2p.stats["sync_requests"] - before == 1
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ blocks batch continuation (more=True)
def test_blocks_more_true_continues_even_without_tip_change_and_loop_is_bounded():
    async def go():
        n = Node(genesis(), discover=False)
        peer = DummyPeer()
        peer.sync_inflight = True
        known = n.chain.genesis_block.to_dict()
        # known block only: no tip change, no new block, but more=True -> next batch must be requested
        await n.on_blocks_message(peer, {"blocks": [known], "more": True,
                                         "height": 0, "work": format(n.chain.total_work, "x")})
        assert [t for t, _ in peer.sent].count("getblocks") == 1
        assert peer.sync_inflight is True
        # identical unproductive batches repeat: requests continue until the loop guard pauses them
        for _ in range(MAX_NO_PROGRESS_BATCHES + 2):
            peer.sync_inflight = True
            await n.on_blocks_message(peer, {"blocks": [known], "more": True,
                                             "height": 0, "work": format(n.chain.total_work, "x")})
        # 1 initial + (MAX_NO_PROGRESS_BATCHES - 1) repeats then pause
        assert [t for t, _ in peer.sent].count("getblocks") <= MAX_NO_PROGRESS_BATCHES
        assert peer.sync_inflight is False
        # a final batch (more=False) with equal announced state leaves us synced
        peer.sync_inflight = True
        await n.on_blocks_message(peer, {"blocks": [known], "more": False,
                                         "height": 0, "work": format(n.chain.total_work, "x")})
        assert peer.sync_inflight is False
        assert peer.no_progress_batches == 0
        await n.stop()
    run(go())


def test_blocks_more_true_with_orphan_block_keeps_syncing_without_tip_move():
    async def go():
        from .test_pow_reorg import Clock, make_pow_chain, mine_on
        # A node at height 0 receives an orphan (height 2, parent missing) in a batch with more=True:
        # the tip does not move, the orphan is stored, and the next batch must still be requested.
        n = Node(genesis(), discover=False)
        other = make_pow_chain(alloc=((kp(2).address, 1000 * AULN),), clock=Clock(T0 + 10_000))
        for _ in range(2):
            other.add_block(mine_on(other, kp(2).address, ts=other.tip.timestamp + 10))
        orphan_dict = other.blocks[2].to_dict()
        peer = DummyPeer()
        peer.sync_inflight = True
        await n.on_blocks_message(peer, {"blocks": [orphan_dict], "more": True,
                                         "height": 2, "work": format(other.total_work, "x")})
        assert n.chain.height == 0                       # tip did not move
        assert len(n._orphans) == 1                      # orphan stored
        assert [t for t, _ in peer.sent].count("getblocks") == 1   # next batch requested
        assert peer.sync_inflight is True
        await n.stop()
    run(go())


# ------------------------------------------------------------------ real continuous sync between two nodes
def test_peer_announced_height_and_work_update_during_connection_and_detect_advances(monkeypatch):
    monkeypatch.setattr(p2p_mod, "PING_EVERY", 0.3)

    async def go():
        a = await start(genesis())           # miner
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])  # follower
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            peer = b.p2p.ready_peers()[0]
            # advance a continuously; b must follow automatically
            for i in range(8):
                await a.mine_one(kp(4).address)
                assert await wait_for(lambda: b.chain.height == i + 1, 15)
            # the announced height/work refreshed during the connection (not only at handshake)
            assert await wait_for(lambda: peer.height == a.chain.height and peer.work == a.chain.total_work, 5)
            assert peer.stat_updates >= 1 and peer.last_stat_at > 0
            assert b.status()["sync_state"] == "synced" and b.status()["behind"] is False
            # now hide inv propagation so b only learns about new blocks through the periodic stats refresh
            orig_broadcast = a.p2p.broadcast_inv
            async def no_broadcast(*args, **kwargs):
                return None
            a.p2p.broadcast_inv = no_broadcast
            try:
                for _ in range(4):
                    await a.mine_one(kp(4).address)
                target = a.chain.height
                # b still at old height; then the ping/pong refresh announces a's higher work -> sync starts
                assert b.chain.height == 8
                assert await wait_for(lambda: b.chain.height == target, 15)
                assert b.chain.tip.hash == a.chain.tip.hash
                assert peer.height == target and peer.work == a.chain.total_work
                assert b.status()["sync_state"] == "synced"
            finally:
                a.p2p.broadcast_inv = orig_broadcast
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_connection_established_before_peer_advances_then_disconnect_and_resume(monkeypatch):
    monkeypatch.setattr(p2p_mod, "PING_EVERY", 0.3)

    async def go():
        a = await start(genesis())           # miner
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            assert a.chain.height == 0 and b.chain.height == 0      # connected BEFORE any block exists
            for _ in range(5):
                await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b.chain.height == 5, 15)
            assert b.chain.tip.hash == a.chain.tip.hash
            # temporary connection loss: drop the peer on both sides and stop inv broadcast while apart
            for p in list(a.p2p.peers):
                p.close("simulated network drop")
            for p in list(b.p2p.peers):
                p.close("simulated network drop")
            await asyncio.sleep(0.3)
            assert not b.p2p.ready_peers()
            for _ in range(6):
                await a.mine_one(kp(4).address)
            # reconnection happens through the normal backoff manager (5 s), not a reconnect storm
            assert await wait_for(lambda: b.p2p.ready_peers(), 20)
            assert await wait_for(lambda: b.chain.height == 11, 20)
            assert b.chain.tip.hash == a.chain.tip.hash
            assert b.p2p.stats["reconnects"] <= 6
            assert b.status()["sync_state"] == "synced" and b.status()["behind"] is False
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_large_batch_transfer_with_more_true_completes_without_tip_stall():
    """Server sends multi-batch replies (more=True) and the follower catches up to the full chain."""
    async def go():
        a = await start(genesis())
        for _ in range(15):
            await a.mine_one(kp(4).address)
        # force the server to split into 3-block batches with more=True
        orig = a.p2p._on_getblocks
        async def small_batches(peer, d):
            if not isinstance(d, dict) or not isinstance(d.get("locator"), list):
                return await orig(peer, d)
            chain = a.chain
            blocks, size, more = [], 0, False
            for blk in chain.blocks_after(d["locator"], 3):
                blocks.append(blk)
            more = bool(blocks) and blocks[-1].height < chain.height
            await peer.send("blocks", {"blocks": [x.to_dict() for x in blocks], "more": more,
                                       "height": chain.height, "work": format(chain.total_work, "x")})
        a.p2p._on_getblocks = small_batches
        b = await start(genesis(), seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.chain.height == 15, 25)
            assert b.chain.tip.hash == a.chain.tip.hash
            assert b.p2p.stats["blocks_batches"] >= 5
            assert b.status()["sync_state"] == "synced"
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ two independent processes (CLI)
def test_two_independent_processes_continuous_mining_and_restart_sync(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    from auleon.blockchain.genesis import save_genesis_config
    from auleon.tools.netgen import make_genesis
    # realistic difficulty (~1 s/block in Python) so the miner advances continuously without outpacing sync
    cfg = make_genesis("p2psync", block_time=60, initial_hashes=2**20, maturity=2)
    gpath = str(tmp_path / "genesis.json")
    save_genesis_config(cfg, gpath)

    def tcp_port():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    p1, p2 = tcp_port(), tcp_port()
    api1, api2 = tcp_port(), tcp_port()
    env = dict(os.environ, PYTHONPATH=root, PYTHONDONTWRITEBYTECODE="1")

    def launch(p2p, api, datadir, extra):
        return subprocess.Popen([sys.executable, "-m", "auleon.node.main", "--genesis", gpath,
                                 "--datadir", str(tmp_path / datadir), "--listen", f"127.0.0.1:{p2p}",
                                 "--api", f"127.0.0.1:{api}", "--no-discover", "--log-level", "warning", *extra],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def status(api):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{api}/api/status", timeout=2) as r:
                return json.loads(r.read())
        except Exception:
            return None

    def wait(cond, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if cond():
                    return True
            except Exception:
                pass
            time.sleep(0.3)
        return False

    procs = []
    try:
        # PC2 = miner, PC1 = follower connected before any block is mined
        miner = launch(p2, api2, "pc2", ["--mine", kp(4).address])
        procs.append(miner)
        follower = launch(p1, api1, "pc1", ["--seed", f"127.0.0.1:{p2}"])
        procs.append(follower)
        assert wait(lambda: (status(api1) or {}).get("peers", 0) >= 1, 45), "PC1 did not connect"
        assert wait(lambda: (status(api2) or {}).get("height", 0) >= 4, 60), "PC2 did not mine"
        # PC2 mines continuously, so PC1 trails by at most the block in flight and keeps advancing
        assert wait(lambda: ((status(api1) or {}).get("height", 0) >= 3
                             and (status(api2) or {}).get("height", 0) - (status(api1) or {}).get("height", 0) <= 2), 45)
        s1, s2 = status(api1), status(api2)
        assert s1["height"] >= 3 and s2["height"] >= s1["height"]
        assert s1["total_work"] != "0"
        # stop PC1, let PC2 advance, restart PC1: resumes from persisted peers and catches up
        follower.terminate()
        follower.wait(timeout=15)
        h_before = s2["height"]
        assert wait(lambda: (status(api2) or {}).get("height", 0) >= h_before + 3, 60)
        follower = launch(p1, api1, "pc1", [])
        procs.append(follower)
        assert wait(lambda: ((status(api1) or {}).get("height", 0) >= h_before + 3
                             and (status(api2) or {}).get("height", 0) - (status(api1) or {}).get("height", 0) <= 2), 60)
        s1b, s2b = status(api1), status(api2)
        assert s1b["height"] >= h_before + 3 and s2b["height"] >= s1b["height"]
        assert s1b["sync_state"] in ("synced", "syncing")
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
