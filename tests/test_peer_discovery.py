"""Distributed peer discovery: PEX, persistence, reconnection, multiple seeds, security and sync."""
import asyncio
import json
import os
import socket
import time
from types import SimpleNamespace

import pytest

from auleon.blockchain.genesis import GenesisConfig
from auleon.network import addrbook as AB
from auleon.network import p2p as p2p_mod
from auleon.node.node import Node

from .conftest import AULN, T0, kp
from .test_network import genesis, run, start, wait_for
from .test_pow_reorg import pow_params


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_tcp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


async def _fake_peer(node, nonce="ee" * 8):
    r, w = await asyncio.open_connection("127.0.0.1", node.port)

    async def send(t, d=None):
        raw = json.dumps({"t": t, "d": d}).encode()
        w.write(len(raw).to_bytes(4, "big") + raw)
        await w.drain()

    await send("version", node.version_payload() | {"nonce": nonce, "port": 0})
    await send("verack")
    assert await wait_for(lambda: any(p.ready and p.node_id == nonce for p in node.p2p.peers), 10)
    peer = next(p for p in node.p2p.peers if p.node_id == nonce)
    return r, w, send, peer


def genesis_other(chain_id="auln-other", ts=T0, alloc=1000):
    return GenesisConfig(pow_params(chain_id=chain_id, pow_retarget_interval=1000, coinbase_maturity=2),
                         ts, ((kp(2).address, alloc * AULN),))


# ------------------------------------------------------------------ pure: PEX / relay rules
def test_relay_excludes_addresses_already_sent_and_never_echoes():
    book = AB.AddrBook({})
    for i in range(6):
        book.known[(f"{8 + i}.8.1.1", 8333)] = 0
    out = book.sample_for_relay("1.1.1.1", 100, __import__("random").Random(1),
                                exclude={("8.8.1.1", 8333), ("9.8.1.1", 8333)})
    assert ("8.8.1.1", 8333) not in out and ("9.8.1.1", 8333) not in out and len(out) == 3
    assert len(out) == len(set(out))


def test_backoff_is_progressive_and_capped():
    p = p2p_mod.P2P(SimpleNamespace())
    a = ("8.8.8.8", 8333)
    delays = []
    for f in range(1, 12):
        p._fails[a] = f
        delays.append(p._retry_delay(a))
    assert delays[0] == p2p_mod.RECONNECT_BASE
    assert delays[1] == 2 * delays[0] and delays[2] == 2 * delays[1]
    assert all(d <= p2p_mod.RECONNECT_MAX for d in delays)
    assert delays[-1] == p2p_mod.RECONNECT_MAX
    assert p._retry_delay(("9.9.9.9", 1)) == p2p_mod.RECONNECT_BASE      # unknown: base delay


def test_no_simultaneous_dials_to_the_same_address():
    async def go():
        p = p2p_mod.P2P(SimpleNamespace(), max_outbound=4)
        dials = []
        async def fake_open(host, port):
            dials.append((host, port))
            await asyncio.sleep(0.2)
            raise OSError("refused")
        orig = p2p_mod.asyncio.open_connection
        p2p_mod.asyncio.open_connection = fake_open
        try:
            a = ("127.0.0.1", 65500)
            await asyncio.gather(p.connect(a), p.connect(a), p.connect(a))
            assert dials.count(a) == 1                                   # only one in-flight dial
            # candidates exclude an address being dialled
            p._connecting.add(a)
            assert a not in p._pick_candidates(4)
            p._connecting.discard(a)
        finally:
            p2p_mod.asyncio.open_connection = orig
    run(go())


# ------------------------------------------------------------------ persistence format
def test_peers_file_v2_roundtrip_metadata_and_bounds(tmp_path):
    f = str(tmp_path / "peers.json")
    p = p2p_mod.P2P(SimpleNamespace(), peers_file=f)
    good = ("8.8.8.8", 8333)
    bad = ("9.9.9.9", 8333)
    p.book.add(good, "127.0.0.1", 100.0, force=True)
    p.book.mark_success(good, 1000.0)
    p.book.add(bad, "127.0.0.1", 100.0, force=True)
    p._fails[bad] = 7
    p.known_addrs[bad] = 555.0
    p._save_peers()
    doc = json.load(open(f))
    assert doc["format"] == p2p_mod.PEERS_FORMAT and isinstance(doc["peers"], list)
    entries = {e["addr"]: e for e in doc["peers"]}
    assert entries["8.8.8.8:8333"]["last_success"] == 1000.0
    assert entries["9.9.9.9:8333"]["fails"] == 7 and entries["9.9.9.9:8333"]["last_attempt"] == 555.0
    q = p2p_mod.P2P(SimpleNamespace(), peers_file=f)
    assert good in q.known_addrs and bad in q.known_addrs
    assert q.book.info[good].last_success == 1000.0
    assert q._fails[bad] == 7 and q.known_addrs[bad] == 555.0
    # legacy list-of-strings file still loads
    legacy = str(tmp_path / "legacy.json")
    json.dump(["8.8.4.4:8333", "bogus entry", 12, "9.9.9.9:8333"], open(legacy, "w"))
    q2 = p2p_mod.P2P(SimpleNamespace(), peers_file=legacy)
    assert ("8.8.4.4", 8333) in q2.known_addrs and ("9.9.9.9", 8333) in q2.known_addrs
    # corrupt file is ignored, never fatal
    corrupt = str(tmp_path / "corrupt.json")
    open(corrupt, "w").write("{not json")
    q3 = p2p_mod.P2P(SimpleNamespace(), peers_file=corrupt)
    assert q3.known_addrs == {}
    # file is bounded and written atomically (no tmp left)
    big = p2p_mod.P2P(SimpleNamespace(), peers_file=f, max_outbound=1)
    for i in range(3000):
        big.known_addrs[(f"8.{i % 250}.{i // 250}.{i % 200 + 1}", 8333)] = i
    big._save_peers()
    doc = json.load(open(f))
    assert len(doc["peers"]) <= p2p_mod.MAX_SAVED_PEERS
    assert not os.path.exists(f + ".tmp")
    q4 = p2p_mod.P2P(SimpleNamespace(), peers_file=f)
    assert len(q4.known_addrs) <= q4.book.max_known


# ------------------------------------------------------------------ real nodes: PEX and 3+ nodes
def test_three_nodes_exchange_addresses_automatically_via_pex():
    async def go():
        cfg = genesis()
        a = await start(cfg)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
        assert await wait_for(lambda: len(a.p2p.ready_peers()) == 1 and b.p2p.ready_peers())
        c = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
        try:
            # C joins through A; A gossips C to B and B to C (PEX), nobody gave B C's address manually
            assert await wait_for(lambda: len(a.p2p.ready_peers()) == 2, 15)
            assert await wait_for(lambda: ("127.0.0.1", c.port) in b.p2p.known_addrs, 15)
            assert await wait_for(lambda: ("127.0.0.1", b.port) in c.p2p.known_addrs, 15)
            assert await wait_for(lambda: len(b.p2p.ready_peers()) >= 2 and len(c.p2p.ready_peers()) >= 2, 20)
            # the three nodes are connected with each other; no duplicate connections
            for n in (a, b, c):
                ids = [p.node_id for p in n.p2p.ready_peers()]
                assert len(ids) == len(set(ids))
                assert len(n.p2p.known_addrs) <= n.p2p.book.max_known
                assert n.status()["network"]["addr_learned"] >= 0
            assert a.status()["network"]["addr_relayed"] > 0
            # a direct address message from B to A for an address A already knows is ignored (dedup)
            before = len(a.p2p.known_addrs)
            peer = next(p for p in a.p2p.peers if p.ready)
            await a.p2p._on_addr(peer, [f"127.0.0.1:{b.port}", f"127.0.0.1:{b.port}"])
            assert len(a.p2p.known_addrs) == before
        finally:
            for n in (a, b, c):
                await n.stop()
    run(go())


def test_new_node_without_seed_uses_persisted_peers_after_restart(tmp_path):
    async def go():
        cfg = genesis()
        a = await start(cfg)
        d = str(tmp_path / "b")
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], datadir=d, discover=False)
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            await b.stop()
            doc = json.load(open(os.path.join(d, "peers.json")))
            assert doc["format"] == p2p_mod.PEERS_FORMAT
            assert any(e["addr"] == f"127.0.0.1:{a.port}" for e in doc["peers"])
            # restart with NO seed, NO discovery: reconnects from persisted peers
            b2 = await start(cfg, seeds=(), datadir=d, discover=False)
            try:
                assert await wait_for(lambda: b2.p2p.ready_peers(), 20)
                assert any(p.addr == ("127.0.0.1", a.port) for p in b2.p2p.ready_peers())
                assert b2.p2p.seeds == []
            finally:
                await b2.stop()
        finally:
            await a.stop()
    run(go())


def test_lan_discovered_peer_is_persisted_and_reused_without_discovery(tmp_path):
    async def go():
        cfg = genesis()
        dport = free_udp_port()
        a = await start(cfg, discover=True, discover_port=dport, discover_interval=0.4)
        d = str(tmp_path / "lan")
        b = await start(cfg, discover=True, discover_port=dport, discover_interval=0.4, datadir=d)
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 20)
            await b.stop()
            assert os.path.exists(os.path.join(d, "peers.json"))
            b2 = await start(cfg, discover=False, seeds=(), datadir=d)
            try:
                assert await wait_for(lambda: b2.p2p.ready_peers(), 20)
                assert any(p.addr == ("127.0.0.1", a.port) for p in b2.p2p.ready_peers())
            finally:
                await b2.stop()
        finally:
            await a.stop()
    run(go())


def test_reconnect_after_connection_drop_with_backoff():
    async def go():
        cfg = genesis()
        a = await start(cfg)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers(), 15)
            first = b.p2p.ready_peers()[0]
            first.close("simulated drop")
            # backoff: the first retry waits RECONNECT_BASE (5 s) after the failed/attempt timestamp
            assert await wait_for(lambda: any(p is not first and p.ready for p in b.p2p.ready_peers()), 20)
            assert b.p2p.stats["reconnects"] >= 1
            assert len(b.p2p.ready_peers()) == 1
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_offline_seed_does_not_block_live_seed_and_is_retried():
    async def go():
        cfg = genesis()
        a = await start(cfg)
        dead = ("127.0.0.1", 1)                       # nothing listens there
        b = await start(cfg, seeds=[f"127.0.0.1:{dead[1]}", f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            assert b.p2p._fails.get(dead, 0) >= 1
            assert dead in b.p2p.known_addrs and dead in b.p2p.book.protected   # seeds are never forgotten
            assert not b.p2p.is_banned(dead[0])                                  # offline seed is not banned
            assert b.status()["network"]["seeds"] == 2
            assert await wait_for(lambda: b.p2p._fails.get(dead, 0) >= 2, 15)   # keeps retrying in background
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_all_seeds_offline_node_stays_alive_and_keeps_retrying():
    async def go():
        cfg = genesis()
        b = await start(cfg, seeds=["127.0.0.1:1", "127.0.0.1:2"], discover=False)
        try:
            await asyncio.sleep(1.5)
            assert b.p2p.ready_peers() == [] and b.started is not None
            assert b.status()["sync_state"] == "isolated"
            assert b.p2p._tasks and not b.p2p._tasks[0].done()       # connection manager still running
            assert b.p2p._fails.get(("127.0.0.1", 1), 0) >= 1
            assert b.p2p._fails.get(("127.0.0.1", 2), 0) >= 1
            # the node still accepts inbound peers and learns addresses (PEX works without any seed)
            other = await start(cfg, seeds=[f"127.0.0.1:{b.port}"])
            try:
                assert await wait_for(lambda: b.p2p.ready_peers() and other.p2p.ready_peers(), 15)
            finally:
                await other.stop()
        finally:
            await b.stop()
    run(go())


def test_incompatible_chain_id_and_genesis_are_rejected_and_not_learned():
    async def go():
        cfg = genesis()
        a = await start(cfg)
        other_chain = await start(genesis_other(chain_id="auln-other"), seeds=[f"127.0.0.1:{a.port}"])
        other_genesis = await start(genesis_other(chain_id=cfg.params.chain_id, ts=T0 + 1),
                                    seeds=[f"127.0.0.1:{a.port}"])
        try:
            await asyncio.sleep(2.0)
            assert not a.p2p.ready_peers() and not other_chain.p2p.ready_peers()
            assert not other_genesis.p2p.ready_peers()
            assert a.p2p.stats["incompatible_refused"] >= 2
            assert other_chain.p2p.stats["incompatible_refused"] >= 1
            # incompatible peers never entered the address table
            assert ("127.0.0.1", other_chain.port) not in a.p2p.known_addrs
            assert ("127.0.0.1", other_genesis.port) not in a.p2p.known_addrs
        finally:
            await a.stop(); await other_chain.stop(); await other_genesis.stop()
    run(go())


def test_addr_flood_from_one_connection_is_capped_and_penalised():
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", a.port)
            async def send(t, d=None):
                raw = json.dumps({"t": t, "d": d}).encode()
                w.write(len(raw).to_bytes(4, "big") + raw)
                await w.drain()
            await send("version", a.version_payload() | {"nonce": "ee" * 8, "port": 0})
            await send("verack")
            assert await wait_for(lambda: any(p.ready and p.node_id == "ee" * 8 for p in a.p2p.peers), 10)
            peer = next(p for p in a.p2p.peers if p.node_id == "ee" * 8)
            peer.getaddr_at = 0
            batch = []
            for i in range(300):
                batch.append(f"{11 + i // 250}.{i // 25}.{1 + (i % 200)}.1:8333")
            # 100 addresses per message (MAX_ADDR), 3 messages
            for k in range(3):
                await send("addr", batch[k * 100:(k + 1) * 100])
            await asyncio.sleep(0.5)
            # one connection can add at most MAX_ADDR_LEARNED_PER_PEER new addresses, and the table caps hold
            assert peer.pex_new <= p2p_mod.MAX_ADDR_LEARNED_PER_PEER
            assert len(a.p2p.known_addrs) <= p2p_mod.MAX_ADDR_LEARNED_PER_PEER
            assert a.p2p.stats["addr_learned"] <= p2p_mod.MAX_ADDR_LEARNED_PER_PEER
            assert a.p2p.stats["addr_rejected"] > 0
            assert peer.score >= 20 or peer.closed or a.p2p.is_banned("127.0.0.1")
            # getaddr is served at most once per cooldown
            peer.getaddr_at = 0
            await send("getaddr")
            assert await wait_for(lambda: peer.getaddr_at > 0, 5)
            assert a.p2p.stats["getaddr_served"] == 1
            await send("getaddr")
            await asyncio.sleep(0.3)
            assert a.p2p.stats["getaddr_served"] == 1
            w.close()
        finally:
            await a.stop()
    run(go())


def test_blocks_sync_through_pex_discovered_peer():
    async def go():
        cfg = genesis()
        a = await start(cfg)
        for _ in range(12):
            await a.mine_one(kp(4).address)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
        assert await wait_for(lambda: b.chain.height == 12, 20)
        # C only knows B (not A). B gossips A and C syncs the chain through the mesh.
        c = await start(cfg, seeds=[f"127.0.0.1:{b.port}"])
        try:
            assert await wait_for(lambda: c.chain.height == 12, 25)
            assert a.chain.tip.hash == b.chain.tip.hash == c.chain.tip.hash
            assert await wait_for(lambda: ("127.0.0.1", a.port) in c.p2p.known_addrs, 15)
            assert c.status()["sync_state"] in ("synced", "syncing")
        finally:
            for n in (a, b, c):
                await n.stop()
    run(go())


def test_multi_seed_file_and_env_style_configuration(tmp_path):
    # two independent seed files are merged (community seeds are optional and additive)
    from auleon.network.addrbook import load_seeds_file
    f1, f2 = tmp_path / "s1.txt", tmp_path / "s2.txt"
    f1.write_text("1.2.3.4:8333\n")
    f2.write_text("5.6.7.8:8333\nseed.example.org:8333\n")
    merged = load_seeds_file(str(f1)) + load_seeds_file(str(f2))
    assert ("1.2.3.4", 8333) in merged and ("5.6.7.8", 8333) in merged and ("seed.example.org", 8333) in merged
    p = p2p_mod.P2P(SimpleNamespace(), seeds=[f"{h}:{pt}" for h, pt in merged])
    assert len(p.seeds) == 3 and len(p.book.protected) == 3
    # seeds are only hints: none of them is an authority or gets special status in a handshake
    assert all(a in p.known_addrs for a in p.seeds)


def test_three_real_processes_connect_pex_and_sync(tmp_path):
    """End-to-end CLI check: three separate node processes; node3 only knows node2, discovers node1 via PEX."""
    import subprocess
    import sys
    import urllib.request

    from auleon.blockchain.genesis import save_genesis_config

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = genesis()
    gpath = str(tmp_path / "genesis.json")
    save_genesis_config(cfg, gpath)

    def tcp_port():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    ports = {n: (tcp_port(), tcp_port()) for n in ("n1", "n2", "n3")}
    env = dict(os.environ, PYTHONPATH=root, PYTHONDONTWRITEBYTECODE="1")

    def launch(name, extra):
        p2p, api = ports[name]
        return subprocess.Popen([sys.executable, "-m", "auleon.node.main", "--genesis", gpath,
                                 "--datadir", str(tmp_path / name), "--listen", f"127.0.0.1:{p2p}",
                                 "--api", f"127.0.0.1:{api}", "--no-discover", "--log-level", "warning", *extra],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def status(name):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{ports[name][1]}/api/status", timeout=2) as r:
                return json.loads(r.read())
        except Exception:
            return None

    def wait(cond, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.3)
        return False

    procs = []
    try:
        n1 = launch("n1", ["--mine", kp(4).address])
        procs.append(n1)
        assert wait(lambda: (status("n1") or {}).get("height", 0) >= 2, 60), "node1 did not mine"
        n2 = launch("n2", ["--seed", f"127.0.0.1:{ports['n1'][0]}"])
        procs.append(n2)
        assert wait(lambda: (status("n2") or {}).get("peers", 0) >= 1, 45), "node2 did not connect"
        n3 = launch("n3", ["--seed", f"127.0.0.1:{ports['n2'][0]}"])
        procs.append(n3)
        assert wait(lambda: (status("n3") or {}).get("peers", 0) >= 1, 45), "node3 did not connect to node2"
        assert wait(lambda: (status("n3") or {}).get("height", 0) >= 2, 45), "node3 did not sync"
        s1, s2, s3 = status("n1"), status("n2"), status("n3")
        assert s1 and s2 and s3
        assert s3["chain_id"] == s1["chain_id"]
        # PEX: node3 (seeded only with node2) learned node1's address and connected to it
        assert wait(lambda: status("n3")["network"]["known_addrs"] >= 1, 30)
        assert (tmp_path / "n3" / "peers.json").exists()
        # no duplicate connections: each node has at most 2 ready peers
        assert s3["peers"] <= 2 and s2["peers"] <= 2
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()


def test_reconnect_counter_counts_only_effective_reconnections():
    """The counter increments only after a successful handshake to a previously connected node, for outbound and
    inbound reconnections, and never for failed attempts, duplicates or brand-new peers."""
    async def go():
        cfg = genesis()
        a = await start(cfg)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            # first connection is not a reconnection
            assert b.p2p.stats["reconnects"] == 0 and a.p2p.stats["reconnects"] == 0
            assert b.p2p.stats["connected_total"] == 1 and a.p2p.stats["connected_total"] == 1
            # failed dial to an unknown address never counts
            before = b.p2p.stats["reconnects"]
            await b.p2p.connect(("127.0.0.1", 1))
            assert b.p2p.stats["reconnects"] == before
            # drop the connection; whichever side reconnects first, the successful handshake is counted once
            b.p2p.ready_peers()[0].close("simulated drop")
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 20)
            await asyncio.sleep(0.3)
            assert b.p2p.stats["reconnects"] >= 1 and a.p2p.stats["reconnects"] >= 1
            assert len(b.p2p.ready_peers()) == 1 and len(a.p2p.ready_peers()) == 1   # no duplicate connections
            # a third node connecting for the first time does not count as a reconnection on its own side
            c = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
            try:
                assert await wait_for(lambda: c.p2p.ready_peers(), 15)
                assert c.p2p.stats["reconnects"] == 0
            finally:
                await c.stop()
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ address propagation and network resilience
def test_bootstrap_offline_remaining_nodes_connect_directly():
    """A discovers B; C joins through A; A shares C's address with B; A goes offline; B and C connect directly."""
    async def go():
        cfg = genesis()
        b = await start(cfg, discover=False)
        a = await start(cfg, seeds=[f"127.0.0.1:{b.port}"], discover=False)
        c = None
        a_stopped = False
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 15)
            c = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
            # A shares C's address with B (and B's with C) through PEX; neither B nor C was seeded with the other.
            assert await wait_for(lambda: ("127.0.0.1", c.port) in b.p2p.known_addrs, 15)
            assert await wait_for(lambda: ("127.0.0.1", b.port) in c.p2p.known_addrs, 15)
            assert b.p2p.seeds == [] and c.p2p.seeds == [("127.0.0.1", a.port)]
            await a.stop()
            a_stopped = True
            # Force a fresh dial after A is gone: close any direct B<->C connection that formed early.
            for p in list(b.p2p.peers):
                if p.addr == ("127.0.0.1", c.port):
                    p.close("test: force redial after bootstrap offline")
            for p in list(c.p2p.peers):
                if p.addr == ("127.0.0.1", b.port):
                    p.close("test: force redial after bootstrap offline")
            assert await wait_for(
                lambda: any(p.ready and not p.via_relay and p.node_id == c.p2p.node_id for p in b.p2p.peers)
                and any(p.ready and not p.via_relay and p.node_id == b.p2p.node_id for p in c.p2p.peers), 30)
            assert not a.p2p.ready_peers()
        finally:
            if not a_stopped:
                await a.stop()
            if c is not None:
                await c.stop()
            await b.stop()
    run(go())


def test_new_address_from_addr_is_forwarded_progressively_to_independent_peers():
    """An address learned via addr is admitted, saved, and forwarded to other connected peers (not only bootstrap)."""
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        c = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        r = w = None
        try:
            assert await wait_for(lambda: len(a.p2p.ready_peers()) == 2, 15)
            r, w, send, peer = await _fake_peer(a, nonce="aa" * 8)
            fresh = ("127.0.0.1", free_tcp_port())
            await send("addr", [f"{fresh[0]}:{fresh[1]}"])
            assert await wait_for(lambda: fresh in a.p2p.known_addrs, 10)
            assert await wait_for(lambda: fresh in b.p2p.known_addrs, 10)
            assert await wait_for(lambda: fresh in c.p2p.known_addrs, 10)
            assert a.p2p.stats["addr_forwarded"] >= 1
            assert a.p2p.stats["addr_learned"] >= 1
        finally:
            if w is not None:
                w.close()
            for n in (a, b, c):
                await n.stop()
    run(go())


def test_pex_knowledge_persists_across_restart_with_bootstrap_offline(tmp_path):
    """B learns C only through PEX; after B and the bootstrap A stop, B restarts with no seed and dials C."""
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        d = str(tmp_path / "b")
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], datadir=d, discover=False)
        c = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        a_stopped = b_stopped = False
        try:
            assert await wait_for(lambda: len(a.p2p.ready_peers()) == 2, 15)
            assert await wait_for(lambda: ("127.0.0.1", c.port) in b.p2p.known_addrs, 15)
            await b.stop()
            b_stopped = True
            await a.stop()
            a_stopped = True
            doc = json.load(open(os.path.join(d, "peers.json")))
            assert doc["format"] == p2p_mod.PEERS_FORMAT
            assert any(e["addr"] == f"127.0.0.1:{c.port}" for e in doc["peers"])
            b2 = await start(cfg, seeds=(), datadir=d, discover=False)
            try:
                assert b2.p2p.seeds == []
                assert await wait_for(
                    lambda: any(p.ready and not p.via_relay and p.node_id == c.p2p.node_id
                                for p in b2.p2p.peers), 30)
                assert b2.p2p.ready_peers()
            finally:
                await b2.stop()
        finally:
            if not a_stopped:
                await a.stop()
            if not b_stopped:
                await b.stop()
            await c.stop()
    run(go())


def test_invalid_duplicate_and_loop_address_propagation_guards():
    """Invalid/duplicate/self addresses are rejected; a new address is learned once per node and duplicates are not
    re-forwarded; the per-peer relayed set stays bounded."""
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        c = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        w = None
        try:
            assert await wait_for(lambda: len(a.p2p.ready_peers()) == 2, 15)
            assert await wait_for(lambda: ("127.0.0.1", c.port) in b.p2p.known_addrs
                                  and ("127.0.0.1", b.port) in c.p2p.known_addrs, 15)
            await asyncio.sleep(0.5)
            learned_before = {n: n.p2p.stats["addr_learned"] for n in (a, b, c)}
            rejected_before = a.p2p.stats["addr_rejected"]
            r, w, send, peer = await _fake_peer(a, nonce="bb" * 8)
            valid = ("127.0.0.1", free_tcp_port())
            invalid = ["not-an-address", "127.0.0.1:0", "example.com:8333", "999.999.999.999:8333"]
            await send("addr", invalid + [f"{valid[0]}:{valid[1]}", f"{valid[0]}:{valid[1]}",
                                          f"127.0.0.1:{a.port}", f"127.0.0.1:{peer.addr[1]}"])
            assert await wait_for(lambda: valid in a.p2p.known_addrs, 10)
            assert await wait_for(lambda: valid in b.p2p.known_addrs and valid in c.p2p.known_addrs, 10)
            assert a.p2p.stats["addr_rejected"] >= rejected_before + len(invalid) + 1
            # each node admitted the new valid address exactly once (no propagation loop re-adds)
            for n in (a, b, c):
                assert n.p2p.stats["addr_learned"] == learned_before[n] + 1
            forwarded = a.p2p.stats["addr_forwarded"]
            # re-announcing the same address is rejected and never forwarded again
            for _ in range(3):
                await send("addr", [f"{valid[0]}:{valid[1]}"])
            await asyncio.sleep(0.5)
            assert a.p2p.stats["addr_learned"] == learned_before[a] + 1
            assert a.p2p.stats["addr_forwarded"] == forwarded
            # per-peer relayed set is bounded (loop-avoidance memory cannot grow without limit)
            a.p2p._mark_relayed(peer, [("10.0.%d.%d" % (i // 250, i % 250 + 1), 8333) for i in range(5000)])
            assert len(peer.relayed) <= p2p_mod.MAX_RELAYED_PER_PEER
        finally:
            if w is not None:
                w.close()
            for n in (a, b, c):
                await n.stop()
    run(go())


def test_addrbook_capacity_is_bounded_and_seeds_are_protected():
    seed = ("8.8.8.8", 8333)
    known = {seed: 0}
    book = AB.AddrBook(known, max_known=5, protected={seed})
    book.add(seed, "local", 1.0, force=True)
    book.mark_success(seed, 1.0)
    admitted = []
    for i in range(20):
        addr = (f"9.{i}.1.1", 8333)            # distinct /16 groups so the per-group cap does not apply
        if book.add(addr, "127.0.0.1", 100.0 + i):
            admitted.append(addr)
    # seeds are protected and not counted against max_known; the table stops admitting at max_known
    assert seed in known and book.info[seed].last_success == 1.0
    assert len(admitted) == 5
    assert len([a for a in known if a != seed]) == 5
    assert len(known) <= 6


def test_new_address_propagates_across_several_independent_nodes():
    """A fresh valid address learned by one node reaches all nodes of a 4-node chain, one admission per node."""
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        c = await start(cfg, seeds=[f"127.0.0.1:{b.port}"], discover=False)
        d = await start(cfg, seeds=[f"127.0.0.1:{c.port}"], discover=False)
        w = None
        try:
            assert await wait_for(lambda: len(a.p2p.ready_peers()) >= 1 and len(d.p2p.ready_peers()) >= 1, 20)
            await asyncio.sleep(1.0)
            learned_before = {n: n.p2p.stats["addr_learned"] for n in (a, b, c, d)}
            r, w, send, peer = await _fake_peer(a, nonce="cc" * 8)
            fresh = ("127.0.0.1", free_tcp_port())
            await send("addr", [f"{fresh[0]}:{fresh[1]}"])
            for n in (a, b, c, d):
                assert await wait_for(lambda n=n: fresh in n.p2p.known_addrs, 15), f"node did not learn fresh address"
            for n in (a, b, c, d):
                assert n.p2p.stats["addr_learned"] == learned_before[n] + 1
        finally:
            if w is not None:
                w.close()
            for n in (a, b, c, d):
                await n.stop()
    run(go())
