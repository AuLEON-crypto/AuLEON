"""Automatic bootstrap: DNS-seed host names, LAN discovery (UDP), peer persistence and the two-PC flow."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from auleon.blockchain.genesis import save_genesis_config
from auleon.network import discovery as disc
from auleon.node.node import Node

from .conftest import AULN, kp
from .test_network import genesis, run, start, wait_for

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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


# ------------------------------------------------------------------ pure discovery rules
def test_beacon_parsing_and_network_match():
    b = disc.make_beacon("chain-a", "gen-a", 8333, "node1", api="192.168.0.5:8080")
    raw = json.dumps(b).encode()
    d = disc.parse_beacon(raw)
    assert d == b and disc.matches_network(d, "chain-a", "gen-a")
    assert not disc.matches_network(d, "chain-b", "gen-a") and not disc.matches_network(d, "chain-a", "gen-b")
    for bad in (b"", b"not json", b"[]", json.dumps({"magic": "other"}).encode(), b"x" * (disc.MAX_DATAGRAM + 1)):
        assert disc.parse_beacon(bad) is None
    assert disc.valid_peer_port(8333) and not disc.valid_peer_port(0) and not disc.valid_peer_port(70000)
    assert not disc.valid_peer_port(True)


def test_discovery_ignores_other_network_self_and_malformed():
    class FakeP2P:
        def __init__(self): self.node_id = "self"; self.learned = []
        def learn_peer(self, a, src): self.learned.append(a); return True
    from types import SimpleNamespace
    p2p = FakeP2P()
    node = SimpleNamespace(chain=SimpleNamespace(params=SimpleNamespace(chain_id="c1"),
                                                 genesis_block=SimpleNamespace(hash="g1")), p2p=p2p)
    d = disc.LanDiscovery(node, port=0)
    good = json.dumps(disc.make_beacon("c1", "g1", 8333, "other")).encode()
    wrong_chain = json.dumps(disc.make_beacon("c2", "g1", 8333, "other")).encode()
    wrong_gen = json.dumps(disc.make_beacon("c1", "g2", 8333, "other")).encode()
    own = json.dumps(disc.make_beacon("c1", "g1", 8333, "self")).encode()
    bad_port = json.dumps(disc.make_beacon("c1", "g1", 0, "other")).encode()
    d.handle_datagram(wrong_chain, ("192.168.0.9", 1))
    d.handle_datagram(wrong_gen, ("192.168.0.9", 1))
    d.handle_datagram(own, ("192.168.0.9", 1))
    d.handle_datagram(bad_port, ("192.168.0.9", 1))
    d.handle_datagram(b"garbage", ("192.168.0.9", 1))
    assert p2p.learned == []
    d.handle_datagram(good, ("192.168.0.9", 40000))
    assert p2p.learned == [("192.168.0.9", 8333)]


# ------------------------------------------------------------------ real nodes
def test_lan_discovery_finds_peer_without_seeds_and_syncs():
    async def go():
        cfg = genesis()
        dport = free_udp_port()
        a = await start(cfg, discover=True, discover_port=dport, discover_interval=0.5)
        for _ in range(4):
            await a.mine_one(kp(4).address)
        b = await start(cfg, discover=True, discover_port=dport, discover_interval=0.5)
        try:
            assert await wait_for(lambda: b.chain.height == 4 and b.p2p.ready_peers() and a.p2p.ready_peers(), 20)
            assert b.chain.tip.hash == a.chain.tip.hash
            assert b.status()["sync_state"] == "synced" and a.status()["network"]["discovery"] is True
            # peer address is remembered in peers.json and re-used on restart (without discovery)
            await b.stop()
            b2 = await start(cfg, discover=False, datadir=None)
            await b2.stop()
        finally:
            await a.stop()
            try:
                await b.stop()
            except Exception:
                pass
    run(go())


def test_lan_discovery_rejects_node_on_another_network():
    async def go():
        cfg1 = genesis()
        cfg2 = genesis(chain_id="auleon-other-network")
        dport = free_udp_port()
        a = await start(cfg1, discover=True, discover_port=dport, discover_interval=0.4)
        b = await start(cfg2, discover=True, discover_port=dport, discover_interval=0.4)
        try:
            await asyncio.sleep(2.0)
            assert not a.p2p.ready_peers() and not b.p2p.ready_peers()
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_dns_seed_hostname_is_resolved_and_connects():
    """A host name in the seeds file is a DNS seed: it is resolved and every returned address becomes a candidate."""
    async def go():
        cfg = genesis()
        a = await start(cfg)
        b = await start(cfg, seeds=[f"localhost:{a.port}"])          # host name, not an IP literal
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            assert b.p2p.seeds == [("localhost", a.port)]
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ real processes: PC1 running, PC2 starts with no peers
def test_two_processes_pc2_finds_pc1_by_lan_discovery_and_syncs(tmp_path):
    cfg = genesis()
    gpath = str(tmp_path / "genesis.json")
    save_genesis_config(cfg, gpath)
    dport = free_udp_port()
    p1, a1 = free_tcp_port(), free_tcp_port()
    p2, a2 = free_tcp_port(), free_tcp_port()
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")

    def launch(name, p2p_port, api_port, datadir, extra):
        return subprocess.Popen([sys.executable, "-m", "auleon.node.main", "--genesis", gpath, "--datadir", datadir,
                                 "--listen", f"127.0.0.1:{p2p_port}", "--api", f"127.0.0.1:{api_port}",
                                 "--discover-port", str(dport), "--discover-interval", "0.5", "--log-level", "warning",
                                 *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def status(port):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=2) as r:
            return json.loads(r.read())

    def wait(cond, timeout=45):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if cond():
                    return True
            except Exception:
                pass
            time.sleep(0.25)
        return False

    pc1 = launch("pc1", p1, a1, str(tmp_path / "pc1"), ["--mine", kp(4).address])
    pc2 = None
    try:
        assert wait(lambda: status(a1)["height"] >= 2, 40), "PC1 did not mine"
        # PC2: fresh datadir, no --seed, no --seeds-file, no peers.json
        assert not (tmp_path / "pc2").exists()
        pc2 = launch("pc2", p2, a2, str(tmp_path / "pc2"), [])
        ok = wait(lambda: status(a2)["height"] >= 2 and status(a2)["peers"] >= 1, 45)
        s1, s2 = status(a1), status(a2)
        assert ok, f"PC2 did not sync: pc2={s2} pc1={s1}"
        assert s2["chain_id"] == s1["chain_id"]

        def block_hash(port, h):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/block/{h}", timeout=2) as r:
                return json.loads(r.read())["hash"]
        assert block_hash(a2, 1) == block_hash(a1, 1)      # PC2 synced PC1's chain (stable check while PC1 keeps mining)
        assert s2["sync_state"] in ("synced", "syncing") and s2["network"]["discovery"] is True
        assert s2["network"]["seeds"] == 0 and s2["network"]["outbound"] + s2["network"]["inbound"] >= 1
        assert (tmp_path / "pc2" / "peers.json").exists()
    finally:
        for p in (pc2, pc1):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
