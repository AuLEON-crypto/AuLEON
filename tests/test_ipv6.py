"""IPv6 support for P2P listen/seed/discovery endpoints and host:port parsing."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import pytest

from auleon.errors import ValidationError
from auleon.network import addrbook as AB
from auleon.network import discovery as disc
from auleon.network import p2p as p2p_mod
from auleon.node.main import _hostport
from auleon.node.node import Node

from .conftest import AULN, T0, kp
from .test_network import genesis, run, start, wait_for


def ipv6_available() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


needs_ipv6 = pytest.mark.skipif(not ipv6_available(), reason="IPv6 loopback unavailable in this environment")


# ------------------------------------------------------------------ _hostport parsing
@pytest.mark.parametrize("text,expected", [
    ("0.0.0.0:8333", ("0.0.0.0", 8333)),
    ("127.0.0.1:8333", ("127.0.0.1", 8333)),
    ("[::]:8333", ("::", 8333)),
    ("[::1]:8333", ("::1", 8333)),
    ("[2606:4700:4700::1111]:8333", ("2606:4700:4700::1111", 8333)),
    ("[2001:db8::1]:1", ("2001:db8::1", 1)),
    ("[2001:db8::1]:65535", ("2001:db8::1", 65535)),
    ("[::1]:8080", ("::1", 8080)),
    (":8333", ("127.0.0.1", 8333)),
    ("8333", ("127.0.0.1", 8333)),
    ("  [::1]:8333  ", ("::1", 8333)),
    ("localhost:8333", ("localhost", 8333)),
])
def test_hostport_parses_ipv4_ipv6_and_ports(text, expected):
    assert _hostport(text) == expected


def test_hostport_default_host_for_v6_and_bare_port():
    assert _hostport("[::]:8333", "0.0.0.0") == ("::", 8333)
    assert _hostport("8333", "0.0.0.0") == ("0.0.0.0", 8333)
    assert _hostport(":8333", "::") == ("::", 8333)


@pytest.mark.parametrize("bad", [
    "", "   ", "host", "127.0.0.1", "127.0.0.1:", "127.0.0.1:abc",
    "127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:8333x", "0.0.0.0:99999",
    "[::1]", "[::1]:", "[::1]:abc", "[::1]:65536", "[::1]:8333x",
    "[::1:8333", "[]:8333", "[not-an-ip]:8333", "[127.0.0.1]:8333",
    "::1:8333", "::", "::1", "2001:db8::1:8333", "-host:8333", "bad host:8333",
])
def test_hostport_rejects_invalid_endpoints_and_ports(bad):
    with pytest.raises(ValueError):
        _hostport(bad)


def test_hostport_strips_brackets_for_asyncio():
    host, port = _hostport("[2001:db8::42]:8333")
    assert host == "2001:db8::42" and "[" not in host and "]" not in host and port == 8333
    # the stripped address is a valid IPv6 literal for asyncio/socket APIs
    import ipaddress
    assert ipaddress.IPv6Address(host).compressed == "2001:db8::42"


# ------------------------------------------------------------------ addrbook / seeds / format
def test_parse_hostport_ipv6_and_invalid_ports():
    assert AB.parse_hostport("1.2.3.4:8333") == ("1.2.3.4", 8333)
    assert AB.parse_hostport("[::1]:8333") == ("::1", 8333)
    assert AB.parse_hostport("[2606:4700::1]:9") == ("2606:4700::1", 9)
    assert AB.parse_hostport("[::1]", 8333) == ("::1", 8333)
    assert AB.format_hostport(("::1", 8333)) == "[::1]:8333"
    assert AB.format_hostport(("1.2.3.4", 8333)) == "1.2.3.4:8333"
    assert AB.group_of("2606:4700::1").startswith("6:2606:")
    assert AB.is_routable("2606:4700:4700::1111") is True
    assert AB.is_local("::1") is True
    for bad in ("[::1]:abc", "[::1]:", "[::1]:0", "[::1]:65536", "[::1", "[]:8333", "::1:8333"):
        with pytest.raises(ValidationError):
            AB.parse_hostport(bad, 8333)


def test_seed_file_and_p2p_seed_list_accept_ipv6(tmp_path):
    f = tmp_path / "seeds.txt"
    f.write_text("# comment\n[::1]:8333\n[2606:4700:4700::1111]:8333\n1.2.3.4:8333\nseed.example.org:8333\n")
    seeds = AB.load_seeds_file(str(f))
    assert ("::1", 8333) in seeds and ("2606:4700:4700::1111", 8333) in seeds
    assert ("1.2.3.4", 8333) in seeds and ("seed.example.org", 8333) in seeds
    # P2P parses --seed values, including bracketed IPv6
    p = p2p_mod.P2P(__import__("types").SimpleNamespace(), seeds=["[::1]:8333", "[2606:4700::1]:9", "1.2.3.4:8333"])
    assert ("::1", 8333) in p.seeds and ("2606:4700::1", 9) in p.seeds and ("1.2.3.4", 8333) in p.seeds
    assert all(a in p.known_addrs for a in p.seeds)
    # malformed IPv6 seed is rejected loudly
    with pytest.raises(ValueError):
        p2p_mod.P2P(__import__("types").SimpleNamespace(), seeds=["[::1]:abc"])


def test_discovery_targets_parse_ipv6_and_ipv4():
    node = __import__("types").SimpleNamespace(chain=None)
    d = disc.LanDiscovery(node, port=8334, targets=["[::1]:8334", "[2001:db8::1]:9000", "10.0.0.5:8334",
                                                   "example.org", "bad::target"])
    dests = d._destinations()
    assert ("::1", 8334) in dests
    assert ("2001:db8::1", 9000) in dests
    assert ("10.0.0.5", 8334) in dests
    assert ("example.org", 8334) in dests
    assert ("::1", 8334) in dests and ("ff02::1", 8334) in dests
    assert ("255.255.255.255", 8334) in dests and ("127.0.0.1", 8334) in dests
    assert len(dests) == len(set(dests))


def test_discovery_handles_ipv6_beacon_source():
    p2p = __import__("types").SimpleNamespace(node_id="self", learned=[], learn_peer=lambda a, s: p2p.learned.append(a))
    chain = __import__("types").SimpleNamespace(params=__import__("types").SimpleNamespace(chain_id="c1"),
                                                 genesis_block=__import__("types").SimpleNamespace(hash="g1"))
    node = __import__("types").SimpleNamespace(chain=chain, p2p=p2p, network_name="custom")
    d = disc.LanDiscovery(node, port=0)
    beacon = json.dumps(disc.make_beacon("c1", "g1", 8333, "other", network="custom")).encode()
    d.handle_datagram(beacon, ("::1", 40000, 0, 0))
    assert ("::1", 8333) in p2p.learned


# ------------------------------------------------------------------ P2P over IPv6
@needs_ipv6
def test_p2p_listens_and_accepts_ipv6_connections_and_syncs():
    async def go():
        cfg = genesis()
        host, port = _hostport("[::1]:0")
        a = await start(cfg, host=host, port=port, discover=False)
        assert ":" in a.p2p.host and a.p2p.host == "::1"
        assert a.p2p.port > 0
        b = await start(cfg, seeds=[f"[::1]:{a.port}"], discover=False)
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 15)
            peer = b.p2p.ready_peers()[0]
            assert peer.addr == ("::1", a.port)
            await a.mine_one(kp(4).address)
            await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b.chain.height == 2, 20)
            assert b.chain.tip.hash == a.chain.tip.hash
            assert a.status()["network"]["inbound"] >= 1
        finally:
            await a.stop()
            try:
                await b.stop()
            except Exception:
                pass
    run(go())


@needs_ipv6
def test_p2p_dual_stack_wildcard_accepts_ipv4_and_ipv6():
    async def go():
        cfg = genesis()
        host, port = _hostport("[::]:0")
        a = await start(cfg, host=host, port=port, discover=False)
        b6 = await start(cfg, seeds=[f"[::1]:{a.port}"], discover=False)
        b4 = await start(cfg, seeds=[f"127.0.0.1:{a.port}"], discover=False)
        try:
            assert await wait_for(lambda: len(a.p2p.ready_peers()) == 2, 20)
            assert await wait_for(lambda: b6.p2p.ready_peers() and b4.p2p.ready_peers(), 15)
            await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b6.chain.height == 1 and b4.chain.height == 1, 20)
            addrs = {p.addr[0] for p in a.p2p.ready_peers()}
            assert "::1" in addrs and "127.0.0.1" in addrs
        finally:
            for n in (a, b6, b4):
                await n.stop()
    run(go())


@needs_ipv6
def test_discovery_over_ipv6_finds_peer_without_seeds():
    async def go():
        cfg = genesis()
        # pick a free port by binding IPv6 briefly
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.bind(("::", 0))
        dport = s.getsockname()[1]
        s.close()
        a = await start(cfg, discover=True, discover_port=dport, discover_interval=0.4, discover_targets=[f"[::1]:{dport}"])
        b = await start(cfg, discover=True, discover_port=dport, discover_interval=0.4, discover_targets=[f"[::1]:{dport}"])
        try:
            assert await wait_for(lambda: b.p2p.ready_peers() and a.p2p.ready_peers(), 20)
            await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b.chain.height == 1, 20)
            assert b.chain.tip.hash == a.chain.tip.hash
        finally:
            await a.stop(); await b.stop()
    run(go())


@needs_ipv6
def test_cli_node_starts_with_ipv6_listen_and_seed(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    from auleon.blockchain.genesis import save_genesis_config
    from auleon.tools.netgen import make_genesis
    cfg = make_genesis("ipv6test", block_time=60, initial_hashes=2**20, maturity=2)
    gpath = str(tmp_path / "genesis.json")
    save_genesis_config(cfg, gpath)

    def free6():
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    p1, p2 = free6(), free6()
    api1, api2 = free6(), free6()
    env = dict(os.environ, PYTHONPATH=root, PYTHONDONTWRITEBYTECODE="1", NO_PROXY="*", no_proxy="*")

    def launch(port, api, datadir, extra):
        return subprocess.Popen([sys.executable, "-m", "auleon.node.main", "--genesis", gpath,
                                 "--datadir", str(tmp_path / datadir), "--listen", f"[::1]:{port}",
                                 "--api", f"[::1]:{api}", "--no-discover", "--log-level", "warning", *extra],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def status(api):
        try:
            with urllib.request.urlopen(f"http://[::1]:{api}/api/status", timeout=2) as r:
                return json.loads(r.read())
        except Exception:
            return None

    def wait(cond, timeout=40):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if cond():
                    return True
            except Exception:
                pass
            time.sleep(0.25)
        return False

    procs = []
    try:
        miner = launch(p1, api1, "m", ["--mine", kp(4).address])
        procs.append(miner)
        follower = launch(p2, api2, "f", ["--seed", f"[::1]:{p1}"])
        procs.append(follower)
        assert wait(lambda: (status(api2) or {}).get("peers", 0) >= 1, 40), "IPv6 follower did not connect"
        assert wait(lambda: (status(api2) or {}).get("height", 0) >= 2, 40), "IPv6 follower did not sync"
        s2 = status(api2)
        assert s2["chain_id"] == cfg.params.chain_id
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
