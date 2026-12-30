"""Audit follow-up: DNS seed entries, mempool expiry policy, relay HTTP monitoring and monitor relay checks."""
import asyncio
import json
import time
import urllib.request

from auleon.network.relay import RelayServer
from auleon.node.main import _dns_seed_entries
from auleon.tools import monitor
from auleon.wallet.transaction_builder import build_transfer

from .conftest import AULN, kp
from .test_network import genesis, run, start, wait_for


def test_dns_seed_entries_accept_hosts_ports_ipv6_and_env():
    assert _dns_seed_entries(["seed.example.org"]) == ["seed.example.org:8333"]
    assert _dns_seed_entries(["seed.example.org:9000"]) == ["seed.example.org:9000"]
    assert _dns_seed_entries(["[2001:db8::1]:8333"]) == ["[2001:db8::1]:8333"]
    assert _dns_seed_entries(["a.example.org,b.example.org:8334"]) == [
        "a.example.org:8333", "b.example.org:8334"]
    assert _dns_seed_entries([], "c.example.org,d.example.org:8335") == [
        "c.example.org:8333", "d.example.org:8335"]
    # env value already present on the command line is not duplicated
    assert _dns_seed_entries(["c.example.org"], "c.example.org") == ["c.example.org:8333"]
    for bad in ("bad host", "host:notaport", "host:0", "host:99999", "[::1"):
        try:
            _dns_seed_entries([bad])
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted invalid dns seed {bad!r}")


def test_dns_seed_hostname_resolves_over_ipv4_and_ipv6():
    async def go():
        cfg = genesis()
        n = await start(cfg, seeds=["localhost:8333"], discover=False)
        try:
            # host name seed is accepted as a seed and resolves through AF_UNSPEC into address candidates
            await n.p2p._resolve_seeds()
            assert any(a[1] == 8333 for a in n.p2p.known_addrs)
            assert n.p2p.seeds == [("localhost", 8333)]
        finally:
            await n.stop()
    run(go())


def test_mempool_expires_stale_transactions_and_keeps_fresh_ones():
    from auleon.node.mempool import Mempool

    async def go():
        cfg = genesis()
        n = await start(cfg, discover=False)
        try:
            for _ in range(2):
                await n.mine_one(kp(4).address)
            await n.mine_one(kp(6).address)
            for _ in range(2):
                await n.mine_one(kp(4).address)
            now = [1000.0]
            pool = Mempool(n.chain, max_age=3600, clock=lambda: now[0])
            tx1 = build_transfer(kp(2), n.chain.utxo.utxos_for(kp(2).address), kp(3).address,
                                 2 * AULN, 2000, cfg.params.chain_id)
            pool.add(tx1)
            now[0] += 1800
            tx2 = build_transfer(kp(6), n.chain.utxo.utxos_for(kp(6).address), kp(5).address,
                                 3 * AULN, 2000, cfg.params.chain_id)
            pool.add(tx2)
            assert pool.expire() == 0
            now[0] += 2000                      # tx1 age 3800s > 3600, tx2 age 2000s < 3600
            assert pool.expire() == 1
            assert tx1.txid not in pool and tx2.txid in pool
            assert pool.stats["expired"] == 1 and pool.stats["accepted"] == 2
            assert pool.expire() == 0
            # disabled expiry (max_age=None) keeps everything
            pool2 = Mempool(n.chain, max_age=None, clock=lambda: now[0])
            pool2.add(tx1)
            now[0] += 10 ** 7
            assert pool2.expire() == 0 and tx1.txid in pool2
        finally:
            await n.stop()
    run(go())


def test_node_status_exposes_mempool_stats_and_stops_cleanly():
    async def go():
        n = await start(genesis(), discover=False, mempool_max_age=600)
        try:
            st = n.status()
            assert st["mempool_stats"]["accepted"] == 0
            assert n._maint_task is not None and not n._maint_task.done()
        finally:
            await n.stop()
        assert n._maint_task is None
    run(go())


def test_relay_status_http_endpoint_and_monitor():
    async def go():
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        port = await relay.start_status_server("127.0.0.1", 0)
        base = f"http://127.0.0.1:{port}"

        def get(path):
            with urllib.request.urlopen(base + path, timeout=3) as r:
                return r.status, json.loads(r.read())

        try:
            code, doc = await asyncio.to_thread(get, "/health")
            assert code == 200 and doc["ok"] is True and doc["listening"] is True
            assert {"waiting", "active_pairs", "paired", "registered", "uptime"} <= set(doc)
            code, doc2 = await asyncio.to_thread(get, "/status")
            assert code == 200 and doc2["port"] == relay.port
            try:
                await asyncio.to_thread(get, "/nope")
            except urllib.error.HTTPError as e:
                assert e.code == 404
            else:
                raise AssertionError("unknown path did not 404")

            # monitor: relay healthy -> no alert; unreachable -> critical
            relays = await asyncio.to_thread(monitor.poll_relays, [base])
            assert relays[0][1] is True and monitor.analyze_relays(relays) == []
            dead = await asyncio.to_thread(monitor.poll_relays, ["http://127.0.0.1:1"])
            alerts = monitor.analyze_relays(dead)
            assert alerts and alerts[0][0] == "critical" and "relay" in alerts[0][2]
            txt = monitor.render([], [], relays)
            assert "relay" in txt and "up" in txt
        finally:
            await relay.stop()
    run(go())


def test_monitor_cli_checks_relay_only():
    import subprocess, sys, os
    async def go():
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        port = await relay.start_status_server("127.0.0.1", 0)
        try:
            env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            p = await asyncio.to_thread(subprocess.run, [sys.executable, "-m", "auleon.tools.monitor",
                                                          "--relay", f"http://127.0.0.1:{port}", "--json"],
                                         capture_output=True, text=True, timeout=20, env=env)
            assert p.returncode == 0, p.stdout + p.stderr
            doc = json.loads(p.stdout)
            assert doc["relays"][0]["ok"] is True and doc["alerts"] == []
        finally:
            await relay.stop()
    run(go())
