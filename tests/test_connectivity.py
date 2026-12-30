"""Cross-network P2P connectivity: IPv4/IPv6 multi-seed, reconnect, bootstrap servers, TCP relay (NAT
fallback), UPnP mapping, detailed connection diagnostics, and real handshake + block sync + transaction
propagation over those paths (a TCP connection alone is never accepted as proof of P2P sync)."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from auleon.network import nat as nat_mod
from auleon.network import p2p as p2p_mod
from auleon.network.bootstrap import BootstrapServer, bootstrap_document, fetch_bootstrap_list
from auleon.network.relay import RelayServer
from auleon.tools import netdiag
from pathlib import Path

from auleon.wallet.transaction_builder import build_transfer

from .conftest import AULN, T0, kp
from .test_network import genesis, run, same_tip, start, wait_for


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _ipv6_loopback_ok():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            s.bind(("::1", 0))
            return True
        finally:
            s.close()
    except OSError:
        return False


# ------------------------------------------------------------------ diagnostics
def test_connect_error_classification():
    assert p2p_mod.P2P.classify_connect_error(asyncio.TimeoutError()) == "timeout"
    assert p2p_mod.P2P.classify_connect_error(TimeoutError()) == "timeout"
    assert p2p_mod.P2P.classify_connect_error(socket.gaierror("nope")) == "dns"
    assert p2p_mod.P2P.classify_connect_error(ConnectionRefusedError()) == "refused"
    assert p2p_mod.P2P.classify_connect_error(OSError(1, "x")) == "other"


def test_diagnostics_refused_dns_timeout_and_handshake():
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        try:
            # refused: closed local port
            dead = _free_port()
            assert await a.p2p.connect(("127.0.0.1", dead)) is None
            assert a.p2p.stats["fail_refused"] >= 1
            assert any(e["kind"] == "refused" and str(dead) in e["addr"] for e in a.p2p.last_errors)

            # timeout: classified from asyncio.TimeoutError
            import unittest.mock as mock
            with mock.patch.object(p2p_mod.asyncio, "open_connection",
                                   side_effect=asyncio.TimeoutError()):
                assert await a.p2p.connect(("127.0.0.1", 9)) is None
            assert a.p2p.stats["fail_timeout"] >= 1
            assert any(e["kind"] == "timeout" for e in a.p2p.last_errors)

            # DNS: unresolvable seed host name
            a.p2p.seeds.append(("auleon-no-such-host.invalid", 8333))
            await a.p2p._resolve_seeds()
            assert a.p2p.stats["fail_dns"] >= 1
            assert any(e["kind"] == "dns" for e in a.p2p.last_errors)

            st = a.status()["network"]
            assert st["fail_refused"] >= 1 and st["fail_timeout"] >= 1 and st["fail_dns"] >= 1
            assert isinstance(st["connect_errors"], list) and len(st["connect_errors"]) >= 3
            assert all({"addr", "kind", "error", "at"} <= set(e) for e in st["connect_errors"])

            # handshake failure: TCP succeeds but the peer never completes the version handshake
            async def silent(reader, writer):
                try:
                    await asyncio.sleep(5)
                finally:
                    writer.close()
            srv = await asyncio.start_server(silent, "127.0.0.1", 0)
            sport = srv.sockets[0].getsockname()[1]
            old_ht, old_total = p2p_mod.HANDSHAKE_TIMEOUT, p2p_mod.HANDSHAKE_TOTAL
            p2p_mod.HANDSHAKE_TIMEOUT, p2p_mod.HANDSHAKE_TOTAL = 0.4, 0.8
            try:
                before = a.p2p.stats["fail_handshake"]
                await asyncio.wait_for(a.p2p.connect(("127.0.0.1", sport)), 5)
                assert a.p2p.stats["fail_handshake"] == before + 1
                assert any(e["kind"] == "handshake" and str(sport) in e["addr"] for e in a.p2p.last_errors)
            finally:
                p2p_mod.HANDSHAKE_TIMEOUT, p2p_mod.HANDSHAKE_TOTAL = old_ht, old_total
                srv.close()
                await srv.wait_closed()
        finally:
            await a.stop()

        # wrong network: both sides record a handshake failure, never a ready peer
        a = await start(cfg, discover=False)
        b = await start(genesis(chain_id="other-network"), seeds=[f"127.0.0.1:{a.port}"], discover=False)
        try:
            assert await wait_for(lambda: a.p2p.stats["fail_handshake"] >= 1
                                  and b.p2p.stats["fail_handshake"] >= 1, 15)
            assert not a.p2p.ready_peers() and not b.p2p.ready_peers()
            assert any(e["kind"] == "handshake" for e in b.p2p.last_errors)
        finally:
            await a.stop(); await b.stop()
    run(go())


def test_netdiag_validates_handshake_and_classifies_failures():
    async def go():
        a = await start(genesis(), discover=False)
        try:
            cid = a.chain.params.chain_id
            gh = a.chain.genesis_block.hash
            net = a.network_name
            good = await netdiag.diagnose(f"127.0.0.1:{a.port}", cid, gh, net, timeout=3)
            assert good["ok"] is True and good["tcp"]["ok"] is True and good["handshake"]["ok"] is True
            assert good["dns"]["addresses"]
            assert good["handshake"]["peer"]["chain_id"] == cid

            wrong = await netdiag.diagnose(f"127.0.0.1:{a.port}", cid, "0" * 64, net, timeout=3)
            assert wrong["tcp"]["ok"] is True and wrong["ok"] is False
            assert wrong["handshake"]["ok"] is False and "genesis" in wrong["handshake"]["error"]

            dead = await netdiag.diagnose(f"127.0.0.1:{_free_port()}", cid, gh, net, timeout=2)
            assert dead["tcp"]["ok"] is False and dead["tcp"]["kind"] == "refused" and dead["ok"] is False

            dns = await netdiag.diagnose("auleon-no-such-host.invalid:8333", cid, gh, net, timeout=2)
            assert dns["tcp"]["kind"] == "dns" and dns["dns"]["error"] and dns["ok"] is False
        finally:
            await a.stop()
    run(go())


# ------------------------------------------------------------------ multiple seeds (IPv4/IPv6)
def test_multiple_seeds_ipv4_ipv6_and_hostname_resolution():
    async def go():
        cfg = genesis()
        a1, a2 = await start(cfg, discover=False), await start(cfg, discover=False)
        try:
            for _ in range(3):
                await a1.mine_one(kp(4).address)
            dead = _free_port()
            seeds = [f"127.0.0.1:{dead}", f"127.0.0.1:{a1.port}", f"127.0.0.1:{a2.port}"]
            b = await start(cfg, seeds=seeds, discover=False)
            try:
                assert await wait_for(lambda: b.p2p.ready_peers() and b.chain.height == 3, 20)
                assert same_tip(a1, b)
                assert b.p2p.stats["fail_refused"] >= 1          # dead seed diagnosed, live ones still used
            finally:
                await b.stop()
            # host name seed resolves through AF_UNSPEC (both families when the host has them)
            n = await start(cfg, discover=False)
            try:
                n.p2p.seeds.append(("localhost", 8333))
                await n.p2p._resolve_seeds()
                added = [a for a in n.p2p.known_addrs if a[1] == 8333]
                assert added, "localhost seed did not resolve"
                has_v6 = any(":" in a[0] for a in added)
                try:
                    infos = socket.getaddrinfo("localhost", 8333, socket.AF_INET6, socket.SOCK_STREAM)
                    expect_v6 = bool(infos)
                except OSError:
                    expect_v6 = False
                if expect_v6:
                    assert has_v6, f"IPv6 address of localhost was not learned: {added}"
            finally:
                await n.stop()
        finally:
            await a1.stop(); await a2.stop()
    run(go())


@pytest.mark.skipif(not _ipv6_loopback_ok(), reason="IPv6 loopback not available")
def test_dual_stack_seeds_ipv4_and_ipv6_same_node():
    async def go():
        cfg = genesis()
        a = await start(cfg, host="::1", discover=False)
        b = await start(cfg, host="::1", discover=False)
        try:
            for _ in range(2):
                await a.mine_one(kp(4).address)
            c = await start(cfg, seeds=[f"[::1]:{a.port}", f"[::1]:{b.port}"], discover=False)
            try:
                assert await wait_for(lambda: c.p2p.ready_peers() and c.chain.height == 2, 20)
                assert same_tip(a, c)
            finally:
                await c.stop()
        finally:
            await a.stop(); await b.stop()
    run(go())


# ------------------------------------------------------------------ bootstrap servers
def test_bootstrap_server_document_filters_private_by_default():
    doc = bootstrap_document(["127.0.0.1:8333", "8.8.4.4:8333", "bad", "8.8.8.8:8333"],
                             network="testnet", allow_private=False)
    assert "8.8.8.8:8333" in doc["peers"]
    assert "8.8.4.4:8333" in doc["peers"]
    assert all("127.0.0.1" not in p for p in doc["peers"])
    doc2 = bootstrap_document(["127.0.0.1:8333"], allow_private=True)
    assert doc2["peers"] == ["127.0.0.1:8333"]


def test_bootstrap_discovery_handshake_sync_and_transaction_propagation():
    async def go():
        cfg = genesis()
        a = await start(cfg, discover=False)
        for _ in range(3):
            await a.mine_one(kp(4).address)
        srv = BootstrapServer([f"127.0.0.1:{a.port}"], host="127.0.0.1", port=0, allow_private=True)
        srv.start()
        try:
            peers = fetch_bootstrap_list(srv.url, timeout=2)
            assert peers == [("127.0.0.1", a.port)]
            b = await start(cfg, seeds=[], bootstrap_urls=[srv.url], discover=False)
            try:
                assert await wait_for(lambda: b.p2p.ready_peers() and b.chain.height == 3, 20)
                assert same_tip(a, b)
                assert b.p2p.stats["bootstrap_fetches"] >= 1 and b.p2p.stats["bootstrap_peers"] >= 1
                assert b.p2p.stats["connected_total"] >= 1
                # transaction propagated over the bootstrap-discovered peer, then mined and synced back
                tx = build_transfer(kp(2), b.chain.utxo.utxos_for(kp(2).address), kp(3).address,
                                    5 * AULN, 2000, cfg.params.chain_id)
                await b.submit_tx(tx)
                assert await wait_for(lambda: tx.txid in a.mempool, 15)
                await a.mine_one(kp(4).address)
                assert await wait_for(lambda: b.chain.balance(kp(3).address) == 5 * AULN
                                      and same_tip(a, b), 20)
            finally:
                await b.stop()
        finally:
            srv.stop()
            await a.stop()
    run(go())


# ------------------------------------------------------------------ TCP relay (NAT fallback)
def test_relay_connects_nodes_without_direct_path_sync_and_tx():
    async def go():
        cfg = genesis()
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        relay_addr = f"127.0.0.1:{relay.port}"
        a = await start(cfg, seeds=[], relays=[relay_addr], discover=False)
        for _ in range(3):
            await a.mine_one(kp(4).address)
        b = await start(cfg, seeds=[], relays=[relay_addr], discover=False)
        c = None
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 25), "relay pairing failed"
            pa, pb = a.p2p.ready_peers()[0], b.p2p.ready_peers()[0]
            assert pa.via_relay and pb.via_relay
            assert await wait_for(lambda: a.chain.height == 3 and b.chain.height == 3 and same_tip(a, b), 20)
            assert relay.stats["paired"] >= 1
            assert a.p2p.stats["relay_registered"] >= 1 and b.p2p.stats["relay_registered"] >= 1

            tx = build_transfer(kp(2), b.chain.utxo.utxos_for(kp(2).address), kp(3).address,
                                7 * AULN, 2000, cfg.params.chain_id)
            await b.submit_tx(tx)
            assert await wait_for(lambda: tx.txid in a.mempool, 15)
            await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b.chain.balance(kp(3).address) == 7 * AULN and same_tip(a, b), 20)

            # a node of another chain registered on the same relay is never paired with them
            c = await start(genesis(chain_id="other-network"), seeds=[], relays=[relay_addr], discover=False)
            await asyncio.sleep(2.0)
            assert not c.p2p.ready_peers()
        finally:
            if c:
                await c.stop()
            await b.stop(); await a.stop()
            await relay.stop()
    run(go())


def test_relay_reconnect_after_connectivity_loss_and_resync():
    async def go():
        cfg = genesis()
        port = _free_port()
        relay = RelayServer("127.0.0.1", port)
        await relay.start()
        relay_addr = f"127.0.0.1:{port}"
        a = await start(cfg, seeds=[], relays=[relay_addr], discover=False)
        for _ in range(2):
            await a.mine_one(kp(4).address)
        b = await start(cfg, seeds=[], relays=[relay_addr], discover=False)
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers()
                                  and b.chain.height == 2, 25)
            # connectivity loss: relay goes away, peers drop
            await relay.stop()
            assert await wait_for(lambda: not a.p2p.ready_peers() and not b.p2p.ready_peers(), 15)
            # while disconnected A keeps mining; then the relay comes back on the same address
            for _ in range(2):
                await a.mine_one(kp(4).address)
            relay2 = RelayServer("127.0.0.1", port)
            await relay2.start()
            try:
                assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers()
                                      and b.chain.height == 4 and same_tip(a, b), 45), "did not reconnect via relay"
                assert a.p2p.stats["relay_paired"] >= 2 and b.p2p.stats["relay_paired"] >= 2
            finally:
                await relay2.stop()
        finally:
            await b.stop(); await a.stop()
    run(go())


# ------------------------------------------------------------------ NAT traversal (UPnP)
class _FakeUpnpGateway:
    def __init__(self):
        self.calls = []
        gw = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = (b'<?xml version="1.0"?><root><device><deviceType>urn:schemas-upnp-org:device:'
                        b'InternetGatewayDevice:1</deviceType><serviceList><service>'
                        b'<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>'
                        b'<controlURL>/ctl</controlURL></service></serviceList></device></root>')
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8", "replace")
                action = self.headers.get("SOAPAction", "")
                gw.calls.append((action, raw))
                if "GetExternalIPAddress" in action:
                    body = (b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                            b'<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
                            b'<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>'
                            b'</u:GetExternalIPAddressResponse></s:Body></s:Envelope>')
                else:
                    body = b'<ok/>'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.location = f"http://127.0.0.1:{self.port}/desc.xml"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)


def test_upnp_port_mapping_with_fake_gateway_and_graceful_failure(monkeypatch):
    gw = _FakeUpnpGateway()
    try:
        monkeypatch.setattr(nat_mod, "ssdp_discover", lambda timeout=2.0: [gw.location])
        info = nat_mod.map_port_upnp(8333, internal_host="192.168.1.50", timeout=2.0)
        assert info["ok"] is True
        assert info["external_ip"] == "203.0.113.9"
        assert info["mapped_port"] == 8333
        actions = [a for a, _ in gw.calls]
        assert any("AddPortMapping" in a for a in actions)
        soap = [b for a, b in gw.calls if "AddPortMapping" in a][0]
        assert "<NewInternalClient>192.168.1.50</NewInternalClient>" in soap
        assert "<NewExternalPort>8333</NewExternalPort>" in soap
        assert nat_mod.unmap_port_upnp(8333, timeout=1.5) is True
    finally:
        gw.stop()
    monkeypatch.setattr(nat_mod, "ssdp_discover", lambda timeout=2.0: [])
    failed = nat_mod.map_port_upnp(8333, timeout=0.2)
    assert failed["ok"] is False and "SSDP" in failed["error"]


def test_node_nat_upnp_reports_mapping_and_announces_external_port(monkeypatch):
    async def go():
        monkeypatch.setattr(p2p_mod, "map_port_upnp",
                            lambda port, **kw: {"ok": True, "external_ip": "8.8.8.8",
                                                "internal_host": "192.168.1.50", "mapped_port": port,
                                                "error": None})
        unmapped = []
        monkeypatch.setattr(p2p_mod, "unmap_port_upnp", lambda port, **kw: unmapped.append(port) or True)
        n = await start(genesis(), discover=False, nat_upnp=True)
        try:
            st = n.status()["network"]
            assert st["nat"]["ok"] is True and st["nat"]["external_ip"] == "8.8.8.8"
            assert n.version_payload()["port"] == n.port
            assert n.p2p.announced_address() == ("8.8.8.8", n.port)
        finally:
            await n.stop()
        assert unmapped == [n.port]
    run(go())


# ------------------------------------------------------------------ two real processes through the relay
def test_two_processes_relay_sync_with_real_handshake(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    from auleon.blockchain.genesis import save_genesis_config
    from auleon.tools.netgen import make_genesis
    cfg = make_genesis("p2prelay", block_time=60, initial_hashes=2**20, maturity=2)
    gpath = str(tmp_path / "genesis.json")
    save_genesis_config(cfg, gpath)
    relay_port = _free_port()
    p1, p2, api1, api2 = _free_port(), _free_port(), _free_port(), _free_port()
    env = dict(os.environ, PYTHONPATH=root, PYTHONDONTWRITEBYTECODE="1")

    def launch(module, extra):
        return subprocess.Popen([sys.executable, "-m", module, *extra],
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
        procs.append(launch("auleon.tools.relay_server",
                            ["--listen", f"127.0.0.1:{relay_port}", "--log-level", "warning"]))
        time.sleep(0.8)
        relay_arg = ["--relay", f"127.0.0.1:{relay_port}"]
        procs.append(launch("auleon.node.main", [
            "--genesis", gpath, "--datadir", str(tmp_path / "pc2"), "--listen", f"127.0.0.1:{p2}",
            "--api", f"127.0.0.1:{api2}", "--no-discover", "--log-level", "warning",
            "--mine", kp(4).address, *relay_arg]))
        procs.append(launch("auleon.node.main", [
            "--genesis", gpath, "--datadir", str(tmp_path / "pc1"), "--listen", f"127.0.0.1:{p1}",
            "--api", f"127.0.0.1:{api1}", "--no-discover", "--log-level", "warning", *relay_arg]))
        assert wait(lambda: (status(api1) or {}).get("peers", 0) >= 1
                    and (status(api2) or {}).get("peers", 0) >= 1, 45), "relay handshake did not complete"
        assert wait(lambda: (status(api2) or {}).get("height", 0) >= 3, 60), "PC2 did not mine"
        assert wait(lambda: (status(api1) or {}).get("height", 0) >= 3, 60), "PC1 did not sync blocks via relay"
        s1, s2 = status(api1), status(api2)
        assert s1["peers"] >= 1 and s2["peers"] >= 1
        assert s1["network"]["relay_paired"] >= 1 and s2["network"]["relay_paired"] >= 1
        assert s1["network"]["relay_peers"] >= 1
        assert s1["total_work"] != "0"
        assert s1["height"] <= s2["height"] + 2
        assert "connect_errors" in s1["network"]
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()


# ------------------------------------------------------------------ robustness regressions (Python 3.10 / relay loops)
def test_task_cancelling_helper_is_safe_without_task_cancelling():
    """Python 3.10 Tasks have no `cancelling()`: the connection loop must not raise AttributeError there."""
    from types import SimpleNamespace

    class NoAttr:
        pass

    class Raises:
        def cancelling(self):
            raise RuntimeError("boom")

    class Pending:
        def cancelling(self):
            return 1

    assert p2p_mod.P2P._task_cancelling(NoAttr()) is False
    assert p2p_mod.P2P._task_cancelling(None) is False
    assert p2p_mod.P2P._task_cancelling(Raises()) is False
    assert p2p_mod.P2P._task_cancelling(Pending()) is True
    assert p2p_mod.P2P._task_cancelling(SimpleNamespace(cancelling="not-callable")) is False
    src = Path(p2p_mod.__file__).read_text()
    assert "cur.cancelling()" not in src and "current_task().cancelling()" not in src
    assert "getattr(task, \"cancelling\", None)" in src


def test_loop_errors_log_message_and_full_traceback():
    p = p2p_mod.P2P(__import__("types").SimpleNamespace())
    lines = []
    p.log = lambda msg, level="info": lines.append((level, msg))
    try:
        raise AttributeError("'Task' object has no attribute 'cancelling'")
    except AttributeError as e:
        p._log_loop_error("the connection loop", e)
    level, msg = lines[-1]
    assert level == "error"
    assert "error in the connection loop: AttributeError: 'Task' object has no attribute 'cancelling'" in msg
    assert "Traceback (most recent call last)" in msg


def test_relay_pairing_is_single_and_does_not_repeat():
    async def go():
        cfg = genesis()
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        addr = f"127.0.0.1:{relay.port}"
        a = await start(cfg, seeds=[], relays=[addr], discover=False)
        b = await start(cfg, seeds=[], relays=[addr], discover=False)
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 25)
            await asyncio.sleep(12)
            for n in (a, b):
                relay_peers = [p for p in n.p2p.ready_peers() if p.via_relay]
                assert len(relay_peers) == 1, f"duplicate relay peers: {n.p2p.ready_peers()}"
            assert relay.stats["paired"] <= 4, f"pairing storm: {relay.stats}"
        finally:
            await b.stop(); await a.stop(); await relay.stop()
    run(go())


def test_direct_seed_not_starved_by_relay_peer():
    async def go():
        cfg = genesis()
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        addr = f"127.0.0.1:{relay.port}"
        # R registers on the relay (only role: be reachable there)
        r = await start(cfg, seeds=[], relays=[addr], discover=False)
        m = await start(cfg, seeds=[], discover=False)
        n = await start(cfg, seeds=[f"127.0.0.1:{m.port}"], relays=[addr], discover=False)
        try:
            assert await wait_for(
                lambda: any(p.via_relay for p in n.p2p.ready_peers())
                and any(not p.via_relay for p in n.p2p.ready_peers()), 25), "relay peer starved the direct seed"
            assert any(p.addr == ("127.0.0.1", m.port) for p in n.p2p.ready_peers())
            assert n.p2p.counts()["outbound"] >= 2
        finally:
            await n.stop(); await m.stop(); await r.stop(); await relay.stop()
    run(go())


def test_relay_requires_same_genesis_and_chain_id():
    async def go():
        from auleon.blockchain.genesis import GenesisConfig
        from .test_pow_reorg import pow_params
        a_cfg = genesis()
        b_cfg = GenesisConfig(pow_params(pow_retarget_interval=1000, coinbase_maturity=2), T0 + 1,
                              ((kp(2).address, 1000 * AULN),))   # same chain_id, different genesis hash
        assert a_cfg.params.chain_id == b_cfg.params.chain_id
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        addr = f"127.0.0.1:{relay.port}"
        a = await start(a_cfg, seeds=[], relays=[addr], discover=False)
        b = await start(b_cfg, seeds=[], relays=[addr], discover=False)
        try:
            await asyncio.sleep(3.0)
            assert not a.p2p.ready_peers() and not b.p2p.ready_peers()
            assert relay.stats["paired"] == 0
            assert a.chain.genesis_block.hash != b.chain.genesis_block.hash
        finally:
            await b.stop(); await a.stop(); await relay.stop()
    run(go())


def test_official_testnet_relay_sync_mining_and_tx(tmp_path):
    from auleon.networks import resolve_network

    async def go():
        res = resolve_network(datadir=str(tmp_path / "tn"), network="testnet")
        cfg = res.config
        assert cfg.params.chain_id == "auleon-testnet-b951ad1a"
        relay = RelayServer("127.0.0.1", 0)
        await relay.start()
        addr = f"127.0.0.1:{relay.port}"
        a = await start(cfg, seeds=[], relays=[addr], discover=False)
        b = await start(cfg, seeds=[], relays=[addr], discover=False)
        try:
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 25)
            assert a.chain.genesis_block.hash == b.chain.genesis_block.hash == \
                "d8216fe9206eeb15e61ea5669413835ff8f8d891496526fdaf87e40402767ba8"
            for _ in range(2):
                await a.mine_one(kp(4).address)
            assert await wait_for(lambda: b.chain.height == 2 and same_tip(a, b), 30)
            # block reward is coinbase and matures after 100 blocks on the official testnet; the chain tip
            # must satisfy the official target and both nodes must agree on it
            assert a.chain.tip.hash == b.chain.tip.hash
            assert int(a.chain.tip.hash, 16) < int(cfg.params.pow_limit, 16)
            assert a.chain.genesis_block.hash == "d8216fe9206eeb15e61ea5669413835ff8f8d891496526fdaf87e40402767ba8"
        finally:
            await b.stop(); await a.stop(); await relay.stop()
    run(go())


def test_dns_seed_resolution_merges_ipv4_and_ipv6_when_af_unspec_hides_one_family():
    """Some libc/system configurations return only IPv4 from an AF_UNSPEC lookup even though an IPv6 address
    exists (e.g. localhost has ::1). DNS seed resolution must query both families explicitly and learn both."""
    import socket as _socket
    import unittest.mock as mock

    async def go():
        cfg = genesis()
        n = await start(cfg, discover=False)
        try:
            real_gai = _socket.getaddrinfo

            def fake_gai(host, port, family=0, type=0, *a, **kw):
                if host != "dual.example.test":
                    return real_gai(host, port, family, type, *a, **kw)
                if family in (0, _socket.AF_INET):
                    return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("198.51.100.7", port))]
                if family == _socket.AF_INET6:
                    return [(_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", ("2001:db8::7", port, 0, 0))]
                raise _socket.gaierror("unsupported family")

            n.p2p.seeds.append(("dual.example.test", 8333))
            with mock.patch.object(p2p_mod.socket, "getaddrinfo", side_effect=fake_gai):
                await n.p2p._resolve_seeds()
            hosts = {a[0] for a in n.p2p.known_addrs if a[1] == 8333}
            assert "198.51.100.7" in hosts, f"IPv4 missing: {hosts}"
            assert "2001:db8::7" in hosts, f"IPv6 missing when AF_UNSPEC returned only IPv4: {hosts}"
        finally:
            await n.stop()
    run(go())


def test_dns_seed_resolution_keeps_ipv6_when_only_aaaa_exists_and_folds_mapped():
    import socket as _socket
    import unittest.mock as mock

    async def go():
        cfg = genesis()
        n = await start(cfg, discover=False)
        try:
            real_gai = _socket.getaddrinfo

            def fake_gai(host, port, family=0, type=0, *a, **kw):
                if host == "v6only.example.test":
                    if family == _socket.AF_INET6:
                        return [(_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", ("2001:db8::9", port, 0, 0))]
                    raise _socket.gaierror(_socket.EAI_NONAME, "no IPv4")
                if host == "mapped.example.test":
                    return [(_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", ("::ffff:203.0.113.5", port, 0, 0))]
                return real_gai(host, port, family, type, *a, **kw)

            n.p2p.seeds += [("v6only.example.test", 8333), ("mapped.example.test", 8333)]
            with mock.patch.object(p2p_mod.socket, "getaddrinfo", side_effect=fake_gai):
                await n.p2p._resolve_seeds()
            hosts = {a[0] for a in n.p2p.known_addrs if a[1] == 8333}
            assert "2001:db8::9" in hosts, hosts
            assert "203.0.113.5" in hosts and "::ffff:203.0.113.5" not in hosts, hosts
        finally:
            await n.stop()
    run(go())
