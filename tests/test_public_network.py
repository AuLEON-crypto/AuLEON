"""Public-testnet networking: address book, eclipse/flood limits, seeds, binary tx transport, API TLS."""
import asyncio
import base64
import json
import random
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

from auleon.api.server import ApiServer, make_tls_context
from auleon.errors import ValidationError
from auleon.network import addrbook as AB
from auleon.network import p2p as p2p_mod
from auleon.wallet.transaction_builder import build_transfer

from .conftest import AULN, kp
from .test_network import genesis, run, start, wait_for


# ------------------------------------------------------------------ pure helpers
def test_parse_and_groups():
    assert AB.parse_hostport("1.2.3.4:8333") == ("1.2.3.4", 8333)
    assert AB.parse_hostport("[2606:4700::1]:9") == ("2606:4700::1", 9)
    assert AB.parse_hostport("seed.example.org", 8333) == ("seed.example.org", 8333)
    for bad in ("", "1.2.3.4:0", "1.2.3.4:70000", "a b:1", "-x:1", "::1:5", None, 5, "1.2.3.4:x"):
        with pytest.raises(ValidationError):
            AB.parse_hostport(bad)
    assert AB.group_of("8.8.4.4") == AB.group_of("8.8.200.1") != AB.group_of("9.8.4.4")
    assert AB.group_of("10.1.1.1") == AB.group_of("127.0.0.1") == "local"
    assert AB.is_routable("8.8.8.8") and not AB.is_routable("192.168.0.2") and not AB.is_routable("host.example")


def test_seeds_file(tmp_path):
    f = tmp_path / "seeds.txt"
    f.write_text("# comment\n\n1.2.3.4:8333  # inline\nseed.example.org:8333\n[2606:4700::1]:8333\n")
    assert AB.load_seeds_file(str(f)) == [("1.2.3.4", 8333), ("seed.example.org", 8333), ("2606:4700::1", 8333)]
    f.write_text("1.2.3.4:8333\nnot valid\n")
    with pytest.raises(ValidationError, match=":2:"):
        AB.load_seeds_file(str(f))


def test_public_peer_cannot_make_us_dial_private_addresses():
    book = AB.AddrBook({})
    assert not book.add(("192.168.1.5", 8333), "8.8.8.8", 0)
    assert not book.add(("127.0.0.1", 22), "8.8.8.8", 0)
    assert book.add(("9.9.9.9", 8333), "8.8.8.8", 0)
    assert book.add(("192.168.1.5", 8333), "10.0.0.2", 0)          # a LAN peer may share LAN addresses


def test_one_group_or_one_source_cannot_fill_the_table():
    book = AB.AddrBook({})
    for i in range(100):
        book.add((f"8.8.{i % 250}.{i}", 8333) if False else (f"8.8.1.{i}", 8333), "9.9.9.9", 0)
    assert len(book.known) == AB.MAX_PER_GROUP                      # one /16 contributes at most 16
    book = AB.AddrBook({})
    n = 0
    for a in range(1, 120):
        n += book.add((f"{a}.{a}.1.1", 8333), "5.5.5.5", 0)
    assert n == AB.MAX_PER_SOURCE_GROUP                              # one source /16 at most 64
    book = AB.AddrBook({}, max_known=5)
    assert sum(book.add((f"{a}.1.1.1", 1), "5.5.5.5", 0) for a in range(1, 20)) == 5


def test_relay_never_leaks_lan_to_public_and_limits_per_group():
    book = AB.AddrBook({})
    for i in range(10):
        book.known[(f"8.8.1.{i}", 1)] = 0
    book.known[("192.168.0.9", 1)] = 0
    out = book.sample_for_relay("1.1.1.1", 100, random.Random(1))
    assert ("192.168.0.9", 1) not in out and len(out) == 2           # 2 per group
    assert ("192.168.0.9", 1) in book.sample_for_relay("192.168.0.2", 100, random.Random(1))


def test_outbound_selection_is_group_diverse():
    p = p2p_mod.P2P(SimpleNamespace())
    for i in range(20):
        p.known_addrs[(f"8.8.1.{i}", 1)] = 0
    for g in (2, 3, 4):
        p.known_addrs[(f"{g}.{g}.0.1", 1)] = 0
    picked = p._pick_candidates(8)
    groups = [AB.group_of(a[0]) for a in picked]
    assert len(groups) == len(set(groups)) == 4


def test_handshake_strikes_ban_the_ip():
    p = p2p_mod.P2P(SimpleNamespace())
    for _ in range(p2p_mod.HANDSHAKE_STRIKES):
        p._strike("6.6.6.6", "handshake timeout")
    assert p.is_banned("6.6.6.6") and not p.is_banned("6.6.6.7")


def test_anchors_are_saved_and_loaded(tmp_path):
    f = str(tmp_path / "peers.json")
    p = p2p_mod.P2P(SimpleNamespace(), peers_file=f)
    peers = [SimpleNamespace(outbound=True, ready=True, closed=False, addr=("8.8.8.8", 1), connected_at=1),
             SimpleNamespace(outbound=False, ready=True, closed=False, addr=("9.9.9.9", 1), connected_at=0)]
    p._save_anchors(peers)
    q = p2p_mod.P2P(SimpleNamespace(), peers_file=f)
    assert q.anchors == [("8.8.8.8", 1)] and ("8.8.8.8", 1) in q.known_addrs
    assert q._pick_candidates(2)[0] == ("8.8.8.8", 1)


# ------------------------------------------------------------------ real nodes
def test_seeds_file_style_bootstrap_and_binary_tx_relay():
    async def go():
        cfg = genesis()
        a = await start(cfg)
        b = await start(cfg, seeds=[f"127.0.0.1:{a.port}"])
        assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers())
        assert all("txbin1" in p.caps for p in a.p2p.ready_peers() + b.p2p.ready_peers())
        for _ in range(3):
            await a.mine_one(kp(7).address)
        assert await wait_for(lambda: b.chain.height == 3)
        tx = build_transfer(kp(2), a.chain.utxo.utxos_for(kp(2).address), kp(3).address, 5 * AULN, 1000, a.chain.params.chain_id)
        sent = []
        orig = p2p_mod.Peer.send
        async def spy(self, t, d=None):
            sent.append((t, len(json.dumps(d))))
            return await orig(self, t, d)
        p2p_mod.Peer.send = spy
        try:
            await a.submit_tx(tx)
            assert await wait_for(lambda: tx.txid in b.mempool)
        finally:
            p2p_mod.Peer.send = orig
        assert any(t == "txb" for t, _ in sent)                       # b asked with getdata; a answered in binary
        assert all(n < 6000 for t, n in sent if t == "txb") and not any(t == "tx" for t, _ in sent)
        st = a.status()["network"]
        assert st["inbound"] == 1 and "known_addrs" in st
        await a.stop(); await b.stop()
    run(go())


def test_binary_tx_garbage_is_penalised_and_capability_is_required():
    async def go():
        a = await start(genesis())
        r, w = await asyncio.open_connection("127.0.0.1", a.port)
        async def send(t, d=None):
            raw = json.dumps({"t": t, "d": d}).encode()
            w.write(len(raw).to_bytes(4, "big") + raw); await w.drain()
        await send("version", {"proto": p2p_mod.PROTOCOL_VERSION, "chain_id": a.chain.params.chain_id,
                               "genesis": a.chain.genesis_block.hash, "nonce": "ff" * 8, "height": 0, "work": "0", "port": 0})
        await send("verack")
        assert await wait_for(lambda: any(p.ready for p in a.p2p.peers))
        peer = next(p for p in a.p2p.peers if p.ready)
        await send("txb", base64.b64encode(b"\xb3\x01junk").decode())     # no capability advertised
        assert await wait_for(lambda: peer.score >= 10, 5)
        peer.caps = frozenset({"txbin1"})
        before = peer.score
        await send("txb", base64.b64encode(b"\xb3\x01junk").decode())
        await send("txb", "!!!not base64!!!")
        await send("txb", 12)
        assert await wait_for(lambda: peer.score > before + 50, 5)
        w.close(); await a.stop()
    run(go())


def test_inbound_group_limit_and_eviction():
    async def go():
        a = await start(genesis(), max_inbound=2)
        a.p2p.exempt_loopback = False
        a.p2p.max_per_ip = 100
        peers = []
        for _ in range(3):
            peers.append(await asyncio.open_connection("127.0.0.1", a.port))
        await asyncio.sleep(0.3)
        assert len(a.p2p.peers) <= 2                                  # inbound cap holds
        for _, w in peers: w.close()
        await a.stop()
    run(go())


def test_api_binary_roundtrip_and_tls(tmp_path):
    async def go():
        cfg = genesis()
        a = await start(cfg)
        for _ in range(3):
            await a.mine_one(kp(7).address)
        api = ApiServer(a, "127.0.0.1", 0)
        await api.start()
        tx = build_transfer(kp(2), a.chain.utxo.utxos_for(kp(2).address), kp(3).address, 5 * AULN, 1000, a.chain.params.chain_id)
        body = tx.to_bytes()
        code, d = await api._route("POST", "/api/tx", body, {"content-type": "application/octet-stream"})
        assert code == 200 and d["txid"] == tx.txid
        code, raw = await api._route("GET", f"/api/tx/{tx.txid}/bin", b"")
        assert code == 200 and raw.body == body and len(body) < tx.size() * 0.52
        with pytest.raises(ValidationError):
            await api._route("POST", "/api/tx", body[:-3], {"content-type": "application/octet-stream"})
        assert (await api._route("GET", "/api/tx/" + "00" * 32 + "/bin", b""))[0] == 404
        # over a real socket, raw bytes come back with the right content type
        r, w = await asyncio.open_connection("127.0.0.1", api.port)
        w.write(f"GET /api/tx/{tx.txid}/bin HTTP/1.1\r\nHost: x\r\n\r\n".encode()); await w.drain()
        resp = await r.read()
        assert b"application/octet-stream" in resp and resp.endswith(body)
        await api.stop(); await a.stop()
    run(go())
    if shutil.which("openssl"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "k.pem"),
                        "-out", str(tmp_path / "c.pem"), "-days", "1", "-subj", "/CN=localhost"], check=True,
                       capture_output=True)
        import ssl

        async def tls():
            a = await start(genesis())
            api = ApiServer(a, "127.0.0.1", 0, ssl_context=make_tls_context(str(tmp_path / "c.pem"), str(tmp_path / "k.pem")))
            await api.start()
            ctx = ssl.create_default_context(cafile=str(tmp_path / "c.pem"))
            r, w = await asyncio.open_connection("127.0.0.1", api.port, ssl=ctx, server_hostname="localhost")
            w.write(b"GET /api/status HTTP/1.1\r\nHost: x\r\n\r\n"); await w.drain()
            assert b"200 OK" in await r.read()
            await api.stop(); await a.stop()
        run(tls())


# ------------------------------------------------------------------ flood / slow-drip hardening


def test_ipv4_mapped_ipv6_is_the_same_peer():
    assert p2p_mod.norm_host("::ffff:6.6.6.6") == "6.6.6.6" == p2p_mod.norm_host("6.6.6.6")
    assert p2p_mod.norm_host("2001:db8::1") == "2001:db8::1"
    p = p2p_mod.P2P(SimpleNamespace())
    p.ban("::ffff:6.6.6.6", 60)
    assert p.is_banned("6.6.6.6") and p.is_banned("::ffff:6.6.6.6")


def test_ban_and_strike_tables_are_bounded(monkeypatch):
    monkeypatch.setattr(p2p_mod, "MAX_BANS", 50)
    monkeypatch.setattr(p2p_mod, "MAX_STRIKE_HOSTS", 40)
    p = p2p_mod.P2P(SimpleNamespace())
    for i in range(500):                                    # a flood of distinct source addresses
        p.ban(f"9.9.{i // 250}.{i % 250}", 3600 + i)
        p._strike(f"8.8.{i // 250}.{i % 250}", "handshake timeout")
    assert len(p.bans) <= 50 and len(p._strikes) <= 40
    p.ban("1.2.3.4", 3600)                                  # still works at the cap
    assert p.is_banned("1.2.3.4")


def test_expired_bans_are_purged_when_the_table_is_full(monkeypatch):
    monkeypatch.setattr(p2p_mod, "MAX_BANS", 10)
    p = p2p_mod.P2P(SimpleNamespace())
    for i in range(10):
        p.bans[f"7.7.7.{i}"] = time.time() - 1              # already expired
    p.ban("5.5.5.5", 60)
    assert list(p.bans) == ["5.5.5.5"]


def test_slow_drip_handshake_has_a_hard_deadline(monkeypatch):
    """A socket that keeps the connection open without ever finishing the handshake is dropped at HANDSHAKE_TOTAL."""
    monkeypatch.setattr(p2p_mod, "HANDSHAKE_TOTAL", 1.0)
    monkeypatch.setattr(p2p_mod, "HANDSHAKE_TIMEOUT", 30)       # the per-read timeout alone would allow 30 s

    async def go():
        a = await start(genesis())
        r, w = await asyncio.open_connection("127.0.0.1", a.port)
        t0 = time.time()
        w.write(b"\x00\x00")                                    # half a length header, then silence
        await w.drain()
        data = await asyncio.wait_for(r.read(10_000_000), 6)    # reads our `version`, then EOF when we drop it
        assert time.time() - t0 < 5
        assert data is not None
        w.close()
        await a.stop()
    run(go())
