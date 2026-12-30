"""Automatic genesis management: bundled official networks, verification, selection, datadir pinning and P2P identity."""
import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig, build_genesis_block, save_genesis_config
from auleon.consensus.pow import ProofOfWork
from auleon.errors import GenesisMismatchError, GenesisUpdateRequired, NetworkError
from auleon.network import discovery as disc
from auleon.networks import (
    DATADIR_GENESIS,
    DATADIR_PIN,
    OFFICIAL_NETWORK_NAMES,
    OFFICIAL_NETWORKS,
    NetworkSpec,
    bundle_files,
    get_network,
    identify_network,
    list_networks,
    load_official_genesis,
    resolve_network,
    verify_bundle_files,
    verify_official_network,
)
from auleon.networks import registry
from auleon.node.node import Node
from auleon.node.storage import BlockStorage
from auleon.tools.netgen import make_genesis

from .conftest import T0, kp
from .test_network import genesis as custom_genesis, run, start, wait_for

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ------------------------------------------------------------------ official bundles
def test_official_networks_are_bundled_and_cryptographically_verified():
    assert tuple(s.name for s in list_networks()) == OFFICIAL_NETWORK_NAMES == ("mainnet", "testnet")
    for name in OFFICIAL_NETWORK_NAMES:
        spec = get_network(name)
        info = verify_official_network(name)
        assert info["spec"] == spec
        assert info["chain_id"] == spec.chain_id
        assert info["genesis_hash"] == spec.genesis_block_hash
        assert info["genesis_file_sha256"] == spec.genesis_file_sha256
        assert info["manifest"]["network"] == name
        assert info["manifest"]["genesis_block_hash"] == spec.genesis_block_hash
        cfg = info["config"]
        assert cfg.params.chain_id == spec.chain_id
        assert cfg.params.consensus == "pow" and cfg.params.authorities == ()
        assert cfg.allocations == () and cfg.params.max_supply == 10**16
        assert identify_network(cfg.params.chain_id, info["genesis_hash"]) == name
        assert load_official_genesis(name).params.chain_id == spec.chain_id
    # the mainnet bundle integrates the exact draft genesis from the release tree
    draft = open(os.path.join(ROOT, "release/mainnet-genesis-draft/genesis.json"), "rb").read()
    assert bundle_files("mainnet")["genesis.json"] == draft
    assert hashlib.sha256(draft).hexdigest() == get_network("mainnet").genesis_file_sha256


def test_official_bundle_tampering_is_detected():
    spec = get_network("testnet")
    base = bundle_files("testnet")
    assert verify_bundle_files(base, spec)["chain_id"] == spec.chain_id

    # a single changed byte in genesis.json breaks SHA256SUMS
    bad = dict(base)
    bad["genesis.json"] = base["genesis.json"].replace(b"10000000000000000", b"10000000000000001")
    assert bad["genesis.json"] != base["genesis.json"]
    with pytest.raises(NetworkError, match="checksum"):
        verify_bundle_files(bad, spec)

    # even with a recomputed checksum file, a changed genesis no longer matches the manifest/pinned hash
    bad = dict(base)
    bad["genesis.json"] = base["genesis.json"].replace(b"10000000000000000", b"10000000000000001")
    bad["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(bad[n]).hexdigest()}  {n}\n" for n in ("genesis.json", "manifest.json", "seeds.txt")
    ).encode()
    with pytest.raises(NetworkError):
        verify_bundle_files(bad, spec)

    # manifest tampering with a recomputed checksum file fails the ML-DSA-44 signature
    bad = dict(base)
    m = json.loads(base["manifest.json"])
    m["faucet_url"] = "https://attacker.example/faucet"
    bad["manifest.json"] = (json.dumps(m, indent=2, sort_keys=True) + "\n").encode()
    bad["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(bad[n]).hexdigest()}  {n}\n" for n in ("genesis.json", "manifest.json", "seeds.txt")
    ).encode()
    with pytest.raises(NetworkError, match="signature"):
        verify_bundle_files(bad, spec)

    # signature tampering is rejected too
    bad = dict(base)
    sig = json.loads(base["signature.json"])
    sig["signature"] = ("00" if not sig["signature"].startswith("00") else "ff") + sig["signature"][2:]
    bad["signature.json"] = (json.dumps(sig, indent=2, sort_keys=True) + "\n").encode()
    with pytest.raises(NetworkError, match="signature"):
        verify_bundle_files(bad, spec)

    # pinned identity mismatch (a different network claiming to be testnet) is rejected
    fake = NetworkSpec(name="testnet", display_name="fake", chain_id=spec.chain_id,
                       genesis_block_hash="00" * 32, genesis_file_sha256=spec.genesis_file_sha256,
                       bundle_dir=spec.bundle_dir, status="active")
    with pytest.raises(NetworkError):
        verify_bundle_files(base, fake)


# ------------------------------------------------------------------ selection and pinning
def test_auto_selection_defaults_to_testnet_and_pins_datadir(tmp_path):
    d = str(tmp_path / "node")
    r = resolve_network(datadir=d, network=None, env={})
    assert r.name == "testnet" and r.official and r.verified_official
    assert r.chain_id == get_network("testnet").chain_id
    assert r.genesis_hash == get_network("testnet").genesis_block_hash
    assert os.path.exists(os.path.join(d, DATADIR_GENESIS)) and os.path.exists(os.path.join(d, DATADIR_PIN))
    pin = json.load(open(os.path.join(d, DATADIR_PIN)))
    assert pin["network"] == "testnet" and pin["official"] is True
    assert pin["genesis_block_hash"] == r.genesis_hash and pin["format"] == "auleon-network-pin-v1"
    assert open(os.path.join(d, DATADIR_GENESIS), "rb").read() == bundle_files("testnet")["genesis.json"]
    # second start reuses the pinned network (auto)
    r2 = resolve_network(datadir=d, network="auto", env={})
    assert r2.name == "testnet" and r2.genesis_hash == r.genesis_hash and r2.pinned


def test_explicit_network_selection_and_env(tmp_path):
    r = resolve_network(datadir=str(tmp_path / "m"), network="mainnet", env={})
    assert r.name == "mainnet" and r.chain_id == get_network("mainnet").chain_id
    assert r.genesis_hash == get_network("mainnet").genesis_block_hash
    r = resolve_network(datadir=str(tmp_path / "e"), network=None, env={"AULEON_NETWORK": "mainnet"})
    assert r.name == "mainnet"
    with pytest.raises(NetworkError, match="AULEON_NETWORK"):
        resolve_network(datadir=str(tmp_path / "bad"), network=None, env={"AULEON_NETWORK": "nope"})
    with pytest.raises(NetworkError, match="unknown network"):
        resolve_network(network="nope", env={})
    with pytest.raises(NetworkError, match="requires --genesis"):
        resolve_network(datadir=str(tmp_path / "c"), network="custom", env={})


def test_custom_genesis_still_works_and_is_pinned(tmp_path):
    cfg = make_genesis("private", initial_hashes=64, maturity=2)
    gpath = str(tmp_path / "private-genesis.json")
    save_genesis_config(cfg, gpath)
    d = str(tmp_path / "private-node")
    r = resolve_network(datadir=d, network="auto", genesis_path=gpath, env={})
    assert r.name == "custom" and not r.official and not r.verified_official
    assert r.chain_id == cfg.params.chain_id
    assert open(os.path.join(d, DATADIR_GENESIS), "rb").read() == open(gpath, "rb").read()
    pin = json.load(open(os.path.join(d, DATADIR_PIN)))
    assert pin["network"] == "custom" and pin["official"] is False
    # later starts without --genesis keep the custom network from the datadir
    r2 = resolve_network(datadir=d, network="auto", env={})
    assert r2.name == "custom" and r2.chain_id == r.chain_id and r2.genesis_hash == r.genesis_hash
    # explicit --network custom + --genesis works on a fresh datadir
    d2 = str(tmp_path / "private-node-2")
    r3 = resolve_network(datadir=d2, network="custom", genesis_path=gpath, env={})
    assert r3.name == "custom" and r3.genesis_hash == r.genesis_hash


def test_datadir_network_is_never_silently_replaced(tmp_path):
    d = str(tmp_path / "main")
    r = resolve_network(datadir=d, network="mainnet", env={})
    before = open(os.path.join(d, DATADIR_GENESIS), "rb").read()
    with pytest.raises(GenesisMismatchError, match="already belongs"):
        resolve_network(datadir=d, network="testnet", env={})
    other = str(tmp_path / "other.json")
    save_genesis_config(make_genesis("other", initial_hashes=64), other)
    with pytest.raises(GenesisMismatchError, match="already belongs"):
        resolve_network(datadir=d, network="custom", genesis_path=other, env={})
    assert open(os.path.join(d, DATADIR_GENESIS), "rb").read() == before
    # a custom datadir refuses an official network and a different custom genesis
    cpath = str(tmp_path / "c1.json")
    save_genesis_config(make_genesis("one", initial_hashes=64), cpath)
    cd = str(tmp_path / "custom")
    rc = resolve_network(datadir=cd, network="custom", genesis_path=cpath, env={})
    cbefore = open(os.path.join(cd, DATADIR_GENESIS), "rb").read()
    with pytest.raises(GenesisMismatchError):
        resolve_network(datadir=cd, network="mainnet", env={})
    cpath2 = str(tmp_path / "c2.json")
    save_genesis_config(make_genesis("two", initial_hashes=64), cpath2)
    with pytest.raises(GenesisMismatchError):
        resolve_network(datadir=cd, network="custom", genesis_path=cpath2, env={})
    assert open(os.path.join(cd, DATADIR_GENESIS), "rb").read() == cbefore
    assert rc.genesis_hash == build_genesis_block(rc.config).hash


def test_software_update_cannot_replace_existing_official_genesis(tmp_path, monkeypatch):
    d = str(tmp_path / "old-testnet")
    old = resolve_network(datadir=d, network="testnet", env={})
    before = open(os.path.join(d, DATADIR_GENESIS), "rb").read()

    new_cfg = make_genesis("testnet", initial_hashes=64)
    new_bytes = json.dumps(new_cfg.to_dict(), indent=2).encode()
    new_hash = build_genesis_block(new_cfg).hash
    new_spec = NetworkSpec(name="testnet", display_name="AuLEØN Testnet", chain_id=new_cfg.params.chain_id,
                           genesis_block_hash=new_hash, genesis_file_sha256=hashlib.sha256(new_bytes).hexdigest(),
                           bundle_dir="testnet", status="active")
    new_verify = {"spec": new_spec, "manifest": {"name": "testnet"}, "config": new_cfg,
                  "genesis_bytes": new_bytes, "genesis_hash": new_hash, "chain_id": new_cfg.params.chain_id,
                  "seeds": (), "genesis_file_sha256": new_spec.genesis_file_sha256}
    monkeypatch.setattr(registry, "verify_official_network", lambda name, verify_signature=True: new_verify)

    # default/auto and explicit testnet both refuse instead of silently switching the genesis
    for kwargs in ({}, {"network": "testnet"}, {"network": "auto"}):
        with pytest.raises(GenesisUpdateRequired, match="Refusing to replace"):
            resolve_network(datadir=d, env={}, **kwargs)
    assert open(os.path.join(d, DATADIR_GENESIS), "rb").read() == before
    assert old.genesis_hash != new_hash
    # the operator can explicitly keep the existing chain
    kept = resolve_network(datadir=d, network="auto", use_stored_genesis=True, env={})
    assert kept.name == "custom" and kept.genesis_hash == old.genesis_hash
    assert open(os.path.join(d, DATADIR_GENESIS), "rb").read() == before


def test_legacy_chain_db_without_genesis_file_is_preserved(tmp_path):
    cfg = load_official_genesis("testnet")
    d = str(tmp_path / "legacy")
    os.makedirs(d)
    storage = BlockStorage(os.path.join(d, "chain.db"))
    Chain(cfg, ProofOfWork(), storage=storage)
    storage.close()
    assert not os.path.exists(os.path.join(d, DATADIR_GENESIS))
    r = resolve_network(datadir=d, network="auto", env={})
    assert r.name == "testnet" and r.genesis_hash == get_network("testnet").genesis_block_hash
    assert os.path.exists(os.path.join(d, DATADIR_GENESIS)) and os.path.exists(os.path.join(d, DATADIR_PIN))
    # a chain.db on another genesis is never overwritten
    d2 = str(tmp_path / "legacy-other")
    os.makedirs(d2)
    storage = BlockStorage(os.path.join(d2, "chain.db"))
    Chain(cfg, ProofOfWork(), storage=storage)
    storage.close()
    with pytest.raises(GenesisUpdateRequired):
        resolve_network(datadir=d2, network="mainnet", env={})
    assert not os.path.exists(os.path.join(d2, DATADIR_GENESIS))
    assert not os.path.exists(os.path.join(d2, DATADIR_PIN))


# ------------------------------------------------------------------ P2P handshake and identity
def test_p2p_handshake_announces_and_verifies_network_identifier():
    async def go():
        cfg = load_official_genesis("testnet")
        a = await start(cfg, network_name="testnet")
        b = await start(cfg, network_name="testnet", seeds=[f"127.0.0.1:{a.port}"])
        wrong = None
        try:
            vp = a.version_payload()
            assert vp["network"] == "testnet" and vp["genesis"] == a.chain.genesis_block.hash
            assert vp["chain_id"] == cfg.params.chain_id
            assert await wait_for(lambda: a.p2p.ready_peers() and b.p2p.ready_peers(), 15)
            st = a.status()
            assert st["network_name"] == "testnet" and st["genesis_hash"] == a.chain.genesis_block.hash
            assert st["genesis_pinned"] is False

            # raw client omitting `network` is still accepted when chain_id/genesis match (backward compatibility)
            r2, w2 = await asyncio.open_connection("127.0.0.1", a.port)
            async def send2(t, d):
                raw = json.dumps({"t": t, "d": d}).encode()
                w2.write(len(raw).to_bytes(4, "big") + raw)
                await w2.drain()
            old = {k: v for k, v in a.version_payload().items() if k != "network"}
            await send2("version", old | {"nonce": "bb" * 8})
            await send2("verack", None)
            assert await wait_for(lambda: any(p.ready and p.node_id == "bb" * 8 for p in a.p2p.peers), 10)
            w2.close()
            # raw client announcing another network identifier is rejected even with the same genesis
            r, w = await asyncio.open_connection("127.0.0.1", a.port)
            async def send(t, d):
                raw = json.dumps({"t": t, "d": d}).encode()
                w.write(len(raw).to_bytes(4, "big") + raw)
                await w.drain()
            await send("version", a.version_payload() | {"nonce": "aa" * 8, "network": "other"})
            assert await wait_for(lambda: a.p2p.counts()["incompatible_refused"] >= 1, 10)
            assert not any(p.ready and p.node_id == "aa" * 8 for p in a.p2p.peers)
            w.close()
            a.p2p.bans.clear()                      # the rejected IP was banned; allow the next test connection
            # a node announcing the wrong network identifier is refused in both directions
            wrong = await start(cfg, network_name="mainnet", seeds=[f"127.0.0.1:{a.port}"])
            assert await wait_for(lambda: a.p2p.counts()["incompatible_refused"] >= 2
                                  and wrong.p2p.counts()["incompatible_refused"] >= 1, 15)
            assert not wrong.p2p.ready_peers()
        finally:
            await a.stop(); await b.stop()
            if wrong is not None:
                await wrong.stop()
    run(go())


def test_status_and_discovery_carry_network_identity():
    async def go():
        cfg = custom_genesis()
        n = await start(cfg)
        try:
            st = n.status()
            assert st["network_name"] == "custom"
            assert st["genesis_hash"] == n.chain.genesis_block.hash
            assert st["genesis_source"] == "custom" and st["genesis_pinned"] is False
            assert st["network"]["discovery"] is True
            beacon = disc.make_beacon("c1", "g1", 8333, "node", network="testnet")
            assert disc.matches_network(beacon, "c1", "g1", "testnet")
            assert not disc.matches_network(beacon, "c1", "g1", "mainnet")
            assert disc.matches_network(disc.make_beacon("c1", "g1", 8333, "node"), "c1", "g1", "mainnet")
        finally:
            await n.stop()
    run(go())


# ------------------------------------------------------------------ real process: no genesis file needed
def free_tcp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_node_starts_with_network_flag_and_no_genesis_file(tmp_path):
    d = str(tmp_path / "data")
    api_port = free_tcp_port()
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
    cmd = [sys.executable, "-m", "auleon.node.main", "--network", "mainnet", "--datadir", d,
           "--listen", "127.0.0.1:0", "--api", f"127.0.0.1:{api_port}", "--no-discover", "--log-level", "warning"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        st = None
        end = time.time() + 30
        while time.time() < end:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{api_port}/api/status", timeout=2) as r:
                    st = json.loads(r.read())
                break
            except Exception:
                if p.poll() is not None:
                    break
                time.sleep(0.2)
        assert st is not None, f"node did not start: {p.poll()} {p.stderr.read() if p.poll() is not None else ''}"
        spec = get_network("mainnet")
        assert st["chain_id"] == spec.chain_id and st["network_name"] == "mainnet"
        assert st["genesis_hash"] == spec.genesis_block_hash and st["genesis_pinned"] is True
        assert st["network_status"] == "draft" and st["network_draft"] is True
        assert st["network"]["seeds_bundled"] == 0
        assert os.path.exists(os.path.join(d, DATADIR_GENESIS)) and os.path.exists(os.path.join(d, DATADIR_PIN))
        before = open(os.path.join(d, DATADIR_GENESIS), "rb").read()
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    # switching the same datadir to another official network is refused, genesis untouched
    p2 = subprocess.run([sys.executable, "-m", "auleon.node.main", "--network", "testnet", "--datadir", d,
                         "--listen", "127.0.0.1:0", "--api", "", "--no-discover", "--log-level", "warning"],
                        capture_output=True, text=True, env=env, timeout=30)
    assert p2.returncode == 2
    assert "already belongs" in p2.stderr
    assert open(os.path.join(d, DATADIR_GENESIS), "rb").read() == before


def test_networks_cli_and_official_genesis_file(tmp_path, capsys):
    from auleon.networks.__main__ import main as net_main
    assert net_main(["list"]) == 0
    out = capsys.readouterr().out
    assert "mainnet" in out and "testnet" in out
    assert net_main(["verify"]) == 0
    out = capsys.readouterr().out
    assert "OK: mainnet" in out and "OK: testnet" in out
    assert "DRAFT" in out
    path = str(tmp_path / "mainnet.json")
    assert net_main(["genesis", "mainnet", "--out", path]) == 0
    assert open(path, "rb").read() == bundle_files("mainnet")["genesis.json"]
    assert net_main(["genesis", "mainnet", "--out", path]) == 1          # never overwrites by default
    assert net_main(["verify", "mainnet"]) == 0
    # an official genesis file on disk is accepted when it matches the pinned identity
    r = resolve_network(datadir=str(tmp_path / "d"), network="mainnet", genesis_path=path, env={})
    assert r.name == "mainnet" and r.official and r.verified_official
    # the same file offered as another official network is rejected
    with pytest.raises(GenesisMismatchError):
        resolve_network(datadir=str(tmp_path / "d2"), network="testnet", genesis_path=path, env={})
