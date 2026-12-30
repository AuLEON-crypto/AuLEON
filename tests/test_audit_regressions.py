"""Regression tests for the AULN-001..012 audit findings (fixed in the corrected release)."""
import asyncio
import copy
import http.client
import json
import urllib.request
from dataclasses import replace

import pytest

from auleon.api.server import ApiServer
from auleon.blockchain import vaults as V
from auleon.blockchain.block import Block
from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig
from auleon.blockchain.params import ChainParams
from auleon.blockchain.transaction import Transaction, TxInput, TxOutput
from auleon.cli import main as cli_main
from auleon.consensus.poa import ProofOfAuthority
from auleon.consensus.pow import ProofOfWork, hash_to_int
from auleon.crypto.keys import KeyPair
from auleon.errors import ValidationError
from auleon.network.addrbook import AddrBook, may_learn
from auleon.network.p2p import P2P
from auleon.node.node import Node
from auleon.offline import proofs as P
from auleon.offline.verifier import OfflineVerifier, ReceiverPolicy
from auleon.offline.voucher import Voucher
from auleon.wallet.hd import HDWallet
from auleon.wallet.transaction_builder import build_transfer
from auleon.wallet.vault_builder import build_vault_open, build_voucher_claim

AULN = 10**8
T0 = 1_700_000_000
NOW = T0 + 10_000


def kp(n):
    return KeyPair(bytes([n]) * 32)


def params_poa(producer, **over):
    base = dict(chain_id="auln-reg-1", name="AuLEON", symbol="AULN", decimals=8,
                max_supply=100_000_000 * AULN, block_reward=50 * AULN, halving_interval=210_000,
                min_fee=1000, min_fee_per_byte=0, authorities=(producer.public_hex,),
                vault_ttl_min_blocks=2, vault_ttl_max_blocks=20, claim_window_blocks=4)
    base.update(over)
    return ChainParams(**base)


def chain_poa(keys, alloc=None, **over):
    alloc = alloc if alloc is not None else ((keys["alice"].address, 5_000_000 * AULN),)
    cfg = GenesisConfig(params_poa(keys["producer"], **over), T0, tuple(alloc))
    return Chain(cfg, ProofOfAuthority(), clock=lambda: NOW)


def mine(chain, keys, txs=()):
    b = chain.create_block(keys["producer"].public_hex, keys["producer"].address, list(txs))
    chain.consensus.seal(b, keys["producer"])
    chain.add_block(b)
    return b


def keyset():
    return {"producer": kp(1), "alice": kp(2), "bob": kp(3), "carol": kp(4), "mallory": kp(5)}


# ---------------------------------------------------------------- AULN-001
def _pow_chain(**over):
    base = dict(chain_id="auln-reg-pow", consensus="pow", authorities=(), pow_limit="00ff" + "f" * 60,
                pow_retarget_interval=1000, target_block_time=10, coinbase_maturity=0,
                vault_ttl_min_blocks=2, vault_ttl_max_blocks=20, claim_window_blocks=4)
    base.update(over)
    cfg = GenesisConfig(params_poa(kp(1), **base), T0, ((kp(2).address, 5_000_000 * AULN),))
    return Chain(cfg, ProofOfWork(), clock=lambda: NOW + 10**6)


def _pow_mine(chain, txs=()):
    b = chain.create_block("", kp(7).address, list(txs))
    ProofOfWork.mine(b, chain.next_target())
    chain.add_block(b)
    return b


def _pow_vault(chain):
    dev = kp(9)
    tx = build_vault_open(kp(2), chain.utxo.utxos_for(kp(2).address), dev, (10 * AULN,), 100, 5,
                          kp(2).address, chain.params)
    _pow_mine(chain, [tx])
    return tx.txid


def test_auln001_pow_checkpoint_requires_target_or_anchor():
    chain = _pow_chain()
    vid = _pow_vault(chain)
    for _ in range(3):
        _pow_mine(chain)
    proof = P.build_vault_proof(chain, vid, 0, confirmations=3)
    # old default: no target, no anchor -> rejected
    with pytest.raises(ValidationError, match="untrusted PoW checkpoint"):
        P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_confirmations=3)
    # target equal to pow_limit without anchor -> rejected
    with pytest.raises(ValidationError, match="pow_limit"):
        P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_confirmations=3,
                             pow_max_target=int(chain.params.pow_limit, 16))
    # explicit target + anchor at the checkpoint tip -> accepted
    vs = P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_confirmations=3,
                              pow_max_target=chain.next_target(),
                              anchor=(chain.height, chain.tip.hash))
    assert vs.vault_id == vid
    # anchor that is not in the chain and not its direct predecessor -> rejected
    with pytest.raises(ValidationError, match="anchor"):
        P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_confirmations=3,
                             pow_max_target=chain.next_target(), anchor=(chain.height + 5, "ab" * 32))
    # anchor = block right before the state header (prev_hash continuity) -> accepted
    state_h = chain.height - 3
    with pytest.raises(ValidationError, match="anchor"):
        P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_confirmations=3,
                             pow_max_target=chain.next_target(),
                             anchor=(state_h, "ab" * 32))  # right height, wrong hash
    vs2 = P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_confirmations=3,
                               pow_max_target=chain.next_target(),
                               anchor=(state_h - 1, chain.blocks[state_h - 1].hash))
    assert vs2.vault_id == vid


def test_auln001_checkpoint_store_anchor_and_verifier_use_it():
    chain = _pow_chain()
    vid = _pow_vault(chain)
    for _ in range(3):
        _pow_mine(chain)
    proof = P.build_vault_proof(chain, vid, 0, confirmations=3)
    store = P.CheckpointStore()
    with pytest.raises(ValidationError):          # no target/anchor yet
        OfflineVerifier(chain.params, ProofOfWork(), roots=[], checkpoints=store,
                        policy=ReceiverPolicy(min_margin_blocks=1, pow_confirmations=3)).verify(
            {"v": 2, "proof": proof, "slot": 0, "hops": [], "leaf": 0}, now=chain.tip.timestamp)
    store.observe_anchor(chain.height, chain.tip.hash, chain.next_target())
    assert store.anchor() == (chain.height, chain.tip.hash)
    with pytest.raises(ValidationError):          # empty hops now fails later, not on the proof
        OfflineVerifier(chain.params, ProofOfWork(), roots=[], checkpoints=store,
                        policy=ReceiverPolicy(min_margin_blocks=1, pow_confirmations=3)).verify(
            {"v": 2, "proof": proof, "slot": 0, "hops": [], "leaf": 0}, now=chain.tip.timestamp)
    with pytest.raises(ValidationError, match="anchor"):
        store.observe_anchor(-1, "aa" * 32)
    with pytest.raises(ValidationError, match="anchor"):
        store.observe_anchor(1, "not-hex")


# ---------------------------------------------------------------- AULN-002
def test_auln002_hostnames_are_not_learned_from_peers():
    assert may_learn(("localhost", 8080), "8.8.8.8") is False
    assert may_learn(("node.example.com", 8333), "8.8.8.8") is False
    assert may_learn(("127.0.0.1", 8080), "8.8.8.8") is False
    assert may_learn(("8.8.8.8", 8333), "1.1.1.1") is True
    book = AddrBook({})
    assert book.add(("localhost", 8080), "8.8.8.8", 0) is False
    assert ("localhost", 8080) not in book.known
    assert book.add(("localhost", 8080), "8.8.8.8", 0, force=True) is True   # explicit seed path still works
    class Dummy:
        pass
    p2p = P2P(Dummy(), seeds=())
    p2p.known_addrs[("localhost", 8080)] = 0
    assert ("localhost", 8080) in p2p._pick_candidates(1)                    # seeds/config may still dial it


# ---------------------------------------------------------------- AULN-003
def test_auln003_median_time_past_rejects_old_timestamp():
    keys = keyset()
    chain = chain_poa(keys)
    for _ in range(6):
        mine(chain, keys)
    parent = chain.tip
    mtp = chain.median_time_past(parent)
    assert mtp < parent.timestamp
    b = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [], timestamp=mtp)
    chain.consensus.seal(b, keys["producer"])
    with pytest.raises(ValidationError, match="later"):
        chain.add_block(b)
    # a timestamp after the parent but <= median cannot occur on a monotonic chain; the parent bound is checked first
    b2 = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [], timestamp=parent.timestamp + 1)
    chain.consensus.seal(b2, keys["producer"])
    assert chain.add_block(b2).status == "extended"


# ---------------------------------------------------------------- AULN-004
def test_auln004_supply_cap_reward_matches_validation():
    keys = keyset()
    cap = 1000 * AULN
    chain = chain_poa(keys, alloc=((keys["alice"].address, cap),), max_supply=cap, block_reward=50 * AULN)
    tx = build_transfer(keys["alice"], chain.utxo.utxos_for(keys["alice"].address)[:1], keys["bob"].address,
                        1 * AULN, 1000, chain.params.chain_id)
    b = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [tx])
    assert b.transactions[0].outputs[0].value == 1000        # only the fee; no new issuance
    chain.consensus.seal(b, keys["producer"])
    assert chain.add_block(b).status == "extended"
    assert chain.total_supply() == cap


# ---------------------------------------------------------------- AULN-005
def test_auln005_peer_known_bounded_and_hex_only():
    class Dummy:
        def knows_block(self, h): return True
        def knows_tx(self, h): return True
    class FakePeer:
        def __init__(self):
            self.known = set(); self.ready = True; self.addr = ("8.8.8.8", 8333); self.closed = False
        def misbehave(self, *a): pass
        def remember(self, h):
            from auleon.network.p2p import Peer
            return Peer.remember(self, h)
        async def send(self, *a): pass
    p2p = P2P(Dummy(), seeds=())
    peer = FakePeer()
    asyncio.run(p2p._on_inv(peer, {"blocks": ["not-a-hash", "zz" * 32], "txs": []}))
    assert peer.known == set()
    for batch in range(60):
        hashes = ["%064x" % (batch * 1000 + i) for i in range(1000)]
        asyncio.run(p2p._on_inv(peer, {"blocks": hashes, "txs": []}))
    from auleon.network.p2p import MAX_PEER_KNOWN
    assert len(peer.known) <= MAX_PEER_KNOWN


# ---------------------------------------------------------------- AULN-006
def test_auln006_oversized_orphan_is_rejected():
    keys = keyset()
    cfg = GenesisConfig(params_poa(keys["producer"], max_block_bytes=4000), T0,
                        ((keys["alice"].address, 1000 * AULN),))
    node = Node(cfg)
    txs = [Transaction(node.chain.params.chain_id, (), tuple(TxOutput(i + 1, keys["bob"].address) for i in range(100)))
           for _ in range(10)]
    blk = Block.build(100, "11" * 32, T0 + 100, "", txs)
    blk = Block.from_dict(blk.to_dict())
    assert sum(t.size() for t in txs) > node.chain.params.max_block_bytes
    asyncio.run(node.accept_block(blk))
    assert node._orphans == {} and node._orphan_bytes == 0


# ---------------------------------------------------------------- AULN-007
def test_auln007_voucher_claim_requires_positive_output():
    keys = keyset()
    dev = kp(9)
    chain = chain_poa(keys, min_voucher=1)
    tx = build_vault_open(keys["alice"], chain.utxo.utxos_for(keys["alice"].address), dev, (10 * AULN,), 100, 5,
                          keys["alice"].address, chain.params)
    mine(chain, keys, [tx])
    v = Voucher.issue(dev, chain.params.chain_id, tx.txid, 0, 1, keys["bob"].address, b"\x01" * 16)
    claim = build_voucher_claim(v, chain.get_vault(tx.txid), chain.params)
    assert claim.outputs[0].value == 1 - 1000
    with pytest.raises(ValidationError):
        chain.check_transaction(claim)


# ---------------------------------------------------------------- AULN-008
def test_auln008_cli_recover_from_environment(tmp_path, monkeypatch, capsys):
    key = HDWallet.generate().recovery_key()
    monkeypatch.setenv("AULEON_RECOVERY_KEY", key)
    monkeypatch.setenv("AULEON_WALLET_PASSWORD", "strong-password-123")
    w = str(tmp_path / "w.json")
    assert cli_main(["--wallet", w, "recover"]) == 0
    assert "wallet saved" in capsys.readouterr().out
    # legacy positional argument still works but warns
    w2 = str(tmp_path / "w2.json")
    assert cli_main(["--wallet", w2, "recover", key]) == 0
    assert "WARNING" in capsys.readouterr().err


# ---------------------------------------------------------------- AULN-009
def _req(port, path, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)


def test_auln009_cors_is_local_only_by_default():
    keys = keyset()
    cfg = GenesisConfig(params_poa(keys["producer"]), T0, ((keys["alice"].address, 1000 * AULN),))

    async def go():
        node = Node(cfg)
        api = ApiServer(node)
        await api.start()
        try:
            loop = asyncio.get_running_loop()
            call = lambda origin: loop.run_in_executor(None, lambda: _req(api.port, "/api/status",
                                                                           {"Origin": origin} if origin else None))
            code, h = await call(None)
            assert code == 200 and "Access-Control-Allow-Origin" not in h
            code, h = await call("http://localhost:8099")
            assert h.get("Access-Control-Allow-Origin") == "http://localhost:8099"
            code, h = await call("http://127.0.0.1:8099")
            assert h.get("Access-Control-Allow-Origin") == "http://127.0.0.1:8099"
            code, h = await call("https://evil.example")
            assert "Access-Control-Allow-Origin" not in h
        finally:
            await api.stop(); await node.stop()
    asyncio.run(go())


# ---------------------------------------------------------------- AULN-010
def test_auln010_csp_has_frame_ancestors():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for rel in ("web-wallet/src/index.html", "web-wallet/dist/index.html"):
        text = (root / rel).read_text(encoding="utf-8")
        assert "frame-ancestors 'none'" in text, rel


# ---------------------------------------------------------------- AULN-011
def test_auln011_coinbase_respects_tx_output_limit():
    keys = keyset()
    chain = chain_poa(keys)
    outs = tuple(TxOutput(1, keys["producer"].address) for _ in range(chain.params.max_tx_outputs + 44))
    cb = Transaction(chain.params.chain_id, (), outs, coinbase_height=1,
                     payload={"prev_hash": chain.genesis_block.hash})
    blk = Block.build(1, chain.genesis_block.hash, T0 + 1, keys["producer"].public_hex, [cb],
                      state_root=chain.ledger.state_root())
    chain.consensus.seal(blk, keys["producer"])
    with pytest.raises(ValidationError, match="coinbase exceeds"):
        chain.add_block(blk)
