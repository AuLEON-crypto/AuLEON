"""Vaults and offline payments on a PoW network: checkpoints are header chains with proof of work (no authority)."""
import copy
from dataclasses import replace

import pytest

from auleon.blockchain import state_root as SR
from auleon.blockchain.block import Block
from auleon.consensus.pow import ProofOfWork, hash_to_int
from auleon.crypto.keys import KeyPair
from auleon.errors import ValidationError
from auleon.offline import note as N
from auleon.offline import proofs as P
from auleon.offline.verifier import OfflineVerifier, ReceiverPolicy
from auleon.offline.voucher import Voucher, chain_id_hash
from auleon.wallet.vault_builder import build_vault_open, build_vault_refund, build_voucher_claim

from .conftest import AULN, kp
from .pqkeys import pqkey
from .test_pow_reorg import make_pow_chain, mine_on

K = 3                                   # confirmations used in these tests (production default: P.POW_MIN_CONFIRMATIONS)
VP = dict(vault_ttl_min_blocks=2, vault_ttl_max_blocks=40, claim_window_blocks=4, coinbase_maturity=0)
ALICE, BOB, MINER = kp(2), kp(3), kp(7)
DEV = KeyPair(bytes([9]) * 32)


def pchain(**over):
    return make_pow_chain(alloc=((ALICE.address, 5_000_000 * AULN),), **{**VP, **over})


def add(chain, txs=()):
    b = mine_on(chain, MINER.address, txs)
    chain.add_block(b)
    return b


def advance(chain, n):
    for _ in range(n):
        add(chain)


def open_vault(chain, caps=(10 * AULN, 10 * AULN), ttl=5, slot_keys=()):
    tx = build_vault_open(ALICE, chain.utxo.utxos_for(ALICE.address), DEV, caps, 100, ttl, ALICE.address,
                          chain.params, slot_keys=slot_keys)
    add(chain, [tx])
    return tx.txid


def verify(chain, proof, **kw):
    kw.setdefault("pow_confirmations", K)
    kw.setdefault("pow_max_target", chain.next_target())
    if "anchor" not in kw:                    # anchor at the checkpoint tip unless the test overrides it
        hs = proof.get("checkpoint", {}).get("headers") if isinstance(proof.get("checkpoint"), dict) else None
        if hs:
            kw["anchor"] = (hs[-1]["height"], _hash(hs[-1]))
    return P.verify_vault_proof(proof, chain.params, ProofOfWork(), **kw)


def proof_for(chain, vid, slot=0, k=K):
    return P.build_vault_proof(chain, vid, slot, confirmations=k)


# ------------------------------------------------------------------ state at an older height
def test_vaults_at_reproduces_every_historical_state_root():
    chain = pchain()
    chash = chain_id_hash(chain.params.chain_id)
    vid = open_vault(chain)
    advance(chain, 1)
    v = chain.get_vault(vid)
    tx = build_voucher_claim(Voucher.issue(DEV, chain.params.chain_id, vid, 0, 5 * AULN, BOB.address, b"\x01" * 16), v, chain.params)
    add(chain, [tx])
    advance(chain, 12)                                           # past expiry + claim window
    add(chain, [build_vault_refund(chain.get_vault(vid), chain.params)])
    advance(chain, 2)
    before = chain.vaults.snapshot()
    for h in range(chain.height + 1):
        assert SR.vault_state_root(chash, chain.vaults_at(h)) == chain.blocks[h].state_root, h
    assert chain.vaults.snapshot() == before                    # the live state was not touched
    with pytest.raises(ValidationError):
        chain.vaults_at(chain.height + 1)


# ------------------------------------------------------------------ proofs
def test_pow_proof_builds_verifies_and_reports_depth():
    chain = pchain()
    vid = open_vault(chain)
    advance(chain, K)
    proof = proof_for(chain, vid, 1)
    assert set(proof["checkpoint"]) == {"headers"} and len(proof["checkpoint"]["headers"]) == K + 1
    vs = verify(chain, proof)
    assert (vs.vault_id, vs.slot, vs.cap, vs.state) == (vid, 1, 10 * AULN, "OPEN")
    assert vs.confirmations == K and vs.checkpoint_height == chain.height - K and vs.tip_height == chain.height
    assert vs.checkpoint_hash == chain.blocks[chain.height - K].hash
    assert len(str(proof)) < 14_000                              # no 2.6 KB authority key / 4.8 KB signature per header


def test_a_vault_that_is_not_deep_enough_has_no_proof():
    chain = pchain()
    vid = open_vault(chain)
    advance(chain, K - 1)
    with pytest.raises(ValidationError, match="not yet confirmed deep enough"):
        proof_for(chain, vid)
    with pytest.raises(ValidationError, match="nonexistent"):
        proof_for(chain, "ab" * 32)
    advance(chain, 1)
    assert verify(chain, proof_for(chain, vid)).vault_id == vid


def test_proof_shows_the_state_at_the_header_not_the_tip():
    chain = pchain()
    vid = open_vault(chain)
    advance(chain, 1)
    tx = build_voucher_claim(Voucher.issue(DEV, chain.params.chain_id, vid, 0, 5 * AULN, BOB.address, b"\x01" * 16),
                             chain.get_vault(vid), chain.params)
    add(chain, [tx])                                             # the slot is claimed at height h
    advance(chain, K - 1)
    assert not verify(chain, proof_for(chain, vid)).claimed      # state is at tip-K = h-1: still free
    advance(chain, 1)
    vs = verify(chain, proof_for(chain, vid))
    assert vs.claimed and vs.paid == 5 * AULN                    # K blocks later the claim is deep enough to be shown


def test_checkpoint_shape_must_match_the_network_consensus():
    from auleon.consensus.poa import ProofOfAuthority
    from .conftest import make_chain, mine
    chain = pchain()
    vid = open_vault(chain)
    advance(chain, K)
    proof = proof_for(chain, vid)
    keys = {"producer": kp(1), "alice": kp(2)}
    poa = make_chain(keys)
    mine(poa, keys)
    with pytest.raises(ValidationError):
        P.verify_vault_proof(proof, poa.params, ProofOfAuthority())          # header chain on a PoA network
    poa_proof = copy.deepcopy(proof)
    poa_proof["checkpoint"] = P.make_checkpoint(poa.tip) if poa.tip.signature else {}
    with pytest.raises(ValidationError):
        verify(chain, poa_proof)                                              # authority checkpoint on a PoW network
    with pytest.raises(ValidationError, match="header chain"):
        P.verify_checkpoint(proof["checkpoint"], chain.params, ProofOfWork())


# ------------------------------------------------------------------ checkpoint tampering
def _proof(k=K):
    chain = pchain()
    vid = open_vault(chain)
    advance(chain, k)
    return chain, proof_for(chain, vid, 0, k)


def test_missing_reordered_or_unlinked_headers_are_rejected():
    chain, proof = _proof()
    hs = proof["checkpoint"]["headers"]
    cases = {
        "too few": hs[:-1],
        "dropped middle": hs[:1] + hs[2:],
        "reordered": [hs[0], hs[2], hs[1], hs[3]],
        "duplicated": [hs[0], hs[1], hs[1], hs[2]],
        "too many": hs * 40,
        "empty": [],
    }
    for name, bad in cases.items():
        forged = copy.deepcopy(proof)
        forged["checkpoint"]["headers"] = copy.deepcopy(bad)
        with pytest.raises(ValidationError):
            verify(chain, forged)


def test_header_tampering_breaks_work_link_or_state_root():
    chain, proof = _proof()
    for field, value in (("state_root", "ab" * 32), ("merkle_root", "cd" * 32), ("timestamp", 1), ("meta", "x"),
                         ("prev_hash", "00" * 32), ("height", 99), ("producer", "ab" * 1312)):
        forged = copy.deepcopy(proof)
        forged["checkpoint"]["headers"][0][field] = value
        with pytest.raises(ValidationError):
            verify(chain, forged)
    forged = copy.deepcopy(proof)
    forged["checkpoint"]["headers"][1]["extra"] = 1
    with pytest.raises(ValidationError):
        verify(chain, forged)


def test_a_chain_of_unworked_headers_is_rejected_by_a_tight_target():
    """The cost of forging a checkpoint is the work at the receiver's max_target."""
    chain, proof = _proof()
    hs = proof["checkpoint"]["headers"]
    worst = max(hash_to_int(_hash(h)) for h in hs)
    assert verify(chain, proof, pow_max_target=worst)             # exactly at the bound: fine
    with pytest.raises(ValidationError, match="insufficient proof of work"):
        verify(chain, proof, pow_max_target=worst - 1)            # one notch tighter: the same headers no longer qualify
    with pytest.raises(ValidationError):
        verify(chain, proof, pow_max_target=0)


def _hash(h):
    return Block(h["height"], h["prev_hash"], h["timestamp"], h["merkle_root"], "", h["nonce"], h["meta"], (), "",
                 h["state_root"]).hash


def test_forged_state_with_cheap_work_fails_against_the_real_target():
    """An attacker fabricates a registry showing a free slot and mines headers for it at the EASY pow_limit. A receiver that
    knows the network's real (tighter) target rejects them; one that trusts pow_limit (the default) cannot tell."""
    chain = pchain(pow_limit="0000" + "f" * 60)                   # real network: 1/65536 per attempt
    vid = open_vault(chain)
    advance(chain, K)
    real = chain.next_target()
    genuine = proof_for(chain, vid)
    assert verify(chain, genuine, pow_max_target=real).vault_id == vid
    # forged chain: valid links, valid work at an EASIER target than the real one
    h, prev, forged_hs = chain.height - K, chain.blocks[chain.height - K], []
    easy = int("00ff" + "f" * 60, 16)
    blk = replace(prev, state_root="ab" * 32, transactions=())
    for i in range(K + 1):
        if i:
            blk = Block(blk.height + 1, blk.hash, blk.timestamp + 1, "cd" * 32, "", 0, "", (), "", "ab" * 32)
        assert ProofOfWork.mine(blk, easy) is not None
        forged_hs.append(blk.header())
    forged = copy.deepcopy(genuine)
    forged["checkpoint"] = {"headers": forged_hs}
    assert max(hash_to_int(_hash(x)) for x in forged_hs) > real   # (overwhelmingly) does not meet the real target
    with pytest.raises(ValidationError):
        verify(chain, forged, pow_max_target=real)


def test_checkpoint_from_the_future_is_rejected():
    chain, proof = _proof()
    last = proof["checkpoint"]["headers"][-1]["timestamp"]
    assert verify(chain, proof, now=last)
    with pytest.raises(ValidationError, match="future"):
        verify(chain, proof, now=last - chain.params.max_future_drift - 1)


# ------------------------------------------------------------------ receiver memory under PoW
def test_stale_blocks_at_the_same_height_are_not_fraud_on_pow():
    s = P.CheckpointStore()
    s.observe(10, "aa" * 32, strict=False)
    s.observe(10, "bb" * 32, strict=False)                        # ordinary stale block
    assert s.height == 10 and s.hash == "aa" * 32
    with pytest.raises(ValidationError, match="conflicting"):
        s.observe(10, "bb" * 32)                                   # PoA keeps the strict rule
    s.observe_target(1 << 200)
    assert s.pow_max_target == 1 << 200
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValidationError):
            s.observe_target(bad)


def test_older_state_than_the_one_already_seen_is_rejected_on_pow():
    chain = pchain()
    vid = open_vault(chain)
    advance(chain, K)
    old = proof_for(chain, vid)
    advance(chain, 2)
    new = proof_for(chain, vid)
    store = P.CheckpointStore()
    vs = verify(chain, new, min_checkpoint_height=store.min_height())
    store.observe(vs.checkpoint_height, vs.checkpoint_hash, strict=False)
    with pytest.raises(ValidationError, match="older"):
        verify(chain, old, min_checkpoint_height=store.min_height())


# ------------------------------------------------------------------ end to end: offline note payment on PoW
def test_offline_payment_end_to_end_on_a_pow_network():
    chain = pchain()
    signer = N.SoftwareSigner(pqkey(901))
    vid = open_vault(chain, caps=(30 * AULN,), ttl=8, slot_keys=[signer.public_hex])
    advance(chain, K)
    chash = chain_id_hash(chain.params.chain_id)
    bob = N.SoftwareSigner(pqkey(902))
    leaf = N.NoteOutput(30 * AULN, N.KIND_NOTE, N.owner_commitment(bob.key_type, bob.public_key))
    hop = N.spend_root(chain_hash=chash, vault_id=vid, slot=0, cap=30 * AULN, outputs=[leaf],
                       request_id=b"\x05" * 16, signer=signer)
    pay = N.OfflinePayment(proof_for(chain, vid, 0), 0, (hop,), 0)
    store = P.CheckpointStore()
    store.observe_anchor(chain.height, chain.tip.hash, chain.next_target())
    v = OfflineVerifier(chain.params, ProofOfWork(), roots=[], checkpoints=store,
                        policy=ReceiverPolicy(min_margin_blocks=1, pow_confirmations=K, max_value_software=100))
    now = chain.tip.timestamp
    res = v.verify(pay, now=now, my_key=(bob.key_type, bob.public_key))
    assert res.value == 30 * AULN and res.depth == 1 and res.level == "software"
    assert res.checkpoint_height == chain.height - K
    v.accept(res)
    # a receiver demanding more confirmations than the payer's proof carries refuses it
    strict = OfflineVerifier(chain.params, ProofOfWork(), roots=[],
                             policy=ReceiverPolicy(min_margin_blocks=1, pow_confirmations=K + 2, max_value_software=100))
    with pytest.raises(ValidationError, match="at least"):
        strict.verify(pay, now=now, my_key=(bob.key_type, bob.public_key))
