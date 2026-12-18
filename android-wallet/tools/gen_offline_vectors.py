"""Generates offline-module cross-language vectors from the Python reference.

    PYTHONPATH=. python android-wallet/tools/gen_offline_vectors.py android-wallet/app/src/test/resources/offline_core_vectors.json

The Kotlin core/offline package verifies these artefacts byte for byte (signatures, proofs, payloads).
"""
import copy
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from auleon.blockchain import state_root as SR  # noqa: E402
from auleon.blockchain.chain import Chain  # noqa: E402
from auleon.blockchain.genesis import GenesisConfig  # noqa: E402
from auleon.blockchain.params import ChainParams  # noqa: E402
from auleon.consensus.poa import ProofOfAuthority  # noqa: E402
from auleon.consensus.pow import ProofOfWork  # noqa: E402
from auleon.crypto.keys import KeyPair  # noqa: E402
from auleon.offline import note as N  # noqa: E402
from auleon.offline import proofs as P  # noqa: E402
from auleon.offline.hardware_sim import SimulatedRoot  # noqa: E402
from auleon.offline.voucher import Voucher, chain_id_hash  # noqa: E402
from auleon.wallet.vault_builder import build_vault_open  # noqa: E402

AULN = 10 ** 8
T0 = 1_700_000_000
NOW = T0 + 10_000
VECTOR_NOW = NOW + 10
R = [bytes([i]) * 16 for i in range(1, 12)]


def kp(n):
    return KeyPair(bytes([n]) * 32)


def make_params(chain_id="auln-testnet-1", **over):
    base = dict(chain_id=chain_id, name="AuLEØN", symbol="AULN", decimals=8,
                max_supply=100_000_000 * AULN, block_reward=50 * AULN, halving_interval=210_000,
                min_fee=1000, min_fee_per_byte=0, authorities=(), vault_ttl_min_blocks=2,
                vault_ttl_max_blocks=50, claim_window_blocks=4, target_block_time=5)
    base.update(over)
    return ChainParams(**base)


def make_poa_chain(params, alice, producer):
    cfg = GenesisConfig(params, T0, ((alice.address, 5_000_000 * AULN),))
    return Chain(cfg, ProofOfAuthority(), clock=lambda: NOW)


def mine_poa(chain, producer, txs=()):
    b = chain.create_block(producer.public_hex, producer.address, list(txs))
    chain.consensus.seal(b, producer)
    chain.add_block(b)
    return b


def mine_pow(chain, reward_address, txs=()):
    b = chain.create_block("", reward_address, list(txs))
    target = chain.consensus.next_target(chain.tip, chain.params, chain)
    assert ProofOfWork.mine(b, target) is not None
    chain.add_block(b)
    return b


def out_note(value, h):
    return N.NoteOutput(value, N.KIND_NOTE, N.owner_commitment(h.key_type, h.public_key))


def out_addr(value, address):
    return N.NoteOutput(value, N.KIND_ADDRESS, N.address_owner(address))


def commit_signer(s):
    return N.owner_commitment(s.key_type, s.public_key)


def signer_hex(s):
    return {"key_type": s.key_type, "pubkey": s.public_key.hex(),
            "attestation": s.attestation}


def payment_case(pay, *, my_key=None, my_address=None, request_id=None, expected=None, **extra):
    d = {"payment": pay.to_dict() if isinstance(pay, N.OfflinePayment) else pay,
         "now": VECTOR_NOW, "request_id": request_id.hex() if request_id is not None else None}
    if my_key is not None:
        d["my_key"] = {"key_type": my_key[0], "pubkey": my_key[1].hex()}
    if my_address is not None:
        d["my_address"] = my_address
    if expected is not None:
        d["expected"] = expected
    d.update(extra)
    return d


def main(out_path):
    producer, alice = kp(1), kp(2)
    bob_addr_key, carol_addr_key = kp(3), kp(4)
    device_key = kp(9)

    params = make_params(authorities=(producer.public_hex,))
    chain = make_poa_chain(params, alice, producer)

    root = SimulatedRoot(seed=b"\x42" * 32)
    alice_hw = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xa1" * 32)
    slot_key0 = alice_hw.generate_key("mldsa44", b"\x10" * 16)
    slot_key1 = alice_hw.generate_key("mldsa44", b"\x11" * 16)

    vault_tx = build_vault_open(
        alice, chain.utxo.utxos_for(alice.address), device_key, (30 * AULN, 30 * AULN), 100, 8,
        alice.address, params, slot_keys=[slot_key0.public_hex, slot_key1.public_hex])
    mine_poa(chain, producer, [vault_tx])
    vid = vault_tx.txid
    chash = chain_id_hash(params.chain_id)
    proof0 = P.build_vault_proof(chain, vid, 0)
    proof1 = P.build_vault_proof(chain, vid, 1)

    bob_dev = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xb1" * 32)
    carlos_dev = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xb2" * 32)
    dave_dev = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xb3" * 32)
    erin_dev = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xb4" * 32)
    bob_hw = bob_dev.generate_key("mldsa44", R[0])
    carlos_hw = carlos_dev.generate_key("mldsa44", R[1])
    dave_hw = dave_dev.generate_key("mldsa44", R[2])
    erin_hw = erin_dev.generate_key("mldsa44", R[3])
    change_hw = bob_dev.generate_key("mldsa44", R[1])

    t1 = N.spend_root(chain_hash=chash, vault_id=vid, slot=0, cap=30 * AULN,
                      outputs=[out_note(30 * AULN, bob_hw)], request_id=R[0], signer=slot_key0)
    t2 = N.spend_output(t1, 0, outputs=[out_note(10 * AULN, carlos_hw), out_note(20 * AULN, change_hw)],
                        request_id=R[1], signer=bob_hw)
    t3 = N.spend_output(t2, 0, outputs=[out_note(10 * AULN, dave_hw)], request_id=R[2], signer=carlos_hw)
    t4 = N.spend_output(t3, 0, outputs=[out_note(10 * AULN, erin_hw)], request_id=R[3], signer=dave_hw)

    pay1 = N.OfflinePayment(proof0, 0, (t1,), 0)
    pay2 = N.OfflinePayment(proof0, 0, (t1, t2), 0)
    pay3 = N.OfflinePayment(proof0, 0, (t1, t2, t3), 0)
    pay4 = N.OfflinePayment(proof0, 0, (t1, t2, t3, t4), 0)

    t_addr = N.spend_root(chain_hash=chash, vault_id=vid, slot=1, cap=30 * AULN,
                          outputs=[out_addr(30 * AULN, bob_addr_key.address)],
                          request_id=R[4], signer=slot_key1)
    pay_addr = N.OfflinePayment(proof1, 1, (t_addr,), 0)

    # --- chain B: software slots (cap test + local double spend + software depth) ---
    params_b = make_params(authorities=(producer.public_hex,))
    chain_b = make_poa_chain(params_b, alice, producer)
    soft_slot0 = N.SoftwareSigner(kp(0x51))
    soft_slot1 = N.SoftwareSigner(kp(0x52))
    vault_b_tx = build_vault_open(
        alice, chain_b.utxo.utxos_for(alice.address), device_key, (6 * AULN, 4 * AULN), 100, 8,
        alice.address, params_b, slot_keys=[soft_slot0.public_hex, soft_slot1.public_hex])
    mine_poa(chain_b, producer, [vault_b_tx])
    vid_b = vault_b_tx.txid
    proof_b0 = P.build_vault_proof(chain_b, vid_b, 0)
    proof_b1 = P.build_vault_proof(chain_b, vid_b, 1)
    bob_soft_a = N.SoftwareSigner(kp(0x61))
    bob_soft_b = N.SoftwareSigner(kp(0x62))
    carlos_soft = N.SoftwareSigner(kp(0x63))
    pay_b_cap = N.OfflinePayment(proof_b0, 0, (N.spend_root(
        chain_hash=chash, vault_id=vid_b, slot=0, cap=6 * AULN,
        outputs=[out_note(6 * AULN, bob_soft_a)], request_id=R[0], signer=soft_slot0),), 0)
    hop_b_a = N.spend_root(chain_hash=chash, vault_id=vid_b, slot=1, cap=4 * AULN,
                           outputs=[out_note(4 * AULN, bob_soft_a)], request_id=R[0], signer=soft_slot1)
    hop_b_b = N.spend_root(chain_hash=chash, vault_id=vid_b, slot=1, cap=4 * AULN,
                           outputs=[out_note(4 * AULN, bob_soft_b)], request_id=R[1], signer=soft_slot1)
    pay_b_a = N.OfflinePayment(proof_b1, 1, (hop_b_a,), 0)
    pay_b_b = N.OfflinePayment(proof_b1, 1, (hop_b_b,), 0)
    hop_b_a2 = N.spend_output(hop_b_a, 0, outputs=[out_note(4 * AULN, carlos_soft)],
                              request_id=R[2], signer=bob_soft_a)
    pay_b_2hop = N.OfflinePayment(proof_b1, 1, (hop_b_a, hop_b_a2), 0)

    # --- chain C: vault marked fraudulent ---
    chain_c = make_poa_chain(make_params(authorities=(producer.public_hex,)), alice, producer)
    fraud_hw_dev = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xc1" * 32)
    fraud_slot_key = fraud_hw_dev.generate_key("mldsa44", b"\x20" * 16)
    vault_c_tx = build_vault_open(
        alice, chain_c.utxo.utxos_for(alice.address), device_key, (10 * AULN,), 100, 8,
        alice.address, chain_c.params, slot_keys=[fraud_slot_key.public_hex])
    mine_poa(chain_c, producer, [vault_c_tx])
    vid_c = vault_c_tx.txid
    vcopy = copy.deepcopy(chain_c.get_vault(vid_c))
    vcopy.fraud = True
    chain_c.vaults.put(vcopy)
    mine_poa(chain_c, producer, [])
    proof_c = P.build_vault_proof(chain_c, vid_c, 0)
    fraud_bob = root.provision("strongbox", not_before=T0, not_after=T0 + 10 ** 7, seed=b"\xc2" * 32) \
        .generate_key("mldsa44", R[6])
    hop_c = N.spend_root(chain_hash=chash, vault_id=vid_c, slot=0, cap=10 * AULN,
                         outputs=[out_note(10 * AULN, fraud_bob)], request_id=R[6], signer=fraud_slot_key)
    pay_c = N.OfflinePayment(proof_c, 0, (hop_c,), 0)

    # --- PoW chain D ---
    params_pow = make_params(
        chain_id="auln-pow-1", authorities=(), consensus="pow", pow_limit="f" * 64,
        pow_retarget_interval=144, coinbase_maturity=0)
    cfg_pow = GenesisConfig(params_pow, T0, ((alice.address, 1000 * AULN),))
    chain_pow = Chain(cfg_pow, ProofOfWork(), clock=lambda: NOW)
    pow_slot_key = N.SoftwareSigner(kp(0x71))
    vault_pow_tx = build_vault_open(
        alice, chain_pow.utxo.utxos_for(alice.address), device_key, (4 * AULN,), 100, 8,
        alice.address, params_pow, slot_keys=[pow_slot_key.public_hex])
    mine_pow(chain_pow, producer.address, [vault_pow_tx])
    vid_pow = vault_pow_tx.txid
    for _ in range(6):
        mine_pow(chain_pow, producer.address)
    proof_pow = P.build_vault_proof(chain_pow, vid_pow, 0, confirmations=6)
    chash_pow = chain_id_hash(params_pow.chain_id)
    hop_pow = N.spend_root(chain_hash=chash_pow, vault_id=vid_pow, slot=0, cap=4 * AULN,
                           outputs=[out_addr(4 * AULN, bob_addr_key.address)], request_id=R[0],
                           signer=pow_slot_key)
    pay_pow = N.OfflinePayment(proof_pow, 0, (hop_pow,), 0)

    # --- voucher ---
    voucher = Voucher.issue(device_key, params.chain_id, vid, 0, 7 * AULN, bob_addr_key.address, R[0])

    # --- offline transaction format sample ---
    sample_tx = N.OfflineTx(
        chain_hash=b"\x01" * 32, vault_id="ab" * 32, input_note=b"\x11" * 32, input_value=100,
        outputs=(N.NoteOutput(60, N.KIND_NOTE, b"\x22" * 32),
                 N.NoteOutput(40, N.KIND_ADDRESS, N.address_owner(bob_addr_key.address))),
        request_id=b"\x07" * 16)

    data = {
        "chain_id": params.chain_id,
        "params": params.to_dict(),
        "now": VECTOR_NOW,
        "poa": {
            "producer_pub": producer.public_hex,
            "producer_address": producer.address,
            "alice_pub": alice.public_hex,
            "alice_address": alice.address,
            "device_pub": device_key.public_hex,
            "device_seed": device_key.seed.hex(),
            "vault_open": vault_tx.to_dict(),
            "vault_open_txid": vid,
            "slot_key0_pub": slot_key0.public_hex,
            "slot_key1_pub": slot_key1.public_hex,
            "slot_key0_commitment": commit_signer(slot_key0).hex(),
            "slot_key1_commitment": commit_signer(slot_key1).hex(),
            "root_pub": root.public_key.hex(),
            "proof_slot0": proof0,
            "proof_slot1": proof1,
            "proof_slot0_expected": {
                "vault_id": vid, "slot": 0, "cap": 30 * AULN, "collateral_left": 30 * AULN,
                "paid": 0, "claimed": False, "compensated": 0, "slot_key": commit_signer(slot_key0).hex(),
                "device_key": device_key.public_hex, "key_type": "mldsa44",
                "refund_address": alice.address, "opened_height": 1, "expires_height": 9,
                "state": "OPEN", "fraud": False, "checkpoint_height": 1,
                "checkpoint_hash": chain.tip.hash, "checkpoint_timestamp": chain.tip.timestamp,
                "tip_height": 1, "tip_timestamp": chain.tip.timestamp, "confirmations": 0,
            },
            "payments": {
                "one_hop": payment_case(pay1, my_key=(bob_hw.key_type, bob_hw.public_key), request_id=R[0],
                    expected={"status": "RECEIVED_OFFLINE", "depth": 1, "level": "hardware",
                              "value": 30 * AULN, "leaf_kind": N.KIND_NOTE,
                              "hop_levels": ["hardware"], "request_id": R[0].hex(),
                              "txids": [t1.tx.txid.hex()], "vault_id": vid, "slot": 0}),
                "two_hops": payment_case(pay2, my_key=(carlos_hw.key_type, carlos_hw.public_key), request_id=R[1],
                    expected={"depth": 2, "level": "hardware", "value": 10 * AULN,
                              "hop_levels": ["hardware", "hardware"],
                              "txids": [t1.tx.txid.hex(), t2.tx.txid.hex()]}),
                "three_hops": payment_case(pay3, my_key=(dave_hw.key_type, dave_hw.public_key), request_id=R[2],
                    expected={"depth": 3, "level": "hardware", "value": 10 * AULN,
                              "hop_levels": ["hardware", "hardware", "hardware"]}),
                "four_hops_rejected": payment_case(pay4, my_key=(erin_hw.key_type, erin_hw.public_key), request_id=R[3],
                    expect_error="depth 4 above the maximum of 3 for hardware level"),
                "address_leaf": payment_case(pay_addr, my_address=bob_addr_key.address, request_id=R[4],
                    expected={"depth": 1, "level": "hardware", "value": 30 * AULN,
                              "leaf_kind": N.KIND_ADDRESS}),
                "expired_margin": payment_case(pay1, my_key=(bob_hw.key_type, bob_hw.public_key), request_id=R[0],
                    now=VECTOR_NOW + 5 * 10_000, expect_error="little time left to settle (insufficient margin)"),
            },
            "software": {
                "proof_slot0": proof_b0, "proof_slot1": proof_b1, "vault_id": vid_b,
                "cap_payment": payment_case(pay_b_cap, my_key=(bob_soft_a.key_type, bob_soft_a.public_key),
                    request_id=R[0], expect_error="value above the software level cap"),
                "double_spend_a": payment_case(pay_b_a, my_key=(bob_soft_a.key_type, bob_soft_a.public_key),
                    request_id=R[0], expected={"depth": 1, "level": "software", "value": 4 * AULN}),
                "double_spend_b": payment_case(pay_b_b, my_key=(bob_soft_b.key_type, bob_soft_b.public_key),
                    request_id=R[1]),
                "two_hops_rejected": payment_case(pay_b_2hop, my_key=(carlos_soft.key_type, carlos_soft.public_key),
                    request_id=R[2], expect_error="depth 2 above the maximum of 1 for software level"),
            },
            "fraud": {
                "proof": proof_c, "vault_id": vid_c, "payment": pay_c.to_dict(),
                "my_key": {"key_type": fraud_bob.key_type, "pubkey": fraud_bob.public_key.hex()},
                "request_id": R[6].hex(), "expect_error": "vault marked as fraudulent",
            },
        },
        "voucher": {
            "device_seed": device_key.seed.hex(), "device_pub": device_key.public_hex,
            "chain_id": params.chain_id, "vault_id": vid, "slot": 0, "amount": 7 * AULN,
            "receiver_address": bob_addr_key.address, "receiver_hash": voucher.receiver_hash.hex(),
            "request_id": R[0].hex(),
            "body": voucher.body().hex(), "bytes": voucher.to_bytes().hex(),
            "signature": voucher.signature.hex(), "hash": voucher.hash,
            "signing_message": voucher.signing_message().hex(),
            "receiver_address_from_hash": voucher.receiver_address,
            "claim_payload": {"voucher": voucher.to_bytes().hex()},
        },
        "offline_tx": {
            "bytes": sample_tx.to_bytes().hex(), "txid": sample_tx.txid.hex(),
            "signing_message": sample_tx.signing_message().hex(),
            "root_note_id": N.root_note_id("ab" * 32, 0).hex(),
            "child_note_id": N.child_note_id(sample_tx.txid, 0).hex(),
            "owner_commitment": N.owner_commitment("mldsa44", bob_addr_key.public_key).hex(),
            "address_owner": N.address_owner(bob_addr_key.address).hex(),
            "root_note_id_vault": N.root_note_id(vid, 0).hex(),
            "bob_address_pub": bob_addr_key.public_hex,
            "bob_address": bob_addr_key.address,
            "t1_bytes": t1.tx.to_bytes().hex(), "t1_txid": t1.tx.txid.hex(),
            "t1_signing_message": t1.tx.signing_message().hex(),
        },
        "note_claim_payload": {
            "vault_id": vid, "slot": 1, "leaf": 0,
            "hops": [{"tx": h.tx.to_bytes().hex(), "key_type": h.key_type, "pubkey": h.pubkey.hex(),
                      "sig": h.signature.hex()} for h in pay_addr.hops],
        },
        "pow": {
            "params": params_pow.to_dict(),
            "vault_id": vid_pow,
            "proof": proof_pow,
            "expected": {"vault_id": vid_pow, "slot": 0, "cap": 4 * AULN,
                         "checkpoint_height": 1, "tip_height": 7, "confirmations": 6,
                         "checkpoint_hash": chain_pow.blocks[1].hash,
                         "tip_hash": chain_pow.tip.hash,
                         "checkpoint_timestamp": chain_pow.blocks[1].timestamp,
                         "tip_timestamp": chain_pow.tip.timestamp},
            "now": chain_pow.tip.timestamp,
            "payment": pay_pow.to_dict(),
            "my_address": bob_addr_key.address,
            "request_id": R[0].hex(),
        },
    }
    with open(out_path, "w") as f:
        json.dump(data, f, indent=1)
    print(f"offline vectors written to {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "android-wallet/app/src/test/resources/offline_core_vectors.json"))
