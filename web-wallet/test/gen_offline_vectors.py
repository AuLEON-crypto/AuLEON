"""Generates cross-language offline-payment vectors from the Python reference code.

    PYTHONPATH=. python web-wallet/test/gen_offline_vectors.py web-wallet/test/offline_vectors.json

Run from the repository root. The web wallet tests compare its JS implementation against these vectors.
"""
import json
import sys

from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig
from auleon.blockchain.params import ChainParams
from auleon.consensus.poa import ProofOfAuthority
from auleon.consensus.pow import ProofOfWork
from auleon.crypto.keys import KeyPair
from auleon.offline import note as N
from auleon.offline import proofs as P
from auleon.offline.hardware_sim import SimulatedRoot
from auleon.offline.verifier import OfflineVerifier, ReceiverPolicy
from auleon.offline.voucher import Voucher, chain_id_hash
from auleon.wallet.vault_builder import build_vault_open

AULN = 10**8
T0 = 1_700_000_000
NOW = T0 + 10_000


def kp(n):
    return KeyPair(bytes([n]) * 32)


def poa_params(producer):
    return ChainParams(
        chain_id="auln-testnet-1", name="AuLEØN", symbol="AULN", decimals=8,
        max_supply=100_000_000 * AULN, block_reward=50 * AULN, halving_interval=210_000,
        min_fee=1000, min_fee_per_byte=0, authorities=(producer.public_hex,),
        vault_ttl_min_blocks=2, vault_ttl_max_blocks=20, claim_window_blocks=4,
        target_block_time=5,
    )


def pow_params():
    return ChainParams(
        chain_id="auln-pow-vector", name="AuLEØN PoW", symbol="AULN", decimals=8,
        max_supply=100_000_000 * AULN, block_reward=50 * AULN, halving_interval=210_000,
        min_fee=1000, min_fee_per_byte=0, authorities=(), consensus="pow",
        pow_limit="00ff" + "f" * 60, pow_retarget_interval=1000,
        vault_ttl_min_blocks=2, vault_ttl_max_blocks=20, claim_window_blocks=4,
        target_block_time=5,
    )


def make_chain(params, alice):
    cfg = GenesisConfig(params, T0, ((alice.address, 5_000_000 * AULN),))
    return Chain(cfg, ProofOfAuthority(), clock=lambda: NOW)


def mine(chain, producer, txs=()):
    b = chain.create_block(producer.public_hex, producer.address, list(txs))
    chain.consensus.seal(b, producer)
    chain.add_block(b)
    return b


def mine_pow(chain, reward_to, txs=()):
    b = chain.create_block("", reward_to, list(txs))
    target = chain.next_target()
    assert ProofOfWork.mine(b, target) is not None
    chain.add_block(b)
    return b


def compact_block(b):
    d = b.header()
    d["signature"] = b.signature
    txs = []
    for t in b.transactions:
        if t.kind == "transfer":
            continue
        td = t.to_dict()
        td["inputs"] = [{"txid": i["txid"], "index": i["index"], "pubkey": i["pubkey"]} for i in td["inputs"]]
        txs.append(td)
    d["transactions"] = txs
    return d


def main(out):
    producer, alice, bob, carol, mallory = kp(1), kp(2), kp(3), kp(4), kp(5)
    device = kp(9)
    slot0, slot1 = kp(0x31), kp(0x32)
    hw_slot_seed = b"\x51" * 32
    params = poa_params(producer)
    chain = make_chain(params, alice)
    A = lambda n: n * AULN

    # block 1: transferable-note vault (2 slots with slot keys)
    tx_note = build_vault_open(alice, chain.utxo.utxos_for(alice.address), device, (A(30), A(10)), 100, 8,
                               alice.address, params, slot_keys=[slot0.public_hex, slot1.public_hex])
    mine(chain, producer, [tx_note])
    vid_note = tx_note.txid

    # block 2: voucher vault (no slot keys)
    tx_voucher = build_vault_open(alice, chain.utxo.utxos_for(alice.address), device, (A(10),), 100, 8,
                                  alice.address, params)
    mine(chain, producer, [tx_voucher])
    vid_voucher = tx_voucher.txid

    # block 3: hardware-attested note vault
    root = SimulatedRoot(seed=b"\x42" * 32)
    alice_hw = root.provision("strongbox", not_before=T0, not_after=T0 + 10**7)
    hw_slot = alice_hw.generate_key("mldsa44", bytes(16), single_use=True)
    tx_hw = build_vault_open(alice, chain.utxo.utxos_for(alice.address), device, (A(20),), 100, 8,
                             alice.address, params, slot_keys=[hw_slot.public_hex])
    mine(chain, producer, [tx_hw])
    vid_hw = tx_hw.txid

    # block 4: empty (gives depth)
    mine(chain, producer)
    height = chain.height
    now = chain.tip.timestamp

    proof_note = P.build_vault_proof(chain, vid_note, 0)
    proof_voucher = P.build_vault_proof(chain, vid_voucher, 0)
    proof_hw = P.build_vault_proof(chain, vid_hw, 0)

    # voucher issued to Bob by the device key
    req_v = b"\x11" * 16
    voucher = Voucher.issue(device, params.chain_id, vid_voucher, 0, A(7), bob.address, req_v)

    # software note payment 1 hop (Alice -> Bob) and 2 hops (Bob -> Carlos)
    R = [bytes([i]) * 16 for i in range(1, 12)]
    soft_slot0 = N.SoftwareSigner(slot0)
    soft_bob = N.SoftwareSigner(bob)
    soft_carol = N.SoftwareSigner(carol)
    chash = chain_id_hash(params.chain_id)
    t1 = N.spend_root(chain_hash=chash, vault_id=vid_note, slot=0, cap=A(30), request_id=R[0],
                      signer=soft_slot0, outputs=[N.NoteOutput(A(30), N.KIND_NOTE, N.owner_commitment("mldsa44", bob.public_key))])
    pay1 = N.OfflinePayment(proof_note, 0, (t1,), 0)
    t2 = N.spend_output(t1, 0, request_id=R[1], signer=soft_bob,
                        outputs=[N.NoteOutput(A(10), N.KIND_NOTE, N.owner_commitment("mldsa44", carol.public_key)),
                                 N.NoteOutput(A(20), N.KIND_NOTE, N.owner_commitment("mldsa44", bob.public_key))])
    pay2 = N.OfflinePayment(proof_note, 0, (t1, t2), 0)

    # hardware payment 2 hops: slot key is hardware, Bob's key is hardware with challenge = t1.request_id
    bob_hw = root.provision("strongbox", not_before=T0, not_after=T0 + 10**7)
    bob_hw_key = bob_hw.generate_key("mldsa44", R[0], single_use=True)
    hw_t1b = N.spend_root(chain_hash=chash, vault_id=vid_hw, slot=0, cap=A(20), request_id=R[0], signer=hw_slot,
                          outputs=[N.NoteOutput(A(20), N.KIND_NOTE, N.owner_commitment("mldsa44", bob_hw_key.public_key))])
    hw_t2 = N.spend_output(hw_t1b, 0, request_id=R[1], signer=bob_hw_key,
                           outputs=[N.NoteOutput(A(20), N.KIND_NOTE, N.owner_commitment("mldsa44", carol.public_key))])
    pay_hw = N.OfflinePayment(proof_hw, 0, (hw_t1b, hw_t2), 0)

    # sample binary offline transaction (format vector)
    sample_addr = kp(3).address
    sample_tx = N.OfflineTx(
        chain_hash=b"\x01" * 32, vault_id="ab" * 32, input_note=b"\x11" * 32, input_value=100,
        outputs=(N.NoteOutput(60, N.KIND_NOTE, b"\x22" * 32),
                 N.NoteOutput(40, N.KIND_ADDRESS, N.address_owner(sample_addr))),
        request_id=b"\x07" * 16,
    )

    # PoW chain and proof
    pparams = pow_params()
    pchain = Chain(GenesisConfig(pparams, T0, ((alice.address, 5_000_000 * AULN),)), ProofOfWork(), clock=lambda: NOW)
    ptx = build_vault_open(alice, pchain.utxo.utxos_for(alice.address), device, (A(30),), 100, 8,
                           alice.address, pparams, slot_keys=[slot0.public_hex])
    mine_pow(pchain, producer.address, [ptx])
    for _ in range(3):
        mine_pow(pchain, producer.address)
    pproof = P.build_vault_proof(pchain, ptx.txid, 0, confirmations=3)

    # expected verifier outputs
    verifier = OfflineVerifier(params, ProofOfAuthority(), roots=[root.public_key],
                               policy=ReceiverPolicy(min_margin_blocks=1, max_value_software=100))
    v1 = verifier.verify(pay1, now=now, my_key=("mldsa44", bob.public_key), request_id=R[0])
    verifier2 = OfflineVerifier(params, ProofOfAuthority(), roots=[root.public_key],
                                policy=ReceiverPolicy(min_margin_blocks=1, max_hops_software=2, max_value_software=100))
    v2 = verifier2.verify(pay2, now=now, my_key=("mldsa44", carol.public_key), request_id=R[1])
    vhw = OfflineVerifier(params, ProofOfAuthority(), roots=[root.public_key],
                          policy=ReceiverPolicy(min_margin_blocks=1)).verify(
        pay_hw, now=now, my_key=("mldsa44", carol.public_key), request_id=R[1])
    vproof = P.verify_vault_proof(proof_voucher, params, ProofOfAuthority())
    deadline_v = vproof.expires_height + params.claim_window_blocks - vproof.checkpoint_height

    def vs_dict(vs):
        return {
            "vault_id": vs.vault_id, "slot": vs.slot, "cap": vs.cap, "collateral_left": vs.collateral_left,
            "paid": vs.paid, "claimed": vs.claimed, "compensated": vs.compensated, "slot_key": vs.slot_key,
            "device_key": vs.device_key, "key_type": vs.key_type, "refund_address": vs.refund_address,
            "opened_height": vs.opened_height, "expires_height": vs.expires_height, "state": vs.state,
            "fraud": vs.fraud, "checkpoint_height": vs.checkpoint_height, "checkpoint_hash": vs.checkpoint_hash,
            "checkpoint_timestamp": vs.checkpoint_timestamp, "tip_height": vs.tip_height,
            "tip_timestamp": vs.tip_timestamp, "confirmations": vs.confirmations,
        }

    data = {
        "chain_id": params.chain_id,
        "chain_id_hash": chash.hex(),
        "now": now,
        "params": params.to_dict(),
        "keys": {
            "producer": {"seed": producer.seed.hex(), "pub": producer.public_hex, "address": producer.address},
            "alice": {"seed": alice.seed.hex(), "pub": alice.public_hex, "address": alice.address},
            "bob": {"seed": bob.seed.hex(), "pub": bob.public_hex, "address": bob.address},
            "carol": {"seed": carol.seed.hex(), "pub": carol.public_hex, "address": carol.address},
            "mallory": {"seed": mallory.seed.hex(), "pub": mallory.public_hex, "address": mallory.address},
            "device": {"seed": device.seed.hex(), "pub": device.public_hex, "address": device.address},
            "slot0": {"seed": slot0.seed.hex(), "pub": slot0.public_hex, "address": slot0.address},
            "slot1": {"seed": slot1.seed.hex(), "pub": slot1.public_hex, "address": slot1.address},
        },
        "vaults": {
            "note": {"vault_id": vid_note, "caps": [A(30), A(10)], "slot_keys": [slot0.public_hex, slot1.public_hex]},
            "voucher": {"vault_id": vid_voucher, "caps": [A(10)], "slot_keys": []},
            "hw": {"vault_id": vid_hw, "caps": [A(20)], "slot_keys": [hw_slot.public_hex]},
        },
        "proofs": {
            "note": proof_note,
            "voucher": proof_voucher,
            "hw": proof_hw,
            "expected_note": vs_dict(P.verify_vault_proof(proof_note, params, ProofOfAuthority())),
            "expected_voucher": vs_dict(P.verify_vault_proof(proof_voucher, params, ProofOfAuthority())),
        },
        "voucher": {
            "hex": voucher.to_bytes().hex(), "body": voucher.body().hex(), "hash": voucher.hash,
            "signing_message": voucher.signing_message().hex(), "receiver_address": voucher.receiver_address,
            "receiver_hash": voucher.receiver_hash.hex(), "request_id": voucher.request_id.hex(),
            "vault_id": vid_voucher, "slot": 0, "amount": A(7),
        },
        "note_tx": {
            "chain_hash": "01" * 32, "vault_id": "ab" * 32, "input_note": "11" * 32, "input_value": 100,
            "outputs": [[60, N.KIND_NOTE, "22" * 32], [40, N.KIND_ADDRESS, N.address_owner(sample_addr).hex()]],
            "request_id": "07" * 16, "hex": sample_tx.to_bytes().hex(), "txid": sample_tx.txid.hex(),
            "signing_message": sample_tx.signing_message().hex(),
        },
        "note_payment_1hop": {
            "payment": pay1.to_dict(), "request_id": R[0].hex(), "my_pubkey": bob.public_hex,
            "expected": {
                "status": v1.status, "vault_id": v1.vault_id, "slot": v1.slot, "depth": v1.depth,
                "level": v1.level, "hop_levels": list(v1.hop_levels), "value": v1.value,
                "leaf_kind": v1.leaf_kind, "request_id": v1.request_id, "txids": list(v1.txids),
                "deadline_blocks": v1.deadline_blocks, "checkpoint_height": v1.checkpoint_height,
                "checkpoint_hash": v1.checkpoint_hash,
            },
        },
        "note_payment_2hop": {
            "payment": pay2.to_dict(), "request_id": R[1].hex(), "my_pubkey": carol.public_hex,
            "expected": {
                "status": v2.status, "vault_id": v2.vault_id, "slot": v2.slot, "depth": v2.depth,
                "level": v2.level, "hop_levels": list(v2.hop_levels), "value": v2.value,
                "leaf_kind": v2.leaf_kind, "request_id": v2.request_id, "txids": list(v2.txids),
                "deadline_blocks": v2.deadline_blocks, "checkpoint_height": v2.checkpoint_height,
                "checkpoint_hash": v2.checkpoint_hash,
            },
        },
        "note_payment_hardware": {
            "payment": pay_hw.to_dict(), "request_id": R[1].hex(), "my_pubkey": carol.public_hex,
            "root_pubkey": root.public_key.hex(),
            "expected": {
                "status": vhw.status, "vault_id": vhw.vault_id, "slot": vhw.slot, "depth": vhw.depth,
                "level": vhw.level, "hop_levels": list(vhw.hop_levels), "value": vhw.value,
                "leaf_kind": vhw.leaf_kind, "request_id": vhw.request_id, "txids": list(vhw.txids),
                "deadline_blocks": vhw.deadline_blocks, "checkpoint_height": vhw.checkpoint_height,
                "checkpoint_hash": vhw.checkpoint_hash,
            },
        },
        "voucher_payment": {
            "voucher": voucher.to_bytes().hex(), "proof": proof_voucher, "my_address": bob.address,
            "request_id": req_v.hex(), "expected_amount": A(7),
            "expected": {"status": "RECEIVED_OFFLINE", "vault_id": vid_voucher, "slot": 0, "depth": 1,
                         "level": "software", "value": A(7), "request_id": req_v.hex(),
                         "voucher_hash": voucher.hash, "deadline_blocks": deadline_v,
                         "checkpoint_height": vproof.checkpoint_height, "checkpoint_hash": vproof.checkpoint_hash},
        },
        "attestation": {
            "root_pubkey": root.public_key.hex(),
            "attestation": hw_slot.attestation,
            "device_id": __import__("hashlib").sha256(bytes.fromhex(hw_slot.attestation["device"]["device_pubkey"])).hexdigest(),
            "now": now,
        },
        "chain_view": {
            "params": params.to_dict(),
            "blocks": [compact_block(b) for b in chain.blocks],
        },
        "pow": {
            "params": pparams.to_dict(),
            "proof": pproof,
            "confirmations": 3,
            "now": pchain.tip.timestamp,
            "vault_id": ptx.txid,
            "anchor": {"height": pchain.height, "hash": pchain.tip.hash},
            "expected": vs_dict(P.verify_vault_proof(pproof, pparams, ProofOfWork(), pow_confirmations=3,
                                                     now=pchain.tip.timestamp,
                                                     pow_max_target=pchain.next_target(),
                                                     anchor=(pchain.height, pchain.tip.hash))),
            "chain_view": {"params": pparams.to_dict(), "blocks": [compact_block(b) for b in pchain.blocks]},
        },
    }
    with open(out, "w") as f:
        json.dump(data, f, indent=1)
    print(f"offline vectors written to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "offline_vectors.json")
