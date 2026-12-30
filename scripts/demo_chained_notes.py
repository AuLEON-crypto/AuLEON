"""Demo (A2): CHAINED offline payment with simulated hardware.

    PYTHONPATH=. python scripts/demo_chained_notes.py

Alice -> Bob -> Carlos -> Dave with no network, each receiver verifying locally. The hardware is SIMULATED (see
docs/security-assumptions.md): this demonstrates the protocol, not real hardware security.
"""
from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig
from auleon.blockchain.params import ChainParams
from auleon.consensus.poa import ProofOfAuthority
from auleon.crypto.keys import KeyPair
from auleon.errors import ValidationError
from auleon.offline import note as N
from auleon.offline import proofs as P
from auleon.offline.hardware_sim import HardwareError, SimulatedRoot
from auleon.offline.verifier import OfflineVerifier, ReceiverPolicy
from auleon.offline.voucher import chain_id_hash
from auleon.units import format_units as fu, to_units
from auleon.wallet.vault_builder import build_vault_open

NOW = 1_700_010_000
producer, alice = KeyPair.generate(), KeyPair.generate()
params = ChainParams("auleon-demo", "AuLEØN", "AULN", 8, to_units("100000000"), to_units("50"), 210_000, 1000,
                     (producer.public_hex,), vault_ttl_min_blocks=2, vault_ttl_max_blocks=50, claim_window_blocks=4)
chain = Chain(GenesisConfig(params, 1_700_000_000, ((alice.address, to_units("1000")),)), ProofOfAuthority(),
              clock=lambda: NOW)
poa = chain.consensus


def mine(*txs):
    b = chain.create_block(producer.public_hex, producer.address, list(txs))
    poa.seal(b, producer)
    chain.add_block(b)


root = SimulatedRoot()
hw = {n: root.provision("strongbox", not_before=1_700_000_000, not_after=2**40) for n in ("alice", "bob", "carlos", "dave", "erin")}
req = lambda i: bytes([i]) * 16
commit = lambda h: N.owner_commitment(h.key_type, h.public_key)
out = lambda v, h: N.NoteOutput(to_units(str(v)), N.KIND_NOTE, commit(h))


def verifier():
    return OfflineVerifier(params, poa, roots=[root.public_key], policy=ReceiverPolicy(min_margin_blocks=1))


def receive(who, pay, key, i):
    vp = verifier().verify(pay, now=NOW, my_key=(key.key_type, key.public_key), request_id=req(i))
    print(f"   {who}: {vp.status} | depth {vp.depth} | level {vp.level} | value {fu(vp.value)} AULN "
          f"| settlement deadline: {vp.deadline_blocks} blocks")
    return vp


print("== Alice (online) opens a vault with 2 slots of 30 AULN; each slot's key is in the hardware (single use)")
slot_key, slot_key2 = (hw["alice"].generate_key("mldsa44", bytes(16)) for _ in range(2))
tx = build_vault_open(alice, chain.utxo.utxos_for(alice.address), KeyPair.generate(), (to_units("30"),) * 2, 100, 10,
                      alice.address, params, slot_keys=[slot_key.public_hex, slot_key2.public_hex])
mine(tx)
vid = tx.txid
chash = chain_id_hash(params.chain_id)
proof = P.build_vault_proof(chain, vid, 0)
print(f"   vault {vid[:12]}…, proof of {len(str(proof))} characters, checkpoint height {chain.height}")

print("\n== OFFLINE 1: Alice -> Bob (30 AULN)")
bob = hw["bob"].generate_key("mldsa44", req(1))
t1 = N.spend_root(chain_hash=chash, vault_id=vid, slot=0, cap=to_units("30"), outputs=[out(30, bob)],
                  request_id=req(1), signer=slot_key)
pay1 = N.OfflinePayment(proof, 0, (t1,), 0)
receive("Bob   ", pay1, bob, 1)

print("\n== OFFLINE 2: Bob -> Carlos (10), 20 change back to himself")
carlos, change = hw["carlos"].generate_key("mldsa44", req(2)), hw["bob"].generate_key("mldsa44", req(2))
t2 = N.spend_output(t1, 0, outputs=[out(10, carlos), out(20, change)], request_id=req(2), signer=bob)
pay2 = N.OfflinePayment(proof, 0, (t1, t2), 0)
receive("Carlos", pay2, carlos, 2)

print("\n== OFFLINE 3: Carlos -> Dave (10)")
dave = hw["dave"].generate_key("mldsa44", req(3))
t3 = N.spend_output(t2, 0, outputs=[out(10, dave)], request_id=req(3), signer=carlos)
pay3 = N.OfflinePayment(proof, 0, (t1, t2, t3), 0)
receive("Dave  ", pay3, dave, 3)

print("\n== OFFLINE 4: Dave -> Erin: 4th hop, above the limit of 3 for hardware level")
erin = hw["erin"].generate_key("mldsa44", req(4))
t4 = N.spend_output(t3, 0, outputs=[out(10, erin)], request_id=req(4), signer=dave)
try:
    receive("Erin  ", N.OfflinePayment(proof, 0, (t1, t2, t3, t4), 0), erin, 4)
except ValidationError as e:
    print("   Erin  : REJECTED ->", e)

print("\n== DOUBLE-SPEND ATTEMPT: Bob tries to spend the same note again (already used)")
try:
    N.spend_output(t1, 0, outputs=[out(30, hw["erin"].generate_key("mldsa44", req(5)))], request_id=req(5), signer=bob)
except HardwareError as e:
    print("   hardware refuses ->", e)

print("\n== RESIDUAL RISK (slot 1): Bob2 has COMPROMISED hardware from the start and signs the same note twice")
bad_hw = root.provision("strongbox", not_before=1_700_000_000, not_after=2**40)
bad_hw.break_single_use()                       # adversary tampers with their own hardware BEFORE using the key
bob2 = bad_hw.generate_key("mldsa44", req(7))
proof1 = P.build_vault_proof(chain, vid, 1)
s1 = N.spend_root(chain_hash=chash, vault_id=vid, slot=1, cap=to_units("30"), outputs=[out(30, bob2)],
                  request_id=req(7), signer=slot_key2)
carlos2, eve = hw["carlos"].generate_key("mldsa44", req(8)), hw["erin"].generate_key("mldsa44", req(9))
to_carlos = N.spend_output(s1, 0, outputs=[out(30, carlos2)], request_id=req(8), signer=bob2)
to_eve = N.spend_output(s1, 0, outputs=[out(30, eve)], request_id=req(9), signer=bob2)     # SAME note, different destination
receive("Carlos", N.OfflinePayment(proof1, 1, (s1, to_carlos), 0), carlos2, 8)
receive("Eve   ", N.OfflinePayment(proof1, 1, (s1, to_eve), 0), eve, 9)
print("   => Carlos and Eve accepted the SAME note offline; the conflict only shows up at settlement (A3), where the collateral")
print("      of the root slot compensates under R1-R9. The verifier does NOT prevent this and does not promise to.")
