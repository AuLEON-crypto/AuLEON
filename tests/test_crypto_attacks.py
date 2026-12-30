"""Red-team tests: tries to BREAK the cryptography *as implemented* in AuLEØN.

What this can and cannot do: it attacks the implementation (signature validation, replay, malleability, addresses, HD / recovery key,
keystore, Merkle tree, domain separation). It cannot break ML-DSA / SHA-256 / AES themselves. The protocol contains NO classical
signature scheme any more (Shor would break Ed25519 / ECDSA); `test_no_classical_signature_code_remains` guards that.

* A normal test asserts that a defence HOLDS (if the attack succeeds, the test fails).
* Findings 1-4 of docs/red-team-report.md were found by these tests and are FIXED in 0.1.0rc2: they are now ordinary regression tests.
"""
import json
import os
import re
from dataclasses import replace

import pytest

from auleon.blockchain.block import Block
from auleon.blockchain.transaction import Transaction
from auleon.blockchain.validation import validate_transaction
from auleon.crypto import keys as keys_mod
from auleon.crypto.address import is_valid_address, pubkey_to_address
from auleon.crypto.hashing import merkle_root, sha256_hex
from auleon.crypto.keys import (KDF_N_DEFAULT, KeyPair, decrypt_keystore, encrypt_keystore, verify_device_signature,
                                 verify_signature)
from auleon.errors import ValidationError, WalletError
from auleon.wallet.hd import HDWallet
from auleon.wallet.transaction_builder import build_transfer

from .conftest import KDF_N, AULN, kp, make_chain, mine

IDENTITY = bytes([1]) + bytes(31)                      # a 32-byte value that is no valid public key of any scheme here


def _tx(chain, keys, amount=10 * AULN, sender="alice", to="bob"):
    utxos = chain.utxo.utxos_for(keys[sender].address)
    return build_transfer(keys[sender], utxos, keys[to].address, amount, 1000, chain.params.chain_id)


def _rejected(chain, tx, match=None):
    with pytest.raises(ValidationError, match=match):
        validate_transaction(tx, chain.utxo, chain.params)


# ==================================================================== signatures
def test_baseline_valid_tx_is_accepted(chain, keys):
    assert validate_transaction(_tx(chain, keys), chain.utxo, chain.params) == 1000


def test_mldsa_signature_bitflip_and_length_tampering_are_rejected(chain, keys):
    """On-chain scheme (ML-DSA-44): any change to the signature bytes or length is refused by consensus."""
    tx = _tx(chain, keys)
    sig = bytearray(bytes.fromhex(tx.inputs[0].signature))
    for pos in (0, 31, 32, 1000, len(sig) - 1):
        bad = bytearray(sig); bad[pos] ^= 0x01
        assert not verify_signature(bytes.fromhex(tx.inputs[0].pubkey), bytes(bad), tx.signing_message())
        _rejected(chain, replace(tx, inputs=(replace(tx.inputs[0], signature=bytes(bad).hex()),)), "signature")
    _rejected(chain, replace(tx, inputs=(replace(tx.inputs[0], signature=sig[:-1].hex()),)), "signature")


@pytest.mark.parametrize("sig", [b"", bytes(63), bytes(64), bytes(2419), bytes(2420), bytes(2421), b"\xff" * 2420])
def test_mldsa_garbage_signatures_never_verify_or_crash(chain, keys, sig):
    tx = _tx(chain, keys)
    assert verify_signature(bytes.fromhex(tx.inputs[0].pubkey), sig, tx.signing_message()) is False


@pytest.mark.parametrize("pub", [b"", bytes(31), bytes(32), bytes(1311), bytes(1312), bytes(1313), b"\xff" * 1312])
def test_mldsa_bad_public_keys_never_crash(pub):
    assert verify_signature(pub, bytes(2420), b"m") is False


def test_no_classical_signature_code_remains():
    """Post-quantum guard: no Ed25519 / ECDSA / RSA / X25519 anywhere in the package, and no classical key type is accepted."""
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "auleon")
    pat = re.compile(r"ed25519\.|asymmetric import (ec|rsa|x25519|dsa)|asymmetric\.(ec|rsa|x25519|dsa)|secp256|Ed25519(Private|Public)Key", re.I)
    offenders = []
    for d, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                path = os.path.join(d, f)
                for i, line in enumerate(open(path), 1):
                    if pat.search(line) and not line.lstrip().startswith(("#", '"')):
                        offenders.append(f"{path}:{i}: {line.strip()}")
    assert offenders == []
    for kt in ("ed25519", "p256", "rsa", ""):
        assert verify_device_signature(kt, bytes(32), bytes(64), b"m") is False
    assert not hasattr(keys_mod, "verify_ed25519") and not hasattr(keys_mod, "verify_p256")


def test_degenerate_all_zero_mldsa_key_and_signature_verify_nothing():
    assert verify_signature(bytes(1312), bytes(2420), b"any message at all") is False
    assert verify_device_signature("mldsa44", bytes(1312), bytes(2420), b"any message at all") is False


def test_cannot_spend_someone_elses_output_with_own_key(chain, keys):
    """Key substitution: Mallory signs a tx spending Alice's coins with Mallory's own key."""
    utxos = chain.utxo.utxos_for(keys["alice"].address)
    forged = build_transfer(keys["mallory"], utxos, keys["mallory"].address, 10 * AULN, 1000, chain.params.chain_id)
    _rejected(chain, forged, "does not correspond")


def test_tampering_after_signing_invalidates_the_signature(chain, keys):
    tx = _tx(chain, keys)
    changed_to = replace(tx, outputs=(replace(tx.outputs[0], address=keys["mallory"].address),) + tx.outputs[1:])
    changed_val = replace(tx, outputs=(replace(tx.outputs[0], value=tx.outputs[0].value + 1),) + tx.outputs[1:])
    extra = replace(tx, outputs=tx.outputs + (replace(tx.outputs[0], address=keys["mallory"].address, value=1),))
    for t in (changed_to, changed_val, extra):
        _rejected(chain, t, "signature|larger than inputs")


def test_signature_cannot_be_moved_to_another_transaction(chain, keys):
    a, b = _tx(chain, keys, 10 * AULN), _tx(chain, keys, 11 * AULN)
    assert a.txid != b.txid
    _rejected(chain, replace(b, inputs=a.inputs), "signature")


def test_replay_on_another_network_is_rejected(keys):
    """A valid tx of chain A, relabelled for chain B (same keys, same UTXO ids), must not validate."""
    a, b = make_chain(keys, chain_id="auleon-net-A"), make_chain(keys, chain_id="auleon-net-B")
    tx = _tx(a, keys)
    validate_transaction(tx, a.utxo, a.params)
    with pytest.raises(ValidationError):
        validate_transaction(tx, b.utxo, b.params)                                  # chain_id differs
    relabelled = replace(tx, chain_id="auleon-net-B")
    with pytest.raises(ValidationError):
        validate_transaction(relabelled, b.utxo, b.params)                          # and the signature no longer matches


def test_double_spend_and_replay_in_the_same_chain(chain, keys):
    tx = _tx(chain, keys)
    mine(chain, keys, [tx])
    _rejected(chain, tx, "nonexistent or already spent")


def test_same_input_twice_in_one_tx_is_rejected(chain, keys):
    tx = _tx(chain, keys)
    _rejected(chain, replace(tx, inputs=tx.inputs * 2), "twice|signature")


def test_signature_does_not_cover_pubkey_swap(chain, keys):
    """Putting another key in the input changes the address check, never the signature check."""
    tx = _tx(chain, keys)
    _rejected(chain, replace(tx, inputs=(replace(tx.inputs[0], pubkey=keys["bob"].public_hex),)), "does not correspond")


# ==================================================================== domain separation
def test_signing_domains_are_prefix_free():
    """If tag A were a prefix of tag B, a signature made for protocol A could be reinterpreted as one for B."""
    src = ""
    for root, _, files in os.walk(os.path.join(os.path.dirname(__file__), "..", "auleon")):
        for f in files:
            if f.endswith(".py"):
                src += open(os.path.join(root, f)).read()
    tags = sorted(set(re.findall(r'b"(AULN-[A-Z0-9-]+)"', src)))
    assert len(tags) >= 15
    for t in tags:
        for u in tags:
            assert t == u or not u.startswith(t), f"{t} is a prefix of {u}"


def test_tx_signature_is_not_a_block_or_note_signature(chain, keys):
    """A signature produced for a transaction does not verify under the other protocols' messages (different tags)."""
    from auleon.consensus.poa import BLOCK_SIG_DOMAIN
    tx = _tx(chain, keys)
    sig = bytes.fromhex(tx.inputs[0].signature)
    pub = bytes.fromhex(tx.inputs[0].pubkey)
    assert verify_signature(pub, sig, tx.signing_message())
    assert not verify_signature(pub, sig, BLOCK_SIG_DOMAIN + bytes.fromhex(tx.txid))
    assert not verify_signature(pub, sig, bytes.fromhex(tx.txid))


# ==================================================================== addresses
@pytest.fixture
def addr():
    return kp(2).address


def test_address_single_edit_corruptions_are_all_detected(addr):
    """Every single-character substitution (and adjacent transposition) of a valid address fails the checksum."""
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    n = 0
    for i in range(len(addr)):
        for c in alphabet:
            if c != addr[i]:
                n += 1
                assert not is_valid_address(addr[:i] + c + addr[i + 1:]), (i, c)
    for i in range(5, len(addr) - 1):
        if addr[i] != addr[i + 1]:
            assert not is_valid_address(addr[:i] + addr[i + 1] + addr[i] + addr[i + 2:])
    assert n > 1000


def test_address_base32_padding_bits_are_canonical(addr):
    """The last base32 character carries unused bits: only ONE of the 32 variants may be accepted (no alias addresses)."""
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    ok = [c for c in alphabet if is_valid_address(addr[:-1] + c)]
    assert ok == [addr[-1]]


@pytest.mark.parametrize("mut", [
    lambda a: a.upper(), lambda a: a + "\n", lambda a: "\n" + a, lambda a: a + " ", lambda a: a + "\x00",
    lambda a: a[:7] + "\u200b" + a[7:], lambda a: a.replace("a", "\u0430"), lambda a: a[:-1] + "\uff41",
    lambda a: a + "=", lambda a: a[:5] + a[5:].upper(), lambda a: "AULN2" + a[5:], lambda a: "auln1" + a[5:],
])
def test_address_lookalikes_and_whitespace_are_rejected(addr, mut):
    assert not is_valid_address(mut(addr))


def test_address_commits_to_the_full_256_bit_hash():
    seen = {pubkey_to_address(kp(i % 255 + 1).public_key + b"") for i in range(1, 6)}
    assert len(seen) == 5                                                           # distinct keys -> distinct addresses
    import hashlib
    from auleon.crypto.address import address_to_hash, pubkey_hash
    k = kp(1).public_key
    assert address_to_hash(pubkey_to_address(k)) == pubkey_hash(k) and len(pubkey_hash(k)) == 32   # no truncation


# ==================================================================== HD wallet / recovery key
def test_hd_keys_are_distinct_and_independent():
    hd = HDWallet(bytes(range(32)))
    pubs = {hd.keypair(i).public_hex for i in range(2000)}
    assert len(pubs) == 2000
    assert all(hd.keypair(i).seed != bytes(range(32)) for i in range(50))                  # child seeds are never the master
    assert HDWallet(bytes(32)).keypair(0).public_hex != HDWallet(bytes([1]) + bytes(31)).keypair(0).public_hex
    seeds = [hd.keypair(i).seed for i in range(500)]
    assert len({s[:8] for s in seeds}) == 500 and len({s[-8:] for s in seeds}) == 500   # no visible structure / counter leak


def test_hd_rejects_out_of_range_indexes():
    hd = HDWallet(bytes(32))
    for bad in (-1, 2**31, 2**32, 2**64):
        with pytest.raises(Exception):
            hd.keypair(bad)


def test_recovery_key_detects_every_single_character_typo():
    hd = HDWallet(bytes(range(32)))
    rk = hd.recovery_key()
    body_start = len("aulnk1-")
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    tried = 0
    for i, ch in enumerate(rk):
        if i < body_start or ch == "-":
            continue
        for c in alphabet:
            if c != ch:
                tried += 1
                with pytest.raises(Exception):
                    HDWallet.from_recovery_key(rk[:i] + c + rk[i + 1:])
    assert tried > 1500
    assert HDWallet.from_recovery_key(rk).recovery_key() == rk


# ==================================================================== keystore
@pytest.fixture
def ks():
    return encrypt_keystore(kp(2), "correct horse battery", n=KDF_N)


def test_keystore_roundtrip_and_wrong_password(ks):
    assert decrypt_keystore(ks, "correct horse battery").seed == kp(2).seed
    with pytest.raises(WalletError):
        decrypt_keystore(ks, "correct horse batterY")


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "address"])
def test_keystore_tampering_is_detected(ks, field):
    bad = json.loads(json.dumps(ks))
    if field == "address":
        bad["address"] = kp(3).address                                              # AAD binding: cannot relabel the owner
    else:
        v = bad[field]
        bad[field] = ("0" if v[0] != "0" else "1") + v[1:]
    with pytest.raises(WalletError):
        decrypt_keystore(bad, "correct horse battery")


def test_keystore_salt_and_kdf_tampering_is_detected(ks):
    bad = json.loads(json.dumps(ks))
    s = bad["kdf_params"]["salt"]
    bad["kdf_params"]["salt"] = ("0" if s[0] != "0" else "1") + s[1:]
    with pytest.raises(WalletError):
        decrypt_keystore(bad, "correct horse battery")
    bad = json.loads(json.dumps(ks))
    bad["kdf_params"]["n"] = 2                                                      # downgrade attempt: derives another key
    with pytest.raises(WalletError):
        decrypt_keystore(bad, "correct horse battery")
    for k, v in (("r", 1), ("p", 2)):
        bad = json.loads(json.dumps(ks))
        bad["kdf_params"][k] = v
        with pytest.raises(WalletError):
            decrypt_keystore(bad, "correct horse battery")


def test_keystore_never_reuses_salt_or_nonce():
    seen = set()
    for _ in range(300):
        k = encrypt_keystore(kp(2), "password123", n=2**4)
        seen.add((k["kdf_params"]["salt"], k["nonce"]))
    assert len(seen) == 300


def test_keystore_does_not_contain_the_seed(ks):
    assert kp(2).seed.hex() not in json.dumps(ks)


def test_scrypt_default_cost_meets_owasp_minimum():
    assert KDF_N_DEFAULT >= 2**17


def test_keystore_kdf_memory_is_bounded():
    assert 128 * keys_mod._KDF_N_MAX * 8 <= 256 * 1024 * 1024


def test_keystore_public_key_field_is_validated(ks):
    bad = json.loads(json.dumps(ks))
    bad["public_key"] = kp(9).public_hex
    with pytest.raises(WalletError):
        decrypt_keystore(bad, "correct horse battery")


# ==================================================================== Merkle tree / blocks
def test_merkle_odd_duplication_ambiguity_exists_but_blocks_reject_it(chain, keys):
    """[a, b, c] and [a, b, c, c] share a Merkle root (CVE-2012-2459 style); the validator must reject repeated txids."""
    h = [sha256_hex(bytes([i])) for i in range(3)]
    assert merkle_root(h) == merkle_root(h + [h[-1]])                               # the ambiguity is real
    tx = _tx(chain, keys)
    block = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [tx])
    txs = block.transactions + (block.transactions[-1],)                            # duplicate the last tx
    dup = replace(block, transactions=txs, merkle_root=merkle_root([t.txid for t in txs]), signature="")
    chain.consensus.seal(dup, keys["producer"])
    with pytest.raises(ValidationError):
        chain.add_block(dup)
    assert chain.tip.height == 0


def test_block_with_forged_merkle_root_is_rejected(chain, keys):
    tx = _tx(chain, keys)
    block = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [tx])
    forged = replace(block, merkle_root="00" * 32, signature="")
    chain.consensus.seal(forged, keys["producer"])
    with pytest.raises(ValidationError):
        chain.add_block(forged)


def test_block_signed_by_a_non_authority_is_rejected(chain, keys):
    block = chain.create_block(keys["mallory"].public_hex, keys["mallory"].address, [])
    chain.consensus.seal(block, keys["mallory"])
    with pytest.raises(ValidationError):
        chain.add_block(block)


def test_block_tx_tampering_after_sealing_is_rejected(chain, keys):
    tx = _tx(chain, keys)
    block = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [tx])
    chain.consensus.seal(block, keys["producer"])
    evil = replace(tx, outputs=(replace(tx.outputs[0], address=keys["mallory"].address),) + tx.outputs[1:])
    swapped = replace(block, transactions=(block.transactions[0], evil))
    with pytest.raises(ValidationError):
        chain.add_block(swapped)


# ==================================================================== randomness
def test_no_non_cryptographic_randomness_in_key_handling():
    """`random` may only be used for peer selection (p2p); every secret must come from os.urandom."""
    base = os.path.join(os.path.dirname(__file__), "..", "auleon")
    offenders = []
    for root, _, files in os.walk(base):
        for f in files:
            p = os.path.join(root, f)
            if f.endswith(".py") and re.search(r"^\s*import random|\brandom\.(random|randint|getrandbits|choice|shuffle|sample)\(",
                                               open(p).read(), re.M) and not p.endswith(os.path.join("network", "p2p.py")):
                offenders.append(p)
    assert offenders == []


def test_keypair_generate_uses_fresh_entropy():
    assert len({keys_mod.KeyPair.generate().seed for _ in range(200)}) == 200


# ==================================================================== FINDING-1 end-to-end demonstrations
class _NoSecretDevice:
    """A 'device key' that is the neutral point and signs with the universal signature: it holds no secret at all."""
    key_type = "mldsa44"
    public_hex = bytes(1312).hex()

    def sign(self, msg):
        return bytes(2420)


def test_finding1_funds_at_small_order_key_address_cannot_be_stolen(chain, keys):
    from auleon.blockchain.transaction import TxInput, TxOutput
    # Classical keys can no longer own on-chain funds: addresses only exist for 1312-byte ML-DSA-44 keys...
    with pytest.raises(ValueError):
        pubkey_to_address(IDENTITY)
    # ...and a degenerate ML-DSA key (all zeros) with an all-zero signature spends nothing, even at its own address.
    junk_pub = bytes(1312)
    trap = pubkey_to_address(junk_pub)
    mine(chain, keys, [build_transfer(keys["alice"], chain.utxo.utxos_for(keys["alice"].address), trap, 100 * AULN, 1000,
                                      chain.params.chain_id)])
    (txid, idx), out = chain.utxo.utxos_for(trap)[0]
    thief = Transaction(chain.params.chain_id, (TxInput(txid, idx, junk_pub.hex(), bytes(2420).hex()),),
                        (TxOutput(out.value - 1000, keys["mallory"].address),))
    with pytest.raises(ValidationError):
        validate_transaction(thief, chain.utxo, chain.params)


def test_finding1_vault_proof_of_possession_needs_a_real_secret(keys):
    from auleon.wallet.vault_builder import build_vault_open
    from .test_vaults import CAPS, vchain
    c = vchain(keys)
    tx = build_vault_open(keys["alice"], c.utxo.utxos_for(keys["alice"].address), _NoSecretDevice(), CAPS, 100, 5,
                          keys["alice"].address, c.params)
    with pytest.raises(ValidationError):
        c.ledger.check(tx, c.height + 1)                         # consensus rejects it...
    mine(c, keys, [tx])                                          # ...and a block builder silently drops it
    assert c.get_vault(tx.txid) is None


def test_old_keystores_still_decrypt_but_hostile_costs_are_refused():
    """Backward compatibility after raising the default N, and the memory cap on crafted keystores."""
    old = encrypt_keystore(kp(2), "correct horse battery", n=2**15)                 # what rc1 wrote
    assert decrypt_keystore(old, "correct horse battery").seed == kp(2).seed
    assert KDF_N_DEFAULT == 2**17
    bad = json.loads(json.dumps(old))
    bad["kdf_params"]["n"] = 2**19
    with pytest.raises(WalletError, match="KDF"):
        decrypt_keystore(bad, "correct horse battery")
