"""Binary transaction / block format: lossless, canonical, hostile-input safe, and much smaller than the JSON."""
import copy
import random
from dataclasses import replace

import pytest

from auleon.blockchain import txcodec as C
from auleon.blockchain.block import Block
from auleon.blockchain.transaction import Transaction, TxInput, TxOutput
from auleon.crypto.hashing import canonical_json
from auleon.errors import ValidationError
from auleon.offline.voucher import Voucher
from auleon.wallet.transaction_builder import build_transfer
from auleon.wallet.vault_builder import build_vault_open, build_vault_refund, build_voucher_claim

from .conftest import AULN, make_chain, mine
from .test_vaults import devs, vchain, issue

FEE = 1000


def transfer(chain, keys, to="bob", amount=7 * AULN):
    return build_transfer(keys["alice"], chain.utxo.utxos_for(keys["alice"].address), keys[to].address, amount,
                          FEE, chain.params.chain_id)


def test_roundtrip_is_lossless_and_keeps_the_txid(keys):
    chain = make_chain(keys)
    tx = transfer(chain, keys)
    raw = C.encode_tx(tx)
    back = C.decode_tx(raw)
    assert back == tx and back.txid == tx.txid and back.to_dict() == tx.to_dict()
    assert tx.to_bytes() == raw and Transaction.from_bytes(raw) == tx
    assert canonical_json(back.to_dict()) == canonical_json(tx.to_dict())     # byte-identical canonical JSON


def test_binary_is_about_half_the_json_size(keys):
    chain = make_chain(keys)
    tx = transfer(chain, keys)
    assert len(C.encode_tx(tx)) < 0.52 * tx.size(), (len(C.encode_tx(tx)), tx.size())
    # a repeated input key is stored once
    mine(chain, keys, [tx])
    mine(chain, keys, [transfer(chain, keys, "carol", 3 * AULN)])
    multi = replace(tx, inputs=tx.inputs * 3)
    assert len(C.encode_tx(multi)) < len(C.encode_tx(tx)) + 2 * (32 + 4 + SIGN) + 10


SIGN = 2420


def test_coinbase_and_every_vault_transaction_kind_roundtrip(keys):
    chain = vchain(keys)
    dev = devs()["mldsa44"]
    op = build_vault_open(keys["alice"], chain.utxo.utxos_for(keys["alice"].address), dev, (10 * AULN,) * 2, 100, 5,
                          keys["alice"].address, chain.params)
    mine(chain, keys, [op])
    vid = op.txid
    op_keys = build_vault_open(keys["alice"], chain.utxo.utxos_for(keys["alice"].address), dev, (10 * AULN,) * 2, 100, 5,
                               keys["alice"].address, chain.params,
                               slot_keys=[keys["bob"].public_hex, keys["carol"].public_hex])
    claim = build_voucher_claim(issue(chain, dev, vid, 0, 5 * AULN, keys["bob"]), chain.get_vault(vid), chain.params)
    for _ in range(12):
        mine(chain, keys)
    refund = build_vault_refund(chain.get_vault(vid), chain.params)
    samples = [chain.tip.transactions[0], op, op_keys, claim, refund, transfer(chain, keys)]
    for tx in samples:
        raw = C.encode_tx(tx)
        back = C.decode_tx(raw)
        assert back == tx and back.txid == tx.txid, tx.kind
    assert len(C.encode_tx(op)) < 0.6 * op.size()


def test_block_roundtrip_and_storage_format_is_smaller(keys):
    chain = make_chain(keys)
    mine(chain, keys, [transfer(chain, keys)])
    for b in chain.blocks:
        raw = C.encode_block(b)
        back = C.decode_block(raw)
        assert back == b and back.hash == b.hash
    blk = chain.blocks[-1]
    assert len(C.encode_block(blk)) < 0.6 * len(canonical_json(blk.to_dict()))


def test_noncanonical_and_malformed_encodings_are_rejected(keys):
    chain = make_chain(keys)
    raw = C.encode_tx(transfer(chain, keys))
    with pytest.raises(ValidationError, match="trailing"):
        C.decode_tx(raw + b"\x00")
    for n in (0, 1, 2, 5, 40, len(raw) // 2, len(raw) - 1):
        with pytest.raises(ValidationError):
            C.decode_tx(raw[:n])
    for bad in (b"", b"\x00", bytes([C.TX_MAGIC]), bytes([C.TX_MAGIC, 9]), b"{}"):
        with pytest.raises(ValidationError):
            C.decode_tx(bad)
    for bad_type in (None, "00", 12, [1]):
        with pytest.raises(ValidationError):
            C.decode_tx(bad_type)
    with pytest.raises(ValidationError, match="too large"):
        C.decode_tx(raw, max_size=len(raw) - 1)


def test_every_byte_flip_is_either_rejected_or_decodes_to_a_different_valid_tx(keys):
    """No mutation may crash the parser, and the canonical check means two different byte strings never give the same tx."""
    chain = make_chain(keys)
    tx = transfer(chain, keys)
    raw = bytearray(C.encode_tx(tx))
    rnd = random.Random(7)
    positions = list(range(0, 60)) + [rnd.randrange(60, len(raw)) for _ in range(300)]
    for i in positions:
        for delta in (1, 0x80):
            m = bytearray(raw)
            m[i] ^= delta
            try:
                other = C.decode_tx(bytes(m))
            except ValidationError:
                continue
            assert C.encode_tx(other) == bytes(m)                          # canonical: re-encodes to the same bytes
            assert bytes(m) != bytes(raw)


def test_random_garbage_never_raises_anything_but_validationerror():
    rnd = random.Random(1)
    for _ in range(2000):
        n = rnd.randrange(0, 200)
        blob = bytes([C.TX_MAGIC, C.CODEC_VERSION]) + bytes(rnd.randrange(256) for _ in range(n))
        try:
            C.decode_tx(blob)
        except ValidationError:
            pass
        try:
            C.decode_block(bytes([C.BLOCK_MAGIC, C.CODEC_VERSION]) + blob[2:])
        except ValidationError:
            pass


def test_non_minimal_varint_unsorted_keys_and_bomb_counts_are_rejected(keys):
    chain = make_chain(keys)
    tx = transfer(chain, keys)
    raw = C.encode_tx(tx)
    # non-minimal varint: chain_id length 0x0c -> 0x8c 0x00
    i = 4 + len(b"")  # magic, codec, flags, version(1 byte) -> chain_id length at offset 4
    assert raw[4] == len(tx.chain_id)
    forged = raw[:4] + bytes([raw[4] | 0x80, 0x00]) + raw[5:]
    with pytest.raises(ValidationError):
        C.decode_tx(forged)
    # huge input count with no data behind it
    head = raw[:raw.index(bytes.fromhex(tx.inputs[0].txid))]
    with pytest.raises(ValidationError):
        C.decode_tx(head[:-1] + b"\xff\xff\xff\xff\x0f")
    # payload dict with unsorted keys
    out = bytearray()
    C._put_value(out, {"a": 1})
    raw_val = bytes(out)
    bad = bytes([7, 2]) + bytes([1, ord("b"), 3, 2]) + bytes([1, ord("a"), 3, 2])
    with pytest.raises(ValidationError, match="increasing"):
        C._get_value(C._Reader(bad))
    assert C._get_value(C._Reader(raw_val)) == {"a": 1}
    deep = []
    for _ in range(40):
        deep = [deep]
    with pytest.raises(ValidationError, match="deeply"):
        C._put_value(bytearray(), deep)


def test_values_without_binary_form_and_validation_still_apply(keys):
    chain = make_chain(keys)
    tx = transfer(chain, keys)
    with pytest.raises(ValidationError):
        C.encode_tx(replace(tx, outputs=(TxOutput(2**80, tx.outputs[0].address),)))
    with pytest.raises(ValidationError):
        C.encode_tx(replace(tx, payload={"x": 1.5}, kind="vault_open"))
    # a decodable-but-invalid tx is rejected by the same JSON validation (plain transfer with a payload)
    odd = replace(tx, payload={"a": 1})
    with pytest.raises(ValidationError):
        C.decode_tx(C.encode_tx(odd))
    # invalid address strings survive the codec verbatim (so the node reports the same error as for JSON)
    weird = replace(tx, outputs=(TxOutput(5, "not-an-address"),) + tx.outputs[1:])
    assert C.decode_tx(C.encode_tx(weird)) == weird
    neg = replace(tx, outputs=(TxOutput(-5, tx.outputs[0].address),))
    assert C.decode_tx(C.encode_tx(neg)) == neg                              # negative values keep their JSON behaviour (rejected by validation, not the codec)


def test_storage_writes_binary_and_still_reads_legacy_json_rows(keys, tmp_path):
    import json, sqlite3
    from auleon.node.storage import BlockStorage
    chain = make_chain(keys)
    mine(chain, keys, [transfer(chain, keys)])
    path = str(tmp_path / "c.db")
    st = BlockStorage(path)
    for b in chain.blocks:
        st.append_block(b)
    st.close()
    db = sqlite3.connect(path)
    assert all(r[0] is not None and r[1] == "" for r in db.execute("SELECT bin, data FROM blocks"))
    db.execute("UPDATE blocks SET data=?, bin=NULL WHERE height=1", (json.dumps(chain.blocks[1].to_dict()),))  # legacy row
    db.commit(); db.close()
    st = BlockStorage(path)
    assert [b.hash for b in st.load_blocks()] == [b.hash for b in chain.blocks]
    with pytest.raises(Exception):
        sqlite3.connect(path).execute("UPDATE blocks SET bin=x'B30101' WHERE height=0").connection.commit()
        BlockStorage(path).load_blocks()
