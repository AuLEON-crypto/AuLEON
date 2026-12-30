"""Compact binary encoding of transactions and blocks (a TRANSPORT / STORAGE format).

The canonical JSON stays the one and only format that defines the txid, the signatures and consensus validity.
This module is a lossless, canonical re-encoding of exactly that JSON object model:

* `decode_tx(encode_tx(tx)) == tx` and both have the same txid (the txid is always computed from the canonical JSON body);
* every decoded object goes through `Transaction.from_dict` (the strict JSON validation), so a binary transaction can
  never be valid when its JSON form would not be;
* the encoding is **canonical**: `decode` re-encodes what it parsed and rejects anything that does not match byte for byte,
  so a transaction has exactly one binary form (no malleability of the wire bytes, no parser differentials);
* hostile input only ever raises `ValidationError` (truncation, trailing bytes, oversized counts, invalid UTF-8,
  unsorted keys, non-minimal varints, excessive nesting).

Where the savings come from (ML-DSA-44: 1312-byte keys, 2420-byte signatures, 32-byte hashes):

* keys, signatures and hashes are raw bytes instead of hex (-50 %);
* an input public key that repeats (several inputs from the same address) is stored once in a key table;
* hex strings inside vault payloads (device keys, proofs of possession, vouchers) are packed as bytes too;
* addresses are stored as their 32-byte hash, integers as varints, no field names.

A simple 1-input, 2-output transfer drops from ~7.9 KB (JSON) to ~3.9 KB.

Layout (all integers are unsigned LEB128 varints unless noted; signed values use ZigZag):

    tx      = 0xB3 | codec(0x01) | flags(1: bit0 = coinbase) | tx.version | str(chain_id)
              | [coinbase_height] | kind(1 byte index into KINDS) | value(payload)
              | n_keys | key*(1312 bytes) | n_inputs | input* | n_outputs | output*
    input   = txid(32) | index | flags(1: bit0 = pubkey, bit1 = signature) | [key_index] | [signature(2420)]
    output  = zigzag(value) | tag(0 = auln3 address: 32-byte hash, 1 = other string: str)
    value   = 0 null | 1 false | 2 true | 3 zigzag int | 4 str | 5 bytes-as-lowercase-hex | 6 list | 7 dict (keys sorted)
    block   = 0xB4 | codec | height | prev_hash(32) | timestamp | merkle_root(32) | nonce | str(meta) | state_root(32)
              | flag(producer) [1312] | flag(signature) [2420] | n_txs | (varint length | tx)*
"""
import re

from ..crypto.address import address_from_hash, address_to_hash, is_valid_address
from ..errors import ValidationError
from .block import Block
from .transaction import KINDS, Transaction

TX_MAGIC = 0xB3
BLOCK_MAGIC = 0xB4
CODEC_VERSION = 1
PUB_LEN = 1312            # ML-DSA-44 public key
SIG_LEN = 2420            # ML-DSA-44 signature
MAX_DEPTH = 16            # payload nesting
MAX_VARINT_BYTES = 10     # integers up to 2**70 (consensus values are far below 2**64)
_HEX_RUN = re.compile(r"^(?:[0-9a-f]{2})+$")


# ------------------------------------------------------------------ primitives
def _bad(msg: str = "invalid binary encoding"):
    raise ValidationError(msg)


def _put_varint(out: bytearray, n: int) -> None:
    if n < 0 or n >= 1 << (7 * MAX_VARINT_BYTES):
        _bad("integer out of range for the binary format")
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return


def _zigzag(n: int) -> int:
    return (n << 1) if n >= 0 else ((-n << 1) - 1)


def _unzigzag(u: int) -> int:
    return (u >> 1) if not u & 1 else -((u + 1) >> 1)


class _Reader:
    __slots__ = ("b", "i")

    def __init__(self, data: bytes):
        self.b, self.i = data, 0

    def left(self) -> int:
        return len(self.b) - self.i

    def byte(self) -> int:
        if self.i >= len(self.b):
            _bad("truncated")
        v = self.b[self.i]
        self.i += 1
        return v

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.left():
            _bad("truncated")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def varint(self) -> int:
        n = shift = 0
        for k in range(MAX_VARINT_BYTES):
            b = self.byte()
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if k and b == 0:
                    _bad("non-minimal varint")          # canonical: no trailing zero groups
                return n
        _bad("varint too long")

    def count(self) -> int:
        """A count of items that each occupy at least one byte: it cannot exceed what is left (defeats memory bombs)."""
        n = self.varint()
        if n > self.left():
            _bad("count larger than the remaining data")
        return n


def _put_str(out: bytearray, s: str) -> None:
    try:
        raw = s.encode("utf-8")
    except UnicodeEncodeError:
        _bad("string is not valid UTF-8")
    _put_varint(out, len(raw))
    out += raw


def _get_str(r: _Reader) -> str:
    raw = r.take(r.count())
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        _bad("string is not valid UTF-8")


# ------------------------------------------------------------------ generic JSON values (vault payloads)
def _put_value(out: bytearray, v, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        _bad("payload nested too deeply")
    if v is None:
        out.append(0)
    elif v is False:
        out.append(1)
    elif v is True:
        out.append(2)
    elif isinstance(v, int):
        out.append(3)
        _put_varint(out, _zigzag(v))
    elif isinstance(v, str):
        if v and _HEX_RUN.match(v):
            out.append(5)
            raw = bytes.fromhex(v)
            _put_varint(out, len(raw))
            out += raw
        else:
            out.append(4)
            _put_str(out, v)
    elif isinstance(v, list):
        out.append(6)
        _put_varint(out, len(v))
        for x in v:
            _put_value(out, x, depth + 1)
    elif isinstance(v, dict):
        out.append(7)
        _put_varint(out, len(v))
        for k in sorted(v):
            if not isinstance(k, str):
                _bad("payload keys must be strings")
            _put_str(out, k)
            _put_value(out, v[k], depth + 1)
    else:
        _bad("payload contains a type with no binary form (float?)")


def _get_value(r: _Reader, depth: int = 0):
    if depth > MAX_DEPTH:
        _bad("payload nested too deeply")
    t = r.byte()
    if t == 0:
        return None
    if t == 1:
        return False
    if t == 2:
        return True
    if t == 3:
        return _unzigzag(r.varint())
    if t == 4:
        return _get_str(r)
    if t == 5:
        return r.take(r.count()).hex()
    if t == 6:
        return [_get_value(r, depth + 1) for _ in range(r.count())]
    if t == 7:
        out, last = {}, None
        for _ in range(r.count()):
            k = _get_str(r)
            if last is not None and k <= last:
                _bad("dictionary keys are not strictly increasing")
            out[k] = _get_value(r, depth + 1)
            last = k
        return out
    _bad("unknown value tag")


# ------------------------------------------------------------------ transactions
def _hex_field(s: str, n: int, what: str) -> bytes:
    if not (isinstance(s, str) and len(s) == 2 * n):
        _bad(f"invalid {what}")
    try:
        return bytes.fromhex(s)
    except ValueError:
        _bad(f"invalid {what}")


def _tx_to_dict_checked(tx: Transaction) -> dict:
    if not isinstance(tx, Transaction):
        _bad("not a transaction")
    return tx.to_dict()


def encode_tx(tx: Transaction) -> bytes:
    """Binary form of `tx`. Raises ValidationError if the transaction has no binary form (malformed fields)."""
    d = _tx_to_dict_checked(tx)
    out = bytearray((TX_MAGIC, CODEC_VERSION))
    ch = d["coinbase_height"]
    out.append(1 if ch is not None else 0)
    if not isinstance(d["version"], int) or isinstance(d["version"], bool) or d["version"] < 0:
        _bad("invalid version")
    _put_varint(out, d["version"])
    _put_str(out, d["chain_id"])
    if ch is not None:
        _put_varint(out, ch)
    if d["kind"] not in KINDS:
        _bad("unknown transaction type")
    out.append(KINDS.index(d["kind"]))
    _put_value(out, d["payload"])
    keys: list = []
    for i in d["inputs"]:
        if i["pubkey"] and i["pubkey"] not in keys:
            keys.append(i["pubkey"])
    _put_varint(out, len(keys))
    for k in keys:
        out += _hex_field(k, PUB_LEN, "public key")
    _put_varint(out, len(d["inputs"]))
    for i in d["inputs"]:
        out += _hex_field(i["txid"], 32, "input txid")
        _put_varint(out, i["index"])
        out.append((1 if i["pubkey"] else 0) | (2 if i["signature"] else 0))
        if i["pubkey"]:
            _put_varint(out, keys.index(i["pubkey"]))
        if i["signature"]:
            out += _hex_field(i["signature"], SIG_LEN, "signature")
    _put_varint(out, len(d["outputs"]))
    for o in d["outputs"]:
        _put_varint(out, _zigzag(o["value"]))
        if is_valid_address(o["address"]):
            out.append(0)
            out += address_to_hash(o["address"])
        else:                                     # kept verbatim: validation (not the codec) rejects bad addresses
            out.append(1)
            _put_str(out, o["address"])
    return bytes(out)


def _decode_tx_dict(r: _Reader) -> dict:
    if r.byte() != TX_MAGIC:
        _bad("not a binary transaction")
    if r.byte() != CODEC_VERSION:
        _bad("unsupported binary transaction version")
    flags = r.byte()
    if flags & ~1:
        _bad("unknown transaction flags")
    version = r.varint()
    chain_id = _get_str(r)
    ch = r.varint() if flags & 1 else None
    k = r.byte()
    if k >= len(KINDS):
        _bad("unknown transaction type")
    payload = _get_value(r)
    keys = [r.take(PUB_LEN).hex() for _ in range(_bounded(r, PUB_LEN))]
    inputs = []
    for _ in range(r.count()):
        txid = r.take(32).hex()
        index = r.varint()
        f = r.byte()
        if f & ~3:
            _bad("unknown input flags")
        pub = ""
        if f & 1:
            ki = r.varint()
            if ki >= len(keys):
                _bad("public key index out of range")
            pub = keys[ki]
        sig = r.take(SIG_LEN).hex() if f & 2 else ""
        inputs.append({"txid": txid, "index": index, "pubkey": pub, "signature": sig})
    outputs = []
    for _ in range(r.count()):
        value = _unzigzag(r.varint())
        tag = r.byte()
        if tag == 0:
            address = address_from_hash(r.take(32))
        elif tag == 1:
            address = _get_str(r)
        else:
            _bad("unknown address tag")
        outputs.append({"value": value, "address": address})
    return {"version": version, "chain_id": chain_id, "coinbase_height": ch,
            "kind": KINDS[k], "payload": payload, "inputs": inputs, "outputs": outputs}


def _bounded(r: _Reader, item_len: int) -> int:
    """Count of fixed-size items: must fit in what is left."""
    n = r.varint()
    if n * item_len > r.left():
        _bad("count larger than the remaining data")
    return n


def decode_tx(data: bytes, *, max_size: int | None = None) -> Transaction:
    """Parses a binary transaction. Strict: the result is validated by `Transaction.from_dict`, and the bytes must be
    the canonical encoding of what was parsed."""
    if not isinstance(data, (bytes, bytearray)):
        _bad("binary transaction must be bytes")
    data = bytes(data)
    if max_size is not None and len(data) > max_size:
        _bad("binary transaction too large")
    try:
        r = _Reader(data)
        d = _decode_tx_dict(r)
        if r.left():
            _bad("trailing bytes after the transaction")
        tx = Transaction.from_dict(d)
        if encode_tx(tx) != data:
            _bad("non-canonical binary encoding")
        return tx
    except ValidationError:
        raise
    except Exception as e:                                     # defence in depth: hostile bytes never crash the caller
        raise ValidationError(f"malformed binary transaction: {type(e).__name__}") from None


def binary_size(tx: Transaction) -> int:
    return len(encode_tx(tx))


# ------------------------------------------------------------------ blocks (storage)
def encode_block(block: Block) -> bytes:
    out = bytearray((BLOCK_MAGIC, CODEC_VERSION))
    _put_varint(out, block.height)
    out += _hex_field(block.prev_hash, 32, "prev_hash")
    _put_varint(out, block.timestamp)
    out += _hex_field(block.merkle_root, 32, "merkle_root")
    _put_varint(out, block.nonce)
    _put_str(out, block.meta)
    out += _hex_field(block.state_root, 32, "state_root")
    for field, n in ((block.producer, PUB_LEN), (block.signature, SIG_LEN)):
        if field:
            out.append(1)
            out += _hex_field(field, n, "producer/signature")
        else:
            out.append(0)
    _put_varint(out, len(block.transactions))
    for t in block.transactions:
        raw = encode_tx(t)
        _put_varint(out, len(raw))
        out += raw
    return bytes(out)


def decode_block(data: bytes) -> Block:
    if not isinstance(data, (bytes, bytearray)):
        _bad("binary block must be bytes")
    data = bytes(data)
    try:
        r = _Reader(data)
        if r.byte() != BLOCK_MAGIC or r.byte() != CODEC_VERSION:
            _bad("not a binary block")
        height = r.varint()
        prev_hash = r.take(32).hex()
        timestamp = r.varint()
        merkle = r.take(32).hex()
        nonce = r.varint()
        meta = _get_str(r)
        state_root = r.take(32).hex()
        flags = []
        for n in (PUB_LEN, SIG_LEN):
            f = r.byte()
            if f not in (0, 1):
                _bad("invalid flag")
            flags.append(r.take(n).hex() if f else "")
        txs = []
        for _ in range(r.count()):
            txs.append(decode_tx(r.take(r.count())))
        if r.left():
            _bad("trailing bytes after the block")
        d = {"height": height, "prev_hash": prev_hash, "timestamp": timestamp, "merkle_root": merkle,
             "producer": flags[0], "nonce": nonce, "meta": meta, "signature": flags[1], "state_root": state_root,
             "transactions": [t.to_dict() for t in txs]}
        block = Block.from_dict(d)
        if encode_block(block) != data:
            _bad("non-canonical binary encoding")
        return block
    except ValidationError:
        raise
    except Exception as e:
        raise ValidationError(f"malformed binary block: {type(e).__name__}") from None
