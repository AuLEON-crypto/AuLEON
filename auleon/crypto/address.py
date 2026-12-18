"""AULN addresses (v3, post-quantum): "auln3" + base32(SHA-256(scheme || pubkey) + checksum).

The address commits to the FULL 256-bit hash of the public key (v2 truncated it to 160 bits, which leaves only ~80 bits of
Grover work for a preimage and ~80 bits classical for a collision). The scheme identifier is part of the hashed preimage.
"""
import base64

from .hashing import sha256

PREFIX = "auln3"
HASH_LEN = 32                      # bytes committed by an address
_PK_DOMAIN = b"AULN-PK-V3"         # the scheme identifier is part of the hashed preimage
_CHECKSUM_LEN = 4
_PUBKEY_LEN = 1312                 # ML-DSA-44 public key
SCHEME_MLDSA44 = 1


def _checksum(h: bytes) -> bytes:
    return sha256(b"AULN-ADDR-V3" + h)[:_CHECKSUM_LEN]


def _encode(h: bytes) -> str:
    raw = base64.b32encode(h + _checksum(h)).decode("ascii").lower().rstrip("=")
    return PREFIX + raw


def pubkey_hash(pubkey: bytes) -> bytes:
    if len(pubkey) != _PUBKEY_LEN:
        raise ValueError("public key must be 1312 bytes (ML-DSA-44)")
    return sha256(_PK_DOMAIN + bytes([SCHEME_MLDSA44]) + pubkey)


def pubkey_to_address(pubkey: bytes) -> str:
    return _encode(pubkey_hash(pubkey))


def is_valid_address(addr) -> bool:
    if not isinstance(addr, str) or not addr.startswith(PREFIX):
        return False
    body = addr[len(PREFIX):]
    if not body.isascii() or body != body.lower():
        return False
    try:
        raw = base64.b32decode(body.upper() + "=" * (-len(body) % 8))
    except Exception:
        return False
    if len(raw) != HASH_LEN + _CHECKSUM_LEN or raw[HASH_LEN:] != _checksum(raw[:HASH_LEN]):
        return False
    return _encode(raw[:HASH_LEN]) == addr  # canonical form


def address_from_hash(h: bytes) -> str:
    if len(h) != HASH_LEN:
        raise ValueError("hash must be 32 bytes")
    return _encode(h)


def address_to_hash(addr: str) -> bytes:
    if not is_valid_address(addr):
        raise ValueError("invalid address")
    body = addr[len(PREFIX):]
    return base64.b32decode(body.upper() + "=" * (-len(body) % 8))[:HASH_LEN]
