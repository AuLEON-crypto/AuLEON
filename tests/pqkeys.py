"""Deterministic ML-DSA-44 keys for tests (the protocol has no other signature scheme)."""
import hashlib

from auleon.crypto.keys import KeyPair


def pqkey(n: int) -> KeyPair:
    """Deterministic key pair #n (distinct n => distinct keys)."""
    return KeyPair(hashlib.sha256(b"auleon-test-key" + int(n).to_bytes(8, "big")).digest())
