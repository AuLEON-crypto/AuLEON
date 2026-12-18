"""Keys and encrypted keystore (scrypt + AES-256-GCM).

* `KeyPair` / `verify_signature`: **ML-DSA-44 (FIPS 204)**, the ONLY signature scheme in the protocol. It protects every
  on-chain address and transaction input, and also the offline-payment keys (vault device key, note/slot keys, attestation).
  A key pair is derived from a 32-byte seed (so HD wallets and the recovery key work).
* There is no classical (Ed25519 / ECDSA) code left: see docs/pq-migration.md.
* The keystore is symmetric (scrypt + AES-256-GCM), which is quantum-resistant (Grover leaves ~128 bits).
"""
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA44PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..errors import WalletError
from .address import pubkey_to_address

KDF_N_DEFAULT = 2**17        # OWASP minimum for scrypt (r=8, p=1); ~128 MiB, ~0.4 s. Older keystores (N=2^15) still decrypt.
_KDF_N_MAX = 2**18           # caps the memory a crafted keystore can demand at ~256 MiB (128 * N * r)
MIN_PASSWORD_LEN = 8


SCHEME_MLDSA44 = 1           # scheme identifier committed in the address hash
KEY_TYPE_MLDSA44 = "mldsa44"  # the only key type accepted by consensus (vault device keys, note keys, attestation)
PQ_PUBKEY_LEN = 1312         # ML-DSA-44 public key (bytes)
PQ_SIG_LEN = 2420            # ML-DSA-44 signature (bytes)


class KeyPair:
    """Post-quantum ML-DSA-44 key pair derived deterministically from a 32-byte seed."""

    key_type = KEY_TYPE_MLDSA44

    def __init__(self, seed: bytes):
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        self._seed = bytes(seed)
        self._priv = MLDSA44PrivateKey.from_seed_bytes(self._seed)
        self.public_key: bytes = self._priv.public_key().public_bytes_raw()

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(os.urandom(32))

    @property
    def seed(self) -> bytes:
        return self._seed

    @property
    def public_hex(self) -> str:
        return self.public_key.hex()

    @property
    def address(self) -> str:
        return pubkey_to_address(self.public_key)

    def sign(self, message: bytes) -> bytes:
        return self._priv.sign(message)

    def __repr__(self) -> str:  # never leak the seed in logs
        return f"KeyPair(address={self.address})"


def verify_signature(pubkey: bytes, signature: bytes, message: bytes) -> bool:
    """ML-DSA-44 verification. Wrong lengths, malformed keys and bad signatures all return False (never raise)."""
    if len(pubkey) != PQ_PUBKEY_LEN or len(signature) != PQ_SIG_LEN:
        return False
    try:
        MLDSA44PublicKey.from_public_bytes(bytes(pubkey)).verify(bytes(signature), bytes(message))
        return True
    except (InvalidSignature, ValueError):
        return False


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))


def encrypt_keystore(keypair: KeyPair, password: str, n: int = KDF_N_DEFAULT) -> dict:
    if len(password) < MIN_PASSWORD_LEN:
        raise WalletError(f"the password must have at least {MIN_PASSWORD_LEN} characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive(password, salt, n, 8, 1)
    ct = AESGCM(key).encrypt(nonce, keypair.seed, keypair.address.encode())
    return {
        "version": 1,
        "kdf": "scrypt",
        "kdf_params": {"n": n, "r": 8, "p": 1, "salt": salt.hex()},
        "cipher": "aes-256-gcm",
        "nonce": nonce.hex(),
        "ciphertext": ct.hex(),
        "address": keypair.address,
        "public_key": keypair.public_hex,
    }


def decrypt_keystore(ks: dict, password: str) -> KeyPair:
    try:
        if ks["version"] != 1 or ks["kdf"] != "scrypt" or ks["cipher"] != "aes-256-gcm":
            raise WalletError("unsupported keystore format")
        p = ks["kdf_params"]
        n, r, par = int(p["n"]), int(p["r"]), int(p["p"])
        if not (2 <= n <= _KDF_N_MAX) or n & (n - 1) or r != 8 or par != 1:
            raise WalletError("invalid KDF parameters")
        key = _derive(password, bytes.fromhex(p["salt"]), n, r, par)
        seed = AESGCM(key).decrypt(bytes.fromhex(ks["nonce"]),
                                   bytes.fromhex(ks["ciphertext"]),
                                   ks["address"].encode())
    except WalletError:
        raise
    except InvalidTag:
        raise WalletError("wrong password or tampered keystore") from None
    except (KeyError, ValueError, TypeError, AttributeError):
        raise WalletError("malformed keystore") from None
    kp = KeyPair(seed)
    if kp.address != ks["address"] or ("public_key" in ks and ks["public_key"] != kp.public_hex):
        raise WalletError("inconsistent keystore")
    return kp


def verify_device_signature(key_type: str, pubkey: bytes, signature: bytes, message: bytes) -> bool:
    """Verification for offline-module keys. `key_type` is kept in every wire format for future schemes; today only ML-DSA-44."""
    return key_type == KEY_TYPE_MLDSA44 and verify_signature(pubkey, signature, message)
