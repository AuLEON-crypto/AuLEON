"""Offline voucher: a promise signed by the vault key ("slot i pays a to receiver R").

FIXED binary layout (no serialization ambiguity, fits in QR/BLE/NFC):

    body (123 bytes) = version(1) ‖ chain_id_hash(32) ‖ vault_id(32) ‖ slot(u16) ‖ value(u64)
                        ‖ receiver_hash(32) ‖ request_id(16)
    voucher (2543 B)  = body ‖ ML-DSA-44 signature(2420)

The voucher's identity (`hash`) covers ONLY the body: a signature variant can never count as "another voucher"
(defense in depth: ML-DSA signatures are not malleable the way ECDSA's are, but the identity must not depend on them anyway).
"""
import struct
from dataclasses import dataclass

from ..crypto.address import address_from_hash, address_to_hash, is_valid_address
from ..crypto.hashing import sha256
from ..errors import ValidationError

VERSION = 2
BODY_LEN = 123
SIG_LEN = 2420
TOTAL_LEN = BODY_LEN + SIG_LEN
SIGN_DOMAIN = b"AULN-VOUCHER-V2"
ID_DOMAIN = b"AULN-VOUCHER-ID-V2"
_FMT = ">B32s32sHQ32s16s"
assert struct.calcsize(_FMT) == BODY_LEN


def chain_id_hash(chain_id: str) -> bytes:
    return sha256(b"AULN-CHAIN-ID-V1" + chain_id.encode("utf-8"))


@dataclass(frozen=True)
class Voucher:
    chain_id_hash: bytes
    vault_id: str          # hex 64
    slot: int
    amount: int            # units
    receiver_hash: bytes   # 32-byte hash committed by the receiver's address
    request_id: bytes      # 16 bytes chosen by the receiver (ties the voucher to the request)
    signature: bytes = b""
    version: int = VERSION

    def body(self) -> bytes:
        try:
            return struct.pack(_FMT, self.version, self.chain_id_hash, bytes.fromhex(self.vault_id),
                               self.slot, self.amount, self.receiver_hash, self.request_id)
        except (struct.error, ValueError, TypeError) as e:
            raise ValidationError(f"voucher with invalid fields: {e}") from None

    def signing_message(self) -> bytes:
        return SIGN_DOMAIN + self.body()

    @property
    def hash(self) -> str:
        return sha256(ID_DOMAIN + self.body()).hex()

    @property
    def receiver_address(self) -> str:
        return address_from_hash(self.receiver_hash)

    def to_bytes(self) -> bytes:
        return self.body() + self.signature

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Voucher":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != TOTAL_LEN:
            raise ValidationError("voucher with invalid size")
        ver, cid, vid, slot, amount, rh, req = struct.unpack(_FMT, bytes(raw[:BODY_LEN]))
        if ver != VERSION:
            raise ValidationError("unsupported voucher version")
        return cls(cid, vid.hex(), slot, amount, rh, req, bytes(raw[BODY_LEN:]), ver)

    @classmethod
    def issue(cls, device_key, chain_id: str, vault_id: str, slot: int, amount: int,
              receiver_address: str, request_id: bytes) -> "Voucher":
        """Issues and signs a voucher with the device key (`device_key.sign`)."""
        if not is_valid_address(receiver_address):
            raise ValidationError("invalid receiver address")
        v = cls(chain_id_hash(chain_id), vault_id, slot, amount, address_to_hash(receiver_address),
                request_id)
        return cls(v.chain_id_hash, v.vault_id, v.slot, v.amount, v.receiver_hash, v.request_id,
                   device_key.sign(v.signing_message()))
