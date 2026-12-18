// Offline voucher v2 (auleon/offline/voucher.py): fixed binary layout, byte-identical to the Python reference.
// body (123 B) = version(1) ‖ chain_id_hash(32) ‖ vault_id(32) ‖ slot(u16) ‖ value(u64) ‖ receiver_hash(32) ‖ request_id(16)
// voucher      = body ‖ ML-DSA-44 signature(2420)
import { addressFromHash, addressToHash, isValidAddress } from "./address.js";
import {
  OfflineError, assert, ascii, concat, fromHex, readU16, readU64, requireHex, sha256Bytes, sha256Hex,
  toBigIntStrict, toHex, u16be, u64be,
} from "./offline_common.js";

export const VERSION = 2;
export const BODY_LEN = 123;
export const SIG_LEN = 2420;
export const TOTAL_LEN = BODY_LEN + SIG_LEN;
const SIGN_DOMAIN = ascii("AULN-VOUCHER-V2");
const ID_DOMAIN = ascii("AULN-VOUCHER-ID-V2");
const CHAIN_DOMAIN = ascii("AULN-CHAIN-ID-V1");

export function chainIdHash(chainId) {
  if (typeof chainId !== "string") throw new OfflineError("invalid chain_id");
  return sha256Bytes(concat(CHAIN_DOMAIN, ascii(chainId)));
}

export class Voucher {
  constructor({ chainIdHash: cid, vaultId, slot, amount, receiverHash, requestId, signature = new Uint8Array(0), version = VERSION }) {
    this.version = version;
    this.chainIdHash = cid;
    this.vaultId = vaultId;
    this.slot = slot;
    this.amount = amount;
    this.receiverHash = receiverHash;
    this.requestId = requestId;
    this.signature = signature;
  }

  body() {
    if (this.version !== VERSION) throw new OfflineError("unsupported voucher version");
    if (!(this.chainIdHash instanceof Uint8Array) || this.chainIdHash.length !== 32) throw new OfflineError("voucher with invalid fields");
    if (!(this.receiverHash instanceof Uint8Array) || this.receiverHash.length !== 32) throw new OfflineError("voucher with invalid fields");
    if (!(this.requestId instanceof Uint8Array) || this.requestId.length !== 16) throw new OfflineError("voucher with invalid fields");
    if (!(typeof this.vaultId === "string" && /^[0-9a-f]{64}$/.test(this.vaultId))) throw new OfflineError("voucher with invalid fields");
    if (!Number.isInteger(this.slot) || this.slot < 0 || this.slot > 65535) throw new OfflineError("voucher with invalid fields");
    const amount = toBigIntStrict(this.amount, 0n, (1n << 64n) - 1n, "voucher amount");
    return concat(Uint8Array.of(this.version), this.chainIdHash, fromHex(this.vaultId), u16be(this.slot),
      u64be(amount), this.receiverHash, this.requestId);
  }

  signingMessage() { return concat(SIGN_DOMAIN, this.body()); }
  get hash() { return sha256Hex(concat(ID_DOMAIN, this.body())); }
  get receiverAddress() { return addressFromHash(this.receiverHash); }

  toBytes() { return concat(this.body(), this.signature); }

  toObject() {
    return {
      version: this.version, chainIdHash: toHex(this.chainIdHash), vaultId: this.vaultId, slot: this.slot,
      amount: this.amount, receiverHash: toHex(this.receiverHash), requestId: toHex(this.requestId),
      signature: toHex(this.signature),
    };
  }

  static fromBytes(raw) {
    if (!(raw instanceof Uint8Array) || raw.length !== TOTAL_LEN) throw new OfflineError("voucher with invalid size");
    const body = raw.slice(0, BODY_LEN);
    const ver = body[0];
    if (ver !== VERSION) throw new OfflineError("unsupported voucher version");
    const cid = body.slice(1, 33);
    const vid = toHex(body.slice(33, 65));
    const slot = readU16(body, 65);
    const amount = readU64(body, 67);
    const rh = body.slice(75, 107);
    const req = body.slice(107, 123);
    return new Voucher({ chainIdHash: cid, vaultId: vid, slot, amount, receiverHash: rh, requestId: req,
      signature: raw.slice(BODY_LEN), version: ver });
  }

  /** Issues and signs a voucher with the vault device key (`deviceKey.sign(message)`). */
  static issue(deviceKey, chainId, vaultId, slot, amount, receiverAddress, requestId) {
    if (!isValidAddress(receiverAddress)) throw new OfflineError("invalid receiver address");
    const v = new Voucher({
      chainIdHash: chainIdHash(chainId), vaultId, slot, amount,
      receiverHash: addressToHash(receiverAddress), requestId,
    });
    const sig = deviceKey.sign(v.signingMessage());
    assert(sig instanceof Uint8Array && sig.length === SIG_LEN, "invalid voucher signature");
    return new Voucher({ ...v, signature: sig });
  }
}

export { requireHex };
