// Simulated key attestation v2 (auleon/offline/attestation.py). Not consensus; only selects receiver risk policy.
import { verify as verifySig } from "./pq.js";
import {
  OfflineError, ascii, concat, equalBytes, fromHex, requireHex, requireInt, requireKeys, sha256Hex,
} from "./offline_common.js";

export const LEVELS = { software: 0, tee: 1, strongbox: 2 };
export const KEY_TYPES = ["mldsa44"];
const PUB_HEX = 2 * 1312, SIG_HEX = 2 * 2420;
const KEY_DOMAIN = ascii("AULN-ATT-KEY-V2");
const DEVICE_DOMAIN = ascii("AULN-ATT-DEVICE-V2");
import { canonicalJson } from "./canonical.js";

export const keyStatementBytes = (stmt) => concat(KEY_DOMAIN, ascii(canonicalJson(stmt)));
export const deviceStatementBytes = (stmt) => concat(DEVICE_DOMAIN, ascii(canonicalJson(stmt)));

export class AttestationResult {
  constructor({ level, singleUse, deviceId, keyType, pubkey, challenge }) {
    this.level = level; this.singleUse = singleUse; this.deviceId = deviceId;
    this.keyType = keyType; this.pubkey = pubkey; this.challenge = challenge;
  }
  get isHardware() { return this.singleUse && LEVELS[this.level] >= LEVELS.tee; }
}

export function verifyAttestation(att, { roots, now, revoked = new Set(), expectPubkey = null,
  expectKeyType = null, expectChallenge = null }) {
  const a = requireKeys(att, ["v", "key", "key_sig", "device", "device_sig", "root"], "invalid attestation structure");
  if (a.v !== 2) throw new OfflineError("unsupported attestation version");
  const rootHex = requireHex(a.root, PUB_HEX, { what: "hexadecimal field in the attestation" });
  const root = fromHex(rootHex);
  if (!roots.some((r) => equalBytes(r, root))) throw new OfflineError("untrusted attestation root");
  const dev = requireKeys(a.device, ["device_pubkey", "level_max", "not_before", "not_after"], "invalid attestation structure");
  const dpubHex = requireHex(dev.device_pubkey, PUB_HEX, { what: "hexadecimal field in the attestation" });
  const dpub = fromHex(dpubHex);
  if (!(typeof dev.level_max === "string" && dev.level_max in LEVELS)) throw new OfflineError("invalid maximum level");
  requireInt(dev.not_before, 0, 2 ** 63, "integer field in the attestation");
  requireInt(dev.not_after, 0, 2 ** 63, "integer field in the attestation");
  const deviceSig = fromHex(requireHex(a.device_sig, SIG_HEX, { what: "hexadecimal field in the attestation" }));
  if (!verifySig(deviceSig, deviceStatementBytes(dev), root)) throw new OfflineError("device certificate does not match the root");
  if (!(dev.not_before <= now && now <= dev.not_after)) throw new OfflineError("device certificate outside validity");
  const deviceId = sha256Hex(dpub);
  if (revoked.has(deviceId)) throw new OfflineError("revoked device");
  const k = requireKeys(a.key, ["key_type", "pubkey", "challenge", "level", "single_use", "not_before", "not_after"], "invalid attestation structure");
  if (!(typeof k.key_type === "string" && KEY_TYPES.includes(k.key_type))) throw new OfflineError("invalid key type in the attestation");
  const pubHex = requireHex(k.pubkey, PUB_HEX, { what: "hexadecimal field in the attestation" });
  if (typeof k.challenge !== "string" || !/^[0-9a-f]*$/.test(k.challenge)) throw new OfflineError("invalid hexadecimal field in the attestation");
  if (!(typeof k.level === "string" && k.level in LEVELS) || typeof k.single_use !== "boolean") throw new OfflineError("invalid key properties");
  requireInt(k.not_before, 0, 2 ** 63, "integer field in the attestation");
  requireInt(k.not_after, 0, 2 ** 63, "integer field in the attestation");
  const keySig = fromHex(requireHex(a.key_sig, SIG_HEX, { what: "hexadecimal field in the attestation" }));
  if (!verifySig(keySig, keyStatementBytes(k), dpub)) throw new OfflineError("key statement does not match the device");
  if (!(k.not_before <= now && now <= k.not_after)) throw new OfflineError("key attestation outside its validity");
  if (LEVELS[k.level] > LEVELS[dev.level_max]) throw new OfflineError("key level above what the device can attest");
  if (expectPubkey != null && pubHex !== expectPubkey) throw new OfflineError("the attestation is for another key");
  if (expectKeyType != null && k.key_type !== expectKeyType) throw new OfflineError("the attestation is for another key type");
  if (expectChallenge != null && k.challenge !== expectChallenge) throw new OfflineError("attestation challenge does not match (attestation for another request)");
  return new AttestationResult({ level: k.level, singleUse: k.single_use, deviceId, keyType: k.key_type, pubkey: pubHex, challenge: k.challenge });
}
