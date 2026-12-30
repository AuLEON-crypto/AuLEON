package br.auleon.wallet.core.offline

import br.auleon.wallet.core.BcMlDsa
import br.auleon.wallet.core.Hashing
import br.auleon.wallet.core.MlDsa
import br.auleon.wallet.core.toHex
import java.security.SecureRandom

/** Key attestation verification (auleon/offline/attestation.py). SIMULATED format; never consensus. */
object Attestation {
    val LEVELS = mapOf("software" to 0, "tee" to 1, "strongbox" to 2)
    val KEY_TYPES = setOf("mldsa44")
    val KEY_DOMAIN = "AULN-ATT-KEY-V2".toByteArray(Charsets.US_ASCII)
    val DEVICE_DOMAIN = "AULN-ATT-DEVICE-V2".toByteArray(Charsets.US_ASCII)
    private const val PUB_HEX = 2624
    private const val SIG_HEX = 4840

    fun keyStatementBytes(stmt: Map<String, Any?>): ByteArray = KEY_DOMAIN + canonicalBytes(stmt)
    fun deviceStatementBytes(stmt: Map<String, Any?>): ByteArray = DEVICE_DOMAIN + canonicalBytes(stmt)
}

class AttestationResult(
    val level: String,
    val singleUse: Boolean,
    val deviceId: String,
    val keyType: String,
    val pubkey: String,
    val challenge: String,
) {
    val isHardware: Boolean get() = singleUse && Attestation.LEVELS[level]!! >= Attestation.LEVELS["tee"]!!
}

fun verifyAttestation(att: Any?, roots: List<ByteArray>, now: Long, revoked: Set<String> = emptySet(),
                      expectPubkey: String? = null, expectKeyType: String? = null,
                      expectChallenge: String? = null): AttestationResult {
    val a = requireKeys(att, setOf("v", "key", "key_sig", "device", "device_sig", "root"),
        "invalid attestation structure")
    if (a["v"] != 2L) fail("unsupported attestation version")
    val rootHex = requireHex(a["root"], 2624)
    val root = hexToBytesStrict(rootHex)
    if (roots.none { bytesEq(it, root) }) fail("untrusted attestation root")
    val dev = requireKeys(a["device"], setOf("device_pubkey", "level_max", "not_before", "not_after"),
        "invalid attestation structure")
    val dpubHex = requireHex(dev["device_pubkey"], 2624)
    val dpub = hexToBytesStrict(dpubHex)
    val levelMax = dev["level_max"]
    if (levelMax !is String || levelMax !in Attestation.LEVELS) fail("invalid maximum level")
    val devNb = requireInt(dev["not_before"])
    val devNa = requireInt(dev["not_after"])
    val deviceSig = hexToBytesStrict(requireHex(a["device_sig"], 4840))
    if (!BcMlDsa.verify(root, Attestation.deviceStatementBytes(dev), deviceSig)) {
        fail("device certificate does not match the root")
    }
    if (!(devNb <= now && now <= devNa)) fail("device certificate outside validity")
    val deviceId = Hashing.sha256(dpub).toHex()
    if (deviceId in revoked) fail("revoked device")
    val k = requireKeys(a["key"], setOf("key_type", "pubkey", "challenge", "level", "single_use",
        "not_before", "not_after"), "invalid attestation structure")
    val kt = k["key_type"]
    if (kt !is String || kt !in Attestation.KEY_TYPES) fail("invalid key type in the attestation")
    val kPubHex = requireHex(k["pubkey"], 2624)
    val kChallenge = requireHex(k["challenge"])
    val kLevel = k["level"]
    val kSingle = k["single_use"]
    if (kLevel !is String || kLevel !in Attestation.LEVELS || kSingle !is Boolean) fail("invalid key properties")
    val kNb = requireInt(k["not_before"])
    val kNa = requireInt(k["not_after"])
    val keySig = hexToBytesStrict(requireHex(a["key_sig"], 4840))
    if (!BcMlDsa.verify(dpub, Attestation.keyStatementBytes(k), keySig)) {
        fail("key statement does not match the device")
    }
    if (!(kNb <= now && now <= kNa)) fail("key attestation outside its validity")
    if (Attestation.LEVELS[kLevel]!! > Attestation.LEVELS[levelMax]!!) {
        fail("key level above what the device can attest")
    }
    if (expectPubkey != null && kPubHex != expectPubkey) fail("the attestation is for another key")
    if (expectKeyType != null && kt != expectKeyType) fail("the attestation is for another key type")
    if (expectChallenge != null && kChallenge != expectChallenge) {
        fail("attestation challenge does not match (attestation for another request)")
    }
    return AttestationResult(kLevel, kSingle, deviceId, kt, kPubHex, kChallenge)
}

// ---------------------------------------------------------------- simulated hardware (tests / demo only)
class HardwareException(message: String) : Exception(message)

class SimulatedRoot(seed: ByteArray? = null) {
    private val seedBytes = seed ?: ByteArray(32).also { SecureRandom().nextBytes(it) }
    val publicKey: ByteArray = BcMlDsa.publicKey(seedBytes)
    val publicHex: String get() = publicKey.toHex()

    fun provision(level: String = "strongbox", notBefore: Long = 0, notAfter: Long = 1L shl 40,
                  seed: ByteArray? = null): SimulatedHardware {
        val devSeed = seed ?: ByteArray(32).also { SecureRandom().nextBytes(it) }
        val devPub = BcMlDsa.publicKey(devSeed)
        val stmt = linkedMapOf<String, Any?>(
            "device_pubkey" to devPub.toHex(), "level_max" to level,
            "not_before" to notBefore, "not_after" to notAfter)
        val sig = BcMlDsa.sign(seedBytes, Attestation.deviceStatementBytes(stmt)).toHex()
        return SimulatedHardware(publicHex, devSeed, stmt, sig, level)
    }
}

class SimulatedHardware(
    private val rootHex: String,
    private val deviceSeed: ByteArray,
    private val deviceStmt: Map<String, Any?>,
    private val deviceSig: String,
    val level: String,
) {
    private class StoredKey(val seed: ByteArray, val impose: Boolean)
    private val keys = HashMap<String, StoredKey>()
    private var tampered = false
    private var counter = 0

    fun breakSingleUse() { tampered = true }

    fun generateKey(keyType: String, challenge: ByteArray, singleUse: Boolean = true,
                    notBefore: Long = 0, notAfter: Long = 1L shl 40): KeyHandle {
        if (keyType != "mldsa44") throw HardwareException("unsupported key type")
        counter++
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val pub = BcMlDsa.publicKey(seed)
        val handle = "k$counter"
        val impose = singleUse && level != "software"
        keys[handle] = StoredKey(seed, impose)
        val stmt = linkedMapOf<String, Any?>(
            "key_type" to keyType, "pubkey" to pub.toHex(), "challenge" to challenge.toHex(),
            "level" to level, "single_use" to impose, "not_before" to notBefore, "not_after" to notAfter)
        val keySig = BcMlDsa.sign(deviceSeed, Attestation.keyStatementBytes(stmt)).toHex()
        val att = linkedMapOf<String, Any?>(
            "v" to 2L, "key" to stmt, "key_sig" to keySig,
            "device" to deviceStmt, "device_sig" to deviceSig, "root" to rootHex)
        return KeyHandle(this, handle, keyType, pub, att)
    }

    internal fun sign(handle: String, message: ByteArray): ByteArray {
        val k = keys[handle] ?: throw HardwareException("nonexistent key or already used (single use)")
        val sig = BcMlDsa.sign(k.seed, message)
        if (k.impose && !tampered) keys.remove(handle)
        return sig
    }

    fun hasKey(handle: String): Boolean = keys.containsKey(handle)
}

class KeyHandle internal constructor(
    private val hardware: SimulatedHardware,
    val handle: String,
    override val keyType: String,
    override val publicKey: ByteArray,
    override val attestation: Map<String, Any?>,
) : Signer {
    val publicHex: String get() = publicKey.toHex()
    override fun sign(message: ByteArray): ByteArray = hardware.sign(handle, message)
}
