package br.auleon.wallet.core

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.SecureRandom

/** Pure ML-DSA-44 with an empty context, like the node. Signing is hedged (randomized): verify, never compare bytes. */
object BcMlDsa : MlDsa {
    private val random = SecureRandom()

    private fun privateKey(seed: ByteArray): MLDSAPrivateKeyParameters {
        require(seed.size == 32) { "seed must be 32 bytes" }
        return MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, seed)
    }

    override fun publicKey(seed: ByteArray): ByteArray = privateKey(seed).publicKey

    override fun sign(seed: ByteArray, message: ByteArray): ByteArray {
        val s = MLDSASigner()
        s.init(true, ParametersWithRandom(privateKey(seed), random))
        s.update(message, 0, message.size)
        return s.generateSignature()
    }

    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != MlDsa.PUBLIC_KEY_LEN || signature.size != MlDsa.SIGNATURE_LEN) return false
        val s = MLDSASigner()
        s.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44, publicKey))
        s.update(message, 0, message.size)
        return s.verifySignature(signature)
    }
}
