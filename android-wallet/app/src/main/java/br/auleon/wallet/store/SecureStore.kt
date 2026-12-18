package br.auleon.wallet.store

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import br.auleon.wallet.core.SentTx
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The keystore could not be read (key invalidated, data corrupted). The recovery key is the way out. */
class KeystoreUnreadable(cause: Throwable) : Exception("Could not read the wallet on this device (the secure key is gone or the data is corrupted). Restore it with your recovery key.", cause)

/**
 * Stores the master seed encrypted with AES-256-GCM, using a NON-exportable Android Keystore key
 * (StrongBox when the device has it). The seed is never written in the clear. No cloud backup (see the manifest).
 * Honest limit: it protects against reading the app's files; it does not protect against a rooted device + a malicious
 * app running, nor does it replace the recovery key the user wrote down.
 */
class SecureStore(context: Context) {
    private val prefs = context.getSharedPreferences("auleon_wallet", Context.MODE_PRIVATE)

    fun hasWallet() = prefs.contains(K_MASTER)

    var nodeUrl: String
        get() = prefs.getString(K_NODE, DEFAULT_NODE) ?: DEFAULT_NODE
        set(v) { prefs.edit().putString(K_NODE, v).apply() }

    var nextIndex: Int
        get() = prefs.getInt(K_INDEX, 0)
        set(v) { prefs.edit().putInt(K_INDEX, v).apply() }

    /** chain_id the wallet was last used with (detects a node that switched to another network). */
    var chainId: String?
        get() = prefs.getString(K_CHAIN, null)
        set(v) { prefs.edit().apply { if (v == null) remove(K_CHAIN) else putString(K_CHAIN, v) }.apply() }

    /** Ask for fingerprint / face / screen lock before sending and before showing the recovery key. */
    var requireAuth: Boolean
        get() = prefs.getBoolean(K_AUTH, true)
        set(v) { prefs.edit().putBoolean(K_AUTH, v).apply() }

    val history: List<SentTx>
        get() = try {
            val a = JSONArray(prefs.getString(K_HISTORY, "[]"))
            (0 until a.length()).map {
                val o = a.getJSONObject(it)
                SentTx(o.getString("txid"), o.getString("to"), o.getLong("amount"), o.getLong("fee"), o.getLong("time"),
                    if (o.isNull("chain")) null else o.getString("chain"))
            }
        } catch (e: Exception) { emptyList() }

    fun addHistory(t: SentTx) {
        val a = JSONArray()
        (listOf(t) + history).take(MAX_HISTORY).forEach {
            a.put(JSONObject().put("txid", it.txid).put("to", it.to).put("amount", it.amount).put("fee", it.fee)
                .put("time", it.time).put("chain", it.chainId ?: JSONObject.NULL))
        }
        prefs.edit().putString(K_HISTORY, a.toString()).apply()
    }

    fun saveMaster(master: ByteArray) {
        require(master.size == 32)
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key())
        val ct = c.doFinal(master)
        // commit(): the seed must be on disk before the UI shows "wallet created".
        check(prefs.edit().putString(K_MASTER, Base64.encodeToString(c.iv + ct, Base64.NO_WRAP)).commit()) { "could not save the wallet" }
    }

    /** null if there is no wallet; throws KeystoreUnreadable if there is one but it cannot be decrypted. */
    fun loadMaster(): ByteArray? {
        val blob = prefs.getString(K_MASTER, null) ?: return null
        try {
            val raw = Base64.decode(blob, Base64.NO_WRAP)
            val c = Cipher.getInstance(TRANSFORM)
            c.init(Cipher.DECRYPT_MODE, key(create = false) ?: throw IllegalStateException("key missing"), GCMParameterSpec(128, raw.copyOfRange(0, 12)))
            return c.doFinal(raw.copyOfRange(12, raw.size))
        } catch (e: Exception) {
            throw KeystoreUnreadable(e)
        }
    }

    fun wipe() {
        prefs.edit().clear().commit()
        try { KeyStore.getInstance(ANDROID_KS).apply { load(null) }.deleteEntry(ALIAS) } catch (e: Exception) { /* nothing to delete */ }
    }

    private fun key(create: Boolean = true): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KS).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        fun generate(strongBox: Boolean): SecretKey {
            val b = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setIsStrongBoxBacked(true)   // API 28+
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KS)
            gen.init(b.build())
            return gen.generateKey()                                // StrongBoxUnavailableException is thrown HERE, not in init()
        }
        return try { generate(true) } catch (e: Exception) { generate(false) }   // no StrongBox: TEE / software Keystore
    }

    companion object {
        const val DEFAULT_NODE = "http://10.0.2.2:8081"   // emulator -> node on the PC; on the phone, use the PC's IP on the Wi-Fi
        private const val ANDROID_KS = "AndroidKeyStore"
        private const val ALIAS = "auleon_wallet_master_key"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val K_MASTER = "master_enc"
        private const val K_NODE = "node_url"
        private const val K_INDEX = "next_index"
        private const val K_CHAIN = "chain_id"
        private const val K_AUTH = "require_auth"
        private const val K_HISTORY = "history"
        private const val MAX_HISTORY = 200
    }
}
