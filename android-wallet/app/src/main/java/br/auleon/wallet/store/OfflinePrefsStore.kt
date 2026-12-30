package br.auleon.wallet.store

import android.content.Context
import br.auleon.wallet.core.offline.OfflineKeyValueStore

/** SharedPreferences-backed persistence for non-secret offline records (no keys or seeds are stored here). */
class OfflinePrefsStore(context: Context) : OfflineKeyValueStore {
    private val prefs = context.applicationContext.getSharedPreferences("auleon_offline", Context.MODE_PRIVATE)

    override fun read(): String? = prefs.getString(KEY, null)

    override fun write(json: String) {
        // commit(): write-ahead records (used slot / journal / seen notes) must reach disk before showing a payment.
        prefs.edit().putString(KEY, json).commit()
    }

    companion object {
        private const val KEY = "state_v1"
    }
}
