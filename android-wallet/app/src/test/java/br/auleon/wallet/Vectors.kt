package br.auleon.wallet

import org.json.JSONArray
import org.json.JSONObject

/** web-wallet/test/vectors.json, produced by the Python reference (scripts/gen_wallet_vectors.py). */
object Vectors {
    private val json = JSONObject(
        Vectors::class.java.getResourceAsStream("/vectors.json")!!.bufferedReader().use { it.readText() })

    private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

    class Tx(o: JSONObject) {
        val perByte = o.getLong("per_byte")
        val jsonUnsigned: String = o.getString("json_unsigned")
        val txid: String = o.getString("txid")
        val fee = o.getLong("fee")
        val size = o.getInt("size")
        val signingMessage: String = o.getString("signing_message")
        /** (pubkey hex, signature hex) made by the Python node. */
        val signatures = o.getJSONArray("signatures").objects().map { it.getString("pubkey") to it.getString("signature") }
    }

    val MASTER: String = json.getString("master")
    val RECOVERY: String = json.getString("recovery")
    val DEST: String = json.getString("dest")
    val CHAIN: String = json.getString("chain_id")
    val SEND_AMOUNT = json.getLong("send_amount")
    val CHANGE_INDEX = json.getInt("change_index")
    /** index -> (pubkey hex, address) */
    val KEYS = json.getJSONArray("keys").objects().map { it.getString("pub") to it.getString("addr") }
    val UTXOS = json.getJSONArray("utxos").objects()
    val TX = Tx(json.getJSONObject("txs").getJSONObject("default"))
    val TX_PER_BYTE3 = Tx(json.getJSONObject("txs").getJSONObject("per_byte3"))
    val ESCAPE_EXPECTED: String = json.getJSONObject("escape").getString("expected")
    val BAD_ADDRESSES = json.getJSONArray("bad_addresses").let { a -> (0 until a.length()).map { a.getString(it) } }
}
