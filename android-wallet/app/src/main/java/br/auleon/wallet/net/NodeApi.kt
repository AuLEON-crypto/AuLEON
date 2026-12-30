package br.auleon.wallet.net

import br.auleon.wallet.core.AddrInfo
import br.auleon.wallet.core.AddrUtxo
import br.auleon.wallet.core.Node
import br.auleon.wallet.core.NodeParams
import br.auleon.wallet.core.NodeStatus
import br.auleon.wallet.core.TxStatus
import br.auleon.wallet.core.offline.Json
import br.auleon.wallet.core.offline.Proofs
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class NodeException(message: String, val httpCode: Int = 0) : Exception(message)

/**
 * HTTP/JSON client for the node API (auleon/api/server.py). Blocking: call it off the main thread.
 * A `429` (the API rate-limits per IP; address discovery makes ~25 calls) waits and retries up to 5 times.
 * `sleeper` is injectable so the tests do not really wait.
 */
class NodeApi(private val baseUrl: String, private val sleeper: (Long) -> Unit = { Thread.sleep(it) }) : Node {
    private class Raw(val code: Int, val text: String, val retryAfter: Long?)

    private fun once(method: String, path: String, body: String?): Raw {
        val c = URL(baseUrl + path).openConnection() as HttpURLConnection
        try {
            c.requestMethod = method
            c.connectTimeout = 8000
            c.readTimeout = 15000
            c.useCaches = false
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = c.responseCode
            val text = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            return Raw(code, text, c.getHeaderField("Retry-After")?.trim()?.toLongOrNull())
        } catch (e: Exception) {
            throw NodeException("could not talk to the node: ${e.message}")
        } finally {
            c.disconnect()
        }
    }

    private fun call(method: String, path: String, body: String? = null): JSONObject {
        var attempt = 1
        while (true) {
            val r = once(method, path, body)
            if (r.code == 429 && attempt < 5) {
                val wait = minOf(r.retryAfter?.takeIf { it > 0 } ?: 2L, 3L) * 1000L * (if (attempt > 2) 2 else 1)
                sleeper(wait); attempt++
                continue
            }
            val obj = try { JSONObject(r.text) } catch (e: Exception) { throw NodeException("invalid response from the node (HTTP ${r.code})", r.code) }
            if (r.code !in 200..299) {
                throw NodeException(
                    if (r.code == 429) "the node is rate-limiting this wallet: wait a minute and refresh" else obj.optString("error", "HTTP error ${r.code}"), r.code)
            }
            return obj
        }
    }

    override fun status(): NodeStatus {
        val o = call("GET", "/api/status")
        return NodeStatus(o.getString("chain_id"), o.getString("symbol"), o.getLong("height"), o.optInt("peers", 0),
            o.optString("version", ""), o.optString("tip", ""), o.optString("next_target", ""),
            o.optBoolean("syncing", false), o.optString("sync_state", ""))
    }

    override fun params(): NodeParams {
        val o = call("GET", "/api/params")
        val auths = ArrayList<String>()
        val arr = o.optJSONArray("authorities")
        if (arr != null) for (i in 0 until arr.length()) auths.add(arr.getString(i))
        return NodeParams(
            chainId = o.getString("chain_id"), symbol = o.getString("symbol"), decimals = o.getInt("decimals"),
            minFee = o.getLong("min_fee"), minFeePerByte = o.getLong("min_fee_per_byte"),
            maxTxSize = o.getInt("max_tx_size"), maxTxInputs = o.getInt("max_tx_inputs"),
            maxTxOutputs = o.getInt("max_tx_outputs"), coinbaseMaturity = o.getInt("coinbase_maturity"),
            consensus = o.optString("consensus", "poa"),
            powLimit = o.optString("pow_limit", "f".repeat(64)),
            powRetargetInterval = o.optInt("pow_retarget_interval", 144),
            maxFutureDrift = o.optLong("max_future_drift", 7200),
            targetBlockTime = o.optLong("target_block_time", 5),
            claimWindowBlocks = o.optLong("claim_window_blocks", 120_960),
            minVoucher = o.optLong("min_voucher", 0),
            vaultMaxSlots = o.optInt("vault_max_slots", 64),
            vaultCollateralMinPct = o.optInt("vault_collateral_min_pct", 100),
            vaultTtlMinBlocks = o.optLong("vault_ttl_min_blocks", 17_280),
            vaultTtlMaxBlocks = o.optLong("vault_ttl_max_blocks", 518_400),
            vaultMaxValue = o.optLong("vault_max_value", 100_000_000L * 100_000_000L),
            maxCompensationsPerSlot = o.optInt("max_compensations_per_slot", 16),
            authorities = auths)
    }

    override fun address(address: String): AddrInfo {
        val o = call("GET", "/api/address/$address")
        val arr = o.getJSONArray("utxos")
        val utxos = (0 until arr.length()).map {
            val u = arr.getJSONObject(it)
            AddrUtxo(u.getString("txid"), u.getInt("index"), u.getLong("value"), u.getLong("spendable_at_height"))
        }
        return AddrInfo(o.getString("address"), o.getLong("balance"), o.getBoolean("seen"), o.getLong("height"), utxos)
    }

    override fun submit(txJson: String): String = call("POST", "/api/tx", txJson).getString("txid")

    override fun txStatus(txid: String): TxStatus? {
        require(Regex("^[0-9a-f]{64}$").matches(txid)) { "invalid txid" }
        return try {
            val o = call("GET", "/api/tx/$txid")
            TxStatus(o.getInt("confirmations"), if (o.isNull("height")) null else o.getLong("height"))
        } catch (e: NodeException) {
            if (e.httpCode == 404) null else throw e
        }
    }

    override fun vault(vaultId: String): Map<String, Any?>? {
        require(Regex("^[0-9a-f]{64}$").matches(vaultId)) { "invalid vault_id" }
        return try {
            @Suppress("UNCHECKED_CAST")
            Json.parse(call("GET", "/api/vault/$vaultId").toString()) as Map<String, Any?>
        } catch (e: NodeException) {
            if (e.httpCode == 404) null else throw e
        }
    }

    override fun vaultProof(vaultId: String, slot: Int, confirmations: Int): Map<String, Any?>? {
        require(Regex("^[0-9a-f]{64}$").matches(vaultId)) { "invalid vault_id" }
        require(slot >= 0) { "invalid slot" }
        require(confirmations in 1 until Proofs.POW_MAX_HEADERS) { "invalid number of confirmations" }
        return try {
            @Suppress("UNCHECKED_CAST")
            Json.parse(call("GET", "/api/vault/$vaultId/proof/$slot?confirmations=$confirmations").toString()) as Map<String, Any?>
        } catch (e: NodeException) {
            if (e.httpCode == 404) null else throw e
        }
    }

    override fun vaults(address: String): List<Map<String, Any?>> {
        val root = Json.parse(call("GET", "/api/vaults/$address").toString())
        val m = root as? Map<*, *> ?: return emptyList()
        val list = m["vaults"] as? List<*> ?: return emptyList()
        @Suppress("UNCHECKED_CAST")
        return list.filterIsInstance<Map<String, Any?>>()
    }

    override fun block(height: Long): Map<String, Any?>? {
        if (height < 0) return null
        return try {
            @Suppress("UNCHECKED_CAST")
            Json.parse(call("GET", "/api/block/$height").toString()) as Map<String, Any?>
        } catch (e: NodeException) {
            if (e.httpCode == 404) null else throw e
        }
    }

    override fun mempoolSpends(): Set<String> {
        val ids = call("GET", "/api/mempool").getJSONArray("txids")
        val out = HashSet<String>()
        for (i in 0 until minOf(ids.length(), 50)) {
            val inputs = call("GET", "/api/tx/${ids.getString(i)}").getJSONObject("tx").getJSONArray("inputs")
            for (j in 0 until inputs.length()) inputs.getJSONObject(j).let { out.add("${it.getString("txid")}:${it.getInt("index")}") }
        }
        return out
    }
}
