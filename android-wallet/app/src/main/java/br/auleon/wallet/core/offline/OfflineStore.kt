package br.auleon.wallet.core.offline

import br.auleon.wallet.core.CanonicalJson

/** Non-secret offline wallet records persisted on the device (vaults, receipts, memory, journal, policy). */
data class UsedSlot(val kind: String, val ref: String, val time: Long)

data class OfflineVaultRecord(
    val vaultId: String,
    val chainId: String,
    val refundAddress: String,
    val deviceKeyHex: String,
    val keyType: String,
    val deviceKeyIndex: Int,
    val caps: List<Long>,
    val collateralPct: Int,
    val ttlBlocks: Long,
    val noteSlots: Boolean,
    val slotKeyIndices: List<Int>,
    val slotKeys: List<String>,
    val usedSlots: Map<String, UsedSlot> = emptyMap(),
    val proofs: Map<String, String> = emptyMap(),
    val createdAt: Long = 0,
    val state: String = "OPEN",
    val fraud: Boolean = false,
    val label: String = "",
    val openedHeight: Long? = null,
    val expiresHeight: Long? = null,
    val lastSyncHeight: Long? = null,
    val lastSyncTime: Long? = null,
)

data class OfflineRequestRecord(
    val id: String,
    val chainId: String,
    val requestId: String,
    val keyIndex: Int,
    val ownerCommitment: String,
    val address: String,
    val amount: String? = null,
    val createdAt: Long = 0,
    val status: String = "PENDING",
    val receiptId: String? = null,
)

data class OfflineReceiptRecord(
    val id: String,
    val kind: String,                 // "voucher" | "note"
    val chainId: String,
    val vaultId: String,
    val slot: Int,
    val amount: Long,
    val requestId: String,
    val keyIndex: Int? = null,
    val myAddress: String,
    val payloadJson: String,
    val leafKind: Int? = null,
    val depth: Int? = null,
    val level: String? = null,
    val deadlineBlocks: Long? = null,
    val checkpointHeight: Long? = null,
    val checkpointHash: String? = null,
    val status: String = OfflineStatus.RECEIVED_OFFLINE,
    val receivedAt: Long = 0,
    val claimTxid: String? = null,
    val error: String? = null,
    val spentTxid: String? = null,
    val spentAt: Long? = null,
    val lastChecked: Long? = null,
    val voucherHash: String? = null,
)

data class ReceiverPolicyConfig(
    val maxHopsSoftware: Int = 1,
    val maxHopsHardware: Int = 3,
    val maxValueSoftware: Long = VALUE_CAP_NONE,
    val maxValueHardware: Long = VALUE_CAP_NONE,
    val marginHours: Long = 48,
    val minMarginBlocks: Long? = null,
    val rejectFraudVault: Boolean = true,
    val powConfirmations: Int = 6,
    val roots: List<String> = emptyList(),
) {
    fun toReceiverPolicy(): ReceiverPolicy = ReceiverPolicy(
        maxHopsSoftware = maxHopsSoftware, maxHopsHardware = maxHopsHardware,
        maxValueSoftware = maxValueSoftware, maxValueHardware = maxValueHardware,
        marginHours = marginHours, minMarginBlocks = minMarginBlocks,
        rejectFraudVault = rejectFraudVault, powConfirmations = powConfirmations)

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "maxHopsSoftware" to maxHopsSoftware.toLong(),
        "maxHopsHardware" to maxHopsHardware.toLong(),
        "maxValueSoftware" to maxValueSoftware,
        "maxValueHardware" to maxValueHardware,
        "marginHours" to marginHours,
        "minMarginBlocks" to minMarginBlocks,
        "rejectFraudVault" to rejectFraudVault,
        "powConfirmations" to powConfirmations.toLong(),
        "roots" to roots,
    )

    companion object {
        fun fromMap(m: Map<*, *>): ReceiverPolicyConfig {
            fun i(k: String, d: Int) = (m[k] as? Number)?.toInt() ?: d
            fun l(k: String, d: Long) = (m[k] as? Number)?.toLong() ?: d
            return ReceiverPolicyConfig(
                maxHopsSoftware = i("maxHopsSoftware", 1),
                maxHopsHardware = i("maxHopsHardware", 3),
                maxValueSoftware = l("maxValueSoftware", VALUE_CAP_NONE),
                maxValueHardware = l("maxValueHardware", VALUE_CAP_NONE),
                marginHours = l("marginHours", 48),
                minMarginBlocks = (m["minMarginBlocks"] as? Number)?.toLong(),
                rejectFraudVault = m["rejectFraudVault"] as? Boolean ?: true,
                powConfirmations = i("powConfirmations", 6),
                roots = (m["roots"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
            )
        }
    }
}

data class CheckpointRecord(val height: Long = 0, val hash: String = "", val powMaxTarget: String? = null,
                             val anchorHeight: Long? = null, val anchorHash: String = "")

data class OfflinePersistedState(
    val vaults: List<OfflineVaultRecord> = emptyList(),
    val requests: List<OfflineRequestRecord> = emptyList(),
    val receipts: List<OfflineReceiptRecord> = emptyList(),
    val seenNotes: Map<String, String> = emptyMap(),
    val seenVouchers: Map<String, String> = emptyMap(),
    val journal: Journal = Journal(),
    val policy: ReceiverPolicyConfig = ReceiverPolicyConfig(),
    val offlineKeyIndex: Int = 0,
    val checkpoints: Map<String, CheckpointRecord> = emptyMap(),
    val offlineParamsJson: String? = null,
)

object OfflineStateCodec {
    private fun map(v: Any?): Map<*, *>? = v as? Map<*, *>

    private fun usedSlotToMap(u: UsedSlot) = linkedMapOf<String, Any?>(
        "kind" to u.kind, "ref" to u.ref, "time" to u.time)

    private fun vaultToMap(v: OfflineVaultRecord) = linkedMapOf<String, Any?>(
        "vaultId" to v.vaultId, "chainId" to v.chainId, "refundAddress" to v.refundAddress,
        "deviceKeyHex" to v.deviceKeyHex, "keyType" to v.keyType, "deviceKeyIndex" to v.deviceKeyIndex.toLong(),
        "caps" to v.caps, "collateralPct" to v.collateralPct.toLong(), "ttlBlocks" to v.ttlBlocks,
        "noteSlots" to v.noteSlots, "slotKeyIndices" to v.slotKeyIndices.map { it.toLong() },
        "slotKeys" to v.slotKeys,
        "usedSlots" to v.usedSlots.mapValues { usedSlotToMap(it.value) },
        "proofs" to v.proofs, "createdAt" to v.createdAt, "state" to v.state, "fraud" to v.fraud,
        "label" to v.label, "openedHeight" to v.openedHeight, "expiresHeight" to v.expiresHeight,
        "lastSyncHeight" to v.lastSyncHeight, "lastSyncTime" to v.lastSyncTime)

    private fun requestToMap(r: OfflineRequestRecord) = linkedMapOf<String, Any?>(
        "id" to r.id, "chainId" to r.chainId, "requestId" to r.requestId, "keyIndex" to r.keyIndex.toLong(),
        "ownerCommitment" to r.ownerCommitment, "address" to r.address, "amount" to r.amount,
        "createdAt" to r.createdAt, "status" to r.status, "receiptId" to r.receiptId)

    private fun receiptToMap(r: OfflineReceiptRecord) = linkedMapOf<String, Any?>(
        "id" to r.id, "kind" to r.kind, "chainId" to r.chainId, "vaultId" to r.vaultId,
        "slot" to r.slot.toLong(), "amount" to r.amount, "requestId" to r.requestId,
        "keyIndex" to r.keyIndex?.toLong(), "myAddress" to r.myAddress, "payloadJson" to r.payloadJson,
        "leafKind" to r.leafKind?.toLong(), "depth" to r.depth?.toLong(), "level" to r.level,
        "deadlineBlocks" to r.deadlineBlocks, "checkpointHeight" to r.checkpointHeight,
        "checkpointHash" to r.checkpointHash, "status" to r.status, "receivedAt" to r.receivedAt,
        "claimTxid" to r.claimTxid, "error" to r.error, "spentTxid" to r.spentTxid,
        "spentAt" to r.spentAt, "lastChecked" to r.lastChecked, "voucherHash" to r.voucherHash)

    private fun checkpointToMap(c: CheckpointRecord) = linkedMapOf<String, Any?>(
        "height" to c.height, "hash" to c.hash, "powMaxTarget" to c.powMaxTarget,
        "anchorHeight" to c.anchorHeight, "anchorHash" to c.anchorHash)

    fun encode(s: OfflinePersistedState): String = CanonicalJson.encode(linkedMapOf<String, Any?>(
        "v" to 1L,
        "vaults" to s.vaults.map { vaultToMap(it) },
        "requests" to s.requests.map { requestToMap(it) },
        "receipts" to s.receipts.map { receiptToMap(it) },
        "seenNotes" to s.seenNotes,
        "seenVouchers" to s.seenVouchers,
        "journal" to s.journal.toMap(),
        "policy" to s.policy.toMap(),
        "offlineKeyIndex" to s.offlineKeyIndex.toLong(),
        "checkpoints" to s.checkpoints.mapValues { checkpointToMap(it.value) },
        "offlineParamsJson" to s.offlineParamsJson,
    ))

    private fun i(m: Map<*, *>, k: String, d: Int = 0): Int = (m[k] as? Number)?.toInt() ?: d
    private fun l(m: Map<*, *>, k: String, d: Long = 0): Long = (m[k] as? Number)?.toLong() ?: d
    private fun lOpt(m: Map<*, *>, k: String): Long? = (m[k] as? Number)?.toLong()
    private fun str(m: Map<*, *>, k: String): String = m[k] as? String ?: fail("malformed offline record: $k")

    fun decode(text: String): OfflinePersistedState {
        val root = map(Json.parse(text)) ?: fail("malformed offline state")
        val vaults = (root["vaults"] as? List<*> ?: emptyList<Any?>()).map { raw ->
            val m = map(raw) ?: fail("malformed vault record")
            val used = LinkedHashMap<String, UsedSlot>()
            for ((k, v) in (map(m["usedSlots"]) ?: emptyMap<String, Any?>())) {
                val u = map(v) ?: fail("malformed used slot")
                used[k as String] = UsedSlot(str(u, "kind"), str(u, "ref"), l(u, "time"))
            }
            val proofs = LinkedHashMap<String, String>()
            for ((k, v) in (map(m["proofs"]) ?: emptyMap<String, Any?>())) proofs[k as String] = v as String
            OfflineVaultRecord(
                vaultId = str(m, "vaultId"), chainId = str(m, "chainId"),
                refundAddress = str(m, "refundAddress"), deviceKeyHex = str(m, "deviceKeyHex"),
                keyType = str(m, "keyType"), deviceKeyIndex = i(m, "deviceKeyIndex"),
                caps = (m["caps"] as? List<*> ?: fail("malformed vault record")).map { (it as Number).toLong() },
                collateralPct = i(m, "collateralPct"), ttlBlocks = l(m, "ttlBlocks"),
                noteSlots = m["noteSlots"] as? Boolean ?: false,
                slotKeyIndices = (m["slotKeyIndices"] as? List<*> ?: emptyList<Any?>()).map { (it as Number).toInt() },
                slotKeys = (m["slotKeys"] as? List<*> ?: emptyList<Any?>()).map { it as String },
                usedSlots = used, proofs = proofs, createdAt = l(m, "createdAt"),
                state = m["state"] as? String ?: "OPEN", fraud = m["fraud"] as? Boolean ?: false,
                label = m["label"] as? String ?: "", openedHeight = lOpt(m, "openedHeight"),
                expiresHeight = lOpt(m, "expiresHeight"), lastSyncHeight = lOpt(m, "lastSyncHeight"),
                lastSyncTime = lOpt(m, "lastSyncTime"),
            )
        }
        val requests = (root["requests"] as? List<*> ?: emptyList<Any?>()).map { raw ->
            val m = map(raw) ?: fail("malformed request record")
            OfflineRequestRecord(
                id = str(m, "id"), chainId = str(m, "chainId"), requestId = str(m, "requestId"),
                keyIndex = i(m, "keyIndex"), ownerCommitment = str(m, "ownerCommitment"),
                address = str(m, "address"), amount = m["amount"] as? String,
                createdAt = l(m, "createdAt"), status = m["status"] as? String ?: "PENDING",
                receiptId = m["receiptId"] as? String,
            )
        }
        val receipts = (root["receipts"] as? List<*> ?: emptyList<Any?>()).map { raw ->
            val m = map(raw) ?: fail("malformed receipt record")
            OfflineReceiptRecord(
                id = str(m, "id"), kind = str(m, "kind"), chainId = str(m, "chainId"),
                vaultId = str(m, "vaultId"), slot = i(m, "slot"), amount = l(m, "amount"),
                requestId = str(m, "requestId"), keyIndex = lOpt(m, "keyIndex")?.toInt(),
                myAddress = str(m, "myAddress"), payloadJson = str(m, "payloadJson"),
                leafKind = lOpt(m, "leafKind")?.toInt(), depth = lOpt(m, "depth")?.toInt(),
                level = m["level"] as? String, deadlineBlocks = lOpt(m, "deadlineBlocks"),
                checkpointHeight = lOpt(m, "checkpointHeight"), checkpointHash = m["checkpointHash"] as? String,
                status = m["status"] as? String ?: OfflineStatus.RECEIVED_OFFLINE,
                receivedAt = l(m, "receivedAt"), claimTxid = m["claimTxid"] as? String,
                error = m["error"] as? String, spentTxid = m["spentTxid"] as? String,
                spentAt = lOpt(m, "spentAt"), lastChecked = lOpt(m, "lastChecked"),
                voucherHash = m["voucherHash"] as? String,
            )
        }
        fun stringMap(k: String): Map<String, String> {
            val out = LinkedHashMap<String, String>()
            for ((key, v) in (map(root[k]) ?: emptyMap<String, Any?>())) out[key as String] = v as String
            return out
        }
        val checkpoints = LinkedHashMap<String, CheckpointRecord>()
        for ((k, raw) in (map(root["checkpoints"]) ?: emptyMap<String, Any?>())) {
            val m = map(raw) ?: fail("malformed checkpoint record")
            checkpoints[k as String] = CheckpointRecord(l(m, "height"), m["hash"] as? String ?: "", m["powMaxTarget"] as? String,
                lOpt(m, "anchorHeight"), m["anchorHash"] as? String ?: "")
        }
        return OfflinePersistedState(
            vaults = vaults, requests = requests, receipts = receipts,
            seenNotes = stringMap("seenNotes"), seenVouchers = stringMap("seenVouchers"),
            journal = Journal.fromMap(root["journal"]),
            policy = ReceiverPolicyConfig.fromMap(map(root["policy"]) ?: emptyMap<String, Any?>()),
            offlineKeyIndex = i(root, "offlineKeyIndex"),
            checkpoints = checkpoints,
            offlineParamsJson = root["offlineParamsJson"] as? String,
        )
    }
}

/** Key-value persistence abstraction (SharedPreferences on Android, in-memory in JVM tests). */
interface OfflineKeyValueStore {
    fun read(): String?
    fun write(json: String)
}

class InMemoryOfflineStore : OfflineKeyValueStore {
    var json: String? = null
    override fun read(): String? = json
    override fun write(json: String) { this.json = json }
}

/** Loads, mutates and persists the offline wallet state. Writes are synchronous (write-ahead). */
class OfflineRepository(private val store: OfflineKeyValueStore) {
    var state: OfflinePersistedState = load()
        private set

    private fun load(): OfflinePersistedState {
        val raw = store.read() ?: return OfflinePersistedState()
        return try {
            OfflineStateCodec.decode(raw)
        } catch (e: Exception) {
            OfflinePersistedState()
        }
    }

    fun update(transform: (OfflinePersistedState) -> OfflinePersistedState) {
        val next = transform(state)
        store.write(OfflineStateCodec.encode(next))
        state = next
    }

    fun addVault(entry: OfflineVaultRecord) = update { s ->
        s.copy(vaults = listOf(entry) + s.vaults.filter { it.vaultId != entry.vaultId })
    }

    fun updateVault(vaultId: String, transform: (OfflineVaultRecord) -> OfflineVaultRecord) = update { s ->
        s.copy(vaults = s.vaults.map { if (it.vaultId == vaultId) transform(it) else it })
    }

    fun addRequest(entry: OfflineRequestRecord) = update { s ->
        s.copy(requests = (listOf(entry) + s.requests.filter { it.id != entry.id }).take(200))
    }

    fun updateRequest(id: String, transform: (OfflineRequestRecord) -> OfflineRequestRecord) = update { s ->
        s.copy(requests = s.requests.map { if (it.id == id) transform(it) else it })
    }

    fun removeRequest(id: String) = update { s ->
        s.copy(requests = s.requests.filter { it.id != id })
    }

    fun addReceipt(entry: OfflineReceiptRecord) = update { s ->
        s.copy(receipts = (listOf(entry) + s.receipts.filter { it.id != entry.id }).take(500))
    }

    fun updateReceipt(id: String, transform: (OfflineReceiptRecord) -> OfflineReceiptRecord) = update { s ->
        s.copy(receipts = s.receipts.map { if (it.id == id) transform(it) else it })
    }
}
