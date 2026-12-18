package br.auleon.wallet.core.offline

import br.auleon.wallet.core.Units
import br.auleon.wallet.core.toHex

/** Owner's reconciliation: journal × chain state (auleon/wallet/reconcile.py). Pure layer, no network I/O. */
object ReconcileStatus {
    const val UNUSED = "UNUSED"
    const val OUTSTANDING = "OUTSTANDING"
    const val PARTIAL = "PARTIAL"
    const val SETTLED = "SETTLED"
    const val LAPSED = "LAPSED"
    const val DIVERGENT = "DIVERGENT"
    const val CONFLICT = "CONFLICT"
    const val DOUBLE_ISSUED = "DOUBLE_ISSUED"
}

class Journal(entries: List<Triple<String, Int, String>> = emptyList()) {
    private val entriesMap = LinkedHashMap<String, Triple<String, Int, String>>()
    private val hex64 = Regex("^[0-9a-f]{64}$")

    init {
        for ((v, s, t) in entries) add(v, s, t)
    }

    fun add(vaultId: String, slot: Int, rootTxid: String): Boolean {
        if (!hex64.matches(vaultId) || !hex64.matches(rootTxid)) fail("invalid journal entry")
        if (slot < 0 || slot >= 65536) fail("invalid slot")
        val key = "$vaultId:$slot:$rootTxid"
        val isNew = !entriesMap.containsKey(key)
        entriesMap[key] = Triple(vaultId, slot, rootTxid)
        return isNew
    }

    fun recordHop(hop: Hop, slot: Int): Boolean {
        val tx = hop.tx
        val root = Note.rootNoteId(tx.vaultId, slot)
        if (!bytesEq(tx.inputNote, root)) fail("this hop does not spend the root note of the given slot")
        return add(tx.vaultId, slot, tx.txid.toHex())
    }

    fun roots(vaultId: String, slot: Int): Set<String> =
        entriesMap.values.filter { it.first == vaultId && it.second == slot }.map { it.third }.toSet()

    val length: Int get() = entriesMap.size

    fun entries(): List<Triple<String, Int, String>> =
        entriesMap.values.sortedWith(compareBy({ it.first }, { it.second }, { it.third }))

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "v" to 1L,
        "entries" to entries().map {
            linkedMapOf("vault_id" to it.first, "slot" to it.second.toLong(), "root_txid" to it.third)
        })

    companion object {
        fun fromMap(d: Any?): Journal {
            val m = d as? Map<*, *> ?: fail("invalid journal")
            if (m.size != 2 || m["v"] != 1L) fail("invalid journal")
            val raw = m["entries"] as? List<*> ?: fail("invalid journal")
            val j = Journal()
            for (e in raw) {
                val em = e as? Map<*, *> ?: fail("invalid journal")
                if (em.size != 3 || !em.containsKey("vault_id") || !em.containsKey("slot") || !em.containsKey("root_txid")) {
                    fail("invalid journal")
                }
                val slot = (em["slot"] as? Number)?.toInt() ?: fail("invalid journal")
                j.add(em["vault_id"] as String, slot, em["root_txid"] as String)
            }
            return j
        }
    }
}

data class SlotReport(
    val slot: Int, val status: String, val flags: List<String>, val cap: Long, val paid: Long,
    val compensated: Long, val collateralLeft: Long, val issued: Boolean, val unsettledIssued: Long,
)

data class ReconcileReport(
    val vaultId: String, val height: Long, val state: String, val fraud: Boolean,
    val claimDeadline: Long, val claimsOpen: Boolean, val canRefundNow: Boolean,
    val blocksUntilRefund: Long, val slots: List<SlotReport>,
    val refundTotal: Long, val refundFee: Long, val refundNet: Long, val burned: Long,
    val warnings: List<String>,
) {
    val clean: Boolean get() = slots.none { it.flags.isNotEmpty() }
}

fun reconcile(vault: VaultState, journal: Journal, params: OfflineChainParams, height: Long): ReconcileReport {
    val deadline = VaultLogic.claimDeadline(vault, params)
    val claimsOpen = height + 1 <= deadline
    val closed = vault.state != "OPEN"
    val reports = ArrayList<SlotReport>()
    val warnings = ArrayList<String>()
    for (i in vault.slots.indices) {
        val s = vault.slots[i]
        val roots = journal.roots(vault.vaultId, i)
        val onchain = s.spends[Note.rootNoteId(vault.vaultId, i).toHex()]
        val flags = ArrayList<String>()
        if (roots.size > 1) flags.add(ReconcileStatus.DOUBLE_ISSUED)
        if (s.compensated > 0 || s.compLeaves.isNotEmpty()) flags.add(ReconcileStatus.CONFLICT)
        if (onchain != null && onchain !in roots) flags.add(ReconcileStatus.DIVERGENT)
        val status: String = if (onchain == null && s.paid == 0L) {
            if (roots.isNotEmpty()) (if (claimsOpen) ReconcileStatus.OUTSTANDING else ReconcileStatus.LAPSED)
            else ReconcileStatus.UNUSED
        } else if (s.paid >= s.cap) ReconcileStatus.SETTLED
        else if (claimsOpen) ReconcileStatus.PARTIAL else ReconcileStatus.LAPSED
        val unsettled = if (roots.isNotEmpty() && s.compensated == 0L) s.cap - s.paid else 0L
        reports.add(SlotReport(i, status, flags, s.cap, s.paid, s.compensated, s.collateralLeft,
            roots.isNotEmpty(), unsettled))
    }
    var total = 0L; var fee = 0L; var net = 0L; var burn = 0L
    if (!closed) {
        val plan = VaultLogic.planRefund(vault, params, null)
        total = plan.total; fee = plan.fee; net = plan.payout; burn = plan.burn
    }
    val canRefund = !closed && !claimsOpen
    val sym = "AULN"
    fun fmt(v: Long) = Units.format(v)
    if (closed) warnings.add("Vault already closed: the refund has been made.")
    val openWithIssue = reports.filter { it.issued && (it.status == ReconcileStatus.OUTSTANDING || it.status == ReconcileStatus.PARTIAL) }.map { it.slot }
    if (openWithIssue.isNotEmpty()) {
        warnings.add("Slots $openWithIssue have issued payments that recipients can still settle until block $deadline. The refund is only possible after that.")
    }
    val lost = reports.filter { it.status == ReconcileStatus.LAPSED && it.unsettledIssued > 0 }
    if (lost.isNotEmpty() && !closed) {
        warnings.add("Payments issued in slots " + lost.joinToString(", ") { "${it.slot} (${fmt(it.unsettledIssued)} $sym)" } +
            " were not settled in time: whoever received them lost the right; the value comes back to you on the refund.")
    }
    val bad = reports.filter { ReconcileStatus.DIVERGENT in it.flags }.map { it.slot }
    if (bad.isNotEmpty()) {
        warnings.add("Slots $bad: the chain shows a spend that your journal does NOT record. The slot key may have been exposed/cloned, or the journal is incomplete. Treat it as a possible compromise.")
    }
    val dbl = reports.filter { ReconcileStatus.DOUBLE_ISSUED in it.flags }.map { it.slot }
    if (dbl.isNotEmpty()) warnings.add("Slots $dbl: your journal has more than one root note (you issued the same slot twice).")
    val conf = reports.filter { ReconcileStatus.CONFLICT in it.flags }.map { it.slot }
    if (conf.isNotEmpty()) {
        val used = reports.sumOf { it.compensated }
        warnings.add("Double spend detected in slots $conf: ${fmt(used)} $sym of the collateral already compensated recipients; the vault is marked as fraudulent" +
            (if (burn > 0 && !closed) " and the remaining collateral (${fmt(burn)} $sym) will be BURNED on refund." else "."))
    }
    return ReconcileReport(vault.vaultId, height, vault.state, vault.fraud, deadline, claimsOpen, canRefund,
        maxOf(0, deadline - height), reports, total, fee, net, burn, warnings)
}
