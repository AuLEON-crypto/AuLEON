package br.auleon.wallet.core

data class PaymentRequest(val address: String, val amount: String?)

/** Payment links: `auleon:<address>?amount=<AULN>` (the QR of a request). A bare address is also accepted. Same rules as the web wallet. */
object PaymentUri {
    private val RE = Regex("^(?:auleon:)?(auln3[a-z2-7]+)(?:\\?(.*))?$")

    fun build(address: String, amountText: String?): String {
        require(Address.isValid(address)) { "invalid address" }
        val a = amountText?.trim().orEmpty()
        if (a.isNotEmpty()) require((Units.parse(a) ?: 0L) > 0L) { "invalid amount" }
        return "auleon:$address" + if (a.isEmpty()) "" else "?amount=" + a.replace(',', '.')
    }

    /** null if it is not a valid address / payment link. Never throws. A link with a garbled amount is rejected, never guessed. */
    fun parse(text: String?): PaymentRequest? {
        val m = RE.matchEntire((text ?: "").trim()) ?: return null
        val address = m.groupValues[1]
        if (!Address.isValid(address)) return null
        var amount: String? = null
        val query = m.groupValues[2]
        if (query.isNotEmpty()) for (part in query.split('&')) {
            val k = part.substringBefore('=')
            if (k == "amount") {
                val v = part.substringAfter('=', "")
                if ((Units.parse(v) ?: 0L) <= 0L) return null
                amount = v.replace(',', '.')
            }
        }
        return PaymentRequest(address, amount)
    }
}
