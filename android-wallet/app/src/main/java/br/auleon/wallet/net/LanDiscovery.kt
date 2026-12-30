package br.auleon.wallet.net

import br.auleon.wallet.core.NodeUrl
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * LAN discovery client for the Android wallet: sends a UDP discovery request on the port the nodes listen on
 * (auleon/network/discovery.py) and collects the API URLs they announce in their replies. No domain or IP is hard-coded
 * beyond broadcast/loopback; nodes only reply with a URL when started with a LAN-reachable API.
 */
object LanDiscovery {
    const val PORT = 8334
    private const val MAGIC = "auleon/discover/1"

    fun discover(timeoutMs: Long = 1500): List<String> {
        val urls = LinkedHashSet<String>()
        try {
            DatagramSocket().use { sock ->
                sock.broadcast = true
                sock.soTimeout = 250
                val req = JSONObject().put("magic", MAGIC).put("request", true).toString().toByteArray(Charsets.UTF_8)
                for (target in listOf("255.255.255.255", "127.0.0.1")) {
                    try {
                        sock.send(DatagramPacket(req, req.size, InetAddress.getByName(target), PORT))
                    } catch (e: Exception) { /* interface without broadcast: try the next target */ }
                }
                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val p = DatagramPacket(buf, buf.size)
                        sock.receive(p)
                        val o = JSONObject(String(p.data, 0, p.length, Charsets.UTF_8))
                        if (o.optString("magic") != MAGIC) continue
                        val api = o.optString("api", "")
                        if (api.isNotEmpty()) NodeUrl.normalize("http://$api")?.let { urls.add(it) }
                    } catch (e: Exception) { /* receive timeout: keep waiting until the deadline */ }
                }
            }
        } catch (e: Exception) { /* no socket/permission: no LAN candidates */ }
        return urls.toList()
    }
}
