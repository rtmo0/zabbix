package com.zabbix.remote.protocol

import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder

/** Gateway address, host:port. */
class GatewayAddress(val host: String, val port: Int) {
    override fun toString() = "$host:$port"

    companion object {
        fun parse(value: String): GatewayAddress {
            val i = value.lastIndexOf(':')
            val port = if (i > 0) value.substring(i + 1).toIntOrNull() else null
            val host = if (i > 0) value.substring(0, i) else ""
            require(port != null && port in 1..65535 && host.isNotEmpty() &&
                host.none { it.isWhitespace() || it == '/' || it == '@' || it == '?' || it == '#' }) {
                "invalid gateway address"
            }
            return GatewayAddress(host, port)
        }
    }
}

/** Enrollment link from the portal QR code: zabbix-mobile://enroll?gw=host%3Aport&host=name&token=... */
class EnrollLink(val gateway: GatewayAddress, val host: String, val token: String) {
    companion object {
        const val SCHEME = "zabbix-mobile"

        /** Returns the link or throws [IllegalArgumentException] with the reason. */
        fun parse(text: String): EnrollLink {
            val uri = try {
                URI(text.trim())
            } catch (e: URISyntaxException) {
                throw IllegalArgumentException("not a link")
            }
            require(uri.scheme == SCHEME && uri.host == "enroll") { "not an enrollment link" }

            val params = HashMap<String, String>()
            for (pair in (uri.rawQuery ?: "").split('&')) {
                val (k, v) = pair.split('=', limit = 2).let { it[0] to it.getOrElse(1) { "" } }
                params[URLDecoder.decode(k, "UTF-8")] = URLDecoder.decode(v, "UTF-8")
            }

            val host = params["host"].orEmpty()
            val token = params["token"].orEmpty()
            require(host.isNotEmpty() && host.length <= 128 && host.none { it == '\r' || it == '\n' }) { "no host" }
            require(token.isNotEmpty()) { "no token" }

            return EnrollLink(GatewayAddress.parse(params["gw"].orEmpty()), host, token)
        }
    }
}
