package com.zabbix.remote.protocol

import org.json.JSONObject
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Outgoing TLS connection of the device to zabbix_remote_gateway (ListenAgents, default 10060). */
object GatewayClient {
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val HANDSHAKE_TIMEOUT_MS = 15_000

    /** The gateway pings every 30 s through yamux: silence for this long means a dead connection. */
    private const val READ_TIMEOUT_MS = 120_000

    /** Opens a TLS socket and verifies the certificate against the gateway host name. */
    fun connect(address: GatewayAddress): SSLSocket {
        val plain = Socket()
        try {
            plain.connect(InetSocketAddress(address.host, address.port), CONNECT_TIMEOUT_MS)
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(plain, address.host, address.port, true) as SSLSocket
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS" // raw sockets do not check the host name by default
            ssl.sslParameters = params
            ssl.soTimeout = HANDSHAKE_TIMEOUT_MS
            ssl.startHandshake()
            return ssl
        } catch (e: IOException) {
            plain.close()
            throw e
        }
    }

    /** Exchanges the enrollment token for the device key. The key must be stored right away. */
    fun enroll(link: EnrollLink): String {
        connect(link.gateway).use { socket ->
            val response = exchange(socket, Protocol.enrollHello(link.host, link.token))
            if (!response.ok) throw IOException(response.error.ifEmpty { "rejected" })
            if (response.deviceKey.isEmpty()) throw IOException("gateway sent no device key")
            return response.deviceKey
        }
    }

    /** Connects and authenticates with the device key. The caller starts yamux on the socket. */
    fun open(address: GatewayAddress, host: String, deviceKey: String): Socket {
        val socket = connect(address)
        try {
            val response = exchange(socket, Protocol.hello(host, deviceKey))
            if (!response.ok) throw IOException(response.error.ifEmpty { "rejected" })
            socket.soTimeout = READ_TIMEOUT_MS
            return socket
        } catch (e: IOException) {
            socket.close()
            throw e
        }
    }

    private fun exchange(socket: Socket, hello: JSONObject): Protocol.Response {
        Frame.write(socket.getOutputStream(), hello)
        return Protocol.parseResponse(Frame.read(socket.getInputStream()))
    }
}
