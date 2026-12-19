package com.zabbix.remote.protocol

import org.json.JSONException
import org.json.JSONObject
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer

/**
 * Frame of the agent <-> gateway protocol (src/go/pkg/remotedesktop/protocol.go): 4-byte big-endian
 * payload length followed by a JSON payload of at most [MAX_SIZE] bytes.
 */
object Frame {
    const val MAX_SIZE = 64 * 1024

    fun write(out: OutputStream, json: JSONObject) {
        val data = json.toString().toByteArray(Charsets.UTF_8)
        if (data.size > MAX_SIZE) throw IOException("frame size ${data.size} exceeds limit $MAX_SIZE")
        out.write(ByteBuffer.allocate(4 + data.size).putInt(data.size).put(data).array())
        out.flush()
    }

    fun read(input: InputStream): JSONObject {
        val size = ByteBuffer.wrap(readFully(input, 4)).int
        if (size < 0 || size > MAX_SIZE) throw IOException("frame size $size exceeds limit $MAX_SIZE")
        val payload = readFully(input, size)
        try {
            return JSONObject(String(payload, Charsets.UTF_8))
        } catch (e: JSONException) {
            throw IOException("malformed frame: ${e.message}")
        }
    }
}

/** Reads exactly [n] bytes or throws [EOFException]. */
fun readFully(input: InputStream, n: Int): ByteArray {
    val buf = ByteArray(n)
    readFully(input, buf)
    return buf
}

fun readFully(input: InputStream, buf: ByteArray) {
    var off = 0
    while (off < buf.size) {
        val r = input.read(buf, off, buf.size - off)
        if (r < 0) throw EOFException()
        off += r
    }
}
