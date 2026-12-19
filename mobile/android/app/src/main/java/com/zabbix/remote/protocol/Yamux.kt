package com.zabbix.remote.protocol

import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue

/**
 * Client side of yamux (github.com/hashicorp/yamux, spec.md) over the gateway connection, limited to
 * what the device needs: it accepts streams the gateway opens, answers pings and honors flow control.
 * The device never opens streams.
 */
class YamuxSession(
    private val input: InputStream,
    private val output: OutputStream,
) : Closeable {
    companion object {
        private const val VERSION = 0
        private const val TYPE_DATA = 0
        private const val TYPE_WINDOW_UPDATE = 1
        private const val TYPE_PING = 2
        private const val TYPE_GO_AWAY = 3

        private const val FLAG_SYN = 1
        private const val FLAG_ACK = 2
        private const val FLAG_FIN = 4
        private const val FLAG_RST = 8

        internal const val INITIAL_WINDOW = 256 * 1024
        private const val MAX_DATA_FRAME = 16 * 1024 * 1024
        private const val MAX_WRITE_CHUNK = 64 * 1024
        private const val HEADER_SIZE = 12
        private val CLOSED = Any()
    }

    private val writeLock = Any()
    private val streams = ConcurrentHashMap<Int, YamuxStream>()
    private val accepted = LinkedBlockingQueue<Any>()

    @Volatile
    internal var closed = false
        private set

    /** Starts the reader thread. */
    fun start() {
        Thread({ readLoop() }, "yamux-reader").apply { isDaemon = true }.start()
    }

    /** Blocks until the gateway opens a stream. Returns null when the session is closed. */
    fun accept(): YamuxStream? {
        val item = accepted.take()
        if (item === CLOSED) {
            accepted.put(CLOSED)
            return null
        }
        return item as YamuxStream
    }

    override fun close() {
        if (!closed) {
            try {
                sendFrame(TYPE_GO_AWAY, 0, 0, 0, null, 0, 0)
            } catch (_: IOException) {
            }
        }
        shutdown()
    }

    private fun shutdown() {
        if (closed) return
        closed = true
        for (stream in streams.values) stream.abort()
        streams.clear()
        accepted.put(CLOSED)
        try {
            output.close()
        } catch (_: IOException) {
        }
        try {
            input.close()
        } catch (_: IOException) {
        }
    }

    internal fun sendFrame(type: Int, flags: Int, streamId: Int, length: Int, payload: ByteArray?, off: Int, n: Int) {
        val header = ByteBuffer.allocate(HEADER_SIZE)
            .put(VERSION.toByte())
            .put(type.toByte())
            .putShort(flags.toShort())
            .putInt(streamId)
            .putInt(length)
            .array()
        synchronized(writeLock) {
            output.write(header)
            if (payload != null && n > 0) output.write(payload, off, n)
            output.flush()
        }
    }

    internal fun sendWindowUpdate(streamId: Int, flags: Int, delta: Int) =
        sendFrame(TYPE_WINDOW_UPDATE, flags, streamId, delta, null, 0, 0)

    internal fun forget(stream: YamuxStream) {
        streams.remove(stream.id, stream)
    }

    private fun readLoop() {
        try {
            val header = ByteArray(HEADER_SIZE)
            while (true) {
                readFully(input, header)
                val bb = ByteBuffer.wrap(header)
                val version = bb.get().toInt() and 0xff
                val type = bb.get().toInt() and 0xff
                val flags = bb.short.toInt() and 0xffff
                val id = bb.int
                val length = bb.int // unsigned 32 bits on the wire
                if (version != VERSION) throw IOException("unsupported yamux version $version")

                when (type) {
                    TYPE_DATA -> {
                        if (length < 0 || length > MAX_DATA_FRAME) throw IOException("data frame too large")
                        val payload = readFully(input, length)
                        findStream(id, flags)?.onData(payload, flags)
                    }

                    TYPE_WINDOW_UPDATE -> findStream(id, flags)?.onWindowUpdate(length.toLong() and 0xffffffffL, flags)

                    TYPE_PING -> if (flags and FLAG_SYN != 0) {
                        sendFrame(TYPE_PING, FLAG_ACK, 0, length, null, 0, 0)
                    }

                    TYPE_GO_AWAY -> throw IOException("gateway closed the session")

                    else -> throw IOException("unknown yamux frame type $type")
                }
            }
        } catch (_: IOException) {
            // The connection is gone: streams and accept() learn it from shutdown().
        } finally {
            shutdown()
        }
    }

    /** Finds the stream of a frame or creates it for SYN. A frame for an unknown stream is dropped. */
    private fun findStream(id: Int, flags: Int): YamuxStream? {
        if (flags and FLAG_SYN != 0) {
            // The gateway is the yamux server: its streams have even ids.
            if (id == 0 || id % 2 != 0 || streams.containsKey(id)) {
                sendWindowUpdate(id, FLAG_RST, 0)
                return null
            }
            val stream = YamuxStream(id, this)
            streams[id] = stream
            sendWindowUpdate(id, FLAG_ACK, 0)
            accepted.put(stream)
            return stream
        }
        return streams[id]
    }

    /** A yamux stream. Reading ends with EOF when the gateway half-closes it. */
    class YamuxStream internal constructor(val id: Int, private val session: YamuxSession) : Closeable {
        private val lock = Object()
        private val queue = ArrayDeque<ByteArray>()
        private var current: ByteArray? = null
        private var currentPos = 0
        private var remoteFin = false
        private var localFin = false
        private var reset = false
        private var sendWindow = INITIAL_WINDOW.toLong()
        private var consumed = 0

        val inputStream: InputStream = object : InputStream() {
            override fun read(): Int {
                val one = ByteArray(1)
                return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xff
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                var update = 0
                val n: Int
                synchronized(lock) {
                    while (current == null && queue.isEmpty() && !remoteFin && !reset && !session.closed) lock.wait()
                    if (current == null && queue.isNotEmpty()) {
                        current = queue.poll()
                        currentPos = 0
                    }
                    val cur = current
                    if (cur == null) {
                        if (reset || (!remoteFin && session.closed)) throw IOException("stream reset")
                        return -1
                    }
                    n = minOf(len, cur.size - currentPos)
                    System.arraycopy(cur, currentPos, b, off, n)
                    currentPos += n
                    if (currentPos == cur.size) current = null
                    consumed += n
                    if (consumed >= INITIAL_WINDOW / 2 && !remoteFin) {
                        update = consumed
                        consumed = 0
                    }
                }
                // Outside the lock: the write can block on the socket.
                if (update > 0) session.sendWindowUpdate(id, 0, update)
                return n
            }
        }

        val outputStream: OutputStream = object : OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

            override fun write(b: ByteArray, off: Int, len: Int) {
                var pos = off
                var left = len
                while (left > 0) {
                    val chunk: Int
                    synchronized(lock) {
                        while (sendWindow == 0L && !reset && !localFin && !session.closed) lock.wait()
                        if (reset || localFin || session.closed) throw IOException("stream closed")
                        chunk = minOf(left.toLong(), sendWindow, MAX_WRITE_CHUNK.toLong()).toInt()
                        sendWindow -= chunk
                    }
                    session.sendFrame(TYPE_DATA, 0, id, chunk, b, pos, chunk)
                    pos += chunk
                    left -= chunk
                }
            }
        }

        internal fun onData(payload: ByteArray, flags: Int) {
            synchronized(lock) {
                if (payload.isNotEmpty() && !reset) queue.add(payload)
                applyFlags(flags)
                lock.notifyAll()
            }
            maybeForget()
        }

        internal fun onWindowUpdate(delta: Long, flags: Int) {
            synchronized(lock) {
                sendWindow += delta
                applyFlags(flags)
                lock.notifyAll()
            }
            maybeForget()
        }

        private fun applyFlags(flags: Int) {
            if (flags and FLAG_FIN != 0) remoteFin = true
            if (flags and FLAG_RST != 0) {
                reset = true
                queue.clear()
                current = null
            }
        }

        internal fun abort() {
            synchronized(lock) {
                reset = true
                lock.notifyAll()
            }
        }

        private fun maybeForget() {
            val done = synchronized(lock) { reset || (remoteFin && localFin) }
            if (done) session.forget(this)
        }

        /** Half-closes the stream: the device sends no more data, reading continues until the gateway's FIN. */
        override fun close() {
            val send = synchronized(lock) {
                val first = !localFin && !reset
                localFin = true
                lock.notifyAll()
                first
            }
            if (send) {
                try {
                    session.sendWindowUpdate(id, FLAG_FIN, 0)
                } catch (_: IOException) {
                }
            }
            maybeForget()
        }
    }
}
