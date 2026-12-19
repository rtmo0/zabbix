package com.zabbix.remote

import com.zabbix.remote.protocol.YamuxSession
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.nio.ByteBuffer

/** Plays the gateway (yamux server) against [YamuxSession] with hand-made frames. */
class YamuxTest {
    private val gatewayOut = PipedOutputStream()
    private val deviceIn = PipedInputStream(gatewayOut, 1 shl 20)
    private val deviceOut = ByteArrayOutputStream()
    private val session = YamuxSession(deviceIn, deviceOut).also { it.start() }

    @After
    fun tearDown() = session.close()

    private fun gateway(type: Int, flags: Int, id: Int, length: Int, payload: ByteArray = ByteArray(0)) {
        gatewayOut.write(
            ByteBuffer.allocate(12).put(0).put(type.toByte()).putShort(flags.toShort()).putInt(id).putInt(length).array()
        )
        gatewayOut.write(payload)
        gatewayOut.flush()
    }

    /** Waits until the device has written [n] bytes and returns them. */
    private fun deviceWrote(n: Int): ByteArray {
        val deadline = System.currentTimeMillis() + 5000
        while (System.currentTimeMillis() < deadline) {
            synchronized(deviceOut) {
                if (deviceOut.size() >= n) return deviceOut.toByteArray().copyOf(n)
            }
            Thread.sleep(10)
        }
        throw AssertionError("device wrote ${deviceOut.size()} bytes, expected $n")
    }

    private fun header(bytes: ByteArray, at: Int = 0): List<Int> {
        val bb = ByteBuffer.wrap(bytes, at, 12)
        return listOf(bb.get().toInt(), bb.get().toInt(), bb.short.toInt(), bb.int, bb.int)
    }

    @Test
    fun acceptsStreamAcksItAndTransfersData() {
        gateway(1, 1, 2, 0) // window update + SYN: the gateway opens stream 2
        val stream = session.accept()
        assertNotNull(stream)
        assertEquals(listOf(0, 1, 2, 2, 0), header(deviceWrote(12))) // window update + ACK

        gateway(0, 0, 2, 5, "hello".toByteArray())
        val buf = ByteArray(5)
        assertEquals(5, stream!!.inputStream.read(buf))
        assertArrayEquals("hello".toByteArray(), buf)

        stream.outputStream.write("pong".toByteArray())
        val sent = deviceWrote(12 + 12 + 4)
        assertEquals(listOf(0, 0, 0, 2, 4), header(sent, 12)) // data, stream 2, 4 bytes
        assertArrayEquals("pong".toByteArray(), sent.copyOfRange(24, 28))

        gateway(0, 4, 2, 0) // FIN
        assertEquals(-1, stream.inputStream.read())
    }

    @Test
    fun answersPing() {
        gateway(2, 1, 0, 42)
        assertEquals(listOf(0, 2, 2, 0, 42), header(deviceWrote(12)))
    }

    @Test
    fun refusesStreamWithOddId() {
        gateway(1, 1, 1, 0)
        assertEquals(listOf(0, 1, 8, 1, 0), header(deviceWrote(12))) // RST
    }

    @Test
    fun closeSendsFinAndKeepsReading() {
        gateway(1, 1, 2, 0)
        val stream = session.accept()!!
        deviceWrote(12)
        stream.close()
        assertEquals(listOf(0, 1, 4, 2, 0), header(deviceWrote(24), 12)) // window update + FIN
        gateway(0, 4, 2, 3, "end".toByteArray())
        val buf = ByteArray(3)
        assertEquals(3, stream.inputStream.read(buf))
        assertEquals(-1, stream.inputStream.read())
    }

    @Test
    fun goAwayEndsSession() {
        gateway(3, 0, 0, 0)
        assertNull(session.accept())
    }

    @Test
    fun writeWaitsForWindow() {
        gateway(1, 1, 2, 0)
        val stream = session.accept()!!
        deviceWrote(12)
        val total = 256 * 1024 + 10
        val done = Thread { stream.outputStream.write(ByteArray(total)) }
        done.start()
        Thread.sleep(300)
        assertTrue("write must block on the 256 KiB window", done.isAlive)
        gateway(1, 0, 2, 1024) // window update
        done.join(5000)
        assertTrue(!done.isAlive)
    }
}
