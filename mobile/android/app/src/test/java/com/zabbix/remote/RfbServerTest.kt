package com.zabbix.remote

import com.zabbix.remote.input.PointerTranslator
import com.zabbix.remote.protocol.SessionMode
import com.zabbix.remote.protocol.readFully
import com.zabbix.remote.rfb.FrameSource
import com.zabbix.remote.rfb.RfbServer
import com.zabbix.remote.rfb.ScreenFrame
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.DataOutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream

class RfbServerTest {
    private class Source : FrameSource {
        override val screenWidth = 400
        override val screenHeight = 800
        private val frame = ScreenFrame(4, 4, IntArray(16) { 0x112233 }, 1)
        override fun latest() = frame
    }

    /** Runs a session as noVNC would, sends [events] and returns what reached the input actions. */
    private fun run(mode: SessionMode, events: DataOutputStream.() -> Unit): List<String> {
        val rec = Recorder()
        val serverIn = PipedInputStream(1 shl 16)
        val clientOut = PipedOutputStream(serverIn)
        val clientIn = PipedInputStream(1 shl 20)
        val serverOut = PipedOutputStream(clientIn)
        val server = RfbServer(Source(), mode, PointerTranslator(rec), minUpdateIntervalMs = 0)
        val thread = Thread { try { server.run(serverIn, serverOut) } catch (_: Exception) { } }
        thread.start()

        val out = DataOutputStream(clientOut)
        assertEquals("RFB 003.008\n", String(readFully(clientIn, 12)))
        out.write("RFB 003.008\n".toByteArray())
        assertEquals(listOf<Byte>(1, 1), readFully(clientIn, 2).toList()) // security type None
        out.writeByte(1)
        assertEquals(0, java.nio.ByteBuffer.wrap(readFully(clientIn, 4)).int) // SecurityResult OK
        out.writeByte(1) // ClientInit
        val init = readFully(clientIn, 4 + 16 + 4)
        assertEquals(4, init[1].toInt()) // width
        assertEquals(4, init[3].toInt()) // height
        readFully(clientIn, init[23].toInt()) // name

        out.events()
        // A full update request is answered only after every message before it has been handled.
        out.write(byteArrayOf(3, 0, 0, 0, 0, 0, 0, 4, 0, 4))
        out.flush()
        val update = readFully(clientIn, 4 + 12 + 4 * 4 * 4)
        assertEquals(0, update[0].toInt())
        assertEquals(listOf<Byte>(0x33, 0x22, 0x11, 0), update.copyOfRange(16, 20).toList()) // BGRX pixel

        clientOut.close()
        thread.join(5000)
        assertTrue(!thread.isAlive)
        return rec.events
    }

    private fun DataOutputStream.pointer(mask: Int, x: Int, y: Int) {
        writeByte(5); writeByte(mask); writeShort(x); writeShort(y)
    }

    private fun DataOutputStream.key(down: Boolean, sym: Int) {
        writeByte(4); writeByte(if (down) 1 else 0); writeShort(0); writeInt(sym)
    }

    private val gestures: DataOutputStream.() -> Unit = {
        pointer(1, 2, 2); pointer(0, 2, 2) // tap
        pointer(4, 2, 2); pointer(0, 2, 2) // back
        key(true, PointerTranslator.KEY_HOME)
    }

    @Test
    fun controlSessionPassesInput() {
        assertEquals(listOf("tap 200 400", "back", "home"), run(SessionMode.CONTROL, gestures))
    }

    @Test
    fun viewSessionDropsAllInput() {
        assertEquals(emptyList<String>(), run(SessionMode.VIEW, gestures))
    }

    /** Frame source whose image can be replaced between requests. */
    private class Changing : FrameSource {
        override val screenWidth = 400
        override val screenHeight = 800

        @Volatile
        var frame = ScreenFrame(4, 4, IntArray(16) { 0x112233 }, 1)
        override fun latest() = frame
    }

    /** Blocks the flush that delivers the second update body until released, after the bytes were written. */
    private class SlowFlush(out: java.io.OutputStream) : java.io.FilterOutputStream(out) {
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)

        @Volatile
        var armed = false

        override fun write(b: ByteArray, off: Int, len: Int) = out.write(b, off, len)

        override fun flush() {
            out.flush()
            if (armed) {
                armed = false
                entered.countDown()
                release.await()
            }
        }
    }

    @Test(timeout = 20000)
    fun requestArrivingDuringFlushIsNotLost() {
        val source = Changing()
        val serverIn = PipedInputStream(1 shl 16)
        val clientOut = PipedOutputStream(serverIn)
        val clientIn = PipedInputStream(1 shl 20)
        val slow = SlowFlush(PipedOutputStream(clientIn))
        val server = RfbServer(source, SessionMode.VIEW, null, minUpdateIntervalMs = 0)
        val thread = Thread { try { server.run(serverIn, slow) } catch (_: Exception) { } }
        thread.start()

        val out = DataOutputStream(clientOut)
        readFully(clientIn, 12); out.write("RFB 003.008\n".toByteArray())
        readFully(clientIn, 2); out.writeByte(1)
        readFully(clientIn, 4); out.writeByte(1)
        val init = readFully(clientIn, 24)
        readFully(clientIn, init[23].toInt())

        slow.armed = true
        out.write(byteArrayOf(3, 0, 0, 0, 0, 0, 0, 4, 0, 4)); out.flush() // full request
        assertTrue(slow.entered.await(5, java.util.concurrent.TimeUnit.SECONDS))
        // The first update is on the wire but the sender has not returned from flush yet:
        // the client already sends its next request and the screen changes.
        source.frame = ScreenFrame(4, 4, IntArray(16) { 0x445566 }, 2)
        out.write(byteArrayOf(3, 1, 0, 0, 0, 0, 0, 4, 0, 4)); out.flush() // incremental request
        Thread.sleep(200) // let the read thread accept it
        slow.release.countDown()

        readFully(clientIn, 4 + 12 + 4 * 4 * 4) // first update
        val second = readFully(clientIn, 4 + 12 + 4 * 4 * 4) // must arrive: the request was kept
        assertEquals(listOf<Byte>(0x66, 0x55, 0x44, 0), second.copyOfRange(16, 20).toList())

        clientOut.close()
        thread.join(5000)
    }
}
