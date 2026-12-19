package com.zabbix.remote

import com.zabbix.remote.input.InputGate
import com.zabbix.remote.input.PointerTranslator
import com.zabbix.remote.protocol.SessionMode
import com.zabbix.remote.rfb.FrameSource
import com.zabbix.remote.rfb.RfbServer
import com.zabbix.remote.rfb.ScreenFrame
import com.zabbix.remote.service.SessionTeardown
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.io.IOException
import java.io.PipedInputStream
import java.io.PipedOutputStream

class SessionTeardownTest {
    @After
    fun closeGate() = InputGate.close()

    private class Probe(val name: String, val log: MutableList<String>) : Closeable {
        override fun close() {
            // What a revoked session must already look like when resources are released.
            log.add("$name gate=${InputGate.allowsInput()}")
        }
    }

    @Test
    fun endCutsInputFirstThenClosesInReverseOrderOnce() {
        val t = SessionTeardown()
        val log = ArrayList<String>()
        t.register(Probe("capture", log))
        t.register(Probe("socket", log))
        assertTrue(t.openInput(SessionMode.CONTROL))
        assertTrue(InputGate.allowsInput())

        var finished = 0
        assertTrue(t.end("revoked") { finished++ })
        assertFalse(InputGate.allowsInput())
        assertEquals(listOf("socket gate=false", "capture gate=false"), log)
        assertEquals("revoked", t.reason)

        assertFalse(t.end("again") { finished++ })
        assertEquals(1, finished)
        assertEquals(2, log.size)
        assertEquals("revoked", t.reason)
    }

    @Test
    fun inputCannotOpenAfterEnd() {
        val t = SessionTeardown()
        t.end("done")
        assertFalse(t.openInput(SessionMode.CONTROL))
        assertFalse(InputGate.allowsInput())
    }

    @Test
    fun resourceRegisteredAfterEndIsClosedAtOnce() {
        val t = SessionTeardown()
        t.end("done")
        val log = ArrayList<String>()
        t.register(Probe("late", log))
        assertEquals(listOf("late gate=false"), log)
    }

    @Test
    fun failingResourceDoesNotBlockTheRest() {
        val t = SessionTeardown()
        val log = ArrayList<String>()
        t.register(Probe("first", log))
        t.register(Closeable { throw IOException("boom") })
        t.end("x")
        assertEquals(listOf("first gate=false"), log)
    }

    /** The system takes the screen capture away while an operator controls the phone. */
    @Test
    fun revokedProjectionEndsControlSessionAndStopsInput() {
        val frames = object : FrameSource {
            override val screenWidth = 4
            override val screenHeight = 4
            override fun latest() = ScreenFrame(4, 4, IntArray(16), 1)
        }
        val rec = Recorder()
        val serverIn = PipedInputStream(1 shl 16)
        val clientOut = PipedOutputStream(serverIn)
        val clientIn = PipedInputStream(1 shl 20)
        val serverOut = PipedOutputStream(clientIn)

        val t = SessionTeardown()
        t.register(Closeable { serverIn.close(); serverOut.close() }) // the stream to the operator
        assertTrue(t.openInput(SessionMode.CONTROL))
        val server = RfbServer(frames, SessionMode.CONTROL, PointerTranslator(rec), minUpdateIntervalMs = 0)
        val thread = Thread { try { server.run(serverIn, serverOut) } catch (_: Exception) { } }
        thread.start()
        assertTrue(InputGate.allowsInput())

        t.end("запись экрана остановлена системой") // what ScreenCapture's onRevoked does
        assertFalse("input must be closed immediately", InputGate.allowsInput())
        thread.join(5000)
        assertFalse("RFB session must end with the projection", thread.isAlive)
        clientOut.close()
        assertTrue(rec.events.isEmpty())
    }
}
