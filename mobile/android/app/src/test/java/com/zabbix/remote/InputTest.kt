package com.zabbix.remote

import com.zabbix.remote.input.InputActions
import com.zabbix.remote.input.InputGate
import com.zabbix.remote.input.PointerTranslator
import com.zabbix.remote.protocol.SessionMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Recorder : InputActions {
    val events = ArrayList<String>()
    override fun tap(x: Int, y: Int) { events.add("tap $x $y") }
    override fun longPress(x: Int, y: Int) { events.add("long $x $y") }
    override fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long) { events.add("swipe $x1 $y1 $x2 $y2 $durationMs") }
    override fun back() { events.add("back") }
    override fun home() { events.add("home") }
}

class InputTest {
    private var now = 0L
    private val rec = Recorder()
    private val t = PointerTranslator(rec) { now }.also { it.setGeometry(100, 200, 1000, 2000) }

    @Test
    fun gateIsClosedUnlessControlSessionRuns() {
        InputGate.close()
        assertFalse(InputGate.allowsInput())
        InputGate.open(SessionMode.VIEW)
        assertFalse(InputGate.allowsInput())
        InputGate.open(SessionMode.CONTROL)
        assertTrue(InputGate.allowsInput())
        InputGate.close()
        assertFalse(InputGate.allowsInput())
    }

    @Test
    fun tapMapsToScreenCoordinates() {
        t.onPointer(1, 10, 20)
        now = 100
        t.onPointer(0, 10, 20)
        assertEquals(listOf("tap 100 200"), rec.events)
    }

    @Test
    fun longPress() {
        t.onPointer(1, 10, 20)
        now = 700
        t.onPointer(0, 12, 21)
        assertEquals(listOf("long 100 200"), rec.events)
    }

    @Test
    fun swipeUsesPressDuration() {
        t.onPointer(1, 50, 100)
        now = 10
        t.onPointer(1, 50, 60)
        now = 300
        t.onPointer(0, 50, 20)
        assertEquals(listOf("swipe 500 1000 500 200 300"), rec.events)
    }

    @Test
    fun buttonsAndKeys() {
        t.onPointer(2, 1, 1)
        t.onPointer(0, 1, 1)
        t.onPointer(4, 1, 1)
        t.onPointer(0, 1, 1)
        t.onKey(true, PointerTranslator.KEY_ESCAPE)
        t.onKey(false, PointerTranslator.KEY_HOME)
        t.onKey(true, PointerTranslator.KEY_HOME)
        t.onKey(true, 'a'.code)
        assertEquals(listOf("home", "back", "back", "home"), rec.events)
    }

    @Test
    fun wheelScrolls() {
        t.onPointer(8, 50, 100)
        t.onPointer(0, 50, 100)
        t.onPointer(16, 50, 100)
        assertEquals(listOf("swipe 500 1000 500 1500 250", "swipe 500 1000 500 500 250"), rec.events)
    }
}
