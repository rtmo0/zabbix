package com.zabbix.remote.input

import com.zabbix.remote.protocol.SessionMode

/**
 * The only switch that lets remote input reach the accessibility service. It is open while a session
 * runs and the gateway confirmed [SessionMode.CONTROL] for it; in every other state input is dropped,
 * whatever the operator's browser sends.
 */
object InputGate {
    @Volatile
    private var mode: SessionMode = SessionMode.VIEW

    @Volatile
    private var active = false

    fun open(confirmed: SessionMode) {
        mode = confirmed
        active = true
    }

    fun close() {
        active = false
        mode = SessionMode.VIEW
    }

    fun allowsInput(): Boolean = active && mode == SessionMode.CONTROL
}

/** Actions a remote pointer can perform on the device. Coordinates are screen pixels. */
interface InputActions {
    fun tap(x: Int, y: Int)
    fun longPress(x: Int, y: Int)
    fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long)
    fun back()
    fun home()
}

/**
 * Turns RFB pointer and key events (noVNC) into touch actions: left button down-move-up is a tap,
 * long press or swipe, middle button is Home, right button and Escape are Back, wheel scrolls.
 */
class PointerTranslator(
    private val actions: InputActions,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    companion object {
        const val TAP_SLOP = 16
        const val LONG_PRESS_MS = 500L
        const val MIN_SWIPE_MS = 80L
        const val MAX_SWIPE_MS = 1500L
        const val KEY_ESCAPE = 0xff1b
        const val KEY_HOME = 0xff50
    }

    private var fbW = 1
    private var fbH = 1
    private var screenW = 1
    private var screenH = 1
    private var buttons = 0
    private var downX = 0
    private var downY = 0
    private var lastX = 0
    private var lastY = 0
    private var downAt = 0L

    /** Sets the frame buffer size the pointer coordinates refer to and the real screen size. */
    fun setGeometry(fbWidth: Int, fbHeight: Int, screenWidth: Int, screenHeight: Int) {
        fbW = maxOf(1, fbWidth)
        fbH = maxOf(1, fbHeight)
        screenW = maxOf(1, screenWidth)
        screenH = maxOf(1, screenHeight)
    }

    private fun sx(x: Int) = (x.toLong() * screenW / fbW).toInt().coerceIn(0, screenW - 1)
    private fun sy(y: Int) = (y.toLong() * screenH / fbH).toInt().coerceIn(0, screenH - 1)

    fun onPointer(mask: Int, x: Int, y: Int) {
        val pressed = mask and buttons.inv()
        val released = buttons and mask.inv()
        buttons = mask

        if (pressed and 1 != 0) {
            downX = x; downY = y; lastX = x; lastY = y
            downAt = clock()
        } else if (mask and 1 != 0) {
            lastX = x; lastY = y
        }

        if (released and 1 != 0) {
            val held = clock() - downAt
            val dx = (x - downX).toLong()
            val dy = (y - downY).toLong()
            if (dx * dx + dy * dy <= TAP_SLOP.toLong() * TAP_SLOP) {
                if (held >= LONG_PRESS_MS) actions.longPress(sx(downX), sy(downY)) else actions.tap(sx(downX), sy(downY))
            } else {
                actions.swipe(sx(downX), sy(downY), sx(x), sy(y), held.coerceIn(MIN_SWIPE_MS, MAX_SWIPE_MS))
            }
        }

        if (pressed and 2 != 0) actions.home()
        if (pressed and 4 != 0) actions.back()
        // Wheel up scrolls the content up: the finger moves down.
        if (pressed and 8 != 0) actions.swipe(sx(x), sy(y), sx(x), sy(y + fbH / 4), 250)
        if (pressed and 16 != 0) actions.swipe(sx(x), sy(y), sx(x), sy(y - fbH / 4), 250)
    }

    fun onKey(down: Boolean, keysym: Int) {
        if (!down) return
        when (keysym) {
            KEY_ESCAPE -> actions.back()
            KEY_HOME -> actions.home()
        }
    }
}
