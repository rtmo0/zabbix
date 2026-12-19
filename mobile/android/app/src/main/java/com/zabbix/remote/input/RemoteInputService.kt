package com.zabbix.remote.input

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.view.accessibility.AccessibilityEvent

/**
 * Performs the operator's taps, swipes, Back and Home. It never reads screen content (see
 * accessibility_service_config.xml) and does nothing unless [InputGate] is open for a control session.
 */
class RemoteInputService : AccessibilityService(), InputActions {
    companion object {
        @Volatile
        var instance: RemoteInputService? = null
            private set

        /** True when the user has switched the service on in the system settings. */
        fun isEnabled(): Boolean = instance != null
    }

    override fun onServiceConnected() {
        instance = this
    }

    override fun onUnbind(intent: android.content.Intent?): Boolean {
        instance = null
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        instance = null
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) = Unit

    override fun onInterrupt() = Unit

    override fun tap(x: Int, y: Int) = gesture(x, y, x, y, 50)

    override fun longPress(x: Int, y: Int) = gesture(x, y, x, y, 700)

    override fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long) = gesture(x1, y1, x2, y2, durationMs)

    override fun back() {
        if (InputGate.allowsInput()) performGlobalAction(GLOBAL_ACTION_BACK)
    }

    override fun home() {
        if (InputGate.allowsInput()) performGlobalAction(GLOBAL_ACTION_HOME)
    }

    private fun gesture(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long) {
        if (!InputGate.allowsInput()) return
        val path = Path().apply {
            moveTo(x1.toFloat(), y1.toFloat())
            if (x1 != x2 || y1 != y2) lineTo(x2.toFloat(), y2.toFloat())
        }
        val stroke = GestureDescription.StrokeDescription(path, 0, durationMs.coerceAtLeast(1))
        dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }
}
