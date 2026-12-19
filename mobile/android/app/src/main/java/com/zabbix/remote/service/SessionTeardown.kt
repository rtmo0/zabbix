package com.zabbix.remote.service

import com.zabbix.remote.input.InputGate
import com.zabbix.remote.protocol.SessionMode
import java.io.Closeable
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Ends one session exactly once, from whichever thread notices first (operator left, user pressed
 * "Прервать", the system revoked the screen capture, the connection dropped). Input is cut off before
 * anything else, then the registered resources are closed in reverse order of registration.
 */
class SessionTeardown {
    private val ended = AtomicBoolean(false)
    private val lock = Any()
    private val resources = CopyOnWriteArrayList<Closeable>()

    @Volatile
    var reason: String? = null
        private set

    val isEnded: Boolean get() = ended.get()

    /** Adds a resource; if the session is already over it is closed at once. */
    fun register(resource: Closeable) {
        resources.add(resource)
        if (ended.get()) closeQuietly(resource)
    }

    /**
     * Opens input for this session with the confirmed [mode], unless the session has already ended.
     * Serialized with [end], so input can never stay open after the session is over.
     */
    fun openInput(mode: SessionMode): Boolean = synchronized(lock) {
        if (ended.get()) return false
        InputGate.open(mode)
        true
    }

    /** Returns true for the call that actually ended the session; [finish] runs after the resources are closed. */
    fun end(why: String, finish: (String) -> Unit = {}): Boolean {
        synchronized(lock) {
            if (!ended.compareAndSet(false, true)) return false
            reason = why
            InputGate.close()
        }
        for (resource in resources.reversed()) closeQuietly(resource)
        finish(why)
        return true
    }

    private fun closeQuietly(resource: Closeable) {
        try {
            resource.close()
        } catch (_: Exception) {
        }
    }
}
