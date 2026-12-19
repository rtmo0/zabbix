package com.zabbix.remote

import com.zabbix.remote.service.SessionNotifications
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationsTest {
    @Test
    fun sessionNeedsVisibleNotification() {
        assertTrue(SessionNotifications.isVisible(appEnabled = true, channelImportance = null))
        assertTrue(SessionNotifications.isVisible(appEnabled = true, channelImportance = 2)) // IMPORTANCE_LOW
        assertFalse(SessionNotifications.isVisible(appEnabled = false, channelImportance = null))
        assertFalse(SessionNotifications.isVisible(appEnabled = false, channelImportance = 2))
        assertFalse(SessionNotifications.isVisible(appEnabled = true, channelImportance = 0)) // IMPORTANCE_NONE: blocked
    }
}
