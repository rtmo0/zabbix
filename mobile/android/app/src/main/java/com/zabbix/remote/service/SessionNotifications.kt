package com.zabbix.remote.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context

/**
 * The "session active" notification with the abort button is the user's only control during a
 * session, so a session must not run while the user cannot see it: notifications blocked for the app
 * or the channel switched off.
 */
object SessionNotifications {
    const val CHANNEL_ID = "session"

    /** Android's NotificationManager.IMPORTANCE_NONE: the channel is blocked. */
    private const val IMPORTANCE_NONE = 0

    /** Pure decision, kept apart from the framework calls for testing. [channelImportance] is null if there is no channel yet. */
    fun isVisible(appEnabled: Boolean, channelImportance: Int?): Boolean =
        appEnabled && (channelImportance == null || channelImportance != IMPORTANCE_NONE)

    fun ensureChannel(context: Context, name: String) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, name, NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    fun canShow(context: Context): Boolean {
        val manager = context.getSystemService(NotificationManager::class.java)
        return isVisible(manager.areNotificationsEnabled(), manager.getNotificationChannel(CHANNEL_ID)?.importance)
    }

    /** True while the notification with [id] is still shown (the user may swipe it away on Android 14+). */
    fun isPosted(context: Context, id: Int): Boolean =
        context.getSystemService(NotificationManager::class.java).activeNotifications.any { it.id == id }
}
