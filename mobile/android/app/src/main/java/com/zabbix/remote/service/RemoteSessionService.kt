package com.zabbix.remote.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.IBinder
import com.zabbix.remote.R
import com.zabbix.remote.capture.ScreenCapture
import com.zabbix.remote.input.InputActions
import com.zabbix.remote.input.PointerTranslator
import com.zabbix.remote.input.RemoteInputService
import com.zabbix.remote.protocol.Frame
import com.zabbix.remote.protocol.GatewayAddress
import com.zabbix.remote.protocol.GatewayClient
import com.zabbix.remote.protocol.Protocol
import com.zabbix.remote.protocol.SessionMode
import com.zabbix.remote.protocol.YamuxSession
import com.zabbix.remote.rfb.RfbServer
import com.zabbix.remote.ui.MainActivity
import java.io.IOException

/**
 * One support session: the user has agreed and the system has granted screen capture. The service
 * connects out to the gateway, waits for one operator, serves the screen to them and ends everything
 * (capture, connection, notification) when the operator leaves, the user taps "Прервать" or nobody
 * connects within [WAIT_OPERATOR_MS]. The foreground notification is shown for as long as it runs.
 */
class RemoteSessionService : Service() {
    companion object {
        const val ACTION_START = "com.zabbix.remote.START"
        const val ACTION_STOP = "com.zabbix.remote.STOP"
        const val EXTRA_RESULT_CODE = "result_code"
        const val EXTRA_DATA = "data"

        private const val CHECK_NOTIFICATION_MS = 2000L
        private const val NOTIFICATION_ID = 1
        private const val WAIT_OPERATOR_MS = 10 * 60 * 1000L

        /** True from the start of a session until it ends; read by the UI. */
        @Volatile
        var active = false
            private set

        /** Why the last session ended. */
        @Volatile
        var lastResult: String? = null
            private set
    }

    @Volatile
    private var teardown: SessionTeardown? = null

    @Volatile
    private var capture: ScreenCapture? = null

    @Volatile
    private var operatorConnected = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> if (!active) begin(intent) else promote() // a second start changes nothing, but must still call startForeground
            ACTION_STOP -> if (active) stopSession("прервано пользователем") else stopSelf()

            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopSession("служба остановлена")
        super.onDestroy()
    }

    /** startForegroundService() obliges us to call startForeground() promptly, even if we then refuse. */
    @Suppress("DEPRECATION")
    private fun promote(): Boolean {
        SessionNotifications.ensureChannel(this, getString(R.string.notification_channel))
        val notification = notification(getString(R.string.notification_waiting))
        return try {
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        } catch (e: RuntimeException) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun begin(intent: Intent) {
        if (!promote()) {
            refuse("не удалось показать уведомление")
            return
        }

        val device = DeviceStore(this).load()
        val data = intent.getParcelableExtra<Intent>(EXTRA_DATA)
        val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, 0)
        if (device == null || data == null) {
            refuse("устройство не зарегистрировано или нет разрешения на запись экрана")
            return
        }
        // No visible notification means no visible abort button: do not start.
        if (!SessionNotifications.canShow(this)) {
            refuse(getString(R.string.error_notifications_blocked))
            return
        }

        val session = SessionTeardown()
        teardown = session
        operatorConnected = false
        lastResult = null
        active = true

        try {
            val manager = getSystemService(MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            val screen = ScreenCapture(this, manager.getMediaProjection(resultCode, data)) {
                stopSession("запись экрана остановлена системой")
            }
            capture = screen
            session.register(screen)
            screen.start()
        } catch (e: RuntimeException) {
            stopSession("не удалось начать захват экрана: ${e.message}")
            return
        }

        Thread({ runSession(device, session) }, "remote-session").apply { isDaemon = true }.start()
        // The session lives only while its notification can be seen.
        Thread({
            while (!session.isEnded) {
                try {
                    Thread.sleep(CHECK_NOTIFICATION_MS)
                } catch (_: InterruptedException) {
                    break
                }
                // A swiped-away notification hides the abort button just like a blocked channel does.
                if (!session.isEnded && !(SessionNotifications.canShow(this) && SessionNotifications.isPosted(this, NOTIFICATION_ID))) {
                    stopSession(getString(R.string.error_notifications_blocked))
                    break
                }
            }
        }, "remote-notification-check").apply { isDaemon = true }.start()
        Thread({
            Thread.sleep(WAIT_OPERATOR_MS)
            if (!operatorConnected) stopSession("оператор не подключился")
        }, "remote-wait").apply { isDaemon = true }.start()
    }

    private fun runSession(device: Device, teardown: SessionTeardown) {
        var reason = "сеанс завершён"
        try {
            val sock = GatewayClient.open(GatewayAddress.parse(device.gateway), device.host, device.key)
            teardown.register(sock)
            val session = YamuxSession(sock.getInputStream(), sock.getOutputStream())
            teardown.register(session)
            session.start()

            val stream = session.accept() ?: throw IOException("соединение со шлюзом закрыто")
            operatorConnected = true
            try {
                val request = Protocol.parseSessionRequest(Frame.read(stream.inputStream))
                if (request.target != Protocol.TARGET_VNC) {
                    Frame.write(stream.outputStream, Protocol.error("unsupported target"))
                    throw IOException("неподдерживаемый тип сеанса")
                }

                // The mode comes from the gateway, which verified the operator token. Control also needs
                // the accessibility service the user switched on; without it the session is view-only.
                val mode = if (request.mode == SessionMode.CONTROL && RemoteInputService.isEnabled()) {
                    SessionMode.CONTROL
                } else {
                    SessionMode.VIEW
                }
                Frame.write(stream.outputStream, Protocol.ok())

                rejectOthers(session)
                if (!teardown.openInput(mode)) throw IOException("сеанс завершён")
                updateNotification(
                    getString(if (mode == SessionMode.CONTROL) R.string.notification_control else R.string.notification_view)
                )

                if (teardown.isEnded) throw IOException("сеанс завершён")
                val screen = capture ?: throw IOException("захват экрана остановлен")
                RfbServer(screen, mode, PointerTranslator(DelegatingActions)).run(stream.inputStream, stream.outputStream)
                reason = "оператор отключился"
            } finally {
                stream.close()
            }
        } catch (e: IOException) {
            reason = e.message ?: "ошибка соединения"
        } catch (e: IllegalArgumentException) {
            reason = e.message ?: "неверный адрес шлюза"
        } finally {
            stopSession(reason)
        }
    }

    /** One operator per session: later streams are refused. */
    private fun rejectOthers(session: YamuxSession) {
        Thread({
            while (true) {
                val extra = session.accept() ?: break
                try {
                    Frame.write(extra.outputStream, Protocol.error("device is busy"))
                } catch (_: IOException) {
                }
                extra.close()
            }
        }, "remote-reject").apply { isDaemon = true }.start()
    }

    /** Leaves without a session (nothing was started, so there is nothing to tear down). */
    private fun refuse(reason: String) {
        lastResult = reason
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopSession(reason: String) {
        val current = teardown
        if (current == null) {
            stopSelf()
            return
        }
        current.end(reason) {
            capture = null
            lastResult = it
            active = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            getSystemService(NotificationManager::class.java).cancel(NOTIFICATION_ID)
            stopSelf()
        }
    }

    private object DelegatingActions : InputActions {
        override fun tap(x: Int, y: Int) {
            RemoteInputService.instance?.tap(x, y)
        }

        override fun longPress(x: Int, y: Int) {
            RemoteInputService.instance?.longPress(x, y)
        }

        override fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long) {
            RemoteInputService.instance?.swipe(x1, y1, x2, y2, durationMs)
        }

        override fun back() {
            RemoteInputService.instance?.back()
        }

        override fun home() {
            RemoteInputService.instance?.home()
        }
    }

    private fun updateNotification(text: String) {
        if (teardown?.isEnded != false) return // never re-post the notification of a finished session
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, RemoteSessionService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val action = Notification.Action.Builder(
            Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
            getString(R.string.notification_stop), stop
        ).build()
        return Notification.Builder(this, SessionNotifications.CHANNEL_ID)
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .addAction(action)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }
}
