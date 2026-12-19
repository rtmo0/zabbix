package com.zabbix.remote.ui

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import com.zabbix.remote.R
import com.zabbix.remote.input.RemoteInputService
import com.zabbix.remote.protocol.EnrollLink
import com.zabbix.remote.protocol.GatewayClient
import com.zabbix.remote.service.Device
import com.zabbix.remote.service.DeviceStore
import com.zabbix.remote.service.RemoteSessionService
import com.zabbix.remote.service.SessionNotifications

/**
 * The only screen: enrollment by the portal QR link, the explicit consent and the start of a session.
 * The QR code carries a zabbix-mobile://enroll link: scan it with the camera app and it opens here,
 * or paste the link by hand.
 */
class MainActivity : Activity() {
    companion object {
        private const val REQUEST_PROJECTION = 1
        private const val REQUEST_NOTIFICATIONS = 2
        private const val REFRESH_MS = 1500L
    }

    private lateinit var store: DeviceStore
    private lateinit var status: TextView
    private lateinit var input: TextView
    private lateinit var link: EditText
    private lateinit var enrollButton: Button
    private lateinit var startButton: Button
    private lateinit var stopButton: Button
    private lateinit var accessibilityButton: Button
    private val handler = Handler(Looper.getMainLooper())

    private val refresher = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, REFRESH_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = DeviceStore(this)

        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        status = TextView(this).apply { textSize = 16f }
        input = TextView(this)
        link = EditText(this).apply { setHint(R.string.hint_link); setSingleLine(true) }
        enrollButton = Button(this).apply {
            setText(R.string.button_enroll)
            setOnClickListener { confirmEnroll(link.text.toString()) }
        }
        accessibilityButton = Button(this).apply {
            setText(R.string.button_accessibility)
            setOnClickListener { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
        }
        startButton = Button(this).apply {
            setText(R.string.button_start)
            setOnClickListener { askConsent() }
        }
        stopButton = Button(this).apply {
            setText(R.string.button_stop)
            setOnClickListener {
                startService(Intent(this@MainActivity, RemoteSessionService::class.java).setAction(RemoteSessionService.ACTION_STOP))
            }
        }
        for (v in listOf(status, link, enrollButton, input, accessibilityButton, startButton, stopButton)) root.addView(v)
        setContentView(root)

        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        handler.post(refresher)
    }

    override fun onPause() {
        handler.removeCallbacks(refresher)
        super.onPause()
    }

    private fun handleIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (intent.action != Intent.ACTION_VIEW) return
        intent.data = null // handle the link once, not again after a rotation
        link.setText(data.toString())
        confirmEnroll(data.toString())
    }

    private fun refresh() {
        val device = store.load()
        val active = RemoteSessionService.active
        status.text = when {
            active -> getString(R.string.status_active)
            device == null -> getString(R.string.status_not_enrolled)
            else -> getString(R.string.status_enrolled, device.host, device.gateway)
        } + (RemoteSessionService.lastResult?.takeIf { !active }?.let { "\n" + getString(R.string.session_ended, it) } ?: "")
        input.setText(if (RemoteInputService.isEnabled()) R.string.accessibility_on else R.string.accessibility_off)
        enrollButton.visibility = if (active) View.GONE else View.VISIBLE
        link.visibility = enrollButton.visibility
        startButton.visibility = if (device != null && !active) View.VISIBLE else View.GONE
        stopButton.visibility = if (active) View.VISIBLE else View.GONE
        accessibilityButton.visibility = if (RemoteInputService.isEnabled()) View.GONE else View.VISIBLE
    }

    private fun confirmEnroll(text: String) {
        val parsed = try {
            EnrollLink.parse(text)
        } catch (e: IllegalArgumentException) {
            Toast.makeText(this, getString(R.string.enroll_bad_link, e.message), Toast.LENGTH_LONG).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.enroll_confirm_title)
            .setMessage(getString(R.string.enroll_confirm_message, parsed.host, parsed.gateway))
            .setPositiveButton(R.string.button_ok) { _, _ -> enroll(parsed) }
            .setNegativeButton(R.string.button_cancel, null)
            .show()
    }

    private fun enroll(parsed: EnrollLink) {
        Thread {
            val message = try {
                val key = GatewayClient.enroll(parsed)
                store.save(Device(parsed.host, parsed.gateway.toString(), key))
                getString(R.string.enroll_ok)
            } catch (e: Exception) {
                getString(R.string.enroll_failed, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread {
                Toast.makeText(this, message, Toast.LENGTH_LONG).show()
                link.setText("")
                refresh()
            }
        }.start()
    }

    /** Explicit consent on the screen. The system asks for the screen capture permission afterwards. */
    private fun askConsent() {
        AlertDialog.Builder(this)
            .setTitle(R.string.consent_title)
            .setMessage(R.string.consent_message)
            .setPositiveButton(R.string.consent_agree) { _, _ -> requestNotificationsThenProjection() }
            .setNegativeButton(R.string.button_cancel, null)
            .show()
    }

    private fun requestNotificationsThenProjection() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        } else {
            requestProjectionIfNotifiable()
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_NOTIFICATIONS) requestProjectionIfNotifiable()
    }

    /**
     * The session notification with the abort button must be visible. If the user denied the
     * permission or blocked the channel, nothing starts: we explain and offer the settings.
     */
    private fun requestProjectionIfNotifiable(): Boolean {
        SessionNotifications.ensureChannel(this, getString(R.string.notification_channel))
        if (SessionNotifications.canShow(this)) {
            requestProjection()
            return true
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.notifications_required_title)
            .setMessage(R.string.notifications_required_message)
            .setPositiveButton(R.string.notifications_open_settings) { _, _ ->
                startActivity(
                    Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                )
            }
            .setNegativeButton(R.string.button_cancel, null)
            .show()
        return false
    }

    @Suppress("DEPRECATION")
    private fun requestProjection() {
        val manager = getSystemService(MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        // Android 14+ lets the user share a single app. Input goes to the whole display, so only
        // full-display capture is requested: the chooser then has no single-app option.
        val intent = if (Build.VERSION.SDK_INT >= 34) {
            manager.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay())
        } else {
            manager.createScreenCaptureIntent()
        }
        startActivityForResult(intent, REQUEST_PROJECTION)
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_PROJECTION || resultCode != RESULT_OK || data == null) return
        // Settings may have changed while the system dialog was open: check again before starting.
        SessionNotifications.ensureChannel(this, getString(R.string.notification_channel))
        if (!SessionNotifications.canShow(this)) {
            requestProjectionIfNotifiable()
            return
        }
        startForegroundService(
            Intent(this, RemoteSessionService::class.java)
                .setAction(RemoteSessionService.ACTION_START)
                .putExtra(RemoteSessionService.EXTRA_RESULT_CODE, resultCode)
                .putExtra(RemoteSessionService.EXTRA_DATA, data)
        )
    }
}
