package com.zabbix.remote.capture

import android.content.Context
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.os.Handler
import android.os.HandlerThread
import android.util.DisplayMetrics
import android.view.Display
import com.zabbix.remote.rfb.FrameSource
import com.zabbix.remote.rfb.ScreenFrame
import java.io.Closeable

/**
 * Captures the screen through MediaProjection into the latest [ScreenFrame]. The image is scaled by
 * the system to at most [MAX_SIDE] pixels on the long side, which keeps Raw RFB updates small.
 * Rotation is followed by recreating the virtual display.
 *
 * The system may take the projection away at any time (the user taps "stop sharing", the screen is
 * locked on some versions, another app starts a projection). [onRevoked] is then called right away so
 * that the owner ends the whole session instead of leaving a connected operator with a frozen picture.
 */
class ScreenCapture(
    private val context: Context,
    private val projection: MediaProjection,
    private val onRevoked: () -> Unit,
) : FrameSource, Closeable {
    companion object {
        const val MAX_SIDE = 1024
        private const val RESIZE_CHECK_MS = 1000L
    }

    private val thread = HandlerThread("screen-capture").apply { start() }
    private val handler = Handler(thread.looper)
    private val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager

    @Volatile
    override var screenWidth = 1
        private set

    @Volatile
    override var screenHeight = 1
        private set

    @Volatile
    private var frame: ScreenFrame? = null
    private var seq = 0L
    private var reader: ImageReader? = null
    private var display: VirtualDisplay? = null
    private var densityDpi = 160
    private var stopped = false

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            // The system stopped the projection: end the session first, the owner closes this capture.
            frame = null
            onRevoked()
            stopCapture()
        }

        // Only reached if the capture is limited to one app despite the full-display request:
        // input would then hit windows the operator cannot see, so the session ends.
        override fun onCapturedContentVisibilityChanged(isVisible: Boolean) {
            if (!isVisible) {
                frame = null
                onRevoked()
                stopCapture()
            }
        }
    }

    private val resizeCheck = object : Runnable {
        override fun run() {
            if (stopped) return
            val (w, h) = realSize()
            if ((w != screenWidth || h != screenHeight) && !safeRebuild()) return
            handler.postDelayed(this, RESIZE_CHECK_MS)
        }
    }

    /** Starts the capture. The projection must be started from a foreground service of type mediaProjection. */
    fun start() {
        // Android 14 requires a callback before createVirtualDisplay.
        projection.registerCallback(projectionCallback, handler)
        handler.post {
            if (!safeRebuild()) return@post
            handler.postDelayed(resizeCheck, RESIZE_CHECK_MS)
        }
    }

    override fun latest(): ScreenFrame? = frame

    override fun close() = stop()

    fun stop() {
        stopCapture()
        try {
            projection.unregisterCallback(projectionCallback)
        } catch (_: RuntimeException) {
        }
        projection.stop()
        thread.quitSafely()
    }

    private fun stopCapture() {
        stopped = true
        handler.post {
            display?.release()
            display = null
            reader?.close()
            reader = null
        }
    }

    @Suppress("DEPRECATION")
    private fun realSize(): Pair<Int, Int> {
        val metrics = DisplayMetrics()
        displayManager.getDisplay(Display.DEFAULT_DISPLAY).getRealMetrics(metrics)
        densityDpi = metrics.densityDpi
        return metrics.widthPixels to metrics.heightPixels
    }

    /** A failing createVirtualDisplay (used or revoked projection) ends the session instead of crashing the process. */
    private fun safeRebuild(): Boolean {
        try {
            rebuild()
            return true
        } catch (e: RuntimeException) {
            frame = null
            onRevoked()
            stopCapture()
            return false
        }
    }

    private fun rebuild() {
        if (stopped) return
        val (w, h) = realSize()
        screenWidth = w
        screenHeight = h
        val scale = minOf(1.0, MAX_SIDE.toDouble() / maxOf(w, h))
        val cw = maxOf(2, (w * scale).toInt() and 1.inv())
        val ch = maxOf(2, (h * scale).toInt() and 1.inv())

        val newReader = ImageReader.newInstance(cw, ch, PixelFormat.RGBA_8888, 2)
        newReader.setOnImageAvailableListener({ r -> onImage(r) }, handler)
        val old = reader
        reader = newReader

        val existing = display
        if (existing == null) {
            display = projection.createVirtualDisplay(
                "zabbix-remote", cw, ch, densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, newReader.surface, null, handler,
            )
        } else {
            existing.resize(cw, ch, densityDpi)
            existing.surface = newReader.surface
        }
        old?.close()
    }

    private fun onImage(r: ImageReader) {
        val image = try {
            r.acquireLatestImage()
        } catch (_: IllegalStateException) {
            null
        } ?: return
        try {
            val plane = image.planes[0]
            val w = image.width
            val h = image.height
            val buf = plane.buffer
            val rowStride = plane.rowStride
            val pixelStride = plane.pixelStride
            val pixels = IntArray(w * h)
            for (y in 0 until h) {
                var p = y * rowStride
                val o = y * w
                for (x in 0 until w) {
                    // RGBA_8888 bytes: R, G, B, A.
                    pixels[o + x] = ((buf.get(p).toInt() and 0xff) shl 16) or
                        ((buf.get(p + 1).toInt() and 0xff) shl 8) or
                        (buf.get(p + 2).toInt() and 0xff)
                    p += pixelStride
                }
            }
            frame = ScreenFrame(w, h, pixels, ++seq)
        } finally {
            image.close()
        }
    }
}
