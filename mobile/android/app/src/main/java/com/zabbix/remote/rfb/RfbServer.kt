package com.zabbix.remote.rfb

import com.zabbix.remote.input.PointerTranslator
import com.zabbix.remote.protocol.SessionMode
import com.zabbix.remote.protocol.readFully
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

/** One captured screen image: pixels are 0x00RRGGBB, [seq] grows with every new image. */
class ScreenFrame(val width: Int, val height: Int, val pixels: IntArray, val seq: Long)

/** Source of screen images and the real screen size remote pointer coordinates are mapped to. */
interface FrameSource {
    val screenWidth: Int
    val screenHeight: Int

    /** The latest image or null if nothing has been captured yet. */
    fun latest(): ScreenFrame?
}

/**
 * RFB 3.8 server for one session over the gateway stream (the browser side is noVNC). Security is
 * "None" because the gateway has already authenticated the operator token and the stream is private.
 * Screen goes out as Raw rectangles limited to the changed area. Pointer and key events reach
 * [pointer] only if [mode] is [SessionMode.CONTROL]: the mode is the one the gateway confirmed and the
 * device enforces it on its own, whatever the stream carries.
 */
class RfbServer(
    private val frames: FrameSource,
    private val mode: SessionMode,
    private val pointer: PointerTranslator?,
    private val name: String = "Android",
    private val minUpdateIntervalMs: Long = 100,
) {
    private class PixelFormat(val bigEndian: Boolean, val rMax: Int, val gMax: Int, val bMax: Int,
                              val rShift: Int, val gShift: Int, val bShift: Int)

    private val defaultFormat = PixelFormat(false, 255, 255, 255, 16, 8, 0)

    @Volatile
    private var format = defaultFormat
    @Volatile
    private var desktopSize = false
    private val request = Object()
    private var requested = false
    private var fullRefresh = true
    private var stopped = false

    @Volatile
    private var fbW = 0

    @Volatile
    private var fbH = 0

    /** Runs the session until either side closes the stream. */
    fun run(input: InputStream, output: OutputStream) {
        val din = DataInputStream(input)
        val dout = DataOutputStream(BufferedOutputStream(output, 64 * 1024))

        val first = waitForFrame() ?: throw IOException("no screen image")
        fbW = first.width
        fbH = first.height
        handshake(din, dout)

        val sender = Thread({ sendLoop(dout) }, "rfb-sender")
        sender.isDaemon = true
        sender.start()
        try {
            readLoop(din)
        } finally {
            synchronized(request) {
                stopped = true
                request.notifyAll()
            }
            sender.join(2000)
        }
    }

    private fun waitForFrame(): ScreenFrame? {
        repeat(100) {
            frames.latest()?.let { return it }
            Thread.sleep(100)
        }
        return null
    }

    private fun handshake(din: DataInputStream, dout: DataOutputStream) {
        dout.write("RFB 003.008\n".toByteArray(StandardCharsets.US_ASCII))
        dout.flush()
        val version = String(readFully(din, 12), StandardCharsets.US_ASCII)
        if (!version.startsWith("RFB 003.")) throw IOException("not an RFB client")
        val minor = version.substring(8, 11).toIntOrNull() ?: throw IOException("bad RFB version")

        if (minor >= 7) {
            dout.write(byteArrayOf(1, 1)) // one security type: None
            dout.flush()
            if (din.readUnsignedByte() != 1) throw IOException("security type refused")
            if (minor >= 8) dout.writeInt(0) // SecurityResult: OK
        } else {
            dout.writeInt(1)
        }
        dout.flush()

        din.readUnsignedByte() // ClientInit: shared flag

        dout.writeShort(fbW)
        dout.writeShort(fbH)
        dout.write(
            byteArrayOf(
                32, 24, 0, 1, // bits per pixel, depth, big endian, true color
                0, 255.toByte(), 0, 255.toByte(), 0, 255.toByte(), // red, green, blue max
                16, 8, 0, 0, 0, 0, // red, green, blue shift, padding
            )
        )
        val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
        dout.writeInt(nameBytes.size)
        dout.write(nameBytes)
        dout.flush()
    }

    private fun readLoop(din: DataInputStream) {
        while (true) {
            when (val type = din.readUnsignedByte()) {
                0 -> { // SetPixelFormat
                    din.skipFully(3)
                    val p = readFully(din, 16)
                    val bpp = p[0].toInt() and 0xff
                    val trueColor = p[3].toInt() != 0
                    if (bpp != 32 || !trueColor) throw IOException("unsupported pixel format")
                    fun u16(i: Int) = ((p[i].toInt() and 0xff) shl 8) or (p[i + 1].toInt() and 0xff)
                    format = PixelFormat(p[2].toInt() != 0, u16(4), u16(6), u16(8),
                        p[10].toInt() and 0xff, p[11].toInt() and 0xff, p[12].toInt() and 0xff)
                    refresh()
                }

                2 -> { // SetEncodings
                    din.skipFully(1)
                    val n = din.readUnsignedShort()
                    var size = false
                    repeat(n) { if (din.readInt() == -223) size = true }
                    desktopSize = size
                }

                3 -> { // FramebufferUpdateRequest
                    val incremental = din.readUnsignedByte()
                    din.skipFully(8)
                    synchronized(request) {
                        requested = true
                        if (incremental == 0) fullRefresh = true
                        request.notifyAll()
                    }
                }

                4 -> { // KeyEvent
                    val down = din.readUnsignedByte() != 0
                    din.skipFully(2)
                    val key = din.readInt()
                    if (mode == SessionMode.CONTROL) pointer?.onKey(down, key)
                }

                5 -> { // PointerEvent
                    val mask = din.readUnsignedByte()
                    val x = din.readUnsignedShort()
                    val y = din.readUnsignedShort()
                    if (mode == SessionMode.CONTROL) {
                        pointer?.setGeometry(fbW, fbH, frames.screenWidth, frames.screenHeight)
                        pointer?.onPointer(mask, x, y)
                    }
                }

                6 -> { // ClientCutText
                    din.skipFully(3)
                    val len = din.readInt()
                    if (len < 0 || len > 1024 * 1024) throw IOException("cut text too large")
                    din.skipFully(len)
                }

                else -> throw IOException("unknown RFB client message $type")
            }
        }
    }

    private fun refresh() {
        synchronized(request) {
            fullRefresh = true
            request.notifyAll()
        }
    }

    private fun sendLoop(dout: DataOutputStream) {
        var sent: IntArray? = null
        var sentSeq = -1L
        var lastSend = 0L
        try {
            while (true) {
                val full = synchronized(request) {
                    while (!stopped && !requested) request.wait()
                    if (stopped) return
                    // The request is consumed before the (slow) send: one that arrives while the
                    // update is being written stays pending for the next round.
                    val f = fullRefresh
                    requested = false
                    fullRefresh = false
                    f
                }

                val frame = frames.latest()
                if (frame == null || (!full && frame.seq == sentSeq)) {
                    pend(full)
                    Thread.sleep(50)
                    continue
                }
                val wait = lastSend + minUpdateIntervalMs - System.currentTimeMillis()
                if (wait > 0) Thread.sleep(wait)

                var previous = sent
                var resized = false
                if (frame.width != fbW || frame.height != fbH) {
                    if (!desktopSize) {
                        // The client cannot change its size: keep the old one and stretch the image.
                        sendFrame(dout, stretch(frame, fbW, fbH), previous, true)
                        sent = null
                        sentSeq = frame.seq
                        lastSend = System.currentTimeMillis()
                        continue
                    }
                    fbW = frame.width
                    fbH = frame.height
                    previous = null
                    resized = true
                }

                val changed = sendFrame(dout, frame, previous, full || previous == null, resized)
                sent = frame.pixels
                sentSeq = frame.seq
                if (changed) {
                    // Do not clear `requested` here: a request that arrived during the send
                    // must stay pending, otherwise noVNC waits forever and the image freezes.
                    lastSend = System.currentTimeMillis()
                } else {
                    pend(full) // nothing changed: the client keeps waiting for an update
                    Thread.sleep(50)
                }
            }
        } catch (_: IOException) {
            // The stream is closed: readLoop ends too.
        } catch (_: InterruptedException) {
        }
    }

    /** Puts a consumed request back (unless the connection is already stopping). */
    private fun pend(full: Boolean) {
        synchronized(request) {
            requested = true
            if (full) fullRefresh = true
        }
    }

    private fun stretch(frame: ScreenFrame, w: Int, h: Int): ScreenFrame {
        val out = IntArray(w * h)
        for (y in 0 until h) {
            val srcRow = (y.toLong() * frame.height / h).toInt() * frame.width
            for (x in 0 until w) out[y * w + x] = frame.pixels[srcRow + (x.toLong() * frame.width / w).toInt()]
        }
        return ScreenFrame(w, h, out, frame.seq)
    }

    /**
     * Writes one FramebufferUpdate with the area that differs from [previous] (all of it if [full]).
     * Returns false and writes nothing if nothing changed.
     */
    private fun sendFrame(
        dout: DataOutputStream, frame: ScreenFrame, previous: IntArray?, full: Boolean, resized: Boolean = false,
    ): Boolean {
        val w = frame.width
        val h = frame.height
        var x0 = 0
        var y0 = 0
        var x1 = w
        var y1 = h
        if (!full && previous != null && previous.size == frame.pixels.size) {
            var minX = w; var minY = h; var maxX = -1; var maxY = -1
            for (y in 0 until h) {
                val row = y * w
                for (x in 0 until w) {
                    if (frame.pixels[row + x] != previous[row + x]) {
                        if (x < minX) minX = x
                        if (x > maxX) maxX = x
                        if (y < minY) minY = y
                        maxY = y
                    }
                }
            }
            if (maxX < 0) return false
            x0 = minX; y0 = minY; x1 = maxX + 1; y1 = maxY + 1
        }

        dout.writeByte(0) // FramebufferUpdate
        dout.writeByte(0)
        dout.writeShort(if (resized) 2 else 1)
        if (resized) {
            dout.writeShort(0); dout.writeShort(0); dout.writeShort(w); dout.writeShort(h)
            dout.writeInt(-223) // DesktopSize
            x0 = 0; y0 = 0; x1 = w; y1 = h
        }
        dout.writeShort(x0); dout.writeShort(y0); dout.writeShort(x1 - x0); dout.writeShort(y1 - y0)
        dout.writeInt(0) // Raw

        val f = format
        val row = ByteArray((x1 - x0) * 4)
        for (y in y0 until y1) {
            var o = 0
            for (x in x0 until x1) {
                val rgb = frame.pixels[y * w + x]
                val r = ((rgb shr 16) and 0xff) * f.rMax / 255
                val g = ((rgb shr 8) and 0xff) * f.gMax / 255
                val b = (rgb and 0xff) * f.bMax / 255
                val v = (r shl f.rShift) or (g shl f.gShift) or (b shl f.bShift)
                if (f.bigEndian) {
                    row[o] = (v ushr 24).toByte(); row[o + 1] = (v ushr 16).toByte()
                    row[o + 2] = (v ushr 8).toByte(); row[o + 3] = v.toByte()
                } else {
                    row[o] = v.toByte(); row[o + 1] = (v ushr 8).toByte()
                    row[o + 2] = (v ushr 16).toByte(); row[o + 3] = (v ushr 24).toByte()
                }
                o += 4
            }
            dout.write(row)
        }
        dout.flush()
        return true
    }

    private fun DataInputStream.skipFully(n: Int) {
        var left = n
        while (left > 0) {
            val s = skipBytes(left)
            if (s <= 0) {
                readUnsignedByte()
                left--
            } else {
                left -= s
            }
        }
    }
}
