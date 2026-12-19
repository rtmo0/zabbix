package com.zabbix.remote

import com.zabbix.remote.protocol.EnrollLink
import com.zabbix.remote.protocol.Frame
import com.zabbix.remote.protocol.GatewayAddress
import com.zabbix.remote.protocol.Protocol
import com.zabbix.remote.protocol.SessionMode
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException

class ProtocolTest {
    @Test
    fun frameRoundTripAndWireFormat() {
        val out = ByteArrayOutputStream()
        Frame.write(out, JSONObject().put("status", "ok"))
        val bytes = out.toByteArray()
        val json = """{"status":"ok"}"""
        assertEquals(4 + json.length, bytes.size)
        assertEquals(json.length, bytes[3].toInt()) // 4-byte big-endian length
        assertEquals("ok", Frame.read(ByteArrayInputStream(bytes)).getString("status"))
    }

    @Test
    fun frameRejectsOversizeAndTruncated() {
        val huge = byteArrayOf(0, 1, 0, 1) // 65537 bytes
        try {
            Frame.read(ByteArrayInputStream(huge))
            fail()
        } catch (_: IOException) {
        }
        try {
            Frame.read(ByteArrayInputStream(byteArrayOf(0, 0, 0, 5, 1)))
            fail()
        } catch (_: EOFException) {
        }
        try {
            Frame.write(ByteArrayOutputStream(), JSONObject().put("x", "a".repeat(Frame.MAX_SIZE)))
            fail()
        } catch (_: IOException) {
        }
    }

    @Test
    fun helloMatchesGateway() {
        val hello = Protocol.hello("phone", "key")
        assertEquals("android", hello.getString("type"))
        assertEquals("key", hello.getString("agent_key"))
        assertEquals(1, hello.getInt("version"))
        assertEquals("tok", Protocol.enrollHello("phone", "tok").getString("enroll_token"))
    }

    @Test
    fun responseAndSessionRequest() {
        val r = Protocol.parseResponse(JSONObject("""{"status":"ok","device_key":"abc"}"""))
        assertTrue(r.ok)
        assertEquals("abc", r.deviceKey)
        assertFalse(Protocol.parseResponse(JSONObject("""{"status":"error","error":"x"}""")).ok)

        val req = Protocol.parseSessionRequest(JSONObject("""{"session_id":"s","target":"vnc","mode":"control"}"""))
        assertEquals(SessionMode.CONTROL, req.mode)
    }

    @Test
    fun anythingButControlIsViewOnly() {
        assertEquals(SessionMode.VIEW, SessionMode.parse(null))
        assertEquals(SessionMode.VIEW, SessionMode.parse(""))
        assertEquals(SessionMode.VIEW, SessionMode.parse("view"))
        assertEquals(SessionMode.VIEW, SessionMode.parse("CONTROL"))
        assertEquals(SessionMode.VIEW, Protocol.parseSessionRequest(JSONObject("""{"target":"vnc"}""")).mode)
        assertEquals(SessionMode.CONTROL, SessionMode.parse("control"))
    }

    @Test
    fun enrollLinkAsBuiltByPortal() {
        val link = EnrollLink.parse("zabbix-mobile://enroll?gw=rd.example.org%3A10060&host=office&token=abc.def_-1")
        assertEquals("rd.example.org", link.gateway.host)
        assertEquals(10060, link.gateway.port)
        assertEquals("office", link.host)
        assertEquals("abc.def_-1", link.token)
    }

    @Test
    fun enrollLinkRejectsBadInput() {
        for (bad in listOf(
            "https://enroll?gw=a%3A1&host=h&token=t",
            "zabbix-mobile://other?gw=a%3A1&host=h&token=t",
            "zabbix-mobile://enroll?gw=a%3A1&host=h",
            "zabbix-mobile://enroll?gw=a%3A1&token=t",
            "zabbix-mobile://enroll?gw=a%3A0&host=h&token=t",
            "zabbix-mobile://enroll?gw=a%3A70000&host=h&token=t",
            "zabbix-mobile://enroll?gw=a&host=h&token=t",
            "zabbix-mobile://enroll?host=h&token=t",
            "not a link",
        )) {
            try {
                EnrollLink.parse(bad)
                fail("accepted: $bad")
            } catch (_: IllegalArgumentException) {
            }
        }
        assertEquals("a:443", GatewayAddress.parse("a:443").toString())
    }
}
