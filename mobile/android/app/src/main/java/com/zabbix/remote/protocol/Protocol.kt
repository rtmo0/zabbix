package com.zabbix.remote.protocol

import org.json.JSONObject

/** Session mode. Anything the gateway did not confirm as "control" is view-only. */
enum class SessionMode {
    VIEW,
    CONTROL;

    companion object {
        fun parse(value: String?): SessionMode = if (value == "control") CONTROL else VIEW
    }
}

/** Messages of the gateway protocol, mobile device side. */
object Protocol {
    const val VERSION = 1
    const val CLIENT_ANDROID = "android"
    const val TARGET_VNC = "vnc"

    class Response(val ok: Boolean, val error: String, val deviceKey: String)

    class SessionRequest(val sessionId: String, val target: String, val mode: SessionMode)

    fun enrollHello(host: String, token: String): JSONObject = JSONObject()
        .put("host", host)
        .put("agent_key", "")
        .put("version", VERSION)
        .put("type", CLIENT_ANDROID)
        .put("enroll_token", token)

    fun hello(host: String, deviceKey: String): JSONObject = JSONObject()
        .put("host", host)
        .put("agent_key", deviceKey)
        .put("version", VERSION)
        .put("type", CLIENT_ANDROID)

    fun parseResponse(json: JSONObject) = Response(
        ok = json.optString("status") == "ok",
        error = json.optString("error"),
        deviceKey = json.optString("device_key"),
    )

    fun parseSessionRequest(json: JSONObject) = SessionRequest(
        sessionId = json.optString("session_id"),
        target = json.optString("target"),
        mode = SessionMode.parse(json.optString("mode")),
    )

    fun ok(): JSONObject = JSONObject().put("status", "ok")

    fun error(message: String): JSONObject = JSONObject().put("status", "error").put("error", message)
}
