package com.zabbix.remote.service

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Enrolled device: the host name, the gateway and the device key issued by the gateway. */
class Device(val host: String, val gateway: String, val key: String)

/** Keeps the device key encrypted with an Android Keystore key that never leaves the keystore. */
class DeviceStore(context: Context) {
    companion object {
        private const val ALIAS = "zabbix-remote-device-key"
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }

    private val prefs = context.getSharedPreferences("device", Context.MODE_PRIVATE)

    fun save(device: Device) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val encrypted = cipher.iv + cipher.doFinal(device.key.toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString("host", device.host)
            .putString("gateway", device.gateway)
            .putString("key", Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .apply()
    }

    fun load(): Device? {
        val host = prefs.getString("host", null) ?: return null
        val gateway = prefs.getString("gateway", null) ?: return null
        val blob = Base64.decode(prefs.getString("key", null) ?: return null, Base64.NO_WRAP)
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, blob, 0, 12))
            Device(host, gateway, String(cipher.doFinal(blob, 12, blob.size - 12), Charsets.UTF_8))
        } catch (_: Exception) {
            null // the keystore key is gone (for example after a screen lock reset): enroll again
        }
    }

    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }
}
