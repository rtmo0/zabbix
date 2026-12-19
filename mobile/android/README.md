# Zabbix Remote — Android agent (MVP)

Design: `docs/mobile-devices.md`. The phone connects out to `zabbix_remote_gateway` (TLS + yamux), serves its screen
as an RFB stream (MediaProjection) and the portal shows it through the existing noVNC.

## Flow
1. Portal: on a host tagged `device=mobile` with the control right, the "Зарегистрировать" button calls
   `POST /api/mobile/enroll` and shows a QR code of `zabbix-mobile://enroll?gw=...&host=...&token=...`
   (one-time token, 15 minutes). Needs `PORTAL_GATEWAY_AGENTS` on the portal.
2. Scan the QR with the system camera (or paste the link in the app) and confirm. The gateway spends the token and
   issues the device its own key in one persisted write (`DeviceKeyFile`); the key is stored encrypted with Android
   Keystore.
3. Start a session in the app: consent dialog → notification permission → system screen-capture prompt → foreground
   notification "Сеанс активен" with an abort button. Without a visible notification nothing starts, and the session
   ends if notifications are switched off.
4. Mobile hosts are listed in the portal next to computers; "Просмотр"/"Управление" use the same session tokens. The
   gateway verifies the token and sends the confirmed mode. The device treats everything except `control` as view-only;
   input also needs the accessibility service enabled.
5. If the system revokes the screen capture (e.g. "stop sharing"), the whole session ends and input is cut off at once.
6. One consent covers one operator session: when it ends, the device disconnects and the user starts a new one.
7. Re-enrolling a host that already has a device needs a replacement code ("Заменить телефон" in the portal); the old
   device's key is revoked and it is disconnected.

## Build and test
The Gradle wrapper is committed (Gradle 9.5.0, checksum pinned). Needs JDK 17+ and the Android SDK
(`ANDROID_HOME` or `local.properties` with `sdk.dir`):

    ./gradlew assembleDebug testDebugUnitTest

AGP 9.1.1 with built-in Kotlin, compileSdk 35, minSdk 26.

## Not done
Run on a real phone (checked on the API 36 emulator against a local gateway: enrollment, view, control, view-mode
input blocking, replacement; the gateway certificate must be trusted by the system store), reconnect, text input, key revocation UI, Play Store distribution. Out of scope:
MDM/Device Owner, metrics, iOS, push.
