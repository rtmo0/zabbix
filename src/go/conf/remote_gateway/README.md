# Zabbix remote desktop gateway: deployment

Files in this directory:

- `../zabbix_remote_gateway.conf` — example gateway configuration
- `zabbix-remote-gateway.service` — systemd unit
- `Dockerfile` — container image (build from the repository root)
- `nginx-rdgw.conf.example` — reverse proxy for the browser WebSocket

## Build

    ./configure --enable-remote-gateway --prefix=/usr --sysconfdir=/etc/zabbix && make
    # binary: src/go/bin/zabbix_remote_gateway

## Install

1. Create the `zabbix` system user and group if absent. Run `make install`. The binary goes to `$(sbindir)`, the config to `$(sysconfdir)/zabbix_remote_gateway.conf`
   (default prefix `/usr/local` → `/usr/local/etc`; use `--prefix=/usr --sysconfdir=/etc/zabbix` for the
   paths used in the unit file). An existing config is **never overwritten** on reinstall. A new config is
   installed with mode 0640; run `chgrp zabbix <sysconfdir>/zabbix_remote_gateway.conf`.
2. Edit the config: `TLSCertFile`, `TLSKeyFile` (readable by
   `zabbix`, the key mode 0640 or 0600), one `AgentKey` per computer (below), `TokenSecret` (>= 32 chars, the same
   value as the frontend's `token_secret`), `LogType=console`. Check it:
   `zabbix_remote_gateway -T -c <conf>`.
3. systemd: copy the unit to `/etc/systemd/system/`, fix `ExecStart` paths to your prefix, then
   `systemctl daemon-reload && systemctl enable --now zabbix-remote-gateway`. Logs: `journalctl -u zabbix-remote-gateway`.
4. nginx: include `nginx-rdgw.conf.example` in the frontend's `server {}` block (same domain, TLS) and
   keep `Sec-WebSocket-Protocol` out of logs. It carries the one-time token.
   Port 10061 stays bound to 127.0.0.1; port 10060 (agents, TLS) must be reachable from the agents.
5. Frontend: set `gateway_url` to `wss://<frontend domain>/rdgw/ws` and `token_secret` to the gateway's
   `TokenSecret` (the remote desktop settings in the frontend).

### Docker

Build from the repository root: `docker build -f src/go/conf/remote_gateway/Dockerfile -t zabbix-remote-gateway .`
The container runs as uid 65532; mounted config and TLS files must be readable by it. See the comments in the
Dockerfile for the mounts and port publishing. Use `LogType=console` and `ListenWeb=0.0.0.0:10061`
(inside the container), published only to `127.0.0.1` of the host.

## Enrol each computer

Replace the old shared key before starting the gateway. Generate a separate random secret for each
computer (for example 32 random bytes encoded as hex). Never reuse the frontend token secret.
Add one line per computer to the gateway configuration, replacing the placeholders:

    AgentKey=office-pc-01:<secret-for-pc-01>
    AgentKey=office-pc-02:<secret-for-pc-02>

The name must match the first agent Hostname and the technical host name in Zabbix exactly.
On office-pc-01 set the following in the agent 2 plugin configuration, readable only by the service and administrator:

    Plugins.RemoteDesktop.Enabled=1
    Plugins.RemoteDesktop.Gateway=gateway.example.org:10060
    Plugins.RemoteDesktop.AgentKey=<secret-for-pc-01>
    Plugins.RemoteDesktop.TLSCAFile=/path/to/gateway-ca.pem

Use a gateway certificate valid for that DNS name. Validate and restart the gateway and agent.
The status item is optional. Rotate a compromised key on both sides and restart the services.
Upgrade the frontend and gateway together. The browser offers WebSocket protocols
`binary` and `zabbix.<token>`, and the gateway selects only `binary`.
Set the host tag `device=computer`. Grant view and control separately to authorized roles.
View requires read access to the host. Control requires read-write access.
Open the remote desktop from the host menu and enter the VNC password when prompted.
Only password authentication is supported by this prompt.

## Mobile devices (Android)

Phones enrol themselves from the portal (QR) instead of a static `AgentKey`. Set in the gateway config:

    DeviceKeyFile=/var/lib/zabbix/remote_gateway/devices.json

The file is created and updated by the gateway (atomic write); it holds only SHA-256 hashes of the device keys.
`AgentKey` becomes optional, but at least one of `AgentKey` / `DeviceKeyFile` is required. The portal needs
`PORTAL_GATEWAY_AGENTS=<public host:port of the agent listener>` (it goes into the enrollment QR). A host that already
has an enrolled device rejects a new enrollment: the operator must choose "Заменить телефон" in the portal, which signs
a replacement token; enrolling with it revokes the old key and disconnects the old device. To revoke a device without a
replacement, remove its entry from `DeviceKeyFile` and restart the gateway. Details: `docs/mobile-devices.md`.

## VNC server on the target computers

The Zabbix agent 2 plugin connects to the VNC server on the same computer, so the VNC server must listen on
**127.0.0.1 only**, or external traffic must be blocked before enabling the service. Use a VNC password.

### Windows (TightVNC / UltraVNC)

- TightVNC: Service settings → Access control: enable "Allow loopback connections" and
  "Allow only loopback connections"; set the VNC password (and a separate view-only password if needed).
  Default port 5900.
- UltraVNC: Admin properties → enable "Loopback only" ("Allow loopback connections"), set the VNC password.
- Make sure the Windows firewall does not open port 5900.

### macOS (Screen Sharing)

- Before enabling Screen Sharing, block inbound TCP 5900 on every non-loopback interface for IPv4 and IPv6.
  Screen Sharing cannot bind exclusively to loopback. Skip this setup if the restriction cannot be enforced.
- Enable Screen Sharing in System Settings → General → Sharing and configure a VNC password.
  Verify local access and confirm from another computer that port 5900 is unreachable.
  ARD authentication (security type 30) is unsupported.

### Linux

- x11vnc (X11):
  `x11vnc -display "$DISPLAY" -localhost -rfbauth ~/.vnc/passwd -forever -shared`
  (create the password with `x11vnc -storepasswd`).
- wayvnc (Wayland, wlroots):
  verify classic VNC password negotiation first. Username-based login and VeNCrypt are unsupported in view mode.
- Run it as a user service **inside the logged-in desktop session** of the user (so `DISPLAY` is the current
  session's, usually `:0`; `echo $DISPLAY` to check). It shows that user's screen only, not the login screen.
  Not as root.

Check: `ss -ltn | grep 5900` must show `127.0.0.1:5900`, not `0.0.0.0`.
