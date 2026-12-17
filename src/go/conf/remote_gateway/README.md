# Zabbix remote desktop gateway: deployment

Files in this directory:

- `../zabbix_remote_gateway.conf` — example gateway configuration
- `zabbix-remote-gateway.service` — systemd unit
- `Dockerfile` — container image (build from the repository root)
- `nginx-rdgw.conf.example` — reverse proxy for the browser WebSocket

## Build

    ./configure --enable-remote-gateway && make
    # binary: src/go/bin/zabbix_remote_gateway

## Install

1. Install the binary and `zabbix_remote_gateway.conf` (`make install` does it).
2. Edit the config: `TLSCertFile`, `TLSKeyFile`, `AgentKey` (>= 16 chars), `TokenSecret` (>= 32 chars,
   the same value as in the frontend). Check it: `zabbix_remote_gateway -T -c <conf>`.
3. systemd: copy the unit to `/etc/systemd/system/`, then
   `systemctl daemon-reload && systemctl enable --now zabbix-remote-gateway`.
   Set `LogType=system` (or `console`) in the config.
4. nginx: include `nginx-rdgw.conf.example` in the frontend's `server {}` block (same domain, TLS).
   Port 10061 must stay bound to 127.0.0.1; port 10060 (agents, TLS) must be reachable from the agents.

## Limitations of the MVP

- **One shared `AgentKey`.** Every agent authenticates with the same key and may register under any host
  name. Anyone holding the key (any monitored computer) can impersonate another host. Keep the key secret,
  restrict access to port 10060 by firewall, rotate the key if one computer is compromised.

## VNC server on the target computers

The Zabbix agent 2 plugin connects to the VNC server on the same computer, so the VNC server must listen on
**127.0.0.1 only**, never on the network. Use a VNC password.

### Windows (TightVNC / UltraVNC)

- TightVNC: Service settings → Access control: enable "Allow loopback connections" and
  "Allow only loopback connections"; set the VNC password (and a separate view-only password if needed).
  Default port 5900.
- UltraVNC: Admin properties → enable "Loopback only" ("Allow loopback connections"), set the VNC password.
- Make sure the Windows firewall does not open port 5900.

### macOS (Screen Sharing)

- System Settings → General → Sharing → Screen Sharing: on; "Anyone may request permission to control
  screen" / VNC viewers may control screen with password: set a password (Computer Settings…).
- For "view" mode the plugin needs plain **VNC password** login. ARD authentication (security type 30)
  is **not supported by the gateway in view mode**.
- Screen Sharing listens on all interfaces; restrict port 5900 to loopback with the firewall (pf).

### Linux

- x11vnc (X11):
  `x11vnc -display :0 -localhost -rfbauth ~/.vnc/passwd -forever -shared`
  (create the password with `x11vnc -storepasswd`).
- wayvnc (Wayland, wlroots):
  `wayvnc 127.0.0.1 5900` with `enable_auth=true` and `username`/`password` in `~/.config/wayvnc/config`.
- Run it as a user service in the desktop session, not as root.

Check: `ss -ltn | grep 5900` must show `127.0.0.1:5900`, not `0.0.0.0`.
