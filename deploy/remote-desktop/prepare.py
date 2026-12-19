"""Create local gateway configuration and an isolated bundle for each host."""

import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def write(path, value):
    with path.open("x", encoding="utf-8") as file:
        file.write(value)


def initialize(base, domain, cert, key):
    state = base / "state"
    storage_only = (state.is_dir() and not state.is_symlink()
                    and all(entry.name == "storage" for entry in state.iterdir()))
    if (base / ".env").exists() or (state.exists() and not storage_only):
        raise ValueError("Existing installation. Use add to enrol another computer.")
    with tempfile.TemporaryDirectory(dir=base, prefix=".setup-") as tmp:
        stage = Path(tmp)
        gw = stage / "gateway"
        web = stage / "web"
        gw.mkdir()
        web.mkdir()
        (stage / "clients").mkdir()
        (stage / "devices").mkdir(mode=0o700)  # writable gateway state: device keys, spent enrollment tokens
        write(stage / "domain", domain)
        for directory in (gw, web):
            if directory == web and cert:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(cert), str(key), password="")
                subprocess.run(["openssl", "x509", "-in", str(cert), "-checkend", "0", "-noout"], check=True)
                result = subprocess.run(["openssl", "x509", "-in", str(cert), "-checkhost", domain, "-noout"],
                                        capture_output=True, text=True, check=True)
                if "does match certificate" not in result.stdout:
                    raise ValueError("The web certificate does not match the gateway DNS name.")
                shutil.copyfile(cert, web / "server.crt")
                shutil.copyfile(key, web / "server.key")
                continue
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "365",
                "-subj", "/CN=" + domain, "-addext", "subjectAltName=DNS:" + domain,
                "-addext", "basicConstraints=critical,CA:FALSE",
                "-keyout", str(directory / "server.key"), "-out", str(directory / "server.crt")
            ], check=True)
        secret = secrets.token_hex(32)
        write(stage / "portal-token", secret)
        write(gw / "zabbix_remote_gateway.conf",
              "LogType=console\nListenAgents=:10060\nListenWeb=:10061\n"
              "TLSCertFile=/etc/zabbix/server.crt\nTLSKeyFile=/etc/zabbix/server.key\n"
              "DeviceKeyFile=/var/lib/zabbix-remote/devices.json\n"
              f"TokenSecret={secret}\n")
        write(stage / "frontend.php", "<?php\n$REMOTE_DESKTOP = [\n"
              f"    'gateway_url' => 'wss://{domain}:8443/rdgw/ws',\n"
              f"    'token_secret' => '{secret}',\n    'token_ttl' => 60\n];\n")
        if storage_only:
            for entry in list(stage.iterdir()):
                destination = state / entry.name
                if destination.exists() or destination.is_symlink():
                    raise FileExistsError(destination)
                entry.rename(destination)
        else:
            stage.rename(state)
    write(base / ".env", f"RD_UID={os.getuid()}\nRD_GID={os.getgid()}\nPORTAL_ORIGIN=https://{domain}:8443\n"
          f"PORTAL_GATEWAY_AGENTS={domain}:10060\n")


def enrol(base, host):
    state = base / "state"
    domain = (state / "domain").read_text()
    target = state / "clients" / host
    config = state / "gateway" / "zabbix_remote_gateway.conf"
    if target.exists() or any(line.startswith(f"AgentKey={host}:") for line in config.read_text().splitlines()):
        raise ValueError("Host already enrolled. Existing key preserved.")
    secret = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        stage = Path(tmp)
        shutil.copyfile(state / "gateway" / "server.crt", stage / "gateway.crt")
        write(stage / "agent.conf", f"Hostname={host}\nLogType=console\n"
              "Server=127.0.0.1\nListenIP=127.0.0.1\nListenPort=10052\n"
              "PidFile=./agent.pid\nPluginSocket=./plugin.sock\nControlSocket=./control.sock\n"
              "Plugins.RemoteDesktop.Enabled=1\n"
              f"Plugins.RemoteDesktop.Gateway={domain}:10060\n"
              f"Plugins.RemoteDesktop.AgentKey={secret}\n"
              "Plugins.RemoteDesktop.TLSCAFile=./gateway.crt\n")
        stage.rename(target)
    with config.open("a", encoding="utf-8") as file:
        file.write(f"AgentKey={host}:{secret}\n")
    print(f"Client files: {target}")


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("domain")
    init.add_argument("--cert", type=Path)
    init.add_argument("--key", type=Path)
    for command in (init, commands.add_parser("add")):
        command.add_argument("host")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_. -]{0,127}", args.host) or args.host.endswith(" "):
        parser.error("Use a technical host name of 1–128 characters without a trailing space.")
    if os.getuid() == 0:
        parser.error("Run as a regular user so the containers run without root privileges.")
    os.umask(0o077)
    try:
        if args.command == "init":
            if len(args.domain) > 253 or not all(re.fullmatch(
                    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                    for label in args.domain.split(".")) or args.domain.replace(".", "").isdigit():
                parser.error("Specify a DNS name without a protocol or port.")
            if bool(args.cert) != bool(args.key):
                parser.error("Specify both --cert and --key.")
            initialize(ROOT, args.domain, args.cert, args.key)
            if not args.cert:
                print("Test certificate only. Configure trusted TLS for the browser before use.")
        enrol(ROOT, args.host)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
