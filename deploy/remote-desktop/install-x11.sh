#!/bin/sh
# Install only in the consenting desktop user's session.
set -eu
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" != 0 ] || fail "Run as the desktop user, without sudo."
[ "${XDG_SESSION_TYPE:-}" = x11 ] && [ -n "${DISPLAY:-}" ] || fail "An active X11 session is required."
[ "$#" = 1 ] || fail "Usage: sh install-x11.sh /path/to/client-directory"
bundle=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
client=$(CDPATH= cd -- "$1" && pwd)
app="$HOME/.local/share/zabbix-remote"
units="$HOME/.config/systemd/user"
[ -x "$bundle/zabbix_agent2" ] && [ -s "$client/agent.conf" ] && [ -s "$client/gateway.crt" ] ||
    fail "Missing agent binary or client files."
[ ! -e "$app" ] && [ ! -e "$units/zabbix-remote.service" ] && [ ! -e "$units/zabbix-vnc.service" ] ||
    fail "Existing installation preserved. See the update instructions."
systemctl --user is-active --quiet graphical-session.target || fail "An active systemd graphical session is required."
if [ ! -x /usr/bin/x11vnc ]; then
    printf 'Install x11vnc via apt? [y/N] '
    read -r answer
    [ "$answer" = y ] || fail "x11vnc is required."
    sudo apt-get install x11vnc
fi
printf 'Allow desktop sharing on login with a password and a local prompt per connection? [y/N] '
read -r answer
[ "$answer" = y ] || exit 1
mkdir -p "$units" "$(dirname "$app")"
stage=$(mktemp -d "$HOME/.local/share/.zabbix-remote.XXXXXXXX")
trap 'rm -f "$stage/agent.conf" "$stage/gateway.crt" "$stage/zabbix_agent2" "$stage/passwd"; rmdir "$stage"' EXIT
cd "$stage"
install -m 700 "$bundle/zabbix_agent2" .
install -m 600 "$client/agent.conf" "$client/gateway.crt" .
./zabbix_agent2 -T -c "$stage/agent.conf"
/usr/bin/x11vnc -storepasswd "$stage/passwd"
test -s passwd || fail "No VNC password saved."
chmod 600 passwd
mv -T "$stage" "$app"
trap - EXIT
install -m 600 "$bundle/zabbix-vnc.service" "$bundle/zabbix-remote.service" "$units/"
systemctl --user import-environment DISPLAY XDG_SESSION_TYPE
if [ -n "${XAUTHORITY:-}" ]; then systemctl --user import-environment XAUTHORITY; fi
systemctl --user daemon-reload
systemctl --user enable --now zabbix-remote.service
systemctl --user is-active zabbix-remote.service zabbix-vnc.service
printf 'Stop sharing with systemctl --user stop zabbix-remote.service\n'
