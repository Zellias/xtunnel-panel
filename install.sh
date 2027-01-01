#!/bin/sh
# Installs the panel on the Iran server. Only creates its own files, user and units.
set -eu

APP=/opt/xtunnel
MARK="$APP/.managed-by-xtunnel"
UNIT=/etc/systemd/system/xtunnel-panel.service
PORT="${XTUNNEL_PORT:-8787}"
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

die() { echo "Error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: sudo sh install.sh"
[ -d /run/systemd/system ] || die "systemd is required"
case "$PORT" in ''|*[!0-9]*) die "XTUNNEL_PORT must be a number" ;; esac
for tool in python3 ssh ssh-keyscan ssh-keygen; do
  command -v "$tool" >/dev/null || die "$tool is missing. On Debian/Ubuntu: apt install python3 openssh-client"
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || die "Python 3.8 or newer is required"
if [ -e "$APP" ] && [ ! -f "$MARK" ]; then die "$APP exists and is not ours; nothing was changed"; fi
if [ -e "$UNIT" ] && ! grep -q '^# managed-by-xtunnel' "$UNIT"; then die "$UNIT is not ours; nothing was changed"; fi

umask 022
mkdir -p "$APP/core"
: > "$MARK"
id xtunnel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin xtunnel
rm -rf "$APP/xtunnel"
cp -R "$SRC/xtunnel" "$APP/xtunnel"
install -m 755 "$SRC/uninstall.sh" "$APP/uninstall.sh"
chown -R root:root "$APP/xtunnel"
mkdir -p /var/lib/xtunnel
chmod 700 /var/lib/xtunnel

NEW_PASSWORD=
if [ ! -f /var/lib/xtunnel/auth.json ]; then
  NEW_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(15))')
  printf '%s\n' "$NEW_PASSWORD" | (cd "$APP" && python3 -m xtunnel set-password)
fi

cat > "$UNIT" <<EOF
# managed-by-xtunnel
[Unit]
Description=XTunnel panel (loopback only)
After=network.target
StartLimitIntervalSec=0

[Service]
WorkingDirectory=$APP
ExecStart=$(command -v python3) -m xtunnel serve --port $PORT
Environment=PYTHONDONTWRITEBYTECODE=1
Restart=always
RestartSec=3
UMask=0077
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable xtunnel-panel.service >/dev/null 2>&1
systemctl restart xtunnel-panel.service
sleep 1
systemctl is-active --quiet xtunnel-panel.service \
  || die "the panel did not start. See: journalctl -u xtunnel-panel -n 20"

ADDRESS=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
case "$ADDRESS" in ''|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ADDRESS=IRAN_SERVER_IP ;; esac

echo
echo "Panel installed. It listens on 127.0.0.1:$PORT only."
echo "On your own computer run:"
echo "  ssh -N -L $PORT:127.0.0.1:$PORT root@$ADDRESS"
echo "then open http://127.0.0.1:$PORT"
if [ -n "$NEW_PASSWORD" ]; then
  echo "Panel password (shown once): $NEW_PASSWORD"
fi
