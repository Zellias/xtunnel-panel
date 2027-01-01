#!/bin/sh
# Removes the panel and the Iran-side tunnel. Use the panel first to remove the foreign side.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

for name in xtunnel-panel xtunnel-xray; do
  unit="/etc/systemd/system/$name.service"
  if [ -f "$unit" ] && grep -q '^# managed-by-xtunnel' "$unit"; then
    systemctl disable --now "$name.service" >/dev/null 2>&1 || true
    rm -f "$unit"
  fi
done
systemctl daemon-reload

if [ -f /opt/xtunnel/.managed-by-xtunnel ]; then rm -rf /opt/xtunnel; fi
if [ "${1:-}" = "--purge" ]; then
  rm -rf /var/lib/xtunnel
  echo "Removed, including users and keys."
else
  echo "Removed. Users and keys are still in /var/lib/xtunnel (use --purge to delete them)."
fi
