#!/usr/bin/env bash
set -euo pipefail

NINEHITS_DIR="${1:-/opt/9hits}"
if [ ! -f "$NINEHITS_DIR/may.orig" ] && [ -f "/opt/9hits/9hitsv6-linux64/may.orig" ]; then
  NINEHITS_DIR="/opt/9hits/9hitsv6-linux64"
fi

if [ -f "$NINEHITS_DIR/may.orig" ]; then
  mv -f "$NINEHITS_DIR/may.orig" "$NINEHITS_DIR/may"
  chmod +x "$NINEHITS_DIR/may"
  echo "[OK] Restored original $NINEHITS_DIR/may"
else
  echo "[INFO] may.orig not found in $NINEHITS_DIR"
fi

rm -f /etc/systemd/system/9hits.service.d/9hitsmod.conf
systemctl daemon-reload >/dev/null 2>&1 || true
