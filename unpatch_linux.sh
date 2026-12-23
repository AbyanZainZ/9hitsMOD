#!/usr/bin/env bash
# Restore original may binary and remove 9hitsMOD adblock drop-in on Linux.
set -euo pipefail

SERVICE_NAME="9hits"
NINEHITS_DIR=""

for arg in "$@"; do
  case "$arg" in
    --9hits-dir=*) NINEHITS_DIR="${arg#*=}" ;;
    --service=*)   SERVICE_NAME="${arg#*=}" ;;
    -h|--help)
      echo "Usage: sudo bash unpatch_linux.sh [--9hits-dir=DIR] [--service=NAME]"
      exit 0
      ;;
    *) echo "[ERROR] Unknown option: $arg" >&2; exit 1 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] Run as root: sudo bash unpatch_linux.sh" >&2; exit 1; }

if [ -z "$NINEHITS_DIR" ] && command -v systemctl >/dev/null 2>&1; then
  NINEHITS_DIR="$(systemctl cat "${SERVICE_NAME}.service" 2>/dev/null \
    | awk -F= '/^WorkingDirectory=/{gsub(/^-/, "", $2); print $2; exit}' || true)"
fi
[ -n "$NINEHITS_DIR" ] || NINEHITS_DIR="/opt/9hits"

HAS_SERVICE=0
if command -v systemctl >/dev/null 2>&1 && systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
  HAS_SERVICE=1
  systemctl stop "${SERVICE_NAME}.service" || true
fi

rm -f "/etc/systemd/system/${SERVICE_NAME}.service.d/9hitsmod.conf"
rmdir "/etc/systemd/system/${SERVICE_NAME}.service.d" 2>/dev/null || true

if [ -f "$NINEHITS_DIR/may.orig" ]; then
  mv -f "$NINEHITS_DIR/may.orig" "$NINEHITS_DIR/may"
  chmod +x "$NINEHITS_DIR/may"
  echo "[OK] Restored $NINEHITS_DIR/may"
else
  echo "[INFO] may.orig not found in $NINEHITS_DIR"
fi

rm -rf "$NINEHITS_DIR/adblock-plugin"

if [ "$HAS_SERVICE" -eq 1 ]; then
  systemctl daemon-reload
  systemctl start "${SERVICE_NAME}.service"
  echo "[OK] ${SERVICE_NAME}.service restarted unpatched"
fi
