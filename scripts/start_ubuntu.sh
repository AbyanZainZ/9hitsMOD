#!/usr/bin/env bash
set -euo pipefail
APP_DIR="/opt/9hitsmod"
if [ "${1:-}" = "--fg" ]; then
  exec "$APP_DIR/bin/ninehits-mod" --base-dir "$APP_DIR"
fi
nohup "$APP_DIR/bin/ninehits-mod" --base-dir "$APP_DIR" > "$APP_DIR/ninehitsmod.log" 2>&1 &
echo "[OK] ninehits-mod started in background (PID $!)"
