#!/usr/bin/env bash
set -u

APP_DIR="/opt/9hitsmod"
FAIL_FILE="$APP_DIR/.watchdog_fails"
PORT=$(jq -r '.dashboard_port // 8899' "$APP_DIR/config.json" 2>/dev/null || echo 8899)
HEALTH_URL="http://127.0.0.1:${PORT}/api/healthz"

if curl -fsS --max-time 20 "$HEALTH_URL" >/dev/null 2>&1; then
  rm -f "$FAIL_FILE"
  exit 0
fi

FAILS=0
if [ -f "$FAIL_FILE" ]; then
  FAILS=$(cat "$FAIL_FILE" 2>/dev/null || echo 0)
fi
case "$FAILS" in ''|*[!0-9]*) FAILS=0 ;; esac
FAILS=$((FAILS + 1))
echo "$FAILS" > "$FAIL_FILE"
echo "$(date '+%Y-%m-%d %H:%M:%S') [WARN] healthz check failed ($FAILS/3)"

if [ "$FAILS" -ge 3 ]; then
  rm -f "$FAIL_FILE"
  echo "$(date '+%Y-%m-%d %H:%M:%S') [RESTART] 3 consecutive failures (15m) -> restarting 9hitsmod.service"
  systemctl restart 9hitsmod.service
fi
