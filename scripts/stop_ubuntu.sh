#!/usr/bin/env bash
set -euo pipefail
systemctl stop 9hitsmod.service 2>/dev/null || true
pkill -TERM -x ninehits-mod 2>/dev/null || true
pkill -TERM -f '/opt/9hitsmod/runtime_bridges/' 2>/dev/null || true
sleep 1
pkill -KILL -x ninehits-mod 2>/dev/null || true
echo "[OK] 9hitsMOD stopped."
