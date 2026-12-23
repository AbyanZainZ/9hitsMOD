#!/usr/bin/env bash
# Standalone Linux headless patcher for 9Hits Viewer v6 (https://github.com/9hitste/install).
# Installs adblock-plugin + may-shim (or bash wrapper fallback) and a systemd ExecStartPre drop-in
# so the patch survives 9Hits self-updates.
set -euo pipefail

SERVICE_NAME="9hits"
NINEHITS_DIR=""
PLUGIN_DIR="/opt/9hitsmod/adblock-plugin"
SHIM_BIN="/opt/9hitsmod/bin/may-shim"
ENSURE_DST="/usr/local/lib/9hits/9hitsmod-ensure-patch.sh"

for arg in "$@"; do
  case "$arg" in
    --9hits-dir=*)  NINEHITS_DIR="${arg#*=}" ;;
    --service=*)    SERVICE_NAME="${arg#*=}" ;;
    --plugin-dir=*) PLUGIN_DIR="${arg#*=}" ;;
    -h|--help)
      cat << 'EOF'
Usage: sudo bash patch_linux.sh [options]
  --9hits-dir=DIR    9Hits install dir (auto-detected from systemd or /opt/9hits)
  --service=NAME     9Hits systemd service name (default: 9hits)
  --plugin-dir=DIR   Target dir for adblock-plugin (default: /opt/9hitsmod/adblock-plugin)
EOF
      exit 0
      ;;
    *) echo "[ERROR] Unknown option: $arg" >&2; exit 1 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] Run as root: sudo bash patch_linux.sh" >&2; exit 1; }

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
[ -f "$REPO_DIR/adblock-plugin/manifest.json" ] || {
  echo "[ERROR] adblock-plugin/manifest.json not found in $REPO_DIR" >&2
  exit 1
}

if [ -z "$NINEHITS_DIR" ] && command -v systemctl >/dev/null 2>&1; then
  NINEHITS_DIR="$(systemctl cat "${SERVICE_NAME}.service" 2>/dev/null \
    | awk -F= '/^WorkingDirectory=/{gsub(/^-/, "", $2); print $2; exit}' || true)"
fi
if [ -z "$NINEHITS_DIR" ]; then
  for cand in /opt/9hits /opt/9hits/9hitsv6-linux64 /root/9hits; do
    if [ -f "$cand/may" ] || [ -f "$cand/may.orig" ]; then
      NINEHITS_DIR="$cand"
      break
    fi
  done
fi
[ -n "$NINEHITS_DIR" ] && [ -d "$NINEHITS_DIR" ] || {
  echo "[ERROR] 9Hits directory not found. Pass --9hits-dir=/path/to/9hits" >&2
  exit 1
}

is_elf_binary() {
  local f="$1"
  [ -f "$f" ] || return 1
  local magic
  magic=$(dd if="$f" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [ "$magic" = "7f454c46" ]
}

# Sync adblock-plugin
rm -rf "$PLUGIN_DIR"
mkdir -p "$PLUGIN_DIR"
cp -rf "$REPO_DIR/adblock-plugin/." "$PLUGIN_DIR/"

# Use or build native Linux may-shim when cargo is available
CARGO_BIN="$(command -v cargo || true)"
[ -n "$CARGO_BIN" ] || { [ -x "$HOME/.cargo/bin/cargo" ] && CARGO_BIN="$HOME/.cargo/bin/cargo" || true; }
if [ -f "$REPO_DIR/Cargo.toml" ] && [ -n "$CARGO_BIN" ]; then
  echo "==> Building may-shim (release)..."
  (cd "$REPO_DIR" && "$CARGO_BIN" build --release -p may-shim)
  mkdir -p "$(dirname "$SHIM_BIN")"
  install -m 755 "$REPO_DIR/target/release/may-shim" "$SHIM_BIN"
elif [ -f "$REPO_DIR/bin/may-shim" ] && is_elf_binary "$REPO_DIR/bin/may-shim"; then
  mkdir -p "$(dirname "$SHIM_BIN")"
  install -m 755 "$REPO_DIR/bin/may-shim" "$SHIM_BIN"
fi

mkdir -p "$(dirname "$ENSURE_DST")"
sed 's/\r$//' "$REPO_DIR/scripts/ensure_patch.sh" > "$ENSURE_DST"
chmod 755 "$ENSURE_DST"

HAS_SERVICE=0
if command -v systemctl >/dev/null 2>&1 && systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
  HAS_SERVICE=1
  systemctl stop "${SERVICE_NAME}.service" || true
fi

"$ENSURE_DST" "$NINEHITS_DIR" "$PLUGIN_DIR" "$SHIM_BIN"

if [ "$HAS_SERVICE" -eq 1 ]; then
  DROPIN_DIR="/etc/systemd/system/${SERVICE_NAME}.service.d"
  mkdir -p "$DROPIN_DIR"
  cat > "$DROPIN_DIR/9hitsmod.conf" << DROPIN
[Service]
Environment=NINEHITS_ADBLOCK_DIR=$PLUGIN_DIR
ExecStartPre=-$ENSURE_DST $NINEHITS_DIR $PLUGIN_DIR $SHIM_BIN
DROPIN
  systemctl daemon-reload
  systemctl start "${SERVICE_NAME}.service"
  echo "[OK] ${SERVICE_NAME}.service patched & restarted ($NINEHITS_DIR)"
else
  echo "[OK] 9Hits patched at $NINEHITS_DIR (no systemd unit ${SERVICE_NAME}.service found)"
fi
