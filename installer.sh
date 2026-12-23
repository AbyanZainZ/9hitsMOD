#!/usr/bin/env bash
# 9hitsMOD installer for Ubuntu/Debian: build, install to /opt/9hitsmod, auto-start via systemd,
# optional 9Hits Viewer v6 install (official 9hitste/install) with Local API + adblock patch.
set -euo pipefail

REPO_URL="https://github.com/AbyanZainZ/9hitsMOD.git"
APP_DIR="/opt/9hitsmod"
NINEHITS_DIR="/opt/9hits"
DASH_PORT="8899"
DASH_USER="admin"
DASH_PASS=""
ACCESS_KEY=""
API_KEY=""
API_PORT="37288"
INSTALL_9HITS=0
SWAP_GB=40
SWAP_SET=0
SWAP_FILE="/swapfile-9hitsmod"

usage() {
  cat << 'EOF'
Usage: sudo bash installer.sh [options]
  --access-key=KEY   9Hits access key (also installs 9Hits Viewer v6)
  --with-9hits       Install 9Hits Viewer v6 without access key
  --api-key=HEX32    9Hits Local API key (generated when omitted)
  --api-port=PORT    9Hits Local API port (default 37288)
  --9hits-dir=DIR    9Hits install dir (default /opt/9hits)
  --dash-port=PORT   9hitsMOD dashboard port (default 8899)
  --dash-user=USER   Dashboard user (default admin)
  --dash-pass=PASS   Dashboard password (generated on first install)
  --swap=GB          Swap file to add in GB (default 40, 0 = skip)
EOF
}

for arg in "$@"; do
  case "$arg" in
    --access-key=*) ACCESS_KEY="${arg#*=}"; INSTALL_9HITS=1 ;;
    --with-9hits)   INSTALL_9HITS=1 ;;
    --api-key=*)    API_KEY="${arg#*=}" ;;
    --api-port=*)   API_PORT="${arg#*=}" ;;
    --9hits-dir=*)  NINEHITS_DIR="${arg#*=}" ;;
    --dash-port=*)  DASH_PORT="${arg#*=}" ;;
    --dash-user=*)  DASH_USER="${arg#*=}" ;;
    --dash-pass=*)  DASH_PASS="${arg#*=}" ;;
    --swap=*)       SWAP_GB="${arg#*=}"; SWAP_GB="${SWAP_GB%[gG]}"; SWAP_SET=1 ;;
    -h|--help)      usage; exit 0 ;;
    *) echo "[ERROR] Unknown option: $arg" >&2; usage; exit 1 ;;
  esac
done

log() { echo -e "\n==> $*"; }
die() { echo "[ERROR] $*" >&2; exit 1; }
gen_hex() { head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-"$1"; }

[ "$(id -u)" -eq 0 ] || die "Jalankan sebagai root: sudo bash installer.sh"
[ -d /run/systemd/system ] || die "systemd dibutuhkan"
[[ "$DASH_PORT" =~ ^[0-9]+$ ]] && [ "$DASH_PORT" -ge 1 ] && [ "$DASH_PORT" -le 65535 ] || die "--dash-port tidak valid"
[[ "$API_PORT" =~ ^[0-9]+$ ]] && [ "$API_PORT" -ge 1024 ] && [ "$API_PORT" -le 65535 ] || die "--api-port tidak valid"
if [ -n "$API_KEY" ] && ! [[ "$API_KEY" =~ ^[0-9a-fA-F]{32}$ ]]; then die "--api-key harus 32 karakter hex"; fi

if [ "$SWAP_SET" -eq 0 ] && [ -t 1 ] && ( : < /dev/tty ) 2>/dev/null; then
  FREE_GB=$(( $(df -Pk / | awk 'NR==2{print $4}') / 1024 / 1024 ))
  echo ""
  echo "==> Konfigurasi Swap (Disk kosong: ${FREE_GB} GB)"
  echo "    [1] 10 GB"
  echo "    [2] 20 GB"
  echo "    [3] 40 GB (default)"
  echo "    [4] Custom (masukkan angka GB)"
  echo "    [0] Skip (tanpa tambah swap)"
  read -r -p "    Pilih [Enter=40 GB]: " SWAP_CHOICE < /dev/tty || SWAP_CHOICE=""
  SWAP_CHOICE="${SWAP_CHOICE%[gG]}"
  case "$SWAP_CHOICE" in
    ""|3) SWAP_GB=40 ;;
    1)    SWAP_GB=10 ;;
    2)    SWAP_GB=20 ;;
    0)    SWAP_GB=0 ;;
    4)
      read -r -p "    Masukkan ukuran swap (GB): " SWAP_GB < /dev/tty || SWAP_GB=40
      SWAP_GB="${SWAP_GB%[gG]}"
      ;;
    *)    SWAP_GB="$SWAP_CHOICE" ;;
  esac
fi
[[ "$SWAP_GB" =~ ^[0-9]+$ ]] || die "--swap harus angka GB (contoh --swap=40)"

case "$(uname -m)" in
  x86_64) XRAY_ASSET="Xray-linux-64.zip"; WP_ASSET="wireproxy_linux_amd64.tar.gz" ;;
  aarch64|arm64)
    XRAY_ASSET="Xray-linux-arm64-v8a.zip"; WP_ASSET="wireproxy_linux_arm64.tar.gz"
    [ "$INSTALL_9HITS" -eq 0 ] || die "9Hits Viewer hanya mendukung x86_64" ;;
  *) die "Arsitektur $(uname -m) tidak didukung" ;;
esac

log "Install paket sistem"
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=60 update -q
apt-get -o DPkg::Lock::Timeout=60 install -y -q curl wget unzip git jq cron ca-certificates build-essential pkg-config \
  p7zip-full libarchive-tools bzip2
systemctl enable --now cron >/dev/null 2>&1 || true

# Dedicated swap file added on top of any existing swap; re-runs keep it if the size already matches
if [ "$SWAP_GB" -gt 0 ]; then
  WANT_BYTES=$((SWAP_GB * 1024 * 1024 * 1024))
  CUR_BYTES=$(stat -c %s "$SWAP_FILE" 2>/dev/null || echo 0)
  if [ "$CUR_BYTES" -ne "$WANT_BYTES" ]; then
    swapoff "$SWAP_FILE" 2>/dev/null || true
    rm -f "$SWAP_FILE"
    FREE_GB=$(( $(df -Pk / | awk 'NR==2{print $4}') / 1024 / 1024 ))
    if [ "$FREE_GB" -lt $((SWAP_GB + 5)) ]; then
      echo "[WARN] Disk kosong ${FREE_GB}G, tidak cukup untuk swap ${SWAP_GB}G (+5G cadangan)." >&2
      SWAP_GB=$((FREE_GB - 5))
      echo "[WARN] Swap diturunkan ke ${SWAP_GB}G." >&2
    fi
    if [ "$SWAP_GB" -gt 0 ]; then
      log "Membuat swap ${SWAP_GB}G di $SWAP_FILE"
      fallocate -l "${SWAP_GB}G" "$SWAP_FILE" 2>/dev/null \
        || dd if=/dev/zero of="$SWAP_FILE" bs=1M count=$((SWAP_GB * 1024)) status=progress
      chmod 600 "$SWAP_FILE"
      mkswap "$SWAP_FILE" >/dev/null
    fi
  fi
  if [ -f "$SWAP_FILE" ]; then
    swapon --show=NAME --noheadings | grep -qx "$SWAP_FILE" || swapon "$SWAP_FILE"
    grep -q "^$SWAP_FILE " /etc/fstab || echo "$SWAP_FILE none swap sw 0 0" >> /etc/fstab
  fi
  swapon --show
fi
sysctl -w fs.file-max=2097152 >/dev/null 2>&1 || true
grep -q '^fs.file-max=2097152' /etc/sysctl.conf || echo 'fs.file-max=2097152' >> /etc/sysctl.conf

# Source: the repo this script lives in, or a fresh clone when piped via curl
SELF="${BASH_SOURCE[0]:-}"
if [ -n "$SELF" ] && [ -f "$(dirname "$SELF")/Cargo.toml" ]; then
  SRC_DIR="$(cd "$(dirname "$SELF")" && pwd)"
else
  SRC_DIR="$APP_DIR/src"
  if [ -d "$SRC_DIR/.git" ]; then
    log "Update source di $SRC_DIR"
    git -C "$SRC_DIR" pull --ff-only
  else
    log "Clone $REPO_URL"
    mkdir -p "$APP_DIR"
    git clone --depth 1 "$REPO_URL" "$SRC_DIR"
  fi
fi

CARGO="$HOME/.cargo/bin/cargo"
if [ ! -x "$CARGO" ]; then
  log "Install Rust toolchain (rustup)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
log "Build ninehits-mod + may-shim (release, butuh beberapa menit)"
(cd "$SRC_DIR" && "$CARGO" build --release --workspace)

log "Install ke $APP_DIR"
mkdir -p "$APP_DIR/bin" "$APP_DIR/scripts" "$APP_DIR/adblock-plugin"
systemctl stop 9hitsmod.service 2>/dev/null || true
install -m 755 "$SRC_DIR/target/release/ninehits-mod" "$APP_DIR/bin/ninehits-mod"
install -m 755 "$SRC_DIR/target/release/may-shim" "$APP_DIR/bin/may-shim"
if [ "$(realpath "$SRC_DIR")" != "$(realpath "$APP_DIR")" ]; then
  rm -rf "$APP_DIR/adblock-plugin"
  mkdir -p "$APP_DIR/adblock-plugin"
  cp -rf "$SRC_DIR/adblock-plugin/." "$APP_DIR/adblock-plugin/"
  cp -rf "$SRC_DIR/scripts/." "$APP_DIR/scripts/"
fi
sed -i 's/\r$//' "$APP_DIR"/scripts/*.sh
chmod +x "$APP_DIR"/scripts/*.sh

if [ ! -x "$APP_DIR/bin/xray" ]; then
  log "Download Xray-core ($XRAY_ASSET)"
  wget -q -O /tmp/xray.zip "https://github.com/XTLS/Xray-core/releases/latest/download/$XRAY_ASSET"
  unzip -oq /tmp/xray.zip xray -d "$APP_DIR/bin/"
  chmod +x "$APP_DIR/bin/xray"; rm -f /tmp/xray.zip
fi
if [ ! -x "$APP_DIR/bin/wireproxy" ]; then
  log "Download wireproxy ($WP_ASSET)"
  wget -q -O /tmp/wireproxy.tar.gz "https://github.com/whyvl/wireproxy/releases/latest/download/$WP_ASSET"
  tar -xzf /tmp/wireproxy.tar.gz -C "$APP_DIR/bin/" wireproxy
  chmod +x "$APP_DIR/bin/wireproxy"; rm -f /tmp/wireproxy.tar.gz
fi
"$APP_DIR/bin/xray" version | head -n1

if [ "$INSTALL_9HITS" -eq 1 ]; then
  [ -n "$API_KEY" ] || API_KEY=$(gen_hex 32)
  log "Install 9Hits Viewer v6 (Local API :$API_PORT)"
  NH_ARGS=("--install-dir=$NINEHITS_DIR" "--enable-api" "--api-key=$API_KEY" "--api-port=$API_PORT")
  [ -n "$ACCESS_KEY" ] && NH_ARGS+=("--access-key=$ACCESS_KEY")
  curl -fsSL https://9hitste.github.io/install/v6/install.sh -o /tmp/9hits_install.sh
  bash /tmp/9hits_install.sh "${NH_ARGS[@]}"
  rm -f /tmp/9hits_install.sh
fi

log "Tulis config.json"
CFG="$APP_DIR/config.json"
[ -s "$CFG" ] || echo '{}' > "$CFG"
NEW_PASS=0
CUR_PASS=$(jq -r '.dashboard_pass // ""' "$CFG")
if [ -z "$DASH_PASS" ] && { [ -z "$CUR_PASS" ] || [ "$CUR_PASS" = "changeme" ]; }; then
  DASH_PASS=$(gen_hex 16)
fi
[ -n "$DASH_PASS" ] && NEW_PASS=1
TMP_CFG=$(mktemp)
# Dashboard listens on all interfaces, so Basic auth is always forced on
jq --argjson port "$DASH_PORT" --arg user "$DASH_USER" --arg pass "$DASH_PASS" \
   --arg apiurl "http://127.0.0.1:$API_PORT" --arg apikey "$API_KEY" '
  . + {host: "0.0.0.0", dashboard_port: $port, dashboard_user: $user, auth_enabled: true}
  + (if $pass != "" then {dashboard_pass: $pass} else {} end)
  + (if $apikey != "" then {ninehits_api_url: $apiurl, ninehits_api_key: $apikey} else {} end)
' "$CFG" > "$TMP_CFG"
mv -f "$TMP_CFG" "$CFG"
chmod 600 "$CFG"

log "Pasang service 9hitsmod (auto-start saat boot)"
install -m 644 "$APP_DIR/scripts/9hitsmod.service" /etc/systemd/system/9hitsmod.service
systemctl daemon-reload
systemctl enable 9hitsmod.service >/dev/null
systemctl restart 9hitsmod.service
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$DASH_PORT/tcp" >/dev/null 2>&1 || true
fi

PATCHED_9HITS=0
if systemctl cat 9hits.service >/dev/null 2>&1; then
  if [ ! -f "$NINEHITS_DIR/may" ] && [ ! -f "$NINEHITS_DIR/may.orig" ]; then
    DETECTED_NH_DIR=$(systemctl cat 9hits.service 2>/dev/null \
      | awk -F= '/^WorkingDirectory=/{gsub(/^-/, "", $2); print $2; exit}' || true)
    if [ -n "$DETECTED_NH_DIR" ] && [ -d "$DETECTED_NH_DIR" ]; then
      NINEHITS_DIR="$DETECTED_NH_DIR"
    fi
  fi
  log "Patch adblock 9Hits (tahan self-update)"
  mkdir -p /etc/systemd/system/9hits.service.d
  cat > /etc/systemd/system/9hits.service.d/9hitsmod.conf << DROPIN
[Service]
Environment=NINEHITS_ADBLOCK_DIR=$APP_DIR/adblock-plugin
ExecStartPre=-$APP_DIR/scripts/ensure_patch.sh $NINEHITS_DIR $APP_DIR/adblock-plugin $APP_DIR/bin/may-shim
DROPIN
  systemctl daemon-reload
  systemctl stop 9hits.service || true
  "$APP_DIR/scripts/ensure_patch.sh" "$NINEHITS_DIR" "$APP_DIR/adblock-plugin" "$APP_DIR/bin/may-shim" || true
  systemctl start 9hits.service || true
  PATCHED_9HITS=1
fi

CRON_LINE="*/5 * * * * $APP_DIR/scripts/watchdog.sh >> $APP_DIR/watchdog.log 2>&1"
(crontab -l 2>/dev/null | grep -v '9hitsmod/scripts/watchdog.sh' || true; echo "$CRON_LINE") | crontab -

log "Cek health dashboard"
OK=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:$DASH_PORT/api/healthz" >/dev/null 2>&1; then OK=1; break; fi
  sleep 1
done
[ "$OK" -eq 1 ] || die "9hitsmod tidak merespons. Cek: journalctl -u 9hitsmod -n 50 --no-pager"

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo ""
echo "================= 9hitsMOD TERPASANG ================="
echo " Dashboard : http://${IP:-<ip-vps>}:$DASH_PORT"
echo " User      : $DASH_USER"
if [ "$NEW_PASS" -eq 1 ]; then echo " Password  : $DASH_PASS"; else echo " Password  : (tidak berubah, lihat $CFG)"; fi
[ -n "$API_KEY" ] && echo " 9Hits API: http://127.0.0.1:$API_PORT  key=$API_KEY"
[ "$PATCHED_9HITS" -eq 1 ] && echo " Adblock   : 9hits.service ter-patch ($NINEHITS_DIR)"
echo " Status    : systemctl status 9hitsmod"
echo " Log       : journalctl -u 9hitsmod -f"
echo "======================================================"
