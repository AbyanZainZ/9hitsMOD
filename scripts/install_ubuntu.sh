#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/9hitsmod"
NINEHITS_DIR="/opt/9hits"
ACCESS_KEY=""
API_KEY=""
API_PORT="37288"
INSTALL_9HITS=0

for arg in "$@"; do
  case "$arg" in
    --access-key=*) ACCESS_KEY="${arg#*=}"; INSTALL_9HITS=1 ;;
    --api-key=*)    API_KEY="${arg#*=}" ;;
    --api-port=*)   API_PORT="${arg#*=}" ;;
    --install-dir=*) NINEHITS_DIR="${arg#*=}" ;;
    --with-9hits)   INSTALL_9HITS=1 ;;
  esac
done

echo "==> Installing system dependencies..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y curl wget unzip p7zip-full libarchive-tools bzip2 jq ca-certificates

# Adaptive 10 GB Swap with disk guard
if ! swapon --show | grep -q '/swapfile'; then
  AVAIL_KB=$(df -Pk / | awk 'NR==2{print $4}')
  AVAIL_GB=$((AVAIL_KB / 1024 / 1024))
  SWAP_GB=0
  if [ "$AVAIL_GB" -ge 16 ]; then SWAP_GB=10
  elif [ "$AVAIL_GB" -ge 8 ]; then SWAP_GB=4
  fi
  if [ "$SWAP_GB" -gt 0 ]; then
    fallocate -l "${SWAP_GB}G" /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=$((SWAP_GB * 1024)) status=none
    chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
    grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
fi

# Kernel tuning
sysctl -w fs.file-max=2097152 >/dev/null 2>&1 || true
grep -q 'fs.file-max=2097152' /etc/sysctl.conf || echo 'fs.file-max=2097152' >> /etc/sysctl.conf

mkdir -p "$APP_DIR/bin" "$APP_DIR/scripts" "$APP_DIR/adblock-plugin"
SCRIPT_REPO="$(cd "$(dirname "$0")/.." && pwd)"
cp -rf "$SCRIPT_REPO/adblock-plugin/." "$APP_DIR/adblock-plugin/"
cp -rf "$SCRIPT_REPO/scripts/." "$APP_DIR/scripts/"
sed -i 's/\r$//' "$APP_DIR/scripts/"*.sh
chmod +x "$APP_DIR/scripts/"*.sh

# Build Rust binaries if cargo is available, or copy prebuilt ones from bin/
if command -v cargo >/dev/null 2>&1; then
  echo "==> Building Pure-Rust binaries (ninehits-mod + may-shim)..."
  (cd "$SCRIPT_REPO" && cargo build --release --workspace)
  cp -f "$SCRIPT_REPO/target/release/ninehits-mod" "$APP_DIR/bin/ninehits-mod"
  cp -f "$SCRIPT_REPO/target/release/may-shim" "$APP_DIR/bin/may-shim"
  chmod +x "$APP_DIR/bin/ninehits-mod" "$APP_DIR/bin/may-shim"
else
  echo "[WARN] cargo not found. Install Rust (curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh) or place prebuilt binaries in $APP_DIR/bin/."
fi

# Download official xray & wireproxy if missing
if [ ! -x "$APP_DIR/bin/xray" ]; then
  echo "==> Downloading Xray-core (Linux x86_64)..."
  XRAY_URL=$(curl -sL https://api.github.com/repos/XTLS/Xray-core/releases/latest | jq -r '.assets[] | select(.name=="Xray-linux-64.zip") | .browser_download_url' | head -n1)
  if [ -n "$XRAY_URL" ] && [ "$XRAY_URL" != "null" ]; then
    wget -q -O /tmp/xray.zip "$XRAY_URL"
    unzip -oq /tmp/xray.zip xray -d "$APP_DIR/bin/"
    chmod +x "$APP_DIR/bin/xray"
    rm -f /tmp/xray.zip
  fi
fi

if [ ! -x "$APP_DIR/bin/wireproxy" ]; then
  echo "==> Downloading wireproxy (Linux amd64)..."
  WP_URL=$(curl -sL https://api.github.com/repos/whyvl/wireproxy/releases/latest | jq -r '.assets[] | select(.name | test("wireproxy_linux_amd64\\.tar\\.gz$")) | .browser_download_url' | head -n1)
  if [ -n "$WP_URL" ] && [ "$WP_URL" != "null" ]; then
    wget -q -O /tmp/wireproxy.tar.gz "$WP_URL"
    tar -xzf /tmp/wireproxy.tar.gz -C "$APP_DIR/bin/" wireproxy
    chmod +x "$APP_DIR/bin/wireproxy"
    rm -f /tmp/wireproxy.tar.gz
  fi
fi

# Optional: Install 9Hits Viewer v6 via official 9hitste/install
if [ "$INSTALL_9HITS" -eq 1 ]; then
  if [ -z "$API_KEY" ]; then
    API_KEY=$(LC_ALL=C tr -dc 'a-f0-9' < /dev/urandom | head -c 32)
  fi
  echo "==> Installing 9Hits Viewer v6 with Local API enabled..."
  NH_ARGS=("--install-dir=$NINEHITS_DIR" "--enable-api" "--api-key=$API_KEY" "--api-port=$API_PORT" "--cache-limit=209715200")
  [ -n "$ACCESS_KEY" ] && NH_ARGS+=("--access-key=$ACCESS_KEY")
  curl -sSLk https://9hitste.github.io/install/v6/install.sh | bash -s -- "${NH_ARGS[@]}"

  # Save 9Hits API key into 9hitsMOD config.json
  if [ ! -f "$APP_DIR/config.json" ]; then
    cat > "$APP_DIR/config.json" << CFG
{
  "ninehits_api_url": "http://127.0.0.1:$API_PORT",
  "ninehits_api_key": "$API_KEY"
}
CFG
  fi
fi

# Install self-update-safe systemd drop-in for 9hits.service
if [ -d /etc/systemd/system ]; then
  mkdir -p /etc/systemd/system/9hits.service.d
  cat > /etc/systemd/system/9hits.service.d/9hitsmod.conf << DROPIN
[Service]
Environment=NINEHITS_ADBLOCK_DIR=$APP_DIR/adblock-plugin
ExecStartPre=-$APP_DIR/scripts/ensure_patch.sh $NINEHITS_DIR $APP_DIR/adblock-plugin $APP_DIR/bin/may-shim
DROPIN

  cp -f "$APP_DIR/scripts/9hitsmod.service" /etc/systemd/system/9hitsmod.service
  systemctl daemon-reload
  systemctl enable --now 9hitsmod.service || true
  if systemctl list-unit-files | grep -q '^9hits.service'; then
    "$APP_DIR/scripts/ensure_patch.sh" "$NINEHITS_DIR" "$APP_DIR/adblock-plugin" "$APP_DIR/bin/may-shim" || true
    systemctl restart 9hits.service || true
  fi
fi

# Register 3x5m cron watchdog
CRON_LINE="*/5 * * * * $APP_DIR/scripts/watchdog.sh >> $APP_DIR/watchdog.log 2>&1"
(crontab -l 2>/dev/null | grep -v '9hitsmod/scripts/watchdog.sh'; echo "$CRON_LINE") | crontab -

echo "[OK] 9hitsMOD installed at $APP_DIR (dashboard: http://127.0.0.1:8899)"
