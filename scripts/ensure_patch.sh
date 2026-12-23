#!/usr/bin/env bash
set -euo pipefail

NINEHITS_DIR="${1:-}"
PLUGIN_DIR="${2:-/opt/9hitsmod/adblock-plugin}"
SHIM_BIN="${3:-/opt/9hitsmod/bin/may-shim}"

detect_9hits_dir() {
  local svc_dir=""
  if command -v systemctl >/dev/null 2>&1; then
    svc_dir=$(systemctl cat 9hits.service 2>/dev/null \
      | awk -F= '/^WorkingDirectory=/{gsub(/^-/, "", $2); print $2; exit}' || true)
    if [ -n "$svc_dir" ] && { [ -f "$svc_dir/may" ] || [ -f "$svc_dir/may.orig" ]; }; then
      echo "$svc_dir"
      return 0
    fi
  fi
  for cand in /opt/9hits /opt/9hits/9hitsv6-linux64 /root/9hits; do
    if [ -f "$cand/may" ] || [ -f "$cand/may.orig" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

if [ -z "$NINEHITS_DIR" ]; then
  if ! NINEHITS_DIR="$(detect_9hits_dir)"; then
    echo "[ERROR] 9Hits directory not found. Pass it as arg 1." >&2
    exit 1
  fi
fi

if [ ! -d "$NINEHITS_DIR" ]; then
  echo "[ERROR] Missing directory: $NINEHITS_DIR" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [ ! -d "$PLUGIN_DIR" ] && [ -d "$SCRIPT_DIR/adblock-plugin" ]; then
  mkdir -p "$PLUGIN_DIR"
  cp -rf "$SCRIPT_DIR/adblock-plugin/." "$PLUGIN_DIR/"
fi

# Always mirror adblock-plugin next to may so manual runs without NINEHITS_ADBLOCK_DIR work too
if [ -d "$PLUGIN_DIR" ] && [ -f "$PLUGIN_DIR/manifest.json" ]; then
  LOCAL_PLUGIN="$NINEHITS_DIR/adblock-plugin"
  if [ "$(realpath -m "$PLUGIN_DIR")" != "$(realpath -m "$LOCAL_PLUGIN")" ]; then
    rm -rf "$LOCAL_PLUGIN"
    mkdir -p "$LOCAL_PLUGIN"
    cp -rf "$PLUGIN_DIR/." "$LOCAL_PLUGIN/"
  fi
  rm -rf "$PLUGIN_DIR/_metadata" "$LOCAL_PLUGIN/_metadata" 2>/dev/null || true
fi

MAY_PATH="$NINEHITS_DIR/may"
MAY_ORIG="$NINEHITS_DIR/may.orig"

# Detect if file is an ELF binary (upstream may or native may-shim)
is_elf_binary() {
  local f="$1"
  [ -f "$f" ] || return 1
  local magic
  magic=$(dd if="$f" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [ "$magic" = "7f454c46" ]
}

is_our_shim() {
  local f="$1"
  [ -f "$f" ] && grep -aqE "NINEHITS_ADBLOCK_DIR|9HITSMOD_MAY_SHIM_V1" "$f"
}

if [ -x "$SHIM_BIN" ] && is_elf_binary "$SHIM_BIN"; then
  if [ -f "$MAY_ORIG" ] && [ -f "$MAY_PATH" ] && cmp -s "$SHIM_BIN" "$MAY_PATH"; then
    exit 0
  fi
  if [ -f "$MAY_PATH" ] && ! is_our_shim "$MAY_PATH"; then
    mv -f "$MAY_PATH" "$MAY_ORIG"
    chmod +x "$MAY_ORIG"
    echo "[OK] Backed up upstream may -> may.orig"
  fi
  if [ ! -f "$MAY_ORIG" ]; then
    echo "[ERROR] may.orig not found in $NINEHITS_DIR" >&2
    exit 1
  fi
  # Copy then rename so a running may never hits "Text file busy"
  cp -f "$SHIM_BIN" "$MAY_PATH.new"
  chmod +x "$MAY_PATH.new"
  mv -f "$MAY_PATH.new" "$MAY_PATH"
  echo "[OK] Installed native may-shim -> $MAY_PATH"
else
  # Fallback bash wrapper if native Linux may-shim binary is not present
  if [ -f "$MAY_PATH" ] && is_elf_binary "$MAY_PATH" && ! is_our_shim "$MAY_PATH"; then
    mv -f "$MAY_PATH" "$MAY_ORIG"
    chmod +x "$MAY_ORIG"
    echo "[OK] Backed up upstream may -> may.orig"
  fi
  if [ ! -f "$MAY_ORIG" ]; then
    echo "[ERROR] may.orig not found in $NINEHITS_DIR" >&2
    exit 1
  fi
  cat > "$MAY_PATH.new" << EOF
#!/usr/bin/env bash
# 9HITSMOD_MAY_SHIM_V1
DIR="\$(cd "\$(dirname "\$0")" && pwd)"
EXT_DIR="\${NINEHITS_ADBLOCK_DIR:-$PLUGIN_DIR}"
[ -f "\$EXT_DIR/manifest.json" ] || EXT_DIR="\$DIR/adblock-plugin"
case " \$* " in
  *" --type="*)
    exec -a "\$DIR/may" "\$DIR/may.orig" "\$@"
    ;;
  *)
    ARGS=()
    HAS_SANDBOX=0
    HAS_EXT=0
    for a in "\$@"; do
      case "\$a" in
        --disable-extensions) continue ;;
        --no-sandbox) HAS_SANDBOX=1; ARGS+=("\$a") ;;
        --load-extension=*)
          HAS_EXT=1
          ARGS+=("\${a},\${EXT_DIR}")
          ;;
        *) ARGS+=("\$a") ;;
      esac
    done
    PREFIX=()
    [ "\$HAS_SANDBOX" -eq 0 ] && PREFIX+=(--no-sandbox)
    [ "\$HAS_EXT" -eq 0 ] && [ -f "\$EXT_DIR/manifest.json" ] && PREFIX+=(--load-extension="\$EXT_DIR")
    exec -a "\$DIR/may" "\$DIR/may.orig" "\${PREFIX[@]}" "\${ARGS[@]}"
    ;;
esac
EOF
  chmod +x "$MAY_PATH.new" "$MAY_ORIG"
  mv -f "$MAY_PATH.new" "$MAY_PATH"
  echo "[OK] Installed bash may wrapper -> $MAY_PATH"
fi
