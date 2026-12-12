#!/usr/bin/env bash
set -euo pipefail

NINEHITS_DIR="${1:-}"
PLUGIN_DIR="${2:-/opt/9hitsmod/adblock-plugin}"
SHIM_BIN="${3:-/opt/9hitsmod/bin/may-shim}"

if [ -z "$NINEHITS_DIR" ]; then
  if [ -f "/opt/9hits/may" ] || [ -f "/opt/9hits/may.orig" ]; then
    NINEHITS_DIR="/opt/9hits"
  elif [ -f "/opt/9hits/9hitsv6-linux64/may" ] || [ -f "/opt/9hits/9hitsv6-linux64/may.orig" ]; then
    NINEHITS_DIR="/opt/9hits/9hitsv6-linux64"
  else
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

MAY_PATH="$NINEHITS_DIR/may"
MAY_ORIG="$NINEHITS_DIR/may.orig"

# Detect if upstream may is still an ELF binary (first install or after 9Hits self-update)
is_elf_binary() {
  local f="$1"
  [ -f "$f" ] || return 1
  local magic
  magic=$(dd if="$f" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
  [ "$magic" = "7f454c46" ]
}

if [ -x "$SHIM_BIN" ]; then
  if [ -f "$MAY_PATH" ] && cmp -s "$SHIM_BIN" "$MAY_PATH"; then
    exit 0
  fi
  # Back up real upstream may -> may.orig only if MAY_PATH is not already our shim
  if [ -f "$MAY_PATH" ] && ! strings "$MAY_PATH" 2>/dev/null | grep -q "NINEHITS_ADBLOCK_DIR"; then
    mv -f "$MAY_PATH" "$MAY_ORIG"
    chmod +x "$MAY_ORIG"
    echo "[OK] Backed up upstream may -> may.orig"
  fi
  cp -f "$SHIM_BIN" "$MAY_PATH"
  chmod +x "$MAY_PATH"
  echo "[OK] Installed native may-shim -> $MAY_PATH"
else
  # Fallback bash wrapper if may-shim binary is not present
  if [ -f "$MAY_PATH" ] && is_elf_binary "$MAY_PATH"; then
    mv -f "$MAY_PATH" "$MAY_ORIG"
    chmod +x "$MAY_ORIG"
  fi
  if [ ! -f "$MAY_ORIG" ]; then
    echo "[ERROR] may.orig not found in $NINEHITS_DIR" >&2
    exit 1
  fi
  cat > "$MAY_PATH" << EOF
#!/usr/bin/env bash
DIR="\$(cd "\$(dirname "\$0")" && pwd)"
case "\$*" in
  *--type=*)
    exec -a "\$DIR/may" "\$DIR/may.orig" "\$@"
    ;;
  *)
    exec -a "\$DIR/may" "\$DIR/may.orig" --no-sandbox --load-extension="$PLUGIN_DIR" "\$@"
    ;;
esac
EOF
  chmod +x "$MAY_PATH" "$MAY_ORIG"
  echo "[OK] Installed bash may wrapper -> $MAY_PATH"
fi
