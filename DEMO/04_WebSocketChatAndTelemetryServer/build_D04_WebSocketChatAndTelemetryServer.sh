#!/bin/bash
set -e

CONFIG="${1:-Release}"
case "$CONFIG" in
  [dD][eE][bB][uU][gG])
    CONFIG="Debug"
    ;;
  [hH][eE][aA][pP][tT][rR][cC])
    CONFIG="Heaptrc"
    ;;
  *)
    CONFIG="Release"
    ;;
esac

CLEAN="${2:-0}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$SCRIPT_DIR"
while [ "$WORK_DIR" != "/" ] && [ ! -f "$WORK_DIR/AllPrjGroup.groupproj" ]; do
  WORK_DIR="$(dirname "$WORK_DIR")"
done

find_lib_dir() {
  local lib_dir="$WORK_DIR/LIB"
  if [ ! -d "$lib_dir" ] && [ -d "$SCRIPT_DIR/LIB" ]; then
    lib_dir="$SCRIPT_DIR/LIB"
  fi
  if [ ! -d "$lib_dir" ]; then
    local cur="$SCRIPT_DIR"
    while [ "$cur" != "/" ]; do
      if [ -d "$cur/LIB" ]; then
        lib_dir="$cur/LIB"
        break
      fi
      cur="$(dirname "$cur")"
    done
  fi
  echo "$lib_dir"
}

copy_libs() {
  local out_dir="$SCRIPT_DIR/Win64/$CONFIG"
  local lib_dir
  lib_dir="$(find_lib_dir)"
  if [ -d "$lib_dir" ]; then
    mkdir -p "$out_dir/LIB" "$WORK_DIR/bin/LIB"
    cp -af "$lib_dir"/* "$out_dir/LIB/" 2>/dev/null || true
    cp -af "$lib_dir"/* "$WORK_DIR/bin/LIB/" 2>/dev/null || true
    find "$lib_dir" -maxdepth 1 \( -type f -o -type l \) \( -name "*.so*" -o -name "*.dll" \) -exec cp -af {} "$out_dir/" \; 2>/dev/null || true
    find "$lib_dir" -maxdepth 1 \( -type f -o -type l \) \( -name "*.so*" -o -name "*.dll" \) -exec cp -af {} "$WORK_DIR/bin/" \; 2>/dev/null || true
  fi
  if [ -d "$SCRIPT_DIR/www" ]; then
    mkdir -p "$out_dir/www" "$WORK_DIR/bin/www"
    cp -rf "$SCRIPT_DIR/www"/* "$out_dir/www/" 2>/dev/null || true
    cp -rf "$SCRIPT_DIR/www"/* "$WORK_DIR/bin/www/" 2>/dev/null || true
  fi
  if [ -d "$WORK_DIR/certs" ]; then
    mkdir -p "$out_dir/certs" "$WORK_DIR/bin/certs"
    cp -f "$WORK_DIR/certs"/*.* "$out_dir/certs/" 2>/dev/null || true
    cp -f "$WORK_DIR/certs"/*.* "$WORK_DIR/bin/certs/" 2>/dev/null || true
    chmod 600 "$out_dir/certs"/*.key "$WORK_DIR/bin/certs"/*.key 2>/dev/null || true
  fi
}

FPC_PREFIX="${FPC_PREFIX:-/home/ghttps/fpc-3.3.1}"
if [ -f "$FPC_PREFIX/bin/fpc" ]; then
  FPC_BIN="$FPC_PREFIX/bin/fpc"
else
  FPC_BIN="$(which fpc 2>/dev/null || true)"
fi

if [ -z "$FPC_BIN" ] || [ ! -x "$FPC_BIN" ]; then
  echo "ERROR: FPC compiler not found." >&2
  exit 1
fi

FPC_CFG_ARGS=()
if [ -f "$FPC_PREFIX/etc/fpc.cfg" ]; then
  FPC_CFG_ARGS=(-n "@$FPC_PREFIX/etc/fpc.cfg")
fi

OUT_DIR="$SCRIPT_DIR/Win64/$CONFIG"
OUT_BIN="$OUT_DIR/D04_WebSocketChatAndTelemetryServer"
LIB_DIR="$(find_lib_dir)"
mkdir -p "$OUT_DIR" "$WORK_DIR/bin" "$WORK_DIR/build/logs"

if [ "$CLEAN" = "1" ] || [ "$CLEAN" = "true" ]; then
  rm -f "$OUT_DIR"/*.{o,ppu,dcu} "$OUT_BIN" 2>/dev/null || true
fi

case "$CONFIG" in
  Debug)
    FPC_FLAGS="-O1 -g -gl -dDEBUG -Cg"
    ;;
  Heaptrc)
    FPC_FLAGS="-O1 -dDEBUG -dFPC_HEAPTRC -gh -gl -Cg"
    ;;
  *)
    FPC_FLAGS="-O2 -CX -XX -Cg"
    ;;
esac

EXTRA_FU=""
EXTRA_FI=""
if [ "$SCRIPT_DIR" != "$WORK_DIR" ]; then
  EXTRA_FU="-Fu$SCRIPT_DIR -Fu$WORK_DIR/DEMO/10_mTLSAuthServerAndClient -Fu$SCRIPT_DIR/src"
  EXTRA_FI="-Fi$SCRIPT_DIR"
fi

DPR_FILE="$SCRIPT_DIR/D04_WebSocketChatAndTelemetryServer.dpr"
if [ ! -f "$DPR_FILE" ]; then
  DPR_FILE="$WORK_DIR/DEMO/04_WebSocketChatAndTelemetryServer/D04_WebSocketChatAndTelemetryServer.dpr"
fi

echo "Building 'D04_WebSocketChatAndTelemetryServer' ($CONFIG) via FPC..."

cd "$WORK_DIR"
"$FPC_BIN" \
  "${FPC_CFG_ARGS[@]}" \
  -Mdelphi \
  $FPC_FLAGS \
  "-FU$OUT_DIR" \
  "-FE$OUT_DIR" \
  "-o$OUT_BIN" \
  "-Fu$WORK_DIR" \
  "-Fu$WORK_DIR/src" \
  "-Fu$WORK_DIR/src/compat" \
  "-Fu$WORK_DIR/PortableIO" \
  "-Fu$WORK_DIR/Http3DelphiV3" \
  "-Fu$WORK_DIR/Http3DelphiV3/ls-qpack" \
  "-Fi$WORK_DIR/src" \
  "-Fl$LIB_DIR" \
  "-Fl$WORK_DIR/LIB" \
  "-Fl$WORK_DIR/bin" \
  "-Fl$OUT_DIR" \
  "-Fl/usr/local/lib" \
  "-k-rpath=\$ORIGIN:\$ORIGIN/LIB:\$ORIGIN/../../LIB:\$ORIGIN/../../../LIB" \
  "-k--disable-new-dtags" \
  $EXTRA_FU \
  $EXTRA_FI \
  "$DPR_FILE"

cp -f "$OUT_BIN" "$WORK_DIR/bin/D04_WebSocketChatAndTelemetryServer" 2>/dev/null || true

copy_libs

SZ="$(stat -c%s "$OUT_BIN" 2>/dev/null || echo 0)"
echo "PASS: D04_WebSocketChatAndTelemetryServer -> $OUT_BIN ($SZ bytes)"
