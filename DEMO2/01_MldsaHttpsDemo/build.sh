#!/bin/bash
set -e

CONFIG="${1:-Release}"
case "$CONFIG" in
  [dD][eE][bB][uU][gG])
    CONFIG="Debug"
    ;;
  *)
    CONFIG="Release"
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$SCRIPT_DIR"
while [ "$WORK_DIR" != "/" ] && [ ! -f "$WORK_DIR/AllPrjGroup.groupproj" ]; do
  WORK_DIR="$(dirname "$WORK_DIR")"
done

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
mkdir -p "$OUT_DIR"

if [ "$CONFIG" = "Debug" ]; then
  FPC_FLAGS="-O1 -g -gl -dDEBUG -Cg"
else
  FPC_FLAGS="-O2 -CX -XX -Cg"
fi

cd "$WORK_DIR"

"$FPC_BIN" \
  "${FPC_CFG_ARGS[@]}" \
  -Mdelphi \
  $FPC_FLAGS \
  "-FU$OUT_DIR" \
  "-FE$OUT_DIR" \
  "-o$OUT_DIR/MldsaHttpsServerSSL" \
  "-Fu$WORK_DIR" \
  "-Fu$WORK_DIR/src" \
  "-Fu$WORK_DIR/src/compat" \
  "-Fu$WORK_DIR/PortableIO" \
  "-Fu$WORK_DIR/Http3DelphiV3" \
  "-Fu$WORK_DIR/Http3DelphiV3/ls-qpack" \
  "-Fu$WORK_DIR/GSecLib" \
  "-Fi$WORK_DIR/src" \
  "-Fl$WORK_DIR/LIB" \
  "-Fl$WORK_DIR/bin" \
  "-Fl$OUT_DIR" \
  "-Fl/usr/local/lib" \
  "-k-rpath=\$ORIGIN:\$ORIGIN/LIB:\$ORIGIN/../../LIB:\$ORIGIN/../../../LIB:\$ORIGIN/../../../../bin" \
  "-k--disable-new-dtags" \
  "$SCRIPT_DIR/MldsaHttpsServerSSL.dpr"

"$FPC_BIN" \
  "${FPC_CFG_ARGS[@]}" \
  -Mdelphi \
  $FPC_FLAGS \
  "-FU$OUT_DIR" \
  "-FE$OUT_DIR" \
  "-o$OUT_DIR/MldsaHttpsClient" \
  "-Fu$WORK_DIR/GSecLib" \
  "-Fl$WORK_DIR/LIB" \
  "-Fl$WORK_DIR/bin" \
  "-Fl$OUT_DIR" \
  "-Fl/usr/local/lib" \
  "-k-rpath=\$ORIGIN:\$ORIGIN/../../../../bin" \
  "-k--disable-new-dtags" \
  "$SCRIPT_DIR/MldsaHttpsClient.dpr"

echo "PASS: Built MldsaHttpsServerSSL and MldsaHttpsClient in $OUT_DIR"
