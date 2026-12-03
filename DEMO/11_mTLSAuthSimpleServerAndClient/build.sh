#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$SCRIPT_DIR"
while [ "$WORK_DIR" != "/" ] && [ ! -f "$WORK_DIR/AllPrjGroup.groupproj" ]; do
  WORK_DIR="$(dirname "$WORK_DIR")"
done

ARG1="$1"
CONFIG="Release"
CLEAN="0"
TARGET="mTLSAuthSimpleServer"

if [ -n "$ARG1" ]; then
  case "$ARG1" in
    [dD][eE][bB][uU][gG]|[rR][eE][lL][eE][aA][sS][eE]|[hH][eE][aA][pP][tT][rR][cC])
      CONFIG="$ARG1"
      CLEAN="${2:-0}"
      ;;
    *)
      TARGET="$ARG1"
      CONFIG="${2:-Release}"
      CLEAN="${3:-0}"
      ;;
  esac
fi

TARGET_SH="$SCRIPT_DIR/build_${TARGET}.sh"
if [ -f "$TARGET_SH" ]; then
  exec bash "$TARGET_SH" "$CONFIG" "$CLEAN"
fi

echo "ERROR: Target build script not found: $TARGET_SH" >&2
exit 1
