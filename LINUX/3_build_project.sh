#!/bin/bash
set -e

WORK_DIR="${WORK_DIR:-/home/ghttps/work}"
FPC_PREFIX="${FPC_PREFIX:-/home/ghttps/fpc-3.3.1}"
GROUP_PROJ="${GROUP_PROJ:-$WORK_DIR/AllPrjGroup.groupproj}"

if [ ! -d "$WORK_DIR" ] || [ ! -f "$GROUP_PROJ" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  CUR="$SCRIPT_DIR"
  while [ "$CUR" != "/" ] && [ ! -f "$CUR/AllPrjGroup.groupproj" ]; do
    CUR="$(dirname "$CUR")"
  done
  if [ -f "$CUR/AllPrjGroup.groupproj" ]; then
    WORK_DIR="$CUR"
    GROUP_PROJ="$WORK_DIR/AllPrjGroup.groupproj"
  fi
fi

PROJECT_ARG="$1"
CONFIG_ARG="${2:-Release}"
CLEAN_ARG="${3:-0}"

for a in "$@"; do
  if [ "$a" = "-h" ] || [ "$a" = "--h" ] || [ "$a" = "--help" ] || [ "$a" = "-help" ] || [ "$a" = "/?" ] || [ "$a" = "-?" ] || [ "$a" = "/h" ]; then
    echo "================================================================================"
    echo "3_build_project.sh - Compile Single Project via FPC 3.3.1 in Linux"
    echo "================================================================================"
    echo ""
    echo "Usage:"
    echo "  ./3_build_project.sh [ProjectName] [Config: Release|Debug|Heaptrc] [Clean: 0|1]"
    echo ""
    echo "Options:"
    echo "  ProjectName   Name of project (e.g. 'GHttpsIOCPSvr') or number from menu."
    echo "                If omitted, an interactive menu is displayed."
    echo "                Pass '0' or 'all' to build all projects."
    echo "  Config        'Release' (default), 'Debug', or 'Heaptrc'."
    echo "  Clean         '0' (default) or '1' to remove units output cache."
    echo "  -h, --help    Displays this help message (--h, /?, -?)."
    echo "================================================================================"
    exit 0
  fi
done

if [ ! -f ~/.fpc.cfg ] && [ -f "$FPC_PREFIX/etc/fpc.cfg" ]; then
  cp -f "$FPC_PREFIX/etc/fpc.cfg" ~/.fpc.cfg
fi

get_group_projects() {
  if [ -f "$GROUP_PROJ" ]; then
    while IFS= read -r item; do
      item_dpr="${item%.dproj}.dpr"
      if [ -f "$WORK_DIR/$item" ] || [ -f "$WORK_DIR/$item_dpr" ]; then
        echo "$item"
      fi
    done < <(grep -o -E '<Projects Include="[^"]+"' "$GROUP_PROJ" | sed -E 's/<Projects Include="([^"]+)"/\1/' | tr '\\' '/')
  else
    find "$WORK_DIR" -maxdepth 3 -type f -name '*.dpr' | sed "s|^$WORK_DIR/||" | sort
  fi
}

if [ -z "$PROJECT_ARG" ]; then
  mapfile -t PROJ_LIST < <(get_group_projects)
  if [ ${#PROJ_LIST[@]} -eq 0 ]; then
    echo "ERROR: No projects found in $GROUP_PROJ or $WORK_DIR" >&2
    exit 1
  fi
  echo "Available projects in $(basename "$GROUP_PROJ"):"
  echo "  [ 0] ALL PROJECTS (compile all projects)"
  idx=1
  for p in "${PROJ_LIST[@]}"; do
    printf "  [%2d] %s\n" "$idx" "$p"
    idx=$((idx + 1))
  done
  read -r -p "Enter project number or name: " USER_CHOICE
  if [ -z "$USER_CHOICE" ]; then
    echo "ERROR: No project selected." >&2
    exit 1
  fi
  PROJECT_ARG="$USER_CHOICE"
fi

if [ "$PROJECT_ARG" = "0" ] || [ "$PROJECT_ARG" = "all" ] || [ "$PROJECT_ARG" = "ALL" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  ALL_SCRIPT="$SCRIPT_DIR/2_build_all_app_test.sh"
  if [ ! -f "$ALL_SCRIPT" ]; then
    ALL_SCRIPT="$WORK_DIR/LINUX/2_build_all_app_test.sh"
  fi
  if [ ! -f "$ALL_SCRIPT" ]; then
    ALL_SCRIPT="$WORK_DIR/2_build_all_app_test.sh"
  fi
  if [ -f "$ALL_SCRIPT" ]; then
    exec bash "$ALL_SCRIPT" "$CONFIG_ARG" "*" "$CLEAN_ARG"
  else
    echo "ERROR: 2_build_all_app_test.sh not found." >&2
    exit 1
  fi
fi

if [[ "$PROJECT_ARG" =~ ^[0-9]+$ ]]; then
  mapfile -t PROJ_LIST < <(get_group_projects)
  num=$((PROJECT_ARG))
  if [ $num -ge 1 ] && [ $num -le ${#PROJ_LIST[@]} ]; then
    PROJECT_ARG="${PROJ_LIST[$((num - 1))]}"
  else
    echo "ERROR: Invalid selection number: $PROJECT_ARG" >&2
    exit 1
  fi
fi

TARGET_FILE="$PROJECT_ARG"
TARGET_FILE="${TARGET_FILE%.dproj}"
TARGET_FILE="${TARGET_FILE%.dpr}.dpr"

if [ -f "$WORK_DIR/$TARGET_FILE" ]; then
  DPR_PATH="$WORK_DIR/$TARGET_FILE"
elif [ -f "$TARGET_FILE" ]; then
  DPR_PATH="$(readlink -f "$TARGET_FILE")"
else
  CAND=$(find "$WORK_DIR" -type f -name "$(basename "$TARGET_FILE")" | head -n 1)
  if [ -n "$CAND" ] && [ -f "$CAND" ]; then
    DPR_PATH="$CAND"
  else
    echo "ERROR: Source file not found for: $PROJECT_ARG" >&2
    exit 1
  fi
fi

PROJ_NAME="$(basename "$DPR_PATH" .dpr)"
PROJ_DIR="$(dirname "$DPR_PATH")"

OUT_DIR="$PROJ_DIR/Win64/$CONFIG_ARG"
OUT_BIN="$OUT_DIR/$PROJ_NAME"
UNIT_DIR="$OUT_DIR"
LOG_FILE="$WORK_DIR/build/logs/${PROJ_NAME}.log"

mkdir -p "$OUT_DIR" "$WORK_DIR/bin" "$WORK_DIR/libs" "$WORK_DIR/build/logs"
if [ "$CLEAN_ARG" = "1" ] || [ "$CLEAN_ARG" = "true" ]; then
  rm -f "$OUT_DIR"/*.{o,ppu,dcu} "$OUT_BIN" 2>/dev/null || true
fi

case "$CONFIG_ARG" in
  Debug)
    FPC_FLAGS="-O1 -g -gl -dDEBUG -Cg"
    ;;
  CustomDebug)
    FPC_FLAGS="-O1 -g -gl -dDEBUG -dCUSTOM_DEBUG -Cg"
    ;;
  FastDebug)
    FPC_FLAGS="-O1 -g -dDEBUG -Cg"
    ;;
  FastRelease)
    FPC_FLAGS="-O3 -CX -XX -Cg"
    ;;
  Heaptrc)
    FPC_FLAGS="-O1 -dDEBUG -dFPC_HEAPTRC -gh -gl -Cg"
    ;;
  Release|*)
    CONFIG_ARG="Release"
    FPC_FLAGS="-O2 -CX -XX -Cg"
    ;;
esac

EXTRA_FU=""
EXTRA_FI=""
if [ "$PROJ_DIR" != "$WORK_DIR" ]; then
  EXTRA_FU="-Fu$PROJ_DIR -Fu$WORK_DIR/DEMO/10_mTLSAuthServerAndClient -Fu$PROJ_DIR/src"
  EXTRA_FI="-Fi$PROJ_DIR"
fi

echo "Building '$PROJ_NAME' ($CONFIG_ARG) via FPC 3.3.1..."

set +e
(
  cd "$WORK_DIR"
  "$FPC_PREFIX/bin/fpc" \
    -n "@$FPC_PREFIX/etc/fpc.cfg" \
    -Mdelphi \
    $FPC_FLAGS \
    "-FU$UNIT_DIR" \
    "-FE$OUT_DIR" \
    "-o$OUT_BIN" \
    "-Fu$WORK_DIR" \
    "-Fu$WORK_DIR/src" \
    "-Fu$WORK_DIR/GSecLib" \
    "-Fu$WORK_DIR/src/compat" \
    "-Fu$WORK_DIR/PortableIO" \
    "-Fu$WORK_DIR/Http3DelphiV3" \
    "-Fu$WORK_DIR/Http3DelphiV3/ls-qpack" \
    "-Fi$WORK_DIR/src" \
    "-Fl$WORK_DIR/LIB" \
    "-Fl$WORK_DIR/libs" \
    "-Fl$WORK_DIR/bin" \
    "-Fl$OUT_DIR" \
    "-Fl/usr/local/lib" \
    $EXTRA_FU \
    $EXTRA_FI \
    "$DPR_PATH"
) >"$LOG_FILE" 2>&1
RC=$?
set -e

if [ $RC -eq 0 ] && [ -x "$OUT_BIN" ]; then
  SZ="$(stat -c%s "$OUT_BIN")"
  echo "PASS: $PROJ_NAME -> $OUT_BIN ($SZ bytes) [log: $LOG_FILE]"
  cp -f "$OUT_BIN" "$WORK_DIR/bin/$PROJ_NAME"
  if [ -d "$PROJ_DIR/www" ]; then
    mkdir -p "$OUT_DIR/www" "$WORK_DIR/bin/www" "$WORK_DIR/run/$PROJ_NAME/www"
    cp -rf "$PROJ_DIR/www"/* "$OUT_DIR/www/" 2>/dev/null || true
    cp -rf "$PROJ_DIR/www"/* "$WORK_DIR/bin/www/" 2>/dev/null || true
    cp -rf "$PROJ_DIR/www"/* "$WORK_DIR/run/$PROJ_NAME/www/" 2>/dev/null || true
  fi
  if [ -L "$OUT_DIR/certs" ]; then
    rm -f "$OUT_DIR/certs"
  fi
  if [ -L "$WORK_DIR/bin/certs" ]; then
    rm -f "$WORK_DIR/bin/certs"
  fi
  mkdir -p "$OUT_DIR/certs" "$WORK_DIR/bin/certs"
  if [ -d "$WORK_DIR/certs" ]; then
    cp -f "$WORK_DIR/certs"/*.* "$OUT_DIR/certs/" 2>/dev/null || true
    cp -f "$WORK_DIR/certs"/*.* "$WORK_DIR/bin/certs/" 2>/dev/null || true
  fi
  find "$OUT_DIR/certs" "$WORK_DIR/bin/certs" "$WORK_DIR/certs" -name "*.sh" -delete 2>/dev/null || true
  cp -f "$WORK_DIR"/gen_*.sh "$WORK_DIR"/remove_certs.sh "$OUT_DIR/" 2>/dev/null || true
  cp -f "$WORK_DIR"/gen_*.sh "$WORK_DIR"/remove_certs.sh "$WORK_DIR/bin/" 2>/dev/null || true
  LIB_DIR="$WORK_DIR/LIB"
  if [ -d "$LIB_DIR" ]; then
    mkdir -p "$OUT_DIR/LIB" "$WORK_DIR/bin/LIB"
    cp -rf "$LIB_DIR"/* "$OUT_DIR/LIB/" 2>/dev/null || true
    cp -rf "$LIB_DIR"/* "$WORK_DIR/bin/LIB/" 2>/dev/null || true
    find "$LIB_DIR" -type f \( -name "*.so*" -o -name "*.dll" \) -exec cp -f {} "$OUT_DIR/" \; 2>/dev/null || true
    find "$LIB_DIR" -type f \( -name "*.so*" -o -name "*.dll" \) -exec cp -f {} "$WORK_DIR/bin/" \; 2>/dev/null || true
  fi
  if [ -d "$WORK_DIR/libs" ]; then
    find "$WORK_DIR/libs" -type f -name "*.so*" -exec cp -f {} "$OUT_DIR/" \; 2>/dev/null || true
    find "$WORK_DIR/libs" -type f -name "*.so*" -exec cp -f {} "$WORK_DIR/bin/" \; 2>/dev/null || true
  fi
  exit 0
else
  echo "FAIL: $PROJ_NAME (exit $RC) [log: $LOG_FILE]" >&2
  if [ -f "$LOG_FILE" ]; then
    tail -n 25 "$LOG_FILE" >&2
  fi
  exit $RC
fi
