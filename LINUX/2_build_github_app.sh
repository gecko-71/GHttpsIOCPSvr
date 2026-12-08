#!/bin/bash
set -e

WORK_DIR="${WORK_DIR:-/home/ghttps/work}"
FPC_PREFIX="${FPC_PREFIX:-/home/ghttps/fpc-3.3.1}"
DEMO_GROUP="${DEMO_GROUP:-$WORK_DIR/DEMO/AllDemos.groupproj}"

CONFIG_ARG="${1:-Release}"
FILTER_ARG="${2:-*}"
CLEAN_ARG="${3:-0}"

for a in "$@"; do
  if [ "$a" = "-h" ] || [ "$a" = "--h" ] || [ "$a" = "--help" ] || [ "$a" = "-help" ] || [ "$a" = "/?" ] || [ "$a" = "-?" ] || [ "$a" = "/h" ]; then
    echo "================================================================================"
    echo "2_build_github_app.sh - Build Core GitHub Applications and All Demos"
    echo "================================================================================"
    echo ""
    echo "Usage:"
    echo "  ./2_build_github_app.sh [Config: Release|Debug|Heaptrc] [Filter: *] [Clean: 0|1]"
    echo "================================================================================"
    exit 0
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_ONE="$SCRIPT_DIR/3_build_project.sh"
if [ ! -f "$BUILD_ONE" ]; then
  BUILD_ONE="$WORK_DIR/LINUX/3_build_project.sh"
fi
if [ ! -f "$BUILD_ONE" ]; then
  BUILD_ONE="$WORK_DIR/3_build_project.sh"
fi

if [ ! -f "$BUILD_ONE" ]; then
  echo "ERROR: 3_build_project.sh not found." >&2
  exit 1
fi

ALL_TARGETS=(
  "GHttpsIOCPSvr.dpr"
  "GHttpsIOCPSvrWebSocket.dpr"
  "GHttpsIOCPSvrWebTransport.dpr"
  "GTermBox/GTermBoxServer.dpr"
  "GTermBox/ManageUsers.dpr"
  "DEMO2/01_MldsaHttpsDemo/MldsaHttpsServerSSL.dpr"
  "DEMO2/01_MldsaHttpsDemo/MldsaHttpsClient.dpr"
  "DEMO2/02_MldsaJwtDemo/MldsaJwtServer.dpr"
  "DEMO2/02_MldsaJwtDemo/MldsaJwtClient.dpr"
)

if [ -f "$DEMO_GROUP" ]; then
  mapfile -t DEMOS < <(grep -o -E '<Projects Include="[^"]+"' "$DEMO_GROUP" | sed -E 's/<Projects Include="([^"]+)"/\1/' | tr '\\' '/')
  for d in "${DEMOS[@]}"; do
    ALL_TARGETS+=("DEMO/$d")
  done
fi

SELECTED_PROJECTS=()
for item in "${ALL_TARGETS[@]}"; do
  base="$(basename "$item" .dproj)"
  base="$(basename "$base" .dpr)"
  if [[ "$base" == $FILTER_ARG ]] || [[ "$item" == $FILTER_ARG ]] || [ "$FILTER_ARG" = "*" ]; then
    SELECTED_PROJECTS+=("$item")
  fi
done

if [ ${#SELECTED_PROJECTS[@]} -eq 0 ]; then
  echo "ERROR: No GitHub application projects matched filter '$FILTER_ARG'" >&2
  exit 1
fi

echo "================================================================================"
echo "Starting build of GitHub applications: ${#SELECTED_PROJECTS[@]} project(s) [Config=$CONFIG_ARG]"
echo "================================================================================"

PASSED=0
FAILED=0
RESULTS=()

for item in "${SELECTED_PROJECTS[@]}"; do
  proj="$(basename "$item" .dproj)"
  proj="$(basename "$proj" .dpr)"
  start_sec=$(date +%s)
  set +e
  bash "$BUILD_ONE" "$item" "$CONFIG_ARG" "$CLEAN_ARG"
  rc=$?
  set -e
  end_sec=$(date +%s)
  dur=$((end_sec - start_sec))
  if [ $rc -eq 0 ]; then
    PASSED=$((PASSED + 1))
    RESULTS+=("PASS|$proj|${dur}s|$WORK_DIR/bin/$proj")
  else
    FAILED=$((FAILED + 1))
    RESULTS+=("FAIL|$proj|${dur}s|$WORK_DIR/build/logs/${proj}.log")
  fi
done

echo ""
echo "================================================================================"
echo "BUILD SUMMARY FOR GITHUB APPLICATIONS [Config=$CONFIG_ARG]"
echo "================================================================================"
printf "%-6s  %-35s  %-8s  %s\n" "STATUS" "PROJECT" "DURATION" "OUTPUT"
echo "--------------------------------------------------------------------------------"
for r in "${RESULTS[@]}"; do
  IFS='|' read -r st pj dr op <<< "$r"
  printf "%-6s  %-35s  %-8s  %s\n" "$st" "$pj" "$dr" "$op"
done
echo "--------------------------------------------------------------------------------"
echo "Total: ${#SELECTED_PROJECTS[@]} | Passed: $PASSED | Failed: $FAILED"
echo "================================================================================"

if [ $FAILED -gt 0 ]; then
  exit 1
fi

if [ -f "$WORK_DIR/GTermBox/Build-Environment.sh" ] && [ -x "$WORK_DIR/GTermBox/Win64/$CONFIG_ARG/GTermBoxServer" ]; then
  echo "Initializing GTermBox environment in $WORK_DIR/GTermBox/Win64/$CONFIG_ARG..."
  bash "$WORK_DIR/GTermBox/Build-Environment.sh" --target-dir="$WORK_DIR/GTermBox/Win64/$CONFIG_ARG" --tls=tpOpenSSL --non-interactive
fi

exit 0
