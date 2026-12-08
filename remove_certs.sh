#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${WORK_DIR:-$SCRIPT_DIR}"
if [ -z "${WORK_DIR:-}" ] && [ "$(basename "$SCRIPT_DIR")" = "certs" ] && [ "$(basename "$(dirname "$SCRIPT_DIR")")" = "LINUX" ]; then
  BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
fi

VERIFY_ONLY=0
TARGET_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--verify-only)
      VERIFY_ONLY=1
      shift
      ;;
    --target-dir)
      TARGET_DIR="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

if [ -n "$TARGET_DIR" ]; then
  SEARCH_DIRS=("$TARGET_DIR")
else
  SEARCH_DIRS=(
    "$BASE_DIR/certs"
    "$BASE_DIR/Win64/Debug/certs"
    "$BASE_DIR/Win64/Release/certs"
    "$BASE_DIR/bin/certs"
    "$BASE_DIR/test_certs"
    "$BASE_DIR/DEMO"
    "$BASE_DIR/DEMO2"
    "$BASE_DIR/GTermBox"
    "$BASE_DIR/GMcpSvr"
    "$BASE_DIR/benchmark_suite"
    "$HOME/work/certs"
    "$HOME/work/Win64/Debug/certs"
    "$HOME/work/Win64/Release/certs"
    "$HOME/work/bin/certs"
    "$HOME/work/test_certs"
    "$HOME/work/DEMO"
    "$HOME/work/DEMO2"
    "$HOME/work/GTermBox"
    "$HOME/work/GMcpSvr"
    "$HOME/work/benchmark_suite"
    "./certs"
    "./test_certs"
    "./bin/certs"
    "./DEMO"
    "./DEMO2"
  )
fi

TARGET_FILES=(
  "server.crt"
  "server.key"
  "server.pfx"
  "server.sha256"
  "server_rsa.crt"
  "server_rsa.key"
  "server_mldsa.crt"
  "server_mldsa.key"
  "server_ecdsa.crt"
  "server_ecdsa.key"
  "server_prev.crt"
  "server_prev.key"
  "server_hashes.json"
  "localhost.cer"
  "localhost.crt"
  "localhost.key"
  "mcp_server.crt"
  "mcp_server.key"
  "mcp_server_rsa.crt"
  "mcp_server_rsa.key"
  "mcp_server_mldsa.crt"
  "mcp_server_mldsa.key"
  "test_root_ca.crt"
  "test_root_ca.key"
  "rogue_ca.crt"
  "rogue_ca.key"
  "client_valid.crt"
  "client_valid.key"
  "client_valid.pfx"
  "client_untrusted.crt"
  "client_untrusted.key"
  "client_untrusted.pfx"
  "client_expired.crt"
  "client_expired.key"
  "client_expired.pfx"
  "client_non_whitelisted.crt"
  "client_non_whitelisted.key"
  "client_non_whitelisted.pfx"
  "client_pinned.crt"
  "client_pinned.key"
  "client_pinned.pfx"
  "client_pinned.sha256"
  "client.crt"
  "client.key"
  "client.pfx"
  "client.sha256"
)

FOUND=0
REMOVED=0

for dir in "${SEARCH_DIRS[@]}"; do
  if [ -d "$dir" ] && [ ! -L "$dir" ]; then
    for target in "${TARGET_FILES[@]}"; do
      while IFS= read -r f; do
        if [ -n "$f" ] && [ -f "$f" ]; then
          FOUND=$((FOUND + 1))
          if [ $VERIFY_ONLY -eq 1 ]; then
            echo "  FOUND   $f"
          else
            rm -f "$f"
            echo "  REMOVED $f"
            REMOVED=$((REMOVED + 1))
          fi
        fi
      done < <(find "$dir" -type f -name "$target" 2>/dev/null || true)
    done
  fi
done

if [ $VERIFY_ONLY -eq 1 ]; then
  echo "Verify completed. Remaining certificate files: $FOUND"
  if [ $FOUND -gt 0 ]; then
    exit 1
  fi
  exit 0
else
  echo "Cleanup completed. Removed: $REMOVED files"
  exit 0
fi
