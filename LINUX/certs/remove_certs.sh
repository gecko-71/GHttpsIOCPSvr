#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(cd "$SCRIPT_DIR/../.." && pwd 2>/dev/null || cd "$SCRIPT_DIR/.." && pwd 2>/dev/null || pwd)"

VERIFY_ONLY=0
if [ "$1" = "-v" ] || [ "$1" = "--verify-only" ]; then
  VERIFY_ONLY=1
fi

SEARCH_DIRS=(
  "$WORK_DIR/certs"
  "$WORK_DIR/Win64/Debug/certs"
  "$WORK_DIR/Win64/Release/certs"
  "$WORK_DIR/bin/certs"
  "$WORK_DIR/test_certs"
  "$WORK_DIR/DEMO"
  "$HOME/work/certs"
  "$HOME/work/Win64/Debug/certs"
  "$HOME/work/Win64/Release/certs"
  "$HOME/work/bin/certs"
  "$HOME/work/test_certs"
  "$HOME/work/DEMO"
  "./certs"
  "./test_certs"
  "./bin/certs"
  "./DEMO"
)

TARGET_FILES=(
  "server.crt"
  "server.key"
  "server.pfx"
  "server.sha256"
  "localhost.cer"
  "localhost.crt"
  "localhost.key"
  "mcp_server.crt"
  "mcp_server.key"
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
