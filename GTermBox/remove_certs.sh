#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VERIFY_ONLY=0
if [ "$1" = "-v" ] || [ "$1" = "--verify-only" ]; then
  VERIFY_ONLY=1
fi

SEARCH_DIRS=(
  "$SCRIPT_DIR/certs"
  "$SCRIPT_DIR/trusted_clients"
  "$SCRIPT_DIR/client_keys"
  "$SCRIPT_DIR/Win64/Debug/certs"
  "$SCRIPT_DIR/Win64/Release/certs"
  "$SCRIPT_DIR/Win64/Debug/trusted_clients"
  "$SCRIPT_DIR/Win64/Release/trusted_clients"
  "$SCRIPT_DIR/Win64/Debug/client_keys"
  "$SCRIPT_DIR/Win64/Release/client_keys"
)

TARGET_FILES=(
  "server.crt"
  "server.key"
  "server.pfx"
  "server.sha256"
  "localhost.cer"
  "localhost.crt"
  "localhost.key"
  "admin.crt"
  "admin.key"
  "admin.pfx"
  "usr1.crt"
  "usr1.key"
  "usr1.pfx"
  "usr2.crt"
  "usr2.key"
  "usr2.pfx"
  "usr3.crt"
  "usr3.key"
  "usr3.pfx"
)

FOUND=0
REMOVED=0
SEEN=""

for dir in "${SEARCH_DIRS[@]}"; do
  if [ -d "$dir" ] && [ ! -L "$dir" ]; then
    ABS_DIR="$(cd "$dir" && pwd 2>/dev/null || echo "")"
    if [ -z "$ABS_DIR" ] || [[ "$SEEN" == *"|$ABS_DIR|"* ]]; then
      continue
    fi
    SEEN="${SEEN}|${ABS_DIR}|"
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
      done < <(find "$ABS_DIR" -maxdepth 2 -type f -name "$target" 2>/dev/null || true)
    done
  fi
done

for root_f in "localhost.cer" "localhost.crt" "localhost.key" "server.crt" "server.key"; do
  for base_d in "$SCRIPT_DIR" "$SCRIPT_DIR/Win64/Debug" "$SCRIPT_DIR/Win64/Release"; do
    if [ -f "$base_d/$root_f" ]; then
      FOUND=$((FOUND + 1))
      if [ $VERIFY_ONLY -eq 1 ]; then
        echo "  FOUND   $base_d/$root_f"
      else
        rm -f "$base_d/$root_f"
        echo "  REMOVED $base_d/$root_f"
        REMOVED=$((REMOVED + 1))
      fi
    fi
  done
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
