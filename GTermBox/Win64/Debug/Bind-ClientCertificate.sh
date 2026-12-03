#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EFFECTIVE_TLS="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"

USERNAME=""
CERT_PATH=""
INTERACTIVE=0
HAS_TLS_ARG=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./Bind-ClientCertificate.sh <Username> <CertPath> [-i|--interactive] [--tls=tpOpenSSL]"
      exit 0
      ;;
    -i|--interactive|-Interactive)
      INTERACTIVE=1
      shift
      ;;
    --tls=*)
      EFFECTIVE_TLS="${1#*=}"
      HAS_TLS_ARG=1
      shift
      ;;
    -tls:*)
      EFFECTIVE_TLS="${1#*:}"
      HAS_TLS_ARG=1
      shift
      ;;
    *)
      if [ -z "$USERNAME" ]; then
        USERNAME="$1"
      elif [ -z "$CERT_PATH" ]; then
        CERT_PATH="$1"
      fi
      shift
      ;;
  esac
done

SERVER_DIR=""
MANAGE_BIN=""
for cand_dir in "$SCRIPT_DIR/Win64/Release" "$SCRIPT_DIR/Win64/Debug" "$SCRIPT_DIR" "$SCRIPT_DIR/../Win64/Release" "$PWD" "$PWD/GTermBox/Win64/Release"; do
  if [ -x "$cand_dir/ManageUsers" ]; then
    SERVER_DIR="$(cd "$cand_dir" && pwd)"
    MANAGE_BIN="$SERVER_DIR/ManageUsers"
    break
  fi
done

if [ -z "$MANAGE_BIN" ]; then
  echo "ERROR: ManageUsers binary not found. Please compile the project first." >&2
  exit 1
fi

TRUSTED_DIR="$SERVER_DIR/trusted_clients"
CLIENT_KEYS_DIR="$SERVER_DIR/client_keys"
mkdir -p "$TRUSTED_DIR"

if [ -z "$USERNAME" ] || [ "$INTERACTIVE" -eq 1 ]; then
  echo "=== Bind Client Certificate to Existing User ==="
  if [ "$HAS_TLS_ARG" -eq 1 ]; then
    "$MANAGE_BIN" list "-tls:$EFFECTIVE_TLS"
  else
    "$MANAGE_BIN" list
  fi
  echo ""
  if [ -z "$USERNAME" ]; then
    read -r -p "Enter username to bind certificate to: " USERNAME
  fi
fi

if [ -z "$USERNAME" ]; then
  echo "ERROR: Username is required." >&2
  exit 1
fi

if [ -z "$CERT_PATH" ] || [ "$INTERACTIVE" -eq 1 ]; then
  if [ -z "$CERT_PATH" ]; then
    read -r -p "Enter path or filename of client certificate (.crt / .cer): " CERT_PATH
  fi
fi

if [ -z "$CERT_PATH" ]; then
  echo "ERROR: Certificate path or filename is required." >&2
  exit 1
fi

RESOLVED_CERT=""
for cand in "$CERT_PATH" "$TRUSTED_DIR/$CERT_PATH" "$CLIENT_KEYS_DIR/$CERT_PATH" "$SERVER_DIR/$CERT_PATH"; do
  if [ -f "$cand" ]; then
    RESOLVED_CERT="$(cd "$(dirname "$cand")" && pwd)/$(basename "$cand")"
    break
  fi
done

if [ -z "$RESOLVED_CERT" ]; then
  echo "ERROR: Certificate file not found: $CERT_PATH" >&2
  exit 1
fi

CERT_FILE="$(basename "$RESOLVED_CERT")"
TARGET_TRUSTED="$TRUSTED_DIR/$CERT_FILE"
if [ "$RESOLVED_CERT" != "$TARGET_TRUSTED" ]; then
  echo "Copying certificate to trusted_clients directory..."
  cp -f "$RESOLVED_CERT" "$TARGET_TRUSTED"
  chmod 0644 "$TARGET_TRUSTED"
  echo "Certificate copied: $TARGET_TRUSTED"
fi

echo "Binding certificate '$CERT_FILE' to user '$USERNAME' (TLS Profile: $EFFECTIVE_TLS)..."
cd "$SERVER_DIR"
if [ "$HAS_TLS_ARG" -eq 1 ]; then
  "$MANAGE_BIN" bind-cert "$USERNAME" "$CERT_FILE" "-tls:$EFFECTIVE_TLS"
else
  "$MANAGE_BIN" bind-cert "$USERNAME" "$CERT_FILE"
fi

echo ""
echo "[SUCCESS] Client certificate '$CERT_FILE' successfully bound to user '$USERNAME'!"
echo "Restart GTermBoxServer to reload the updated whitelist."
echo ""
if [ "$HAS_TLS_ARG" -eq 1 ]; then
  "$MANAGE_BIN" show "$USERNAME" "-tls:$EFFECTIVE_TLS"
else
  "$MANAGE_BIN" show "$USERNAME"
fi
