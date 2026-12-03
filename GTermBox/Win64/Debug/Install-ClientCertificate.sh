#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EFFECTIVE_TLS="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"

USERNAME="${1:-usr1}"
PASSWORD="${2:-}"
PFX_PATH="${3:-}"

for arg in "$@"; do
  if [ "$arg" = "-h" ] || [ "$arg" = "--help" ] || [ "$arg" = "/?" ] || [ "$arg" = "-?" ]; then
    echo "Usage: ./Install-ClientCertificate.sh [Username] [Password] [PfxPath]"
    exit 0
  fi
done

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl binary not found in PATH." >&2
  exit 1
fi

if [ -z "$PFX_PATH" ]; then
  for cand in "$SCRIPT_DIR/$USERNAME.pfx" "$SCRIPT_DIR/client_keys/$USERNAME.pfx" "$SCRIPT_DIR/Win64/Release/client_keys/$USERNAME.pfx" "$SCRIPT_DIR/Win64/Debug/client_keys/$USERNAME.pfx"; do
    if [ -f "$cand" ]; then
      PFX_PATH="$cand"
      break
    fi
  done
fi

if [ -z "$PASSWORD" ]; then
  PASSWORD="$(openssl rand -base64 18 | tr '+/=' 'ABC')!9"
  echo "Generated random PFX password for '$USERNAME': $PASSWORD"
fi

CLIENT_KEYS_DIR="$SCRIPT_DIR/client_keys"
TRUSTED_DIR="$SCRIPT_DIR/trusted_clients"
mkdir -p "$CLIENT_KEYS_DIR" "$TRUSTED_DIR"

if [ -z "$PFX_PATH" ] || [ ! -f "$PFX_PATH" ]; then
  PFX_PATH="$CLIENT_KEYS_DIR/$USERNAME.pfx"
  KEY_PATH="$CLIENT_KEYS_DIR/$USERNAME.key"
  CRT_PATH="$CLIENT_KEYS_DIR/$USERNAME.crt"
  TRUSTED_CRT="$TRUSTED_DIR/$USERNAME.crt"

  TMP_CSR=$(mktemp)
  trap 'rm -f "$TMP_CSR"' EXIT

  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY_PATH" 2>/dev/null
  chmod 0600 "$KEY_PATH"
  openssl req -new -key "$KEY_PATH" -out "$TMP_CSR" -subj "/CN=$USERNAME" 2>/dev/null
  openssl x509 -req -in "$TMP_CSR" -signkey "$KEY_PATH" -out "$CRT_PATH" -days 1825 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
  openssl pkcs12 -export -out "$PFX_PATH" -inkey "$KEY_PATH" -in "$CRT_PATH" -passout "pass:$PASSWORD"
  cp -f "$CRT_PATH" "$TRUSTED_CRT"
  chmod 0644 "$CRT_PATH" "$TRUSTED_CRT"
  chmod 0600 "$PFX_PATH"
  echo "Generated client certificate, PFX and OpenSSL PEM (.crt/.key) for $USERNAME"
fi

echo "Client certificate ready for user '$USERNAME' (TLS Profile: $EFFECTIVE_TLS)"
echo "PFX Path: $PFX_PATH"
echo "PEM Cert: $TRUSTED_DIR/$USERNAME.crt"
