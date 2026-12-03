#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EFFECTIVE_TLS="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"
CERT_PATH=""
TRUST_SYSTEM=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./Install-ServerCertificate.sh [CertPath] [--trust-system]"
      exit 0
      ;;
    --trust-system)
      TRUST_SYSTEM=1
      shift
      ;;
    --tls=*)
      EFFECTIVE_TLS="${1#*=}"
      shift
      ;;
    *)
      if [ -z "$CERT_PATH" ]; then
        CERT_PATH="$1"
      fi
      shift
      ;;
  esac
done

if [ -z "$CERT_PATH" ]; then
  for cand in "$SCRIPT_DIR/localhost.crt" "$SCRIPT_DIR/server.crt" "$SCRIPT_DIR/certs/localhost.crt" "$SCRIPT_DIR/certs/server.crt" "$SCRIPT_DIR/localhost.cer"; do
    if [ -f "$cand" ]; then
      CERT_PATH="$cand"
      break
    fi
  done
fi

if [ -z "$CERT_PATH" ] || [ ! -f "$CERT_PATH" ]; then
  echo "ERROR: Server certificate file (localhost.crt / server.crt / localhost.cer) not found." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl binary not found in PATH." >&2
  exit 1
fi

mkdir -p "$SCRIPT_DIR/certs"
if [[ "$CERT_PATH" == *.cer ]]; then
  openssl x509 -inform der -in "$CERT_PATH" -out "$SCRIPT_DIR/localhost.crt" 2>/dev/null || cp -f "$CERT_PATH" "$SCRIPT_DIR/localhost.crt"
elif [ "$(readlink -f "$CERT_PATH")" != "$(readlink -f "$SCRIPT_DIR/localhost.crt")" ]; then
  cp -f "$CERT_PATH" "$SCRIPT_DIR/localhost.crt"
fi
cp -f "$SCRIPT_DIR/localhost.crt" "$SCRIPT_DIR/certs/localhost.crt"
cp -f "$SCRIPT_DIR/localhost.crt" "$SCRIPT_DIR/certs/server.crt"
openssl x509 -outform der -in "$SCRIPT_DIR/localhost.crt" -out "$SCRIPT_DIR/localhost.cer" 2>/dev/null || true
cp -f "$SCRIPT_DIR/localhost.cer" "$SCRIPT_DIR/certs/localhost.cer" 2>/dev/null || true
chmod 0644 "$SCRIPT_DIR/localhost.crt" "$SCRIPT_DIR/certs/localhost.crt" "$SCRIPT_DIR/certs/server.crt"

echo "TLS Profile: $EFFECTIVE_TLS"
openssl x509 -in "$SCRIPT_DIR/localhost.crt" -noout -subject -dates -fingerprint -sha1

if [ "$TRUST_SYSTEM" -eq 1 ]; then
  if [ -d /usr/local/share/ca-certificates ] && command -v update-ca-certificates >/dev/null 2>&1; then
    sudo cp -f "$SCRIPT_DIR/localhost.crt" /usr/local/share/ca-certificates/gtermbox-localhost.crt
    sudo update-ca-certificates
    echo "Server certificate installed into Linux system CA trust store."
  else
    echo "WARNING: update-ca-certificates not available; local PEM certificate verified only."
  fi
else
  echo "Server PEM certificate prepared and verified in $SCRIPT_DIR/certs/."
fi
