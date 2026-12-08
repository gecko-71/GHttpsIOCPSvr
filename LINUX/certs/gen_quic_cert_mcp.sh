#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${WORK_DIR:-$SCRIPT_DIR}"
if [ -z "${WORK_DIR:-}" ] && [ "$(basename "$SCRIPT_DIR")" = "certs" ] && [ "$(basename "$(dirname "$SCRIPT_DIR")")" = "LINUX" ]; then
  BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
fi

EXPORT_DIR=""
EXPLICIT_EXPORT_ONLY=0
TLS_PROVIDER="${GHTTPS_TLS_PROVIDER:-}"
KEY_TYPE="RSA"

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./gen_quic_cert_mcp.sh [TlsProvider|ExportDir] [ExportDir] [--key-type RSA|ECDSA|Ed25519|ML-DSA-44|ML-DSA-65|ML-DSA-87|DualCert|TriCert]"
      exit 0
      ;;
    --key-type)
      KEY_TYPE="$2"
      shift 2
      ;;
    --export-dir)
      EXPORT_DIR="$2"
      EXPLICIT_EXPORT_ONLY=1
      shift 2
      ;;
    --tls-provider)
      TLS_PROVIDER="$2"
      shift 2
      ;;
    *)
      low="${1,,}"
      if [ "$low" = "tpopenssl" ] || [ "$low" = "tpschannel" ] || [ "$low" = "openssl" ] || [ "$low" = "schannel" ]; then
        TLS_PROVIDER="$1"
      elif [ -z "$EXPORT_DIR" ]; then
        EXPORT_DIR="$1"
      fi
      shift
      ;;
  esac
done

if [ -z "$TLS_PROVIDER" ]; then
  TLS_PROVIDER="tpOpenSSL"
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl binary not found in PATH." >&2
  exit 1
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

gen_mcp_sh_cert() {
  local kind="$1"
  local days="$2"
  local out_crt="$3"
  local out_key="$4"
  if [ -x "$BASE_DIR/bin/GSecLibTest" ]; then
    LD_LIBRARY_PATH="$BASE_DIR/bin:${LD_LIBRARY_PATH:-}" "$BASE_DIR/bin/GSecLibTest" --gen-cert "$kind" localhost "$days" "$out_crt" "$out_key" >/dev/null
  elif [ -x "/home/ghttps/openssl-3.5/bin/openssl" ]; then
    LD_LIBRARY_PATH="/home/ghttps/openssl-3.5/lib:${LD_LIBRARY_PATH:-}" /home/ghttps/openssl-3.5/bin/openssl req -x509 -newkey "$kind" -nodes -keyout "$out_key" -out "$out_crt" -days "$days" -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  else
    echo "ERROR: Neither GSecLibTest nor OpenSSL 3.5 found for $kind" >&2
    exit 1
  fi
  chmod 0600 "$out_key" 2>/dev/null || true
}

if [ "$KEY_TYPE" = "DualCert" ]; then
  gen_mcp_sh_cert "ECDSA" 1825 "$TMP_DIR/mcp_server.crt" "$TMP_DIR/mcp_server.key"
  gen_mcp_sh_cert "RSA" 1825 "$TMP_DIR/mcp_server_rsa.crt" "$TMP_DIR/mcp_server_rsa.key"
elif [ "$KEY_TYPE" = "TriCert" ]; then
  gen_mcp_sh_cert "ECDSA" 1825 "$TMP_DIR/mcp_server.crt" "$TMP_DIR/mcp_server.key"
  gen_mcp_sh_cert "RSA" 1825 "$TMP_DIR/mcp_server_rsa.crt" "$TMP_DIR/mcp_server_rsa.key"
  gen_mcp_sh_cert "ML-DSA-65" 1825 "$TMP_DIR/mcp_server_mldsa.crt" "$TMP_DIR/mcp_server_mldsa.key"
elif [ "$KEY_TYPE" = "ECDSA" ] || [ "$KEY_TYPE" = "ECDSA-P384" ] || [ "$KEY_TYPE" = "RSA3072" ] || [ "$KEY_TYPE" = "Ed25519" ] || [ "$KEY_TYPE" = "ML-DSA-44" ] || [ "$KEY_TYPE" = "ML-DSA-65" ] || [ "$KEY_TYPE" = "ML-DSA-87" ]; then
  gen_mcp_sh_cert "$KEY_TYPE" 1825 "$TMP_DIR/mcp_server.crt" "$TMP_DIR/mcp_server.key"
else
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP_DIR/mcp_server.key" 2>/dev/null
  chmod 0600 "$TMP_DIR/mcp_server.key"

  openssl req -new -key "$TMP_DIR/mcp_server.key" -out "$TMP_DIR/mcp_server.csr" -subj "/CN=localhost/O=GMcpSvr/C=PL" 2>/dev/null

  openssl x509 -req -in "$TMP_DIR/mcp_server.csr" -signkey "$TMP_DIR/mcp_server.key" -out "$TMP_DIR/mcp_server.crt" -days 1825 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n") 2>/dev/null
fi

export_to_dir() {
  local target_dir="$1"
  mkdir -p "$target_dir"
  cp -f "$TMP_DIR/mcp_server.crt" "$target_dir/mcp_server.crt"
  cp -f "$TMP_DIR/mcp_server.key" "$target_dir/mcp_server.key"
  chmod 0600 "$target_dir/mcp_server.key"
  chmod 0644 "$target_dir/mcp_server.crt"
  if [ -f "$TMP_DIR/mcp_server_rsa.crt" ]; then
    cp -f "$TMP_DIR/mcp_server_rsa.crt" "$target_dir/mcp_server_rsa.crt"
    cp -f "$TMP_DIR/mcp_server_rsa.key" "$target_dir/mcp_server_rsa.key"
    chmod 0600 "$target_dir/mcp_server_rsa.key"
    chmod 0644 "$target_dir/mcp_server_rsa.crt"
  fi
  if [ -f "$TMP_DIR/mcp_server_mldsa.crt" ]; then
    cp -f "$TMP_DIR/mcp_server_mldsa.crt" "$target_dir/mcp_server_mldsa.crt"
    cp -f "$TMP_DIR/mcp_server_mldsa.key" "$target_dir/mcp_server_mldsa.key"
    chmod 0600 "$target_dir/mcp_server_mldsa.key"
    chmod 0644 "$target_dir/mcp_server_mldsa.crt"
  fi
}

DISTRIBUTE_ALL=0
if [ -z "$EXPORT_DIR" ]; then
  DISTRIBUTE_ALL=1
elif [ "$EXPLICIT_EXPORT_ONLY" -eq 0 ]; then
  mkdir -p "$EXPORT_DIR" "$BASE_DIR/certs"
  ABS_EXP="$(cd "$EXPORT_DIR" && pwd)"
  ABS_DEF="$(cd "$BASE_DIR/certs" && pwd)"
  if [ "$ABS_EXP" = "$ABS_DEF" ]; then
    DISTRIBUTE_ALL=1
  fi
fi

if [ "$DISTRIBUTE_ALL" -eq 0 ]; then
  export_to_dir "$EXPORT_DIR"
else
  export_to_dir "$BASE_DIR/certs"
  for rel_bin in "Win64/Debug" "Win64/Release" "bin" "GMcpSvr/Win64/Debug" "GMcpSvr/Win64/Release"; do
    if [ -d "$BASE_DIR/$rel_bin" ]; then
      export_to_dir "$BASE_DIR/$rel_bin/certs"
    fi
  done
fi

SUBJECT=$(openssl x509 -in "$TMP_DIR/mcp_server.crt" -noout -subject | sed 's/^subject=//')
THUMBPRINT=$(openssl x509 -in "$TMP_DIR/mcp_server.crt" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
VALID_UNTIL=$(openssl x509 -in "$TMP_DIR/mcp_server.crt" -noout -enddate | sed 's/^notAfter=//')

echo "New OpenSSL MCP certificate generated successfully."
echo "TLS Profile: $TLS_PROVIDER"
echo "Subject:     $SUBJECT"
echo "Thumbprint:  $THUMBPRINT"
echo "Valid Until: $VALID_UNTIL"
