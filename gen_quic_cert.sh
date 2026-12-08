#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${WORK_DIR:-$SCRIPT_DIR}"
if [ -z "${WORK_DIR:-}" ] && [ "$(basename "$SCRIPT_DIR")" = "certs" ] && [ "$(basename "$(dirname "$SCRIPT_DIR")")" = "LINUX" ]; then
  BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
fi

EXPORT_DIR=""
EXPLICIT_EXPORT_ONLY=0
SERVER_IP="${TEST_SERVER_BIND_IP:-}"
TLS_PROVIDER="${GHTTPS_TLS_PROVIDER:-}"
KEY_TYPE="ECDSA"

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./gen_quic_cert.sh [ExportDir] [ServerIp] [TlsProvider] [--key-type ECDSA|RSA|Ed25519|ML-DSA-44|ML-DSA-65|ML-DSA-87|DualCert|TriCert]"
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
    --server-ip)
      SERVER_IP="$2"
      shift 2
      ;;
    --tls-provider)
      TLS_PROVIDER="$2"
      shift 2
      ;;
    *)
      if [ -z "$EXPORT_DIR" ]; then
        EXPORT_DIR="$1"
      elif [ -z "$SERVER_IP" ]; then
        SERVER_IP="$1"
      elif [ -z "$TLS_PROVIDER" ]; then
        TLS_PROVIDER="$1"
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

DETECTED_IPS=$(hostname -I 2>/dev/null || ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true)
PRIMARY_IP=""
for ip_cand in $DETECTED_IPS; do
  if [[ "$ip_cand" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ ! "$ip_cand" =~ ^(127\.|169\.254\.) ]]; then
    PRIMARY_IP="$ip_cand"
    break
  fi
done

if [ -n "$SERVER_IP" ]; then
  PRIMARY_IP="$SERVER_IP"
fi
if [ -z "$PRIMARY_IP" ]; then
  PRIMARY_IP="localhost"
fi

SAN="DNS:localhost,IP:127.0.0.1"
for ip_cand in $DETECTED_IPS; do
  if [[ "$ip_cand" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ ! "$ip_cand" =~ ^(127\.|169\.254\.) ]]; then
    if [[ "$SAN" != *"$ip_cand"* ]]; then
      SAN="$SAN,IP:$ip_cand"
    fi
  fi
done
if [ -n "$SERVER_IP" ] && [[ "$SAN" != *"$SERVER_IP"* ]]; then
  SAN="$SAN,IP:$SERVER_IP"
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

gen_sh_cert() {
  local kind="$1"
  local days="$2"
  local out_crt="$3"
  local out_key="$4"
  if [ -x "$BASE_DIR/bin/GSecLibTest" ]; then
    LD_LIBRARY_PATH="$BASE_DIR/bin:${LD_LIBRARY_PATH:-}" "$BASE_DIR/bin/GSecLibTest" --gen-cert "$kind" localhost "$days" "$out_crt" "$out_key" >/dev/null
  elif [ -x "/home/ghttps/openssl-3.5/bin/openssl" ]; then
    LD_LIBRARY_PATH="/home/ghttps/openssl-3.5/lib:${LD_LIBRARY_PATH:-}" /home/ghttps/openssl-3.5/bin/openssl req -x509 -newkey "$kind" -nodes -keyout "$out_key" -out "$out_crt" -days "$days" -subj "/CN=localhost" -addext "subjectAltName=$SAN" 2>/dev/null
  else
    echo "ERROR: Neither GSecLibTest nor OpenSSL 3.5 found for $kind" >&2
    exit 1
  fi
  chmod 0600 "$out_key" 2>/dev/null || true
}

if [ "$KEY_TYPE" = "RSA" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP_DIR/server.key" 2>/dev/null
  chmod 0600 "$TMP_DIR/server.key"
  openssl req -new -key "$TMP_DIR/server.key" -out "$TMP_DIR/server.csr" -subj "/CN=$PRIMARY_IP/O=GHttpsIOCPSvr/C=PL" 2>/dev/null
  openssl x509 -req -in "$TMP_DIR/server.csr" -signkey "$TMP_DIR/server.key" -out "$TMP_DIR/server.crt" -days 14 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = %s\n" "$SAN") 2>/dev/null
  openssl x509 -outform der -in "$TMP_DIR/server.crt" -out "$TMP_DIR/localhost.cer"
elif [ "$KEY_TYPE" = "DualCert" ]; then
  gen_sh_cert "ECDSA" 14 "$TMP_DIR/server.crt" "$TMP_DIR/server.key"
  gen_sh_cert "RSA" 14 "$TMP_DIR/server_rsa.crt" "$TMP_DIR/server_rsa.key"
  openssl x509 -outform der -in "$TMP_DIR/server.crt" -out "$TMP_DIR/localhost.cer"
elif [ "$KEY_TYPE" = "TriCert" ]; then
  gen_sh_cert "ECDSA" 14 "$TMP_DIR/server.crt" "$TMP_DIR/server.key"
  gen_sh_cert "RSA" 14 "$TMP_DIR/server_rsa.crt" "$TMP_DIR/server_rsa.key"
  gen_sh_cert "ML-DSA-65" 14 "$TMP_DIR/server_mldsa.crt" "$TMP_DIR/server_mldsa.key"
  openssl x509 -outform der -in "$TMP_DIR/server.crt" -out "$TMP_DIR/localhost.cer"
elif [ "$KEY_TYPE" = "ECDSA-P384" ] || [ "$KEY_TYPE" = "RSA3072" ] || [ "$KEY_TYPE" = "Ed25519" ] || [ "$KEY_TYPE" = "ML-DSA-44" ] || [ "$KEY_TYPE" = "ML-DSA-65" ] || [ "$KEY_TYPE" = "ML-DSA-87" ]; then
  gen_sh_cert "$KEY_TYPE" 14 "$TMP_DIR/server.crt" "$TMP_DIR/server.key"
  touch "$TMP_DIR/localhost.cer"
else
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$TMP_DIR/server.key" 2>/dev/null
  chmod 0600 "$TMP_DIR/server.key"
  openssl req -new -key "$TMP_DIR/server.key" -out "$TMP_DIR/server.csr" -subj "/CN=$PRIMARY_IP/O=GHttpsIOCPSvr/C=PL" 2>/dev/null
  openssl x509 -req -in "$TMP_DIR/server.csr" -signkey "$TMP_DIR/server.key" -out "$TMP_DIR/server.crt" -days 14 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = %s\n" "$SAN") 2>/dev/null
  openssl x509 -outform der -in "$TMP_DIR/server.crt" -out "$TMP_DIR/localhost.cer"
fi

export_to_dir() {
  local target_dir="$1"
  mkdir -p "$target_dir"
  cp -f "$TMP_DIR/localhost.cer" "$target_dir/localhost.cer"
  cp -f "$TMP_DIR/server.crt" "$target_dir/server.crt"
  cp -f "$TMP_DIR/server.key" "$target_dir/server.key"
  cp -f "$TMP_DIR/server.crt" "$target_dir/localhost.crt"
  cp -f "$TMP_DIR/server.key" "$target_dir/localhost.key"
  if [ -f "$TMP_DIR/server_rsa.crt" ]; then
    cp -f "$TMP_DIR/server_rsa.crt" "$target_dir/server_rsa.crt"
    cp -f "$TMP_DIR/server_rsa.key" "$target_dir/server_rsa.key"
    chmod 0600 "$target_dir/server_rsa.key"
    chmod 0644 "$target_dir/server_rsa.crt"
  fi
  if [ -f "$TMP_DIR/server_mldsa.crt" ]; then
    cp -f "$TMP_DIR/server_mldsa.crt" "$target_dir/server_mldsa.crt"
    cp -f "$TMP_DIR/server_mldsa.key" "$target_dir/server_mldsa.key"
    chmod 0600 "$target_dir/server_mldsa.key"
    chmod 0644 "$target_dir/server_mldsa.crt"
  fi
  chmod 0600 "$target_dir/server.key" "$target_dir/localhost.key"
  chmod 0644 "$target_dir/localhost.cer" "$target_dir/server.crt" "$target_dir/localhost.crt"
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
  if [ -f "$EXPORT_DIR/GTermBoxServer" ] || [ -f "$EXPORT_DIR/GHttpsIOCPSvr" ]; then
    export_to_dir "$EXPORT_DIR/certs"
  fi
else
  export_to_dir "$BASE_DIR/certs"
  REL_BIN_DIRS=(
    "Win64/Debug"
    "Win64/Release"
    "bin"
    "GTermBox/Win64/Debug"
    "GTermBox/Win64/Release"
    "test_jeden/Win64/Debug"
    "test_jeden/Win64/Release"
    "testy/Win64/Debug"
    "testy/Win64/Release"
    "GMcpSvr/Win64/Debug"
    "GMcpSvr/Win64/Release"
    "benchmark_suite/servers/ghttps_bench/Win64/Debug"
    "benchmark_suite/servers/ghttps_bench/Win64/Release"
    "benchmark_suite/servers/indy_bench/Win64/Debug"
    "benchmark_suite/servers/horse_bench/Win64/Debug"
  )
  for rel_bin in "${REL_BIN_DIRS[@]}"; do
    if [ -d "$BASE_DIR/$rel_bin" ]; then
      export_to_dir "$BASE_DIR/$rel_bin/certs"
    fi
  done
  for demo_dir in "$BASE_DIR"/DEMO/* "$BASE_DIR"/DEMO2/*; do
    if [ -d "$demo_dir" ]; then
      for cfg in Debug Release; do
        if [ -d "$demo_dir/Win64/$cfg" ]; then
          export_to_dir "$demo_dir/Win64/$cfg/certs"
        fi
      done
    fi
  done
fi

THUMBPRINT=$(openssl x509 -in "$TMP_DIR/server.crt" -noout -fingerprint -sha1 2>/dev/null | sed 's/.*=//; s/://g' || true)
echo "New OpenSSL $KEY_TYPE QUIC certificate generated (TLS Profile: $TLS_PROVIDER)"
echo "Thumbprint: $THUMBPRINT"
