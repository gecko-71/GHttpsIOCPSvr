#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$SCRIPT_DIR"
if [ "$(basename "$SCRIPT_DIR")" = "certs" ] && [ "$(basename "$(dirname "$SCRIPT_DIR")")" = "LINUX" ]; then
  BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
fi

OUT_DIR=""
TLS_PROVIDER="${GHTTPS_TLS_PROVIDER:-}"
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./gen_mtls_test_certs.sh [OutputDir] [TlsProvider] [--force]"
      exit 0
      ;;
    -f|--force)
      FORCE=1
      shift
      ;;
    --output-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --tls-provider)
      TLS_PROVIDER="$2"
      shift 2
      ;;
    *)
      if [ -z "$OUT_DIR" ]; then
        OUT_DIR="$1"
      elif [ -z "$TLS_PROVIDER" ]; then
        TLS_PROVIDER="$1"
      fi
      shift
      ;;
  esac
done

if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$BASE_DIR/test_certs"
fi

if [ -z "$TLS_PROVIDER" ]; then
  TLS_PROVIDER="tpOpenSSL"
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "[mTLS PKI] ERROR: openssl binary not found in PATH." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"
OUT_DIR="$(pwd)"

echo "[mTLS PKI] Initializing certificate generation in directory: $OUT_DIR"
echo "[mTLS PKI] Active TLS profile: $TLS_PROVIDER"
echo "[mTLS PKI] Using OpenSSL: $(command -v openssl)"

if [ "$FORCE" -eq 1 ]; then
  rm -f test_root_ca.key test_root_ca.crt server.key server.crt server.pfx \
        client_valid.key client_valid.crt client_valid.pfx \
        client_expired.key client_expired.crt \
        rogue_ca.key rogue_ca.crt client_untrusted.key client_untrusted.crt \
        client_non_whitelisted.key client_non_whitelisted.crt
fi

if [ ! -f test_root_ca.crt ] || [ ! -f test_root_ca.key ]; then
  echo "[mTLS PKI] Generating Test Root CA..."
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout test_root_ca.key \
    -out test_root_ca.crt \
    -days 365 \
    -subj "/CN=GHttpsIOCP-TestRootCA/O=TestOrg/C=PL" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi

if [ ! -f server.crt ] || [ ! -f server.key ]; then
  echo "[mTLS PKI] Generating Server Certificate (SAN: localhost)..."
  openssl req -newkey rsa:2048 -nodes \
    -keyout server.key \
    -out server.csr \
    -subj "/CN=localhost/O=TestOrg/C=PL" 2>/dev/null
  openssl x509 -req \
    -in server.csr \
    -CA test_root_ca.crt \
    -CAkey test_root_ca.key \
    -CAcreateserial \
    -out server.crt \
    -days 365 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n") 2>/dev/null
  openssl pkcs12 -export -out server.pfx -inkey server.key -in server.crt -passout pass:testpassword
fi

if [ ! -f client_valid.crt ] || [ ! -f client_valid.key ]; then
  echo "[mTLS PKI] Generating Authorized Client Certificate (CN=AuthorizedClient1)..."
  openssl req -newkey rsa:2048 -nodes \
    -keyout client_valid.key \
    -out client_valid.csr \
    -subj "/CN=AuthorizedClient1/O=ClientOrg/C=PL" 2>/dev/null
  openssl x509 -req \
    -in client_valid.csr \
    -CA test_root_ca.crt \
    -CAkey test_root_ca.key \
    -CAcreateserial \
    -out client_valid.crt \
    -days 365 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
  openssl pkcs12 -export -out client_valid.pfx -inkey client_valid.key -in client_valid.crt -passout pass:testpassword
fi

if [ ! -f client_expired.crt ] || [ ! -f client_expired.key ]; then
  echo "[mTLS PKI] Generating Expired Client Certificate..."
  openssl req -newkey rsa:2048 -nodes \
    -keyout client_expired.key \
    -out client_expired.csr \
    -subj "/CN=ExpiredClient/O=ClientOrg/C=PL" 2>/dev/null
  openssl x509 -req \
    -in client_expired.csr \
    -CA test_root_ca.crt \
    -CAkey test_root_ca.key \
    -CAcreateserial \
    -out client_expired.crt \
    -days -1 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
fi

if [ ! -f client_untrusted.crt ] || [ ! -f client_untrusted.key ]; then
  echo "[mTLS PKI] Generating Untrusted Client Certificate (Rogue CA)..."
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout rogue_ca.key \
    -out rogue_ca.crt \
    -days 30 \
    -subj "/CN=RogueUntrustedCA/C=XX" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes \
    -keyout client_untrusted.key \
    -out client_untrusted.csr \
    -subj "/CN=RogueClient/C=XX" 2>/dev/null
  openssl x509 -req \
    -in client_untrusted.csr \
    -CA rogue_ca.crt \
    -CAkey rogue_ca.key \
    -CAcreateserial \
    -out client_untrusted.crt \
    -days 30 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
fi

if [ ! -f client_non_whitelisted.crt ] || [ ! -f client_non_whitelisted.key ]; then
  echo "[mTLS PKI] Generating Non-Whitelisted Client Certificate (CN=RevokedOrNonWhitelistedClient)..."
  openssl req -newkey rsa:2048 -nodes \
    -keyout client_non_whitelisted.key \
    -out client_non_whitelisted.csr \
    -subj "/CN=RevokedOrNonWhitelistedClient/O=ClientOrg/C=PL" 2>/dev/null
  openssl x509 -req \
    -in client_non_whitelisted.csr \
    -CA test_root_ca.crt \
    -CAkey test_root_ca.key \
    -CAcreateserial \
    -out client_non_whitelisted.crt \
    -days 365 \
    -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
fi

chmod 0600 *.key 2>/dev/null || true
chmod 0644 *.crt *.pfx 2>/dev/null || true
rm -f *.csr *.srl

echo "[mTLS PKI] All test certificates generated successfully in: $OUT_DIR"
