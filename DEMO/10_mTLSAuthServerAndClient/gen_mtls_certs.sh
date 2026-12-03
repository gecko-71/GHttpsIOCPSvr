#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR="${1:-$SCRIPT_DIR/cercts_server}"
CLIENT_DIR="${2:-$SCRIPT_DIR/cercts_client}"
PASSWORD="${3:-1234}"

mkdir -p "$SERVER_DIR" "$CLIENT_DIR"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$SERVER_DIR/test_root_ca.key" \
  -out "$SERVER_DIR/test_root_ca.crt" \
  -days 1825 \
  -subj "/CN=GHttpsIOCP-DemoRootCA/O=GHttpsDemo/C=PL" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
cp -f "$SERVER_DIR/test_root_ca.crt" "$CLIENT_DIR/test_root_ca.crt"

openssl req -newkey rsa:2048 -nodes \
  -keyout "$CLIENT_DIR/client_valid.key" \
  -out "$CLIENT_DIR/client_valid.csr" \
  -subj "/CN=DemoAuthorizedClient/O=GHttpsDemo/C=PL"

openssl x509 -req \
  -in "$CLIENT_DIR/client_valid.csr" \
  -CA "$SERVER_DIR/test_root_ca.crt" \
  -CAkey "$SERVER_DIR/test_root_ca.key" \
  -CAcreateserial \
  -out "$CLIENT_DIR/client_valid.crt" \
  -days 365 \
  -extfile <(printf "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:demo-client.local,DNS:localhost\n")

openssl pkcs12 -export \
  -out "$CLIENT_DIR/client_valid.pfx" \
  -inkey "$CLIENT_DIR/client_valid.key" \
  -in "$CLIENT_DIR/client_valid.crt" \
  -certfile "$SERVER_DIR/test_root_ca.crt" \
  -passout "pass:$PASSWORD"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CLIENT_DIR/rogue_ca.key" \
  -out "$CLIENT_DIR/rogue_ca.crt" \
  -days 365 \
  -subj "/CN=RogueCA/O=Untrusted/C=PL" \
  -addext "basicConstraints=critical,CA:TRUE"

openssl req -newkey rsa:2048 -nodes \
  -keyout "$CLIENT_DIR/client_untrusted.key" \
  -out "$CLIENT_DIR/client_untrusted.csr" \
  -subj "/CN=DemoUntrustedClient/O=Untrusted/C=PL"

openssl x509 -req \
  -in "$CLIENT_DIR/client_untrusted.csr" \
  -CA "$CLIENT_DIR/rogue_ca.crt" \
  -CAkey "$CLIENT_DIR/rogue_ca.key" \
  -CAcreateserial \
  -out "$CLIENT_DIR/client_untrusted.crt" \
  -days 365 \
  -extfile <(printf "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:untrusted.local\n")

openssl pkcs12 -export \
  -out "$CLIENT_DIR/client_untrusted.pfx" \
  -inkey "$CLIENT_DIR/client_untrusted.key" \
  -in "$CLIENT_DIR/client_untrusted.crt" \
  -certfile "$CLIENT_DIR/rogue_ca.crt" \
  -passout "pass:$PASSWORD"

openssl req -newkey rsa:2048 -nodes \
  -keyout "$CLIENT_DIR/client_expired.key" \
  -out "$CLIENT_DIR/client_expired.csr" \
  -subj "/CN=DemoExpiredClient/O=GHttpsDemo/C=PL"

openssl x509 -req \
  -in "$CLIENT_DIR/client_expired.csr" \
  -CA "$SERVER_DIR/test_root_ca.crt" \
  -CAkey "$SERVER_DIR/test_root_ca.key" \
  -CAcreateserial \
  -out "$CLIENT_DIR/client_expired.crt" \
  -days 0 \
  -extfile <(printf "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n")

openssl pkcs12 -export \
  -out "$CLIENT_DIR/client_expired.pfx" \
  -inkey "$CLIENT_DIR/client_expired.key" \
  -in "$CLIENT_DIR/client_expired.crt" \
  -certfile "$SERVER_DIR/test_root_ca.crt" \
  -passout "pass:$PASSWORD"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CLIENT_DIR/client_pinned.key" \
  -out "$CLIENT_DIR/client_pinned.crt" \
  -days 730 \
  -subj "/CN=DemoPinnedDirectTrustClient/O=GHttpsDemo/C=PL" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "extendedKeyUsage=clientAuth" \
  -addext "subjectAltName=DNS:pinned-client.local"

openssl pkcs12 -export \
  -out "$CLIENT_DIR/client_pinned.pfx" \
  -inkey "$CLIENT_DIR/client_pinned.key" \
  -in "$CLIENT_DIR/client_pinned.crt" \
  -passout "pass:$PASSWORD"

cp -f "$CLIENT_DIR/client_pinned.crt" "$SERVER_DIR/client_pinned.crt"

PIN_HASH=$(openssl x509 -in "$CLIENT_DIR/client_pinned.crt" -outform der | sha256sum | awk '{print toupper($1)}')
echo "$PIN_HASH" > "$CLIENT_DIR/client_pinned.sha256"
echo "$PIN_HASH" > "$SERVER_DIR/client_pinned.sha256"

openssl ecparam -name prime256v1 -genkey -noout -out "$SERVER_DIR/server.key"
openssl req -new -key "$SERVER_DIR/server.key" -out "$SERVER_DIR/server.csr" -subj "/CN=localhost/O=GHttpsIOCPSvr-Demo10/C=PL"
openssl x509 -req -in "$SERVER_DIR/server.csr" -signkey "$SERVER_DIR/server.key" -out "$SERVER_DIR/server.crt" -days 14 \
  -extfile <(printf "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")

chmod 0600 "$SERVER_DIR"/*.key "$CLIENT_DIR"/*.key 2>/dev/null || true
chmod 0644 "$SERVER_DIR"/*.crt "$CLIENT_DIR"/*.crt "$CLIENT_DIR"/*.pfx "$SERVER_DIR"/*.sha256 "$CLIENT_DIR"/*.sha256 2>/dev/null || true
rm -f "$SERVER_DIR"/*.csr "$CLIENT_DIR"/*.csr "$SERVER_DIR"/*.srl "$CLIENT_DIR"/*.srl "$CLIENT_DIR"/rogue_ca.* 2>/dev/null || true

for cfg in Debug Release; do
  TARGET_BIN_DIR="$SCRIPT_DIR/Win64/$cfg"
  if [ -d "$TARGET_BIN_DIR" ]; then
    mkdir -p "$TARGET_BIN_DIR/cercts_server" "$TARGET_BIN_DIR/cercts_client"
    cp -rf "$SERVER_DIR"/* "$TARGET_BIN_DIR/cercts_server/"
    cp -rf "$CLIENT_DIR"/* "$TARGET_BIN_DIR/cercts_client/"
    chmod 0600 "$TARGET_BIN_DIR/cercts_server"/*.key "$TARGET_BIN_DIR/cercts_client"/*.key 2>/dev/null || true
  fi
done

echo "mTLS certificates for DEMO 10 generated successfully"
