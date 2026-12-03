#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR="${SCRIPT_DIR}/server_certificates"
CLIENT_DIR="${SCRIPT_DIR}/client_certificates"
PASSWORD="${1:-Simple123!}"

mkdir -p "$SERVER_DIR" "$CLIENT_DIR"

openssl ecparam -name prime256v1 -genkey -noout -out "$SERVER_DIR/server.key"
chmod 0600 "$SERVER_DIR/server.key"

openssl req -new -key "$SERVER_DIR/server.key" -out "$SERVER_DIR/server.csr" -subj "/CN=localhost/O=GHttpsIOCPSvr-Demo11/C=PL"
openssl x509 -req -in "$SERVER_DIR/server.csr" -signkey "$SERVER_DIR/server.key" -out "$SERVER_DIR/server.crt" -days 14 \
  -extfile <(printf "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
rm -f "$SERVER_DIR/server.csr"

cp -f "$SERVER_DIR/server.crt" "$CLIENT_DIR/server.crt"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CLIENT_DIR/client.key" \
  -out "$CLIENT_DIR/client.crt" \
  -days 730 \
  -subj "/CN=SimpleMtlsClient/O=GHttpsDemo/C=PL" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "extendedKeyUsage=clientAuth" \
  -addext "subjectAltName=DNS:simple-mtls-client.local,DNS:localhost"
chmod 0600 "$CLIENT_DIR/client.key"

openssl pkcs12 -export \
  -out "$CLIENT_DIR/client.pfx" \
  -inkey "$CLIENT_DIR/client.key" \
  -in "$CLIENT_DIR/client.crt" \
  -passout "pass:$PASSWORD"

cp -f "$CLIENT_DIR/client.crt" "$SERVER_DIR/client.crt"

CLIENT_SHA=$(openssl x509 -in "$CLIENT_DIR/client.crt" -outform der | sha256sum | awk '{print toupper($1)}')
echo "$CLIENT_SHA" > "$SERVER_DIR/client.sha256"

DEBUG_DIR="$SCRIPT_DIR/Win64/Debug"
if [ -d "$DEBUG_DIR" ]; then
  mkdir -p "$DEBUG_DIR/server_certificates" "$DEBUG_DIR/client_certificates"
  cp -rf "$SERVER_DIR"/* "$DEBUG_DIR/server_certificates/"
  cp -rf "$CLIENT_DIR"/* "$DEBUG_DIR/client_certificates/"
fi

echo "Certificates for DEMO 11 generated successfully"
echo "Client SHA-256: $CLIENT_SHA"
