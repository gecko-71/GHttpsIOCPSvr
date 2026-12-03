#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIND_IP="${GTERM_BIND_IP:-127.0.0.1}"
PORT=8443
PASSWORD=""
INSTALL_DIR=""
TLS_PROVIDER="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"
SKIP_SELF_TEST=0
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./Install-GTermBox.sh [--bind-ip=IP] [--port=8443] [--password=PWD] [--install-dir=DIR] [--skip-self-test] [--force]"
      exit 0
      ;;
    --bind-ip=*)
      BIND_IP="${1#*=}"
      shift
      ;;
    --port=*)
      PORT="${1#*=}"
      shift
      ;;
    --password=*)
      PASSWORD="${1#*=}"
      shift
      ;;
    --install-dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    --tls=*)
      TLS_PROVIDER="${1#*=}"
      shift
      ;;
    --skip-self-test|-SkipSelfTest)
      SKIP_SELF_TEST=1
      shift
      ;;
    --force|-Force)
      FORCE=1
      shift
      ;;
    *)
      shift
      ;;
  esac
done

if [ -z "$INSTALL_DIR" ]; then
  if [ -x "$SCRIPT_DIR/GTermBoxServer" ] && [ -x "$SCRIPT_DIR/ManageUsers" ]; then
    INSTALL_DIR="$SCRIPT_DIR"
  elif [ -x "$SCRIPT_DIR/Win64/Release/GTermBoxServer" ]; then
    INSTALL_DIR="$SCRIPT_DIR/Win64/Release"
  elif [ -x "$SCRIPT_DIR/Win64/Debug/GTermBoxServer" ]; then
    INSTALL_DIR="$SCRIPT_DIR/Win64/Debug"
  else
    INSTALL_DIR="$SCRIPT_DIR"
  fi
fi

mkdir -p "$INSTALL_DIR"
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd)"

if [ -z "$PASSWORD" ]; then
  PASSWORD="$(openssl rand -base64 16 | tr '+/=' 'AB' | tr -d '\n')!9a"
  echo "=========================================================="
  echo " GENERATED SECURE ADMIN PASSWORD: $PASSWORD"
  echo " Store this password securely! You must change it on first login."
  echo "=========================================================="
fi

echo "============================================================"
echo "            GTermBoxServer Installer (Linux)                "
echo "============================================================"
echo "Install directory: $INSTALL_DIR"
echo ""

if [ "$FORCE" -eq 0 ]; then
  read -r -p "Do you want to proceed with installation in '$INSTALL_DIR'? (y/N): " confirm
  if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
    echo "Installation cancelled by user."
    exit 0
  fi
fi

SERVER_BIN="$INSTALL_DIR/GTermBoxServer"
MANAGE_BIN="$INSTALL_DIR/ManageUsers"
if [ ! -x "$SERVER_BIN" ] || [ ! -x "$MANAGE_BIN" ]; then
  echo "ERROR: GTermBoxServer and ManageUsers binaries must exist in $INSTALL_DIR" >&2
  exit 1
fi

if [ ! -f "$INSTALL_DIR/web/index.html" ]; then
  if [ -d "$SCRIPT_DIR/web" ]; then
    mkdir -p "$INSTALL_DIR/web"
    cp -rf "$SCRIPT_DIR/web"/* "$INSTALL_DIR/web/"
  else
    echo "ERROR: Missing web assets in $INSTALL_DIR/web/index.html" >&2
    exit 1
  fi
fi

echo "[1/6] Initializing directory structure and configuration..."
cd "$INSTALL_DIR"
"$MANAGE_BIN" init-env "$INSTALL_DIR" >/dev/null
mkdir -p "$INSTALL_DIR/Log" "$INSTALL_DIR/trusted_clients" "$INSTALL_DIR/client_keys" "$INSTALL_DIR/certs"

echo "[2/6] Configuring Linux applications (bash, sh, python3)..."
if command -v bash >/dev/null 2>&1; then
  "$MANAGE_BIN" add-app bash "Bash Shell" "$(command -v bash)" --sandbox=standard --roles=user,admin --no-network >/dev/null 2>&1 || true
fi
if command -v python3 >/dev/null 2>&1; then
  "$MANAGE_BIN" add-app python "Python" "$(command -v python3)" --args="-i,-q" --cols=120 --rows=30 --sandbox=job-only --roles=admin --env="TERM=xterm-256color,COLORTERM=truecolor,PYTHONIOENCODING=utf-8,PYTHONUTF8=1" --no-network >/dev/null 2>&1 || true
fi

echo "[3/6] Configuring users (admin, usr1)..."
"$MANAGE_BIN" add admin "$PASSWORD" --role=admin --apps='*' >/dev/null 2>&1 || true
"$MANAGE_BIN" add usr1 "$PASSWORD" --role=user --apps=bash >/dev/null 2>&1 || true
"$MANAGE_BIN" passwd admin "$PASSWORD" >/dev/null
"$MANAGE_BIN" passwd usr1 "$PASSWORD" >/dev/null

echo "[4/6] Generating W3C WebTransport TLS certificate (ECDSA P-256)..."
GEN_WT="$SCRIPT_DIR/gen_w3c_wt_cert.sh"
if [ ! -x "$GEN_WT" ] && [ -x "$SCRIPT_DIR/../gen_w3c_wt_cert.sh" ]; then
  GEN_WT="$SCRIPT_DIR/../gen_w3c_wt_cert.sh"
fi
bash "$GEN_WT" --export-dir "$INSTALL_DIR/certs" --server-ip "$BIND_IP" --tls-provider "$TLS_PROVIDER" >/dev/null
cp -f "$INSTALL_DIR/certs/localhost.cer" "$INSTALL_DIR/localhost.cer"
cp -f "$INSTALL_DIR/certs/localhost.crt" "$INSTALL_DIR/localhost.crt"
cp -f "$INSTALL_DIR/certs/localhost.key" "$INSTALL_DIR/localhost.key"
cp -f "$INSTALL_DIR/certs/server.crt" "$INSTALL_DIR/server.crt"
cp -f "$INSTALL_DIR/certs/server.key" "$INSTALL_DIR/server.key"
chmod 0600 "$INSTALL_DIR/localhost.key" "$INSTALL_DIR/server.key" "$INSTALL_DIR/certs/server.key" "$INSTALL_DIR/certs/localhost.key"

echo "[5/6] Generating mTLS client certificates (admin, usr1)..."
for u in admin usr1; do
  CRT_PATH="$INSTALL_DIR/trusted_clients/$u.crt"
  PFX_PATH="$INSTALL_DIR/client_keys/$u.pfx"
  KEY_PATH="$INSTALL_DIR/client_keys/$u.key"
  if [ ! -f "$CRT_PATH" ] || [ ! -f "$PFX_PATH" ]; then
    CPWD="$(openssl rand -base64 16 | tr '+/=' 'ABC')!9"
    TMP_CSR=$(mktemp)
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY_PATH" 2>/dev/null
    chmod 0600 "$KEY_PATH"
    openssl req -new -key "$KEY_PATH" -out "$TMP_CSR" -subj "/CN=$u" 2>/dev/null
    openssl x509 -req -in "$TMP_CSR" -signkey "$KEY_PATH" -out "$CRT_PATH" -days 1825 \
      -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
    rm -f "$TMP_CSR"
    cp -f "$CRT_PATH" "$INSTALL_DIR/client_keys/$u.crt"
    openssl pkcs12 -export -out "$PFX_PATH" -inkey "$KEY_PATH" -in "$CRT_PATH" -passout "pass:$CPWD"
    chmod 0644 "$CRT_PATH" "$INSTALL_DIR/client_keys/$u.crt"
    chmod 0600 "$PFX_PATH"
  fi
  "$MANAGE_BIN" bind-cert "$u" "$u.crt" >/dev/null
done

echo "[6/6] Creating Start-GTermBox.sh and install_info.json..."
cat > "$INSTALL_DIR/Start-GTermBox.sh" <<EOF
#!/bin/bash
SCRIPT_DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
cd "\$SCRIPT_DIR"
export LD_LIBRARY_PATH="\$SCRIPT_DIR:\$SCRIPT_DIR/LIB:\${LD_LIBRARY_PATH:-}"
exec "\$SCRIPT_DIR/GTermBoxServer" --bind "$BIND_IP" --port "$PORT" --tls "$TLS_PROVIDER" "\$@"
EOF
chmod 0755 "$INSTALL_DIR/Start-GTermBox.sh"

THUMBPRINT=$(openssl x509 -in "$INSTALL_DIR/certs/server.crt" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
cat > "$INSTALL_DIR/install_info.json" <<EOF
{
  "bindIp": "$BIND_IP",
  "port": $PORT,
  "tlsProvider": "$TLS_PROVIDER",
  "serverCertificate": "$THUMBPRINT",
  "installedAt": "$(date -Iseconds)"
}
EOF

if [ "$SKIP_SELF_TEST" -eq 0 ]; then
  echo "[Self-Test] Starting GTermBoxServer on https://$BIND_IP:$PORT ..."
  cd "$INSTALL_DIR"
  LD_LIBRARY_PATH="$INSTALL_DIR:$INSTALL_DIR/LIB:${LD_LIBRARY_PATH:-}" "$SERVER_BIN" --bind "$BIND_IP" --port "$PORT" --tls "$TLS_PROVIDER" > "$INSTALL_DIR/Log/install_selftest_stdout.log" 2> "$INSTALL_DIR/Log/install_selftest_stderr.log" &
  SRV_PID=$!
  trap 'kill -9 "$SRV_PID" 2>/dev/null || true' EXIT

  READY=0
  for i in $(seq 1 30); do
    if curl -sk --max-time 2 "https://$BIND_IP:$PORT/" -o /dev/null; then
      READY=1
      break
    fi
    sleep 0.3
  done

  if [ "$READY" -ne 1 ]; then
    echo "ERROR: GTermBoxServer did not start listening on $BIND_IP:$PORT" >&2
    cat "$INSTALL_DIR/Log/install_selftest_stdout.log" 2>/dev/null || true
    exit 1
  fi

  HTTP_CODE=$(curl -sk --max-time 3 "https://$BIND_IP:$PORT/" -o /dev/null -w "%{http_code}")
  if [ "$HTTP_CODE" != "200" ]; then
    echo "ERROR: GET / returned HTTP $HTTP_CODE" >&2
    exit 1
  fi
  echo "  [+] GET / -> 200 OK"

  LOGIN_CODE=$(curl -sk --max-time 3 -X POST "https://$BIND_IP:$PORT/api/login" -H "Content-Type: application/json" -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\"}" -o /dev/null -w "%{http_code}")
  if [ "$LOGIN_CODE" != "200" ]; then
    echo "ERROR: POST /api/login (admin) returned HTTP $LOGIN_CODE" >&2
    exit 1
  fi
  echo "  [+] POST /api/login (admin) -> 200 OK"

  BAD_CODE=$(curl -sk --max-time 3 -X POST "https://$BIND_IP:$PORT/api/login" -H "Content-Type: application/json" -d '{"username":"usr1","password":"wrong-password"}' -o /dev/null -w "%{http_code}")
  if [ "$BAD_CODE" != "401" ] && [ "$BAD_CODE" != "403" ]; then
    echo "ERROR: Invalid login returned unexpected HTTP $BAD_CODE" >&2
    exit 1
  fi
  echo "  [+] POST /api/login (wrong password) -> rejected ($BAD_CODE)"

  kill -TERM "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  trap - EXIT
fi

echo ""
echo "============================================================"
echo " GTermBoxServer installed successfully."
echo " Start:  $INSTALL_DIR/Start-GTermBox.sh"
echo " Open:   https://$BIND_IP:$PORT/"
echo " Users:  admin / usr1"
echo "============================================================"
