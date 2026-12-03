#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR=""
EFFECTIVE_TLS="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"
HAS_TLS_ARG=0
SKIP_PYTHON=0
NON_INTERACTIVE=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./Build-Environment.sh [--target-dir=dir] [--skip-python] [--non-interactive] [--tls=tpOpenSSL]"
      exit 0
      ;;
    --target-dir=*)
      TARGET_DIR="${1#*=}"
      shift
      ;;
    --target-dir)
      TARGET_DIR="$2"
      shift 2
      ;;
    --skip-python)
      SKIP_PYTHON=1
      shift
      ;;
    --non-interactive|-NonInteractive)
      NON_INTERACTIVE=1
      shift
      ;;
    --tls=*)
      EFFECTIVE_TLS="${1#*=}"
      HAS_TLS_ARG=1
      shift
      ;;
    *)
      if [ -z "$TARGET_DIR" ]; then
        TARGET_DIR="$1"
      fi
      shift
      ;;
  esac
done

if [ -z "$TARGET_DIR" ]; then
  for cand in "$SCRIPT_DIR" "$SCRIPT_DIR/Win64/Release" "$SCRIPT_DIR/Win64/Debug" "$PWD/GTermBox/Win64/Release" "$PWD/Win64/Release" "$PWD"; do
    if [ -x "$cand/GTermBoxServer" ]; then
      TARGET_DIR="$cand"
      break
    fi
  done
  if [ -z "$TARGET_DIR" ]; then
    TARGET_DIR="$SCRIPT_DIR/Win64/Release"
  fi
fi

mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"

echo "============================================================"
echo "       GTermBoxServer Environment Setup Wizard               "
echo "============================================================"
echo "Target Directory: $TARGET_DIR"
echo "TLS Profile:      $EFFECTIVE_TLS"
echo ""

for sub in web Log trusted_clients client_keys certs \
           sandbox_admin sandbox_admin/AppData sandbox_admin/Documents sandbox_admin/tmp sandbox_admin/profile sandbox_admin/apps \
           sandbox_usr1 sandbox_usr1/AppData sandbox_usr1/Documents sandbox_usr1/tmp sandbox_usr1/profile sandbox_usr1/apps; do
  mkdir -p "$TARGET_DIR/$sub"
done
chmod 0700 "$TARGET_DIR/sandbox_admin" "$TARGET_DIR/sandbox_usr1"

if [ ! -f "$TARGET_DIR/web/index.html" ] && [ -d "$SCRIPT_DIR/web" ]; then
  cp -rf "$SCRIPT_DIR/web"/* "$TARGET_DIR/web/" 2>/dev/null || true
fi

for sh_helper in Add-App.sh Add-User.sh Bind-ClientCertificate.sh Install-ClientCertificate.sh Install-ServerCertificate.sh remove_certs.sh gen_w3c_wt_cert.sh; do
  if [ -f "$SCRIPT_DIR/$sh_helper" ] && [ "$SCRIPT_DIR" != "$TARGET_DIR" ]; then
    cp -f "$SCRIPT_DIR/$sh_helper" "$TARGET_DIR/$sh_helper"
    chmod 0755 "$TARGET_DIR/$sh_helper"
  fi
done

MANAGE_BIN="$TARGET_DIR/ManageUsers"
if [ -x "$MANAGE_BIN" ]; then
  echo "[1/4] Initializing base environment and configurations..."
  cd "$TARGET_DIR"
  if [ "$HAS_TLS_ARG" -eq 1 ]; then
    "$MANAGE_BIN" init-env "$TARGET_DIR" "-tls:$EFFECTIVE_TLS"
    "$MANAGE_BIN" passwd admin 1234 "-tls:$EFFECTIVE_TLS" >/dev/null
    "$MANAGE_BIN" passwd usr1 1234 "-tls:$EFFECTIVE_TLS" >/dev/null
    "$MANAGE_BIN" edit usr1 --apps=far,edit,powershell,pytui,python >/dev/null 2>&1 || true
    for extra_u in usr2 usr3 usr6; do
      mkdir -p "$TARGET_DIR/sandbox_$extra_u"
      chmod 0700 "$TARGET_DIR/sandbox_$extra_u"
      if [ "$extra_u" = "usr2" ]; then
        "$MANAGE_BIN" add "$extra_u" 1234 --role=user --apps=powershell,edit --force >/dev/null 2>&1 || true
      else
        "$MANAGE_BIN" add "$extra_u" 1234 --role=user --apps=far,edit,powershell,pytui,python --force >/dev/null 2>&1 || true
      fi
    done
  else
    "$MANAGE_BIN" init-env "$TARGET_DIR"
    "$MANAGE_BIN" passwd admin 1234 >/dev/null
    "$MANAGE_BIN" passwd usr1 1234 >/dev/null
    "$MANAGE_BIN" edit usr1 --apps=far,edit,powershell,pytui,python >/dev/null 2>&1 || true
    for extra_u in usr2 usr3 usr6; do
      mkdir -p "$TARGET_DIR/sandbox_$extra_u"
      chmod 0700 "$TARGET_DIR/sandbox_$extra_u"
      if [ "$extra_u" = "usr2" ]; then
        "$MANAGE_BIN" add "$extra_u" 1234 --role=user --apps=powershell,edit --force >/dev/null 2>&1 || true
      else
        "$MANAGE_BIN" add "$extra_u" 1234 --role=user --apps=far,edit,powershell,pytui,python --force >/dev/null 2>&1 || true
      fi
    done
  fi
fi

echo "[2/4] Configuring Mutual TLS (mTLS) client certificates..."
if command -v openssl >/dev/null 2>&1; then
  for uname in admin usr1 usr2 usr3; do
    CRT_PATH="$TARGET_DIR/trusted_clients/$uname.crt"
    PFX_PATH="$TARGET_DIR/client_keys/$uname.pfx"
    KEY_PATH="$TARGET_DIR/client_keys/$uname.key"
    if [ ! -f "$CRT_PATH" ] || [ ! -f "$PFX_PATH" ]; then
      RAND_PASS="$(openssl rand -base64 16 | tr '+/=' 'ABC')!9"
      TMP_CSR=$(mktemp)
      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY_PATH" 2>/dev/null
      chmod 0600 "$KEY_PATH"
      openssl req -new -key "$KEY_PATH" -out "$TMP_CSR" -subj "/CN=$uname" 2>/dev/null
      openssl x509 -req -in "$TMP_CSR" -signkey "$KEY_PATH" -out "$CRT_PATH" -days 1825 \
        -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
      rm -f "$TMP_CSR"
      cp -f "$CRT_PATH" "$TARGET_DIR/client_keys/$uname.crt"
      openssl pkcs12 -export -out "$PFX_PATH" -inkey "$KEY_PATH" -in "$CRT_PATH" -passout "pass:$RAND_PASS"
      chmod 0644 "$CRT_PATH" "$TARGET_DIR/client_keys/$uname.crt"
      chmod 0600 "$PFX_PATH"
    fi
    if [ -x "$MANAGE_BIN" ]; then
      cd "$TARGET_DIR"
      if [ "$HAS_TLS_ARG" -eq 1 ]; then
        "$MANAGE_BIN" bind-cert "$uname" "$uname.crt" "-tls:$EFFECTIVE_TLS" >/dev/null
      else
        "$MANAGE_BIN" bind-cert "$uname" "$uname.crt" >/dev/null
      fi
    fi
  done

  if [ ! -f "$TARGET_DIR/trusted_clients/ghost_user.crt" ] || [ ! -f "$TARGET_DIR/client_keys/ghost_user.key" ]; then
    TMP_CSR=$(mktemp)
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TARGET_DIR/client_keys/ghost_user.key" 2>/dev/null
    chmod 0600 "$TARGET_DIR/client_keys/ghost_user.key"
    openssl req -new -key "$TARGET_DIR/client_keys/ghost_user.key" -out "$TMP_CSR" -subj "/CN=ghost_user" 2>/dev/null
    openssl x509 -req -in "$TMP_CSR" -signkey "$TARGET_DIR/client_keys/ghost_user.key" -out "$TARGET_DIR/trusted_clients/ghost_user.crt" -days 1825 \
      -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
    rm -f "$TMP_CSR"
    cp -f "$TARGET_DIR/trusted_clients/ghost_user.crt" "$TARGET_DIR/client_keys/ghost_user.crt"
    chmod 0644 "$TARGET_DIR/trusted_clients/ghost_user.crt" "$TARGET_DIR/client_keys/ghost_user.crt"
  fi

  if [ ! -f "$TARGET_DIR/client_keys/mallory.crt" ] || [ ! -f "$TARGET_DIR/client_keys/mallory.key" ]; then
    TMP_CSR=$(mktemp)
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TARGET_DIR/client_keys/mallory.key" 2>/dev/null
    chmod 0600 "$TARGET_DIR/client_keys/mallory.key"
    openssl req -new -key "$TARGET_DIR/client_keys/mallory.key" -out "$TMP_CSR" -subj "/CN=mallory" 2>/dev/null
    openssl x509 -req -in "$TMP_CSR" -signkey "$TARGET_DIR/client_keys/mallory.key" -out "$TARGET_DIR/client_keys/mallory.crt" -days 1825 \
      -extfile <(printf "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = clientAuth\n") 2>/dev/null
    rm -f "$TMP_CSR"
    chmod 0644 "$TARGET_DIR/client_keys/mallory.crt"
  fi

  echo "[3/4] Configuring server W3C ECDSA P-256 TLS certificate..."
  if [ ! -f "$TARGET_DIR/certs/server.crt" ] || [ ! -f "$TARGET_DIR/certs/server.key" ]; then
    if [ -x "$TARGET_DIR/gen_w3c_wt_cert.sh" ]; then
      bash "$TARGET_DIR/gen_w3c_wt_cert.sh" --export-dir "$TARGET_DIR/certs" >/dev/null
      cp -f "$TARGET_DIR/certs/localhost.cer" "$TARGET_DIR/localhost.cer"
      cp -f "$TARGET_DIR/certs/localhost.crt" "$TARGET_DIR/localhost.crt"
      cp -f "$TARGET_DIR/certs/localhost.key" "$TARGET_DIR/localhost.key"
      cp -f "$TARGET_DIR/certs/server.crt" "$TARGET_DIR/server.crt"
      cp -f "$TARGET_DIR/certs/server.key" "$TARGET_DIR/server.key"
      chmod 0600 "$TARGET_DIR/localhost.key" "$TARGET_DIR/server.key"
    fi
  fi
fi

if [ -x "$MANAGE_BIN" ] && command -v pwsh >/dev/null 2>&1; then
  cd "$TARGET_DIR"
  "$MANAGE_BIN" delete-app python >/dev/null 2>&1 || true
  "$MANAGE_BIN" add-app powershell "PowerShell" "$(command -v pwsh)" --sandbox=standard --args="-NoLogo" --env="TERM=xterm-256color,COLORTERM=truecolor" >/dev/null 2>&1 || true
  "$MANAGE_BIN" edit-app powershell --sandbox=standard >/dev/null 2>&1 || true
fi

if [ "$SKIP_PYTHON" -eq 0 ] && [ -x "$MANAGE_BIN" ] && command -v python3 >/dev/null 2>&1; then
  cd "$TARGET_DIR"
  "$MANAGE_BIN" add-app python "Python Console" "$(command -v python3)" --sandbox=standard --no-network --args="-i,-q" --env="TERM=xterm-256color,COLORTERM=truecolor,PYTHONIOENCODING=utf-8,PYTHONUTF8=1" >/dev/null 2>&1 || true
  "$MANAGE_BIN" edit-app python --sandbox=standard >/dev/null 2>&1 || true
  if [ -f "$SCRIPT_DIR/PyTui/app.py" ]; then
    mkdir -p "$TARGET_DIR/PyTui"
    cp -f "$SCRIPT_DIR/PyTui/app.py" "$TARGET_DIR/PyTui/app.py"
    "$MANAGE_BIN" add-app pytui "Python Demo TUI" "$(command -v python3)" --sandbox=standard --no-network --args="$TARGET_DIR/PyTui/app.py" --env="TERM=xterm-256color,COLORTERM=truecolor,PYTHONIOENCODING=utf-8,PYTHONUTF8=1" >/dev/null 2>&1 || true
    "$MANAGE_BIN" edit-app pytui --sandbox=standard >/dev/null 2>&1 || true
  fi
fi

if [ -x "$MANAGE_BIN" ] && command -v mc >/dev/null 2>&1; then
  cd "$TARGET_DIR"
  "$MANAGE_BIN" add-app far "Far Manager" "$(command -v mc)" --sandbox=standard >/dev/null 2>&1 || true
fi

if [ -x "$MANAGE_BIN" ]; then
  EDIT_BIN="$(command -v nano || command -v mcedit || command -v vi || true)"
  if [ -n "$EDIT_BIN" ]; then
    cd "$TARGET_DIR"
    "$MANAGE_BIN" add-app edit "Edit" "$EDIT_BIN" --sandbox=standard >/dev/null 2>&1 || true
  fi
  cd "$TARGET_DIR"
  "$MANAGE_BIN" edit usr1 --apps=far,edit,powershell,pytui,python >/dev/null 2>&1 || true
fi

echo "[4/4] Verifying environment readiness..."
ALL_OK=1
for req in GTermBoxServer ManageUsers web/index.html users.json apps.json trusted_clients/admin.crt trusted_clients/usr1.crt client_keys/admin.pfx client_keys/usr1.pfx certs/server.crt certs/server.key sandbox_admin sandbox_usr1; do
  if [ -e "$TARGET_DIR/$req" ]; then
    printf "  [+] %-26s : READY\n" "$req"
  else
    printf "  [-] %-26s : MISSING (Required)\n" "$req"
    ALL_OK=0
  fi
done

echo ""
if [ "$ALL_OK" -eq 1 ]; then
  echo "============================================================"
  echo " GTermBoxServer environment is ready for operation!         "
  echo "============================================================"
  exit 0
else
  echo "============================================================"
  echo " Environment incomplete! Please inspect missing files above."
  echo "============================================================"
  exit 1
fi
