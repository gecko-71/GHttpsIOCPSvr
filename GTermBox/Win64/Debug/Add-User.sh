#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EFFECTIVE_TLS="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"

USERNAME=""
PASSWORD=""
ROLE=""
SANDBOX=""
APPS=""
NETWORK=""
ALLOW_JOB_ONLY=""
FULL_DISK=""
DIRS_READ=""
DIRS_WRITE=""
CERT=""
RESTRICTED=0
NO_UPLOAD=0
NO_DOWNLOAD=0
PS_OUTSIDE=0
NO_PS_OUTSIDE=0
INTERACTIVE=0
HAS_TLS_ARG=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./Add-User.sh <Username> <Password> [--admin|--restricted] [--role=user|admin] [--sandbox=dir] [--apps=list] [--network=true|false] [--cert=file] [-i|--interactive]"
      exit 0
      ;;
    --admin|-Admin)
      ROLE="admin"
      shift
      ;;
    --restricted|-Restricted)
      ROLE="user"
      RESTRICTED=1
      shift
      ;;
    --no-upload|-NoUpload)
      NO_UPLOAD=1
      shift
      ;;
    --no-download|-NoDownload)
      NO_DOWNLOAD=1
      shift
      ;;
    --powershell-outside-sandbox|-PowerShellOutsideSandbox)
      PS_OUTSIDE=1
      shift
      ;;
    --no-powershell-outside-sandbox|-NoPowerShellOutsideSandbox)
      NO_PS_OUTSIDE=1
      shift
      ;;
    -i|--interactive|-Interactive)
      INTERACTIVE=1
      shift
      ;;
    --role=*)
      ROLE="${1#*=}"
      shift
      ;;
    --sandbox=*)
      SANDBOX="${1#*=}"
      shift
      ;;
    --apps=*)
      APPS="${1#*=}"
      shift
      ;;
    --network=*)
      NETWORK="${1#*=}"
      shift
      ;;
    --allow-job-only=*)
      ALLOW_JOB_ONLY="${1#*=}"
      shift
      ;;
    --full-disk=*)
      FULL_DISK="${1#*=}"
      shift
      ;;
    --dirs-read=*)
      DIRS_READ="${1#*=}"
      shift
      ;;
    --dirs-write=*)
      DIRS_WRITE="${1#*=}"
      shift
      ;;
    --cert=*)
      CERT="${1#*=}"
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
      elif [ -z "$PASSWORD" ]; then
        PASSWORD="$1"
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

if [ "$INTERACTIVE" -eq 1 ] || [ -z "$USERNAME" ]; then
  echo "=========================================="
  echo "        GTermBox User Setup Wizard        "
  echo "=========================================="
  if [ -z "$USERNAME" ]; then
    read -r -p "Enter Username (no spaces or slashes): " USERNAME
    USERNAME="$(echo "$USERNAME" | xargs)"
  fi
  if [ -z "$PASSWORD" ]; then
    read -r -s -p "Enter Password (minimum 4 characters): " PASSWORD
    echo ""
  fi
  if [ -z "$ROLE" ]; then
    read -r -p "Select User Role [1: regular user, 2: administrator] (default: 1): " role_in
    if [ "$role_in" = "2" ] || [[ "${role_in,,}" == *admin* ]]; then
      ROLE="admin"
    else
      ROLE="user"
    fi
  fi
  if [ "$ROLE" = "user" ]; then
    read -r -p "Configure as fully restricted user? [Y/N] (default: Y): " restr_in
    if [[ ! "$restr_in" =~ ^[Nn] ]]; then
      RESTRICTED=1
    fi
  fi
  if [ -z "$SANDBOX" ]; then
    read -r -p "Enter Sandbox folder name (default: sandbox_$USERNAME): " sb_in
    if [ -n "$sb_in" ]; then
      SANDBOX="$(echo "$sb_in" | xargs)"
    fi
  fi
fi

if [ -z "$USERNAME" ] || [ -z "$PASSWORD" ]; then
  echo "ERROR: Username and Password are required." >&2
  exit 1
fi

if [ -z "$ROLE" ]; then
  ROLE="user"
fi
if [ -z "$SANDBOX" ]; then
  SANDBOX="sandbox_$USERNAME"
fi

parse_bool() {
  local val="${1,,}"
  local def="$2"
  if [ -z "$val" ]; then
    echo "$def"
  elif [ "$val" = "false" ] || [ "$val" = "0" ] || [ "$val" = "no" ] || [ "$val" = "n" ]; then
    echo "0"
  else
    echo "1"
  fi
}

if [ "$ROLE" = "admin" ]; then
  if [ -z "$APPS" ]; then APPS="*"; fi
  B_NET=$(parse_bool "$NETWORK" 1)
  B_JOB=$(parse_bool "$ALLOW_JOB_ONLY" 1)
  B_FULL=$(parse_bool "$FULL_DISK" 1)
  if [ -z "$DIRS_READ" ]; then DIRS_READ="*"; fi
  if [ -z "$DIRS_WRITE" ]; then DIRS_WRITE="*"; fi
else
  if [ -z "$APPS" ]; then
    if [ -f "$SERVER_DIR/apps.json" ] && command -v python3 >/dev/null 2>&1; then
      APPS=$(python3 -c '
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
    role = sys.argv[2]
    ids = [a["id"] for a in data.get("apps", []) if not a.get("roles") or role in a.get("roles", []) or "*" in a.get("roles", [])]
    print(",".join(ids) if ids else "bash")
except Exception:
    print("bash")
' "$SERVER_DIR/apps.json" "$ROLE")
    else
      APPS="bash"
    fi
  fi
  if [ "$RESTRICTED" -eq 1 ]; then
    B_NET=$(parse_bool "$NETWORK" 0)
    B_JOB=$(parse_bool "$ALLOW_JOB_ONLY" 0)
    B_FULL=$(parse_bool "$FULL_DISK" 0)
    if [ -z "$DIRS_READ" ]; then DIRS_READ="AppData,Documents,tmp,profile,apps"; fi
    if [ -z "$DIRS_WRITE" ]; then DIRS_WRITE="AppData,Documents,tmp,profile,apps"; fi
  else
    B_NET=$(parse_bool "$NETWORK" 1)
    B_JOB=$(parse_bool "$ALLOW_JOB_ONLY" 0)
    B_FULL=$(parse_bool "$FULL_DISK" 0)
  fi
fi

FULL_SANDBOX="$SERVER_DIR/$SANDBOX"
echo "Initializing sandbox directory on disk: $FULL_SANDBOX"
for sub in AppData AppData/Local AppData/Roaming Documents tmp profile profile/local profile/Macros/scripts apps; do
  mkdir -p "$FULL_SANDBOX/$sub"
done
chmod 0700 "$FULL_SANDBOX"

CLI_ARGS=("add" "$USERNAME" "$PASSWORD" "--role=$ROLE" "--sandbox=$SANDBOX" "--apps=$APPS")
if [ "$B_NET" -eq 1 ]; then CLI_ARGS+=("--network"); else CLI_ARGS+=("--no-network"); fi
if [ "$B_JOB" -eq 1 ]; then CLI_ARGS+=("--allow-job-only"); else CLI_ARGS+=("--no-job-only"); fi
if [ "$B_FULL" -eq 1 ]; then CLI_ARGS+=("--full-disk"); else CLI_ARGS+=("--no-full-disk"); fi
if [ "$NO_UPLOAD" -eq 1 ]; then CLI_ARGS+=("--no-upload"); else CLI_ARGS+=("--upload"); fi
if [ "$NO_DOWNLOAD" -eq 1 ]; then CLI_ARGS+=("--no-download"); else CLI_ARGS+=("--download"); fi
if [ "$PS_OUTSIDE" -eq 1 ] || ( [ "$ROLE" = "admin" ] && [ "$NO_PS_OUTSIDE" -eq 0 ] ); then
  CLI_ARGS+=("--powershell-outside-sandbox")
else
  CLI_ARGS+=("--no-powershell-outside-sandbox")
fi
if [ -n "$DIRS_READ" ]; then CLI_ARGS+=("--dirs-read=$DIRS_READ"); fi
if [ -n "$DIRS_WRITE" ]; then CLI_ARGS+=("--dirs-write=$DIRS_WRITE"); fi
if [ -n "$CERT" ]; then CLI_ARGS+=("--cert=$CERT"); fi
if [ "$HAS_TLS_ARG" -eq 1 ]; then CLI_ARGS+=("-tls:$EFFECTIVE_TLS"); fi

echo "Registering user '$USERNAME' (Role: $ROLE) in $SERVER_DIR..."
cd "$SERVER_DIR"
"$MANAGE_BIN" "${CLI_ARGS[@]}"
echo ""
echo "[SUCCESS] User '$USERNAME' has been successfully created and sandbox prepared!"
if [ "$HAS_TLS_ARG" -eq 1 ]; then
  "$MANAGE_BIN" show "$USERNAME" "-tls:$EFFECTIVE_TLS"
else
  "$MANAGE_BIN" show "$USERNAME"
fi
