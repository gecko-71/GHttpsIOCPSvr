#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EFFECTIVE_TLS="${GHTTPS_TLS_PROVIDER:-tpOpenSSL}"

APP_ID=""
APP_NAME=""
COMMAND=""
APP_ARGS=""
WORKING_DIR="%SANDBOX%"
SANDBOX="standard"
NETWORK=""
ROLES="user,admin"
COLS=120
ROWS=30
APP_ENV="TERM=xterm-256color,COLORTERM=truecolor"
DIRS_READ=""
DIRS_WRITE=""
UPDATE_USERS=0
INTERACTIVE=0
HAS_TLS_ARG=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help|/\?|-?)
      echo "Usage: ./Add-App.sh <AppId> <AppName> <Command> [--args=...] [--sandbox=standard|job-only|none] [--roles=user,admin] [--network=true|false] [--update-users] [-i|--interactive]"
      exit 0
      ;;
    --update-users|-UpdateUsers)
      UPDATE_USERS=1
      shift
      ;;
    -i|--interactive|-Interactive)
      INTERACTIVE=1
      shift
      ;;
    --args=*)
      APP_ARGS="${1#*=}"
      shift
      ;;
    --working-dir=*)
      WORKING_DIR="${1#*=}"
      shift
      ;;
    --sandbox=*)
      SANDBOX="${1#*=}"
      shift
      ;;
    --network=*)
      NETWORK="${1#*=}"
      shift
      ;;
    --roles=*)
      ROLES="${1#*=}"
      shift
      ;;
    --cols=*)
      COLS="${1#*=}"
      shift
      ;;
    --rows=*)
      ROWS="${1#*=}"
      shift
      ;;
    --env=*)
      APP_ENV="${1#*=}"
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
      if [ -z "$APP_ID" ]; then
        APP_ID="$1"
      elif [ -z "$APP_NAME" ]; then
        APP_NAME="$1"
      elif [ -z "$COMMAND" ]; then
        COMMAND="$1"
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

if [ "$INTERACTIVE" -eq 1 ] || [ -z "$APP_ID" ]; then
  echo "=========================================="
  echo "    GTermBox Application Setup Wizard     "
  echo "=========================================="
  if [ -z "$APP_ID" ]; then
    read -r -p "Enter Application ID (e.g. bash, python3, mc): " APP_ID
    APP_ID="$(echo "${APP_ID,,}" | xargs)"
  fi
  if [ -z "$APP_NAME" ]; then
    read -r -p "Enter Application Display Name (default: $APP_ID): " APP_NAME
    if [ -z "$APP_NAME" ]; then APP_NAME="$APP_ID"; fi
  fi
  if [ -z "$COMMAND" ]; then
    read -r -p "Enter Command/Executable (e.g. /bin/bash, /usr/bin/python3): " COMMAND
  fi
  read -r -p "Enter Sandbox mode [standard / job-only / none] (default: $SANDBOX): " in_sb
  if [ -n "$in_sb" ]; then SANDBOX="$(echo "${in_sb,,}" | xargs)"; fi
  read -r -p "Enable network access? [Y/N] (default: Y): " in_net
  if [[ "$in_net" =~ ^[Nn] ]]; then NETWORK="false"; else NETWORK="true"; fi
  read -r -p "Enter allowed roles comma-separated (default: $ROLES): " in_roles
  if [ -n "$in_roles" ]; then ROLES="$(echo "$in_roles" | xargs)"; fi
  if [ "$UPDATE_USERS" -eq 0 ]; then
    read -r -p "Grant this application to existing users with matching roles in users.json? [Y/N] (default: Y): " in_sync
    if [[ ! "$in_sync" =~ ^[Nn] ]]; then UPDATE_USERS=1; fi
  fi
fi

if [ -z "$APP_ID" ] || [ -z "$COMMAND" ]; then
  echo "ERROR: Application ID and Command are required." >&2
  exit 1
fi

if [ -z "$APP_NAME" ]; then APP_NAME="$APP_ID"; fi
if [ "$SANDBOX" = "jobonly" ]; then SANDBOX="job-only"; fi

IS_NET=1
if [ -n "$NETWORK" ]; then
  low_net="${NETWORK,,}"
  if [ "$low_net" = "false" ] || [ "$low_net" = "0" ] || [ "$low_net" = "no" ] || [ "$low_net" = "n" ]; then
    IS_NET=0
  fi
fi

if [ ! -e "$COMMAND" ] && [ ! -e "$SERVER_DIR/$COMMAND" ] && ! command -v "$COMMAND" >/dev/null 2>&1; then
  echo "[WARNING] Application command '$COMMAND' was not found on PATH or in server directory."
fi

CLI_ARGS=("add-app" "$APP_ID" "$APP_NAME" "$COMMAND" "--sandbox=$SANDBOX" "--roles=$ROLES" "--working-dir=$WORKING_DIR" "--cols=$COLS" "--rows=$ROWS")
if [ -n "$APP_ARGS" ]; then CLI_ARGS+=("--args=$APP_ARGS"); fi
if [ -n "$APP_ENV" ]; then CLI_ARGS+=("--env=$APP_ENV"); fi
if [ -n "$DIRS_READ" ]; then CLI_ARGS+=("--dirs-read=$DIRS_READ"); fi
if [ -n "$DIRS_WRITE" ]; then CLI_ARGS+=("--dirs-write=$DIRS_WRITE"); fi
if [ "$IS_NET" -eq 1 ]; then CLI_ARGS+=("--network"); else CLI_ARGS+=("--no-network"); fi
if [ "$HAS_TLS_ARG" -eq 1 ]; then CLI_ARGS+=("-tls:$EFFECTIVE_TLS"); fi

echo "Registering application '$APP_ID' in $SERVER_DIR..."
cd "$SERVER_DIR"
"$MANAGE_BIN" "${CLI_ARGS[@]}"

if [ "$UPDATE_USERS" -eq 1 ] && [ -f "$SERVER_DIR/users.json" ] && command -v python3 >/dev/null 2>&1; then
  python3 -c '
import json, sys
path, app_id, roles_csv = sys.argv[1], sys.argv[2], sys.argv[3]
app_roles = [r.strip().lower() for r in roles_csv.split(",") if r.strip()]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
updated = 0
for u in data.get("users", []):
    urole = str(u.get("role", "user")).lower()
    if "*" in app_roles or urole in app_roles:
        apps = u.get("apps", [])
        if isinstance(apps, list) and "*" not in apps and app_id not in apps:
            apps.append(app_id)
            u["apps"] = apps
            updated += 1
if updated > 0:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"[+] Granted {app_id} to {updated} matching existing user(s) in users.json")
' "$SERVER_DIR/users.json" "$APP_ID" "$ROLES"
fi

echo ""
echo "[SUCCESS] Application '$APP_ID' has been successfully configured!"
if [ "$HAS_TLS_ARG" -eq 1 ]; then
  "$MANAGE_BIN" show-app "$APP_ID" "-tls:$EFFECTIVE_TLS"
else
  "$MANAGE_BIN" show-app "$APP_ID"
fi
