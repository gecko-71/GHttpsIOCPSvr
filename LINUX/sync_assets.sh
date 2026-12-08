#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${WORK_DIR:-/home/ghttps/work}"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"

for cfg in Debug Release; do
  mkdir -p "$WORK/Win64/$cfg"
  if [ -d "$WORK/www" ]; then
    mkdir -p "$WORK/Win64/$cfg/www"
    cp -rf "$WORK/www"/* "$WORK/Win64/$cfg/www/" 2>/dev/null || true
  fi
  cp -f "$WORK"/gen_*.sh "$WORK"/remove_certs.sh "$WORK/Win64/$cfg/" 2>/dev/null || true
  if [ -L "$WORK/Win64/$cfg/certs" ]; then
    rm -f "$WORK/Win64/$cfg/certs"
  fi
  mkdir -p "$WORK/Win64/$cfg/certs"
done
mkdir -p "$WORK/bin/certs"
cp -f "$WORK"/gen_*.sh "$WORK"/remove_certs.sh "$WORK/bin/" 2>/dev/null || true

for demo_root in "$REPO/DEMO" "$REPO/DEMO2"; do
  demo_group="$(basename "$demo_root")"
  for demo_dir in "$demo_root"/*; do
    if [ -d "$demo_dir" ]; then
      dname=$(basename "$demo_dir")
      for cfg in Debug Release; do
        mkdir -p "$WORK/$demo_group/$dname/Win64/$cfg"
        if [ -d "$demo_dir/www" ]; then
          mkdir -p "$WORK/$demo_group/$dname/Win64/$cfg/www"
          cp -rf "$demo_dir/www"/* "$WORK/$demo_group/$dname/Win64/$cfg/www/" 2>/dev/null || true
        fi
        for sh_file in "$demo_dir"/*.sh; do
          if [ -f "$sh_file" ]; then
            fname=$(basename "$sh_file")
            tr -d '\r' < "$sh_file" > "$WORK/$demo_group/$dname/Win64/$cfg/$fname"
            chmod 0755 "$WORK/$demo_group/$dname/Win64/$cfg/$fname"
          fi
        done
        if [ -f "$demo_dir/stream_live.ts" ]; then
          cp -f "$demo_dir/stream_live.ts" "$WORK/$demo_group/$dname/Win64/$cfg/" 2>/dev/null || true
        fi
        if [ -d "$demo_dir/client_certificates" ]; then
          mkdir -p "$WORK/$demo_group/$dname/Win64/$cfg/client_certificates"
          cp -rf "$demo_dir/client_certificates"/* "$WORK/$demo_group/$dname/Win64/$cfg/client_certificates/" 2>/dev/null || true
        fi
        if [ -d "$demo_dir/server_certificates" ]; then
          mkdir -p "$WORK/$demo_group/$dname/Win64/$cfg/server_certificates"
          cp -rf "$demo_dir/server_certificates"/* "$WORK/$demo_group/$dname/Win64/$cfg/server_certificates/" 2>/dev/null || true
        fi
        if [ -L "$WORK/$demo_group/$dname/Win64/$cfg/certs" ]; then
          rm -f "$WORK/$demo_group/$dname/Win64/$cfg/certs"
        fi
        mkdir -p "$WORK/$demo_group/$dname/Win64/$cfg/certs"
      done
    fi
  done
done

find "$WORK" -path "*/certs/*.sh" ! -path "$WORK/LINUX/certs/*.sh" -delete 2>/dev/null || true
mkdir -p "$WORK/LINUX/certs"
cp -f "$WORK"/gen_mtls_test_certs.sh "$WORK"/gen_quic_cert.sh "$WORK"/gen_quic_cert_mcp.sh "$WORK"/gen_w3c_wt_cert.sh "$WORK"/remove_certs.sh "$WORK/LINUX/certs/" 2>/dev/null || true
find "$WORK" -type f -name '*.sh' -exec sed -i 's/\r$//' {} + -exec chmod 0755 {} +

if [ -f "$WORK/DEMO/10_mTLSAuthServerAndClient/gen_mtls_certs.sh" ]; then
  bash "$WORK/DEMO/10_mTLSAuthServerAndClient/gen_mtls_certs.sh" >/dev/null 2>&1 || true
fi

if [ -d "$WORK/GTermBox/web" ]; then
  for cfg in Debug Release; do
    mkdir -p "$WORK/GTermBox/Win64/$cfg/web"
    cp -rf "$WORK/GTermBox/web"/* "$WORK/GTermBox/Win64/$cfg/web/" 2>/dev/null || true
  done
fi

echo "Assets and cert scripts synchronized to WSL2"
