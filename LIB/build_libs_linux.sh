#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="$SCRIPT_DIR"
TMP_DIR="$SCRIPT_DIR/_build_tmp_linux"

TARGET_LIB="${1:-all}"
KEEP_TEMP="${2:-0}"

mkdir -p "$OUTPUT_DIR" "$TMP_DIR"

echo "================================================================================"
echo "LINUX SHARED LIBRARIES BUILDER"
echo "Target: $TARGET_LIB"
echo "Output: $OUTPUT_DIR"
echo "================================================================================"

BUILD_LSQPACK=0
BUILD_URING=0
BUILD_MSQUIC=0
BUILD_OPENSSL=0

case "$TARGET_LIB" in
  ls-qpack|qpack)
    BUILD_LSQPACK=1
    ;;
  uring|liburing)
    BUILD_URING=1
    ;;
  msquic|quic)
    BUILD_MSQUIC=1
    ;;
  openssl|ssl)
    BUILD_OPENSSL=1
    ;;
  all|*)
    BUILD_LSQPACK=1
    BUILD_URING=1
    BUILD_MSQUIC=1
    BUILD_OPENSSL=1
    ;;
esac

if [ "$BUILD_LSQPACK" -eq 1 ]; then
  echo "[1/4] Building libls-qpack.so from source..."
  LSQPACK_DIR="$TMP_DIR/ls-qpack"
  rm -rf "$LSQPACK_DIR"
  git clone --depth 1 https://github.com/litespeedtech/ls-qpack.git "$LSQPACK_DIR"
  cmake -S "$LSQPACK_DIR" -B "$LSQPACK_DIR/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DLSQPACK_BIN=OFF
  cmake --build "$LSQPACK_DIR/build"
  SO_FILE="$(find "$LSQPACK_DIR/build" -name 'libls-qpack.so*' -type f | head -n 1)"
  if [ -n "$SO_FILE" ]; then
    cp -f "$SO_FILE" "$OUTPUT_DIR/libls-qpack.so"
    chmod 0755 "$OUTPUT_DIR/libls-qpack.so"
    echo "  [OK] libls-qpack.so -> $OUTPUT_DIR/libls-qpack.so"
  else
    echo "  [ERROR] libls-qpack.so build failed" >&2
    exit 1
  fi
fi

if [ "$BUILD_URING" -eq 1 ]; then
  echo "[2/4] Building liburing.so from source..."
  URING_DIR="$TMP_DIR/liburing"
  rm -rf "$URING_DIR"
  git clone --depth 1 https://github.com/axboe/liburing.git "$URING_DIR"
  (
    cd "$URING_DIR"
    ./configure
    make -C src -j"$(nproc)"
  )
  URING_SO="$(find "$URING_DIR/src" -name 'liburing.so*' -type f | head -n 1)"
  if [ -n "$URING_SO" ]; then
    cp -f "$URING_SO" "$OUTPUT_DIR/liburing.so"
    cp -f "$URING_SO" "$OUTPUT_DIR/liburing.so.2"
    chmod 0755 "$OUTPUT_DIR/liburing.so"*
    echo "  [OK] liburing.so -> $OUTPUT_DIR/liburing.so"
  else
    SYS_URING="$(find /usr/lib /lib -name 'liburing.so*' -type f 2>/dev/null | head -n 1)"
    if [ -n "$SYS_URING" ]; then
      cp -f "$SYS_URING" "$OUTPUT_DIR/liburing.so"
      cp -f "$SYS_URING" "$OUTPUT_DIR/liburing.so.2"
      echo "  [OK] liburing.so deployed from system: $SYS_URING"
    fi
  fi
fi

if [ "$BUILD_MSQUIC" -eq 1 ]; then
  echo "[3/4] Building / deploying libmsquic.so.2..."
  MSQUIC_BUILT=0
  MSQUIC_DIR="$TMP_DIR/msquic"
  rm -rf "$MSQUIC_DIR"
  if git clone --depth 1 https://github.com/microsoft/msquic.git "$MSQUIC_DIR" 2>/dev/null; then
    git -C "$MSQUIC_DIR" submodule update --init --depth 1 submodules/openssl 2>/dev/null || true
    if cmake -S "$MSQUIC_DIR" -B "$MSQUIC_DIR/build" -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DQUIC_BUILD_TEST=OFF -DQUIC_BUILD_PERF=OFF -DQUIC_BUILD_TOOLS=OFF -DQUIC_TLS_LIB=openssl 2>/dev/null; then
      if cmake --build "$MSQUIC_DIR/build" 2>/dev/null; then
        MSQUIC_SO="$(find "$MSQUIC_DIR/build" -name 'libmsquic.so*' -type f | head -n 1)"
        if [ -n "$MSQUIC_SO" ]; then
          cp -f "$MSQUIC_SO" "$OUTPUT_DIR/libmsquic.so.2"
          cp -f "$MSQUIC_SO" "$OUTPUT_DIR/libmsquic.so"
          chmod 0755 "$OUTPUT_DIR/libmsquic.so"*
          MSQUIC_BUILT=1
          echo "  [OK] libmsquic.so.2 compiled from source."
        fi
      fi
    fi
  fi
  if [ "$MSQUIC_BUILT" -eq 0 ]; then
    SYS_MSQUIC="$(find /lib /usr/lib -name 'libmsquic.so*' -type f 2>/dev/null | head -n 1)"
    if [ -n "$SYS_MSQUIC" ]; then
      cp -f "$SYS_MSQUIC" "$OUTPUT_DIR/libmsquic.so.2"
      cp -f "$SYS_MSQUIC" "$OUTPUT_DIR/libmsquic.so"
      echo "  [OK] libmsquic.so.2 deployed from $SYS_MSQUIC"
    elif [ -f "$SCRIPT_DIR/../libs/libmsquic.so.2" ]; then
      cp -f "$SCRIPT_DIR/../libs/libmsquic.so.2" "$OUTPUT_DIR/libmsquic.so.2"
      cp -f "$SCRIPT_DIR/../libs/libmsquic.so.2" "$OUTPUT_DIR/libmsquic.so"
      echo "  [OK] libmsquic.so.2 deployed from ../libs/libmsquic.so.2"
    fi
  fi
fi

if [ "$BUILD_OPENSSL" -eq 1 ]; then
  echo "[4/4] Building / deploying OpenSSL 3.5 libraries..."
  OPENSSL_BUILT=0
  OPENSSL_DIR="$TMP_DIR/openssl"
  rm -rf "$OPENSSL_DIR"
  if git clone --depth 1 -b openssl-3.5 https://github.com/openssl/openssl.git "$OPENSSL_DIR" 2>/dev/null; then
    (
      cd "$OPENSSL_DIR"
      ./config no-tests no-docs shared
      make -j"$(nproc)" build_libs
    )
    F_SSL="$(find "$OPENSSL_DIR" -maxdepth 1 -name 'libssl.so.3' -type f | head -n 1)"
    F_CRYPTO="$(find "$OPENSSL_DIR" -maxdepth 1 -name 'libcrypto.so.3' -type f | head -n 1)"
    if [ -n "$F_SSL" ] && [ -n "$F_CRYPTO" ]; then
      cp -f "$F_SSL" "$OUTPUT_DIR/libssl.so.3"
      cp -f "$F_CRYPTO" "$OUTPUT_DIR/libcrypto.so.3"
      chmod 0755 "$OUTPUT_DIR/libssl.so.3" "$OUTPUT_DIR/libcrypto.so.3"
      OPENSSL_BUILT=1
      echo "  [OK] OpenSSL 3.5 compiled from source."
    fi
  fi
  if [ "$OPENSSL_BUILT" -eq 0 ]; then
    SYS_SSL="$(find /lib /usr/lib -name 'libssl.so.3' -type f 2>/dev/null | head -n 1)"
    SYS_CRYPTO="$(find /lib /usr/lib -name 'libcrypto.so.3' -type f 2>/dev/null | head -n 1)"
    if [ -n "$SYS_SSL" ] && [ -n "$SYS_CRYPTO" ]; then
      cp -f "$SYS_SSL" "$OUTPUT_DIR/libssl.so.3"
      cp -f "$SYS_CRYPTO" "$OUTPUT_DIR/libcrypto.so.3"
      echo "  [OK] OpenSSL 3 deployed from system: $SYS_SSL"
    fi
  fi
fi

if [ "$KEEP_TEMP" != "1" ]; then
  rm -rf "$TMP_DIR"
fi

echo ""
echo "================================================================================"
echo "BUILT LIBRARIES IN $OUTPUT_DIR :"
ls -lh "$OUTPUT_DIR"/*.so* 2>/dev/null || true
echo "================================================================================"

exit 0
