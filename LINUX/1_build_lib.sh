#!/bin/bash
set -e

WORK_DIR="${WORK_DIR:-/home/ghttps/work}"

TARGET_LIB="all"
FORCE_REBUILD="0"
VERIFY_ONLY="0"

for arg in "$@"; do
  case "$arg" in
    -h|--h|--help|-help|/\?|-\?|/h)
      echo "================================================================================"
      echo "1_build_lib.sh - Linux Shared Libraries Manager for GHttpsIOCPSvr"
      echo "================================================================================"
      echo ""
      echo "Usage:"
      echo "  ./1_build_lib.sh [all|ls-qpack|msquic|uring|openssl] [Force: 0|1] [VerifyOnly: 0|1]"
      echo "  ./1_build_lib.sh [library] [--force] [--verify]"
      echo ""
      echo "Libraries:"
      echo "  all       (default) Build/verify all 4 libraries"
      echo "  ls-qpack  LiteSpeed QPACK library (libls-qpack.so)"
      echo "  msquic    Microsoft QUIC library (libmsquic.so.2)"
      echo "  uring     Linux io_uring library (liburing.so)"
      echo "  openssl   OpenSSL 3 libraries (libssl.so.3, libcrypto.so.3)"
      echo ""
      echo "Options:"
      echo "  --force, -Force     Forces downloading and recompiling from source"
      echo "  --verify, -Verify   Verifies library presence without rebuilding"
      echo "  -h, --help, /?      Displays this help message"
      echo "================================================================================"
      exit 0
      ;;
    --force|-Force|-force|force)
      FORCE_REBUILD="1"
      ;;
    --verify|-Verify|-verify|--verify-only|-VerifyOnly|verify)
      VERIFY_ONLY="1"
      ;;
    all|ls-qpack|qpack|msquic|quic|uring|liburing|openssl|ssl)
      TARGET_LIB="$arg"
      ;;
  esac
done

if [ -n "$1" ] && [ "$1" != "0" ] && [ "$1" != "1" ] && [[ "$1" != -* ]]; then
  TARGET_LIB="$1"
fi
if [ "$2" = "1" ]; then
  FORCE_REBUILD="1"
elif [ "$2" = "0" ]; then
  FORCE_REBUILD="0"
fi
if [ "$3" = "1" ]; then
  VERIFY_ONLY="1"
elif [ "$3" = "0" ]; then
  VERIFY_ONLY="0"
fi

case "$TARGET_LIB" in
  qpack|ls-qpack)
    TARGET_LIB="ls-qpack"
    ;;
  quic|msquic)
    TARGET_LIB="msquic"
    ;;
  uring|liburing)
    TARGET_LIB="uring"
    ;;
  ssl|openssl)
    TARGET_LIB="openssl"
    ;;
  *)
    TARGET_LIB="all"
    ;;
esac

mkdir -p "$WORK_DIR/libs" "$WORK_DIR/build/logs"

echo "=== Linux Shared Libraries Manager for GHttpsIOCPSvr ==="
echo "Target library:   $TARGET_LIB"
echo "Force rebuild:    $FORCE_REBUILD"
echo "Verify only mode: $VERIFY_ONLY"
echo "Working dir:      $WORK_DIR"

HAS_SSL=0
if ldconfig -p 2>/dev/null | grep -q 'libssl\.so\.3'; then
  HAS_SSL=1
fi

HAS_URING=0
if ldconfig -p 2>/dev/null | grep -q 'liburing'; then
  HAS_URING=1
fi

HAS_MSQUIC=0
if ldconfig -p 2>/dev/null | grep -q 'libmsquic\.so\.2' || [ -f "$WORK_DIR/libs/libmsquic.so" ] || [ -f "$WORK_DIR/libs/libmsquic.so.2" ]; then
  HAS_MSQUIC=1
fi

HAS_LSQPACK=0
if [ -f "$WORK_DIR/libs/libls-qpack.so" ]; then
  HAS_LSQPACK=1
fi

echo "Status check:"
echo "  libssl.so.3:    $HAS_SSL"
echo "  liburing:       $HAS_URING"
echo "  libmsquic.so.2: $HAS_MSQUIC"
echo "  libls-qpack.so: $HAS_LSQPACK"

if [ "$VERIFY_ONLY" = "1" ]; then
  case "$TARGET_LIB" in
    openssl)
      [ "$HAS_SSL" -eq 1 ] || { echo "MISSING: OpenSSL 3" >&2; exit 1; }
      ;;
    uring)
      [ "$HAS_URING" -eq 1 ] || { echo "MISSING: liburing" >&2; exit 1; }
      ;;
    msquic)
      [ "$HAS_MSQUIC" -eq 1 ] || { echo "MISSING: libmsquic" >&2; exit 1; }
      ;;
    ls-qpack)
      [ "$HAS_LSQPACK" -eq 1 ] || { echo "MISSING: libls-qpack" >&2; exit 1; }
      ;;
    all)
      if [ "$HAS_SSL" -ne 1 ] || [ "$HAS_URING" -ne 1 ] || [ "$HAS_MSQUIC" -ne 1 ] || [ "$HAS_LSQPACK" -ne 1 ]; then
        echo "ERROR: One or more required libraries are missing in verify mode." >&2
        exit 1
      fi
      ;;
  esac
  echo "ALL_LIBRARIES_OK"
  exit 0
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "openssl" ]; then
  if [ "$HAS_SSL" -eq 0 ] || [ "$FORCE_REBUILD" = "1" ]; then
    echo "Installing / refreshing OpenSSL 3 libraries..."
    sudo apt-get update
    sudo apt-get install -y libssl3 libssl-dev
    sudo ldconfig
  fi
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "uring" ]; then
  if [ "$HAS_URING" -eq 0 ] || [ "$FORCE_REBUILD" = "1" ]; then
    echo "Installing / building liburing..."
    if ! sudo apt-get install -y liburing-dev liburing2 2>/dev/null; then
      echo "Package liburing-dev not available, building from source git repository..."
      rm -rf /tmp/liburing-src
      git clone --depth 1 https://github.com/axboe/liburing.git /tmp/liburing-src
      cd /tmp/liburing-src
      ./configure --prefix=/usr
      make -j"$(nproc)"
      sudo make install
      sudo ldconfig
      rm -rf /tmp/liburing-src
    fi
  fi
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "msquic" ]; then
  if [ "$HAS_MSQUIC" -eq 0 ] || [ "$FORCE_REBUILD" = "1" ]; then
    echo "Installing / configuring libmsquic..."
    . /etc/os-release
    curl -fsSL "https://packages.microsoft.com/config/ubuntu/${VERSION_ID}/packages-microsoft-prod.deb" -o /tmp/packages-microsoft-prod.deb
    sudo dpkg -i /tmp/packages-microsoft-prod.deb
    rm -f /tmp/packages-microsoft-prod.deb
    sudo apt-get update
    sudo apt-get install -y libmsquic
    sudo ldconfig
  fi
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "ls-qpack" ]; then
  if [ "$HAS_LSQPACK" -eq 0 ] || [ "$FORCE_REBUILD" = "1" ]; then
    echo "Building libls-qpack.so..."
    rm -rf /tmp/ls-qpack-build /tmp/ls-qpack-src
    echo "Cloning ls-qpack from GitHub..."
    git clone --depth 1 https://github.com/litespeedtech/ls-qpack.git /tmp/ls-qpack-src
    cmake -S /tmp/ls-qpack-src -B /tmp/ls-qpack-build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DLSQPACK_BIN=OFF
    cmake --build /tmp/ls-qpack-build
    SO_FOUND="$(find /tmp/ls-qpack-build -name 'libls-qpack.so*' -type f | head -n 1)"
    if [ -z "$SO_FOUND" ]; then
      echo "ERROR: libls-qpack.so was not produced by CMake build." >&2
      exit 1
    fi
    cp -f "$SO_FOUND" "$WORK_DIR/libs/libls-qpack.so"
    chmod 0755 "$WORK_DIR/libs/libls-qpack.so"
    rm -rf /tmp/ls-qpack-build /tmp/ls-qpack-src
    echo "libls-qpack.so successfully deployed to $WORK_DIR/libs/libls-qpack.so"
  fi
fi

echo "=== Verification of target libraries ==="

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "openssl" ]; then
  ldconfig -p 2>/dev/null | grep -q 'libssl\.so\.3' || { echo "MISSING: libssl.so.3" >&2; exit 1; }
  echo "  [OK] OpenSSL 3 (libssl.so.3)"
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "uring" ]; then
  ldconfig -p 2>/dev/null | grep -q 'liburing' || { echo "MISSING: liburing" >&2; exit 1; }
  echo "  [OK] liburing"
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "msquic" ]; then
  if ldconfig -p 2>/dev/null | grep -q 'libmsquic\.so\.2' || [ -f "$WORK_DIR/libs/libmsquic.so" ] || [ -f "$WORK_DIR/libs/libmsquic.so.2" ]; then
    echo "  [OK] libmsquic (libmsquic.so.2)"
  else
    echo "MISSING: libmsquic.so.2" >&2
    exit 1
  fi
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "ls-qpack" ]; then
  if [ -f "$WORK_DIR/libs/libls-qpack.so" ]; then
    echo "  [OK] libls-qpack ($WORK_DIR/libs/libls-qpack.so)"
  else
    echo "MISSING: $WORK_DIR/libs/libls-qpack.so" >&2
    exit 1
  fi
fi

echo "LIBRARY_OPERATION_SUCCESS: $TARGET_LIB"
exit 0
