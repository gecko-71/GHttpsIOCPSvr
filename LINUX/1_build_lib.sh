#!/bin/bash
set -e

WORK_DIR="${WORK_DIR:-/home/ghttps/work}"
OPENSSL_PREFIX="${OPENSSL_PREFIX:-/home/ghttps/openssl-3.5}"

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
      echo "  openssl   OpenSSL 3.5 libraries (libssl.so.3, libcrypto.so.3, ML-DSA/ML-KEM PQC)"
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
if [ -x "$OPENSSL_PREFIX/bin/openssl" ] && [ -f "$OPENSSL_PREFIX/lib/libssl.so.3" ] && [ -f "$OPENSSL_PREFIX/lib/libcrypto.so.3" ]; then
  HAS_SSL=1
fi

HAS_URING=0
if ldconfig -p 2>/dev/null | grep -q 'liburing'; then
  HAS_URING=1
fi

HAS_MSQUIC=0
if [ -f "$WORK_DIR/bin/libmsquic.so.2" ] && ldd "$WORK_DIR/bin/libmsquic.so.2" 2>/dev/null | grep -q "$OPENSSL_PREFIX"; then
  HAS_MSQUIC=1
elif [ ! -d "/mnt/c/PRJ/GHttpsIOCPSvr-mainv3/GHttpsIOCPSvr/http3_src/sources/msquic_full" ] && (ldconfig -p 2>/dev/null | grep -q 'libmsquic\.so\.2' || [ -f "$WORK_DIR/libs/libmsquic.so" ] || [ -f "$WORK_DIR/libs/libmsquic.so.2" ]); then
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
    echo "Installing prerequisites and building OpenSSL 3.5 into $OPENSSL_PREFIX..."
    sudo apt-get update
    sudo apt-get install -y build-essential perl git libssl3 libssl-dev
    rm -rf /tmp/openssl-3.5-src
    git clone --depth 1 --branch openssl-3.5 https://github.com/openssl/openssl.git /tmp/openssl-3.5-src
    (
      cd /tmp/openssl-3.5-src
      ./Configure --prefix="$OPENSSL_PREFIX" --openssldir="$OPENSSL_PREFIX/ssl" --libdir=lib shared
      make -j"$(nproc)"
      make install_sw
    )
    mkdir -p "$OPENSSL_PREFIX/ssl"
    if [ -f /etc/ssl/openssl.cnf ]; then
      cp -f /etc/ssl/openssl.cnf "$OPENSSL_PREFIX/ssl/openssl.cnf"
    fi
    cd "$WORK_DIR"
    rm -rf /tmp/openssl-3.5-src
    echo "$OPENSSL_PREFIX/lib" | sudo tee /etc/ld.so.conf.d/openssl-3.5.conf >/dev/null
    sudo ldconfig
    sudo ln -sf "$OPENSSL_PREFIX/bin/openssl" /usr/local/bin/openssl
  fi
  if [ -d "$OPENSSL_PREFIX/lib" ]; then
    mkdir -p "$WORK_DIR/bin" "$WORK_DIR/LIB"
    cp -af "$OPENSSL_PREFIX/lib"/libssl.so* "$WORK_DIR/bin/" 2>/dev/null || true
    cp -af "$OPENSSL_PREFIX/lib"/libcrypto.so* "$WORK_DIR/bin/" 2>/dev/null || true
    cp -af "$OPENSSL_PREFIX/lib"/libssl.so* "$WORK_DIR/LIB/" 2>/dev/null || true
    cp -af "$OPENSSL_PREFIX/lib"/libcrypto.so* "$WORK_DIR/LIB/" 2>/dev/null || true
  fi
fi

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "uring" ]; then
  if [ "$HAS_URING" -eq 0 ] || [ "$FORCE_REBUILD" = "1" ]; then
    echo "Installing / building liburing..."
    if ! sudo apt-get install -y liburing-dev liburing2 2>/dev/null; then
      echo "Package liburing-dev not available, building from source git repository..."
      rm -rf /tmp/liburing-src
      git clone --depth 1 https://github.com/axboe/liburing.git /tmp/liburing-src
      (
        cd /tmp/liburing-src
        ./configure --prefix=/usr
        make -j"$(nproc)"
        sudo make install
      )
      sudo ldconfig
      cd "$WORK_DIR"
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
    sudo apt-get install -y libmsquic cmake ninja-build libnuma1
    sudo ldconfig
    MSQUIC_SRC="/mnt/c/PRJ/GHttpsIOCPSvr-mainv3/GHttpsIOCPSvr/http3_src/sources/msquic_full"
    MSQUIC_SCRIPT=""
    if [ -f "$WORK_DIR/LINUX/build_msquic_openssl35_wsl.sh" ]; then
      MSQUIC_SCRIPT="$WORK_DIR/LINUX/build_msquic_openssl35_wsl.sh"
    elif [ -f "$WORK_DIR/build_msquic_openssl35_wsl.sh" ]; then
      MSQUIC_SCRIPT="$WORK_DIR/build_msquic_openssl35_wsl.sh"
    elif [ -f "/mnt/c/PRJ/GHttpsIOCPSvr-mainv3/GHttpsIOCPSvr/LINUX/build_msquic_openssl35_wsl.sh" ]; then
      MSQUIC_SCRIPT="/mnt/c/PRJ/GHttpsIOCPSvr-mainv3/GHttpsIOCPSvr/LINUX/build_msquic_openssl35_wsl.sh"
    fi
    if [ -n "$MSQUIC_SCRIPT" ] && [ -d "$MSQUIC_SRC" ]; then
      echo "Building libmsquic.so.2 against OpenSSL 3.5 ($OPENSSL_PREFIX)..."
      OSSL_DIR="$OPENSSL_PREFIX" WORK_DIR="$WORK_DIR" bash "$MSQUIC_SCRIPT" "$MSQUIC_SRC"
    fi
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
    mkdir -p "$WORK_DIR/libs" "$WORK_DIR/LIB" "$WORK_DIR/bin"
    cp -f "$SO_FOUND" "$WORK_DIR/libs/libls-qpack.so"
    cp -f "$SO_FOUND" "$WORK_DIR/LIB/libls-qpack.so"
    cp -f "$SO_FOUND" "$WORK_DIR/bin/libls-qpack.so"
    chmod 0755 "$WORK_DIR/libs/libls-qpack.so" "$WORK_DIR/LIB/libls-qpack.so" "$WORK_DIR/bin/libls-qpack.so"
    rm -rf /tmp/ls-qpack-build /tmp/ls-qpack-src
    echo "libls-qpack.so successfully deployed to $WORK_DIR/libs, $WORK_DIR/LIB and $WORK_DIR/bin"
  fi
fi

echo "=== Verification of target libraries ==="

if [ "$TARGET_LIB" = "all" ] || [ "$TARGET_LIB" = "openssl" ]; then
  [ -x "$OPENSSL_PREFIX/bin/openssl" ] && [ -f "$OPENSSL_PREFIX/lib/libssl.so.3" ] || { echo "MISSING: OpenSSL 3.5 in $OPENSSL_PREFIX" >&2; exit 1; }
  echo "  [OK] OpenSSL 3.5 ($OPENSSL_PREFIX)"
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
