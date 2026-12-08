param(
    [Alias("h", "?")]
    [switch]$Help,
    [string]$Distro = "Ubuntu-24.04",
    [string]$LinuxUser = "ghttps",
    [string]$WorkDir = "/home/ghttps/work",
    [string]$FpcPrefix = "/home/ghttps/fpc-3.3.1",
    [switch]$VerifyOnly,
    [switch]$Reinstall,
    [switch]$Reset,
    [switch]$Clear,
    [switch]$ClearOnly,
    [switch]$Sync
)

$ErrorActionPreference = "Stop"

$helpTokens = @('/?', '-?', '-h', '/h', 'help', '--help', '--h', '-help')
if ($Help -or ($Distro -in $helpTokens) -or ($args -and ($args | Where-Object { $_ -in $helpTokens }))) {
    Write-Host "================================================================================"
    Write-Host "0_setup_wsl2_fpc_github.ps1 - WSL2 + FPC 3.3.1 Clean GitHub Structure Bootstrap"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\0_setup_wsl2_fpc_github.ps1 [-Distro <name>] [-LinuxUser <user>] [-WorkDir <path>]"
    Write-Host "                                [-FpcPrefix <path>] [-VerifyOnly] [-Clear] [-ClearOnly]"
    Write-Host "                                [-Sync] [-Reinstall] [-Reset] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Distro <name>       Target WSL2 Linux distribution (default: 'Ubuntu-24.04')."
    Write-Host "  -LinuxUser <user>    Non-root username for development (default: 'ghttps')."
    Write-Host "  -WorkDir <path>      Workspace path inside WSL2 (default: '/home/ghttps/work')."
    Write-Host "  -FpcPrefix <path>    Prefix path for FPC 3.3.1 installation (default: '/home/ghttps/fpc-3.3.1')."
    Write-Host "  -VerifyOnly          Verifies existing environment and packages without installation."
    Write-Host "  -Clear, -Reinstall   Completely unregisters and deletes WSL2 distro and reinstalls from scratch."
    Write-Host "  -Reset               Alias for -Clear / -Reinstall."
    Write-Host "  -ClearOnly           Unregisters and removes WSL2 distro without reinstalling."
    Write-Host "  -Sync                Syncs clean GitHub repository structure and sources into WSL2."
    Write-Host "  -Help, -h, -?, /?    Displays this help message (--help, --h)."
    Write-Host ""
    Write-Host "Examples:"
    Write-Host "  .\0_setup_wsl2_fpc_github.ps1                [Standard automated clean bootstrap]"
    Write-Host "  .\0_setup_wsl2_fpc_github.ps1 -VerifyOnly    [Quick verification of toolchain and libs]"
    Write-Host "  .\0_setup_wsl2_fpc_github.ps1 -Sync          [Sync clean GitHub structure into WSL2]"
    Write-Host "  .\0_setup_wsl2_fpc_github.ps1 -Clear         [Full distro reset and clean reinstallation]"
    Write-Host "  .\0_setup_wsl2_fpc_github.ps1 -ClearOnly     [Unregister and remove WSL2 distro completely]"
    Write-Host "================================================================================"
    exit 0
}

function Invoke-WslScript {
    param(
        [string]$TargetDistro,
        [string]$User,
        [string]$ScriptText,
        [string[]]$ScriptArgs = @()
    )
    $lfScript = $ScriptText -replace "`r`n", "`n"
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($lfScript))
    $quotedArgs = ($ScriptArgs | ForEach-Object { "'" + ($_ -replace "'", "'`"'`"'") + "'" }) -join " "
    $cmd = "echo '$b64' | base64 -d | bash -s -- $quotedArgs"
    & wsl.exe -d $TargetDistro -u $User -- bash -lc $cmd | Out-Host
    return $LASTEXITCODE
}

function Convert-ToWslPath {
    param([string]$WinPath)
    $resolved = $WinPath -replace "\\", "/"
    if ($resolved -match "^([A-Za-z]):/(.*)$") {
        $drv = $Matches[1].ToLowerInvariant()
        return "/mnt/$drv/$($Matches[2])"
    }
    return $resolved
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Error "wsl.exe not found. Please enable Windows Subsystem for Linux (WSL2) first."
    exit 1
}

$rawList = & wsl.exe -l -q 2>$null
$distros = @()
if ($null -ne $rawList) {
    $distros = $rawList | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ -ne "" }
}

if ($Clear -or $ClearOnly -or $Reinstall -or $Reset) {
    if ($distros -contains $Distro) {
        Write-Host "Unregistering and removing existing WSL2 distro '$Distro'..."
        & wsl.exe --terminate $Distro 2>$null
        & wsl.exe --unregister $Distro
        Start-Sleep -Seconds 2
        $rawList = & wsl.exe -l -q 2>$null
        $distros = @()
        if ($null -ne $rawList) {
            $distros = $rawList | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ -ne "" }
        }
        Write-Host "WSL2 distro '$Distro' has been unregistered and removed."
    } else {
        Write-Host "WSL2 distro '$Distro' is not registered."
    }
    if ($ClearOnly) {
        Write-Host "Clear operation completed (-ClearOnly specified). Exiting."
        exit 0
    }
}

if ($distros -notcontains $Distro) {
    if ($VerifyOnly) {
        Write-Error "WSL2 distro '$Distro' is not installed. Run 0_setup_wsl2_fpc_github.ps1 without -VerifyOnly to install it."
        exit 1
    }
    Write-Host "Installing WSL2 distribution '$Distro'..."
    & wsl.exe --install -d $Distro --no-launch
    if ($LASTEXITCODE -eq 3010) {
        Write-Host "A system reboot is required by Windows to complete WSL feature installation."
        exit 3010
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to install WSL2 distro '$Distro' (exit code $LASTEXITCODE)."
        exit 1
    }
    Write-Host "Initializing WSL2 distribution '$Distro'..."
    Start-Sleep -Seconds 3
    & wsl.exe -d $Distro -u root -- bash -lc "echo DISTRO_INIT_OK" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "WSL2 distribution '$Distro' installed, but initial root startup failed."
        exit 1
    }
    Write-Host "WSL2 distribution '$Distro' initialized successfully."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$wslRepoRoot = Convert-ToWslPath -WinPath $repoRoot

if ((-not $VerifyOnly) -and (-not $Sync)) {
    $rootSetup = @'
set -e
LINUX_USER="$1"
WORK_DIR="$2"

if ! id -u "$LINUX_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash -G sudo "$LINUX_USER"
fi

if ! grep -q '^systemd=true' /etc/wsl.conf 2>/dev/null; then
  printf '[boot]\nsystemd=true\n\n[user]\ndefault=%s\n' "$LINUX_USER" > /etc/wsl.conf
fi

if ! grep -q 'nofile 65536' /etc/security/limits.conf 2>/dev/null; then
  printf '\n* soft nofile 65536\n* hard nofile 65536\nroot soft nofile 65536\nroot hard nofile 65536\n' >> /etc/security/limits.conf
fi

if [ ! -f /etc/security/limits.d/99-ghttps.conf ]; then
  mkdir -p /etc/security/limits.d
  printf '%s soft nofile 65536\n%s hard nofile 65536\n' "$LINUX_USER" "$LINUX_USER" > /etc/security/limits.d/99-ghttps.conf
fi

if [ ! -f "/etc/sudoers.d/$LINUX_USER" ]; then
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$LINUX_USER" > "/etc/sudoers.d/$LINUX_USER"
  chmod 0440 "/etc/sudoers.d/$LINUX_USER"
fi

export DEBIAN_FRONTEND=noninteractive
NEED_APT=0
for pkg in build-essential cmake ninja-build pkg-config git curl ca-certificates libssl3 libssl-dev zlib1g zlib1g-dev liburing-dev binutils python3 fpc mc; do
  if ! dpkg -s "$pkg" >/dev/null 2>&1; then
    NEED_APT=1
    break
  fi
done
if [ "$NEED_APT" -eq 1 ]; then
  apt-get update
  apt-get install -y build-essential cmake ninja-build pkg-config git curl ca-certificates \
    libssl3 libssl-dev zlib1g zlib1g-dev liburing-dev binutils python3 fpc mc
fi

if ! command -v pwsh >/dev/null 2>&1; then
  curl -fsSL https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb -o /tmp/packages-microsoft-prod.deb
  dpkg -i /tmp/packages-microsoft-prod.deb
  rm -f /tmp/packages-microsoft-prod.deb
  apt-get update
  apt-get install -y powershell
fi

mkdir -p "$WORK_DIR"/{src/compat,Http3DelphiV3/ls-qpack,bin,libs,build/logs,build/units,certs,run,LINUX}
chown -R "$LINUX_USER:$LINUX_USER" "$(dirname "$WORK_DIR")" 2>/dev/null || chown -R "$LINUX_USER:$LINUX_USER" "$WORK_DIR"
echo "ROOT_PROVISION_OK"
'@

    Write-Host "[1/3] Provisioning WSL2 system packages, Midnight Commander (mc), kernel limits, and user '$LinuxUser'..."
    $rc = Invoke-WslScript -TargetDistro $Distro -User "root" -ScriptText $rootSetup -ScriptArgs @($LinuxUser, $WorkDir)
    if ($rc -ne 0) {
        Write-Error "Root provisioning step failed with exit code $rc."
        exit $rc
    }

    $userSetup = @'
set -e
WORK_DIR="$1"
FPC_PREFIX="$2"

mkdir -p "$WORK_DIR"/{src/compat,Http3DelphiV3/ls-qpack,bin,libs,build/logs,build/units,certs,run,LINUX}

if [ ! -x "$FPC_PREFIX/bin/fpc" ]; then
  echo "Building FPC 3.3.1 into $FPC_PREFIX ..."
  rm -rf /tmp/fpc-src
  git clone --depth 1 https://gitlab.com/freepascal.org/fpc/source.git /tmp/fpc-src
  cd /tmp/fpc-src
  CPU_COUNT="$(nproc)"
  make -j"$CPU_COUNT" all CPU_TARGET=x86_64 OS_TARGET=linux
  make install PREFIX="$FPC_PREFIX" CPU_TARGET=x86_64 OS_TARGET=linux
  mkdir -p "$FPC_PREFIX/etc"
  "$FPC_PREFIX/bin/fpcmkcfg" -d "basepath=$FPC_PREFIX/lib/fpc/3.3.1" -o "$FPC_PREFIX/etc/fpc.cfg"
  rm -rf /tmp/fpc-src
fi
if [ -f "$FPC_PREFIX/lib/fpc/3.3.1/ppcx64" ] && [ ! -e "$FPC_PREFIX/bin/ppcx64" ]; then
  ln -sf "$FPC_PREFIX/lib/fpc/3.3.1/ppcx64" "$FPC_PREFIX/bin/ppcx64"
fi
grep -q "$FPC_PREFIX/bin" ~/.bashrc 2>/dev/null || echo "export PATH=\"$FPC_PREFIX/bin:\$PATH\"" >> ~/.bashrc
echo "FPC_TOOLCHAIN_OK"
'@

    Write-Host "[2/3] Verifying/building FPC 3.3.1 toolchain in '$FpcPrefix'..."
    $rc = Invoke-WslScript -TargetDistro $Distro -User $LinuxUser -ScriptText $userSetup -ScriptArgs @($WorkDir, $FpcPrefix)
    if ($rc -ne 0) {
        Write-Error "FPC toolchain setup failed with exit code $rc."
        exit $rc
    }
}

if ((-not $VerifyOnly) -or $Sync) {
    $wslShare = "\\wsl.localhost\$Distro$($WorkDir -replace '/', '\')"
    if (Test-Path $wslShare) {
        Write-Host "Syncing clean GitHub repository structure into WSL2 ($WorkDir)..."
        $projectDirs = @("DEMO", "DEMO2", "Http3DelphiV3", "src", "GSecLib", "PortableIO", "GTermBox")
        foreach ($dirName in $projectDirs) {
            $srcDir = Join-Path $repoRoot $dirName
            $dstDir = Join-Path $wslShare $dirName
            if (Test-Path $srcDir) {
                robocopy $srcDir $dstDir /E /XD Win32 Win64 __history __recovery .vs http3_src test_ps1 tests references src_old old archive /XF *.bak* *_v*.pas *_v[0-9]* *.bak_* /MT:8 /R:1 /W:1 /NJH /NJS /NDL /NFL | Out-Null
            }
        }

        $rootProjects = @("GHttpsIOCPSvr", "GHttpsIOCPSvrWebSocket", "GHttpsIOCPSvrWebTransport")
        foreach ($rp in $rootProjects) {
            Get-ChildItem -Path $repoRoot -Filter "$rp.*" -File | Where-Object { $_.Name -notmatch '\.bak' } | ForEach-Object {
                Copy-Item -Path $_.FullName -Destination (Join-Path $wslShare $_.Name) -Force
            }
        }

        $extraRootFiles = @(
            "GHttpsIOCPSvrGroup.groupproj.local", "README.md", "LICENSE", ".gitattributes",
            "gen_mtls_test_certs.ps1", "gen_quic_cert.ps1", "gen_quic_cert_mcp.ps1", "gen_w3c_wt_cert.ps1", "remove_certs.ps1"
        )
        foreach ($ef in $extraRootFiles) {
            $srcF = Join-Path $repoRoot $ef
            if (Test-Path $srcF) {
                Copy-Item -Path $srcF -Destination (Join-Path $wslShare $ef) -Force
            }
        }

        Get-ChildItem -Path $repoRoot -Filter "*.sh" -File | Where-Object { $_.Name -notmatch '\.bak' } | ForEach-Object {
            Copy-Item -Path $_.FullName -Destination (Join-Path $wslShare $_.Name) -Force
        }

        $linuxDir = Join-Path $repoRoot "LINUX"
        if (Test-Path $linuxDir) {
            Write-Host "Copying Linux scripts and assets from $linuxDir..."
            $wslLinuxDir = Join-Path $wslShare "LINUX"
            if (-not (Test-Path $wslLinuxDir)) {
                New-Item -ItemType Directory -Path $wslLinuxDir -Force | Out-Null
            }
            Get-ChildItem -Path $linuxDir -Filter "*.sh" -File | ForEach-Object {
                Copy-Item -Path $_.FullName -Destination (Join-Path $wslLinuxDir $_.Name) -Force
                Copy-Item -Path $_.FullName -Destination (Join-Path $wslShare $_.Name) -Force
            }
            $certsSrc = Join-Path $linuxDir "certs"
            if (Test-Path $certsSrc) {
                $wslCertsLinux = Join-Path $wslLinuxDir "certs"
                if (-not (Test-Path $wslCertsLinux)) { New-Item -ItemType Directory -Path $wslCertsLinux -Force | Out-Null }
                Get-ChildItem -Path $certsSrc -Filter "*.sh" -File | ForEach-Object {
                    Copy-Item -Path $_.FullName -Destination (Join-Path $wslCertsLinux $_.Name) -Force
                    Copy-Item -Path $_.FullName -Destination (Join-Path $wslShare $_.Name) -Force
                }
            }
        }
    }

    $postSyncBash = @'
set -e
WORK_DIR="$1"
FPC_PREFIX="$2"

sudo chown -R "$USER:$USER" "$WORK_DIR"
chmod -R u+rwX "$WORK_DIR"

mkdir -p "$WORK_DIR/bin" "$WORK_DIR/libs" "$WORK_DIR/build/logs" "$WORK_DIR/build/units" "$WORK_DIR/run" "$WORK_DIR/LINUX"

if [ -f "$FPC_PREFIX/etc/fpc.cfg" ]; then
  cp -f "$FPC_PREFIX/etc/fpc.cfg" ~/.fpc.cfg
fi

rm -rf "$WORK_DIR/GHttpsIOCPSvr" "$WORK_DIR/test_jeden" "$WORK_DIR/testy" "$WORK_DIR/benchmark_suite" \
       "$WORK_DIR/benchmark_logger_vs_mormot" "$WORK_DIR/FastMM5" "$WORK_DIR/QuickLib" "$WORK_DIR/QuickLogger" \
       "$WORK_DIR/src/old" "$WORK_DIR/Http3DelphiV3/old" "$WORK_DIR/PortableIO/src_old" "$WORK_DIR/PortableIO/old" \
       "$WORK_DIR/doc" "$WORK_DIR/deploy" "$WORK_DIR/tools" "$WORK_DIR/scratch" "$WORK_DIR/references" \
       "$WORK_DIR/http3_src" "$WORK_DIR/certs_scripts" "$WORK_DIR/tests" "$WORK_DIR/build_ut01" "$WORK_DIR/build_ut1" \
       "$WORK_DIR/dbg_build" "$WORK_DIR/FPC_KON" "$WORK_DIR/WEBTRANSPORT_TEST" "$WORK_DIR/verify_out" \
       "$WORK_DIR/TEST_LOGS" "$WORK_DIR/test_prof" "$WORK_DIR/static" \
       "$WORK_DIR/AllPrjGroup.groupproj"* "$WORK_DIR/GResponseServer"* "$WORK_DIR/GErrTestServer"* \
       "$WORK_DIR/GReqRespErrTestServer"* "$WORK_DIR/GBodyErrTestServer"* "$WORK_DIR/GWebSocketErrTestServer"* \
       "$WORK_DIR/GCoreModulesErrTestServer"* "$WORK_DIR/GHttp3ErrTestServer"* "$WORK_DIR/PerfOptTestServer"* \
       "$WORK_DIR/TestGLogger"*

find "$WORK_DIR" -type f \( -name "*_v[0-9]*.*" -o -name "*_v*.pas" -o -name "*.bak*" \) -delete 2>/dev/null || true
find "$WORK_DIR" -type d \( -name "old" -o -name "src_old" \) -exec rm -rf {} + 2>/dev/null || true

for cfg in Debug Release; do
  mkdir -p "$WORK_DIR/Win64/$cfg"
  if [ -d "$WORK_DIR/www" ]; then
    mkdir -p "$WORK_DIR/Win64/$cfg/www"
    cp -rf "$WORK_DIR/www"/* "$WORK_DIR/Win64/$cfg/www/" 2>/dev/null || true
  fi
  cp -f "$WORK_DIR"/gen_*.sh "$WORK_DIR"/remove_certs.sh "$WORK_DIR/Win64/$cfg/" 2>/dev/null || true
  if [ -L "$WORK_DIR/Win64/$cfg/certs" ]; then
    rm -f "$WORK_DIR/Win64/$cfg/certs"
  fi
  mkdir -p "$WORK_DIR/Win64/$cfg/certs"
done
mkdir -p "$WORK_DIR/bin/certs"
cp -f "$WORK_DIR"/gen_*.sh "$WORK_DIR"/remove_certs.sh "$WORK_DIR/bin/" 2>/dev/null || true

for demo_dir in "$WORK_DIR"/DEMO/* "$WORK_DIR"/DEMO2/*; do
  if [ -d "$demo_dir" ]; then
    for cfg in Debug Release; do
      mkdir -p "$demo_dir/Win64/$cfg"
      if [ -d "$demo_dir/www" ]; then
        mkdir -p "$demo_dir/Win64/$cfg/www"
        cp -rf "$demo_dir/www"/* "$demo_dir/Win64/$cfg/www/" 2>/dev/null || true
      fi
      for sh_f in "$demo_dir"/*.sh; do
        if [ -f "$sh_f" ]; then
          cp -f "$sh_f" "$demo_dir/Win64/$cfg/" 2>/dev/null || true
        fi
      done
      if [ -f "$demo_dir/stream_live.ts" ]; then
        cp -f "$demo_dir/stream_live.ts" "$demo_dir/Win64/$cfg/" 2>/dev/null || true
      fi
      if [ -d "$demo_dir/client_certificates" ]; then
        mkdir -p "$demo_dir/Win64/$cfg/client_certificates"
        cp -rf "$demo_dir/client_certificates"/* "$demo_dir/Win64/$cfg/client_certificates/" 2>/dev/null || true
      fi
      if [ -d "$demo_dir/server_certificates" ]; then
        mkdir -p "$demo_dir/Win64/$cfg/server_certificates"
        cp -rf "$demo_dir/server_certificates"/* "$demo_dir/Win64/$cfg/server_certificates/" 2>/dev/null || true
      fi
      if [ -L "$demo_dir/Win64/$cfg/certs" ]; then
        rm -f "$demo_dir/Win64/$cfg/certs"
      fi
      mkdir -p "$demo_dir/Win64/$cfg/certs"
    done
  fi
done

find "$WORK_DIR" -path "*/certs/*.sh" ! -path "$WORK_DIR/LINUX/certs/*.sh" -delete 2>/dev/null || true
mkdir -p "$WORK_DIR/LINUX/certs"
cp -f "$WORK_DIR"/gen_mtls_test_certs.sh "$WORK_DIR"/gen_quic_cert.sh "$WORK_DIR"/gen_quic_cert_mcp.sh "$WORK_DIR"/gen_w3c_wt_cert.sh "$WORK_DIR"/remove_certs.sh "$WORK_DIR/LINUX/certs/" 2>/dev/null || true
find "$WORK_DIR" -type f \( -name "localhost.cer" -o -name "server.crt" -o -name "server.key" -o -name "server.pfx" -o -name "server.sha256" -o -name "mcp_server.*" -o -name "client_*.crt" -o -name "client_*.key" -o -name "test_root_ca.*" \) -delete 2>/dev/null || true
if [ -d "$WORK_DIR/certs" ]; then
  find "$WORK_DIR/certs" -type f -delete 2>/dev/null || true
fi

find "$WORK_DIR" -type f -name '*.sh' -exec sed -i 's/\r$//' {} + -exec chmod 0755 {} +

bash "$WORK_DIR/gen_quic_cert.sh" "$WORK_DIR/certs" 2>/dev/null || true
bash "$WORK_DIR/gen_mtls_test_certs.sh" "$WORK_DIR/test_certs" 2>/dev/null || true
if [ -f "$WORK_DIR/DEMO/10_mTLSAuthServerAndClient/gen_mtls_certs.sh" ]; then
  bash "$WORK_DIR/DEMO/10_mTLSAuthServerAndClient/gen_mtls_certs.sh" >/dev/null 2>&1 || true
fi

echo "POST_SYNC_PERMISSIONS_OK"
'@

    $rc = Invoke-WslScript -TargetDistro $Distro -User $LinuxUser -ScriptText $postSyncBash -ScriptArgs @($WorkDir, $FpcPrefix)
    if ($rc -ne 0) {
        Write-Error "Post-sync permissions setup failed with exit code $rc."
        exit $rc
    }

    if ($Sync) {
        Write-Host "Synchronization completed successfully."
        exit 0
    }
}

if (-not $VerifyOnly) {
    $buildLibScript = Join-Path $PSScriptRoot "1_build_lib.ps1"
    if (Test-Path $buildLibScript) {
        Write-Host "Running 1_build_lib.ps1 to download and build libraries..."
        & $buildLibScript -Distro $Distro -LinuxUser $LinuxUser -WorkDir $WorkDir
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Library setup failed in 1_build_lib.ps1."
            exit $LASTEXITCODE
        }
    }
}

$verifyScript = @'
set -e
WORK_DIR="$1"
FPC_PREFIX="$2"

echo "Kernel:       $(uname -srm)"
echo "User:         $(whoami) (uid=$(id -u))"
if [ ! -x "$FPC_PREFIX/bin/fpc" ]; then
  echo "MISSING: $FPC_PREFIX/bin/fpc" >&2
  exit 1
fi
FPC_VER="$("$FPC_PREFIX/bin/fpc" -iV)"
echo "FPC Version:  $FPC_VER ($FPC_PREFIX/bin/fpc)"
if [ ! -f "$FPC_PREFIX/etc/fpc.cfg" ]; then
  echo "MISSING: $FPC_PREFIX/etc/fpc.cfg" >&2
  exit 1
fi
echo "FPC Config:   $FPC_PREFIX/etc/fpc.cfg"

which mc >/dev/null 2>&1 || { echo "MISSING: mc" >&2; exit 1; }
echo "File Manager: OK (mc $(mc --version | head -n 1 | awk '{print $3}'))"

if [ -x "/home/$USER/openssl-3.5/bin/openssl" ] && [ -f "/home/$USER/openssl-3.5/lib/libssl.so.3" ]; then
  echo "OpenSSL 3.5:  OK ($(/home/$USER/openssl-3.5/bin/openssl version))"
else
  ldconfig -p | grep -q 'libssl\.so\.3' || { echo "MISSING: libssl.so.3" >&2; exit 1; }
  echo "OpenSSL 3:    OK (system)"
fi
ldconfig -p | grep -q 'liburing' || { echo "MISSING: liburing" >&2; exit 1; }
echo "liburing:     OK"
ldconfig -p | grep -q 'libmsquic\.so\.2' || { echo "MISSING: libmsquic.so.2" >&2; exit 1; }
echo "libmsquic:    OK"

if [ ! -f "$WORK_DIR/libs/libls-qpack.so" ]; then
  echo "MISSING: $WORK_DIR/libs/libls-qpack.so" >&2
  exit 1
fi
echo "libls-qpack:  OK ($WORK_DIR/libs/libls-qpack.so)"

if grep -q '^systemd=true' /etc/wsl.conf 2>/dev/null; then
  echo "wsl.conf:     systemd=true"
else
  echo "wsl.conf:     WARNING (systemd=true not found)"
fi
echo "SETUP/VERIFY PASS"
'@

Write-Host "[3/3] Verifying WSL2 + FPC 3.3.1 environment in '$Distro'..."
$rc = Invoke-WslScript -TargetDistro $Distro -User $LinuxUser -ScriptText $verifyScript -ScriptArgs @($WorkDir, $FpcPrefix)
if ($rc -ne 0) {
    Write-Error "VERIFY FAILED (exit code $rc)."
    exit $rc
}
exit 0
