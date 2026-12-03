param(
    [string]$WslDistro = "Ubuntu-24.04",
    [string]$WslUser = "ghttps",
    [string]$WslReleaseDir = "/home/ghttps/work/GTermBox/Win64/Release",
    [string]$WslLibsDir = "/home/ghttps/work/libs",
    [string]$ImageName = "gtermbox-server:latest"
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$stagingRoot = Join-Path $scriptDir "_staging"

Write-Host "============================================================"
Write-Host " Building GTermBoxServer Docker Image (Offline WSL2 RootFS)"
Write-Host "============================================================"
Write-Host "WSL Distro : $WslDistro ($WslUser)"
Write-Host "WSL Source : $WslReleaseDir"
Write-Host "Image Name : $ImageName"
Write-Host ""

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Docker daemon is not running or docker CLI is unavailable."
    exit 1
}

$checkCmd = "test -x '$WslReleaseDir/GTermBoxServer' && test -f '$WslLibsDir/libls-qpack.so' && test -f '/lib/x86_64-linux-gnu/libmsquic.so.2.6.4'"
wsl -d $WslDistro -u $WslUser -- bash -c $checkCmd
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Required WSL2 binaries or shared libraries were not found."
    exit 1
}

if (Test-Path $stagingRoot) {
    Remove-Item -Recurse -Force $stagingRoot
}
New-Item -ItemType Directory -Force -Path $stagingRoot | Out-Null

try {
    Write-Host "[1/3] Creating Linux rootfs archive from WSL2..."
    $rootfsTar = Join-Path $stagingRoot "rootfs.tar"
    $wslRootfsTar = wsl -d $WslDistro -u $WslUser -- wslpath -a ($rootfsTar -replace '\\', '/')

    $stageScript = @"
set -e
STAGE_DIR="/tmp/gtermbox_docker_rootfs_$$"
rm -rf "`$STAGE_DIR"
mkdir -p "`$STAGE_DIR/opt/gtermbox/Log" "`$STAGE_DIR/opt/gtermbox/UPLOAD_TMP"
mkdir -p "`$STAGE_DIR/bin" "`$STAGE_DIR/usr/bin" "`$STAGE_DIR/lib64" "`$STAGE_DIR/lib/x86_64-linux-gnu" "`$STAGE_DIR/usr/lib/x86_64-linux-gnu" "`$STAGE_DIR/etc/ssl" "`$STAGE_DIR/tmp"
chmod 1777 "`$STAGE_DIR/tmp"

tar --exclude='*.o' --exclude='*.ppu' --exclude='Log/*' --exclude='UPLOAD_TMP/*' --exclude='sandbox_*/.dotnet' -C '$WslReleaseDir' -cf - . | tar -C "`$STAGE_DIR/opt/gtermbox" -xf -
cp -L '$WslLibsDir/libls-qpack.so' "`$STAGE_DIR/opt/gtermbox/libls-qpack.so"
cp -L '/lib/x86_64-linux-gnu/libmsquic.so.2.6.4' "`$STAGE_DIR/opt/gtermbox/libmsquic.so.2"
ln -sf /opt/gtermbox/libmsquic.so.2 "`$STAGE_DIR/opt/gtermbox/libmsquic.so"
chmod +x "`$STAGE_DIR/opt/gtermbox/GTermBoxServer" "`$STAGE_DIR/opt/gtermbox/ManageUsers" "`$STAGE_DIR/opt/gtermbox"/*.sh 2>/dev/null || true

sed -i 's|$WslReleaseDir|/opt/gtermbox|g; s|"id":"far","name":"Far Manager"|"id":"mc","name":"Midnight Commander"|g; s|"name":"Far Manager"|"name":"Midnight Commander"|g' "`$STAGE_DIR/opt/gtermbox/apps.json" "`$STAGE_DIR/opt/gtermbox/install_info.json" 2>/dev/null || true
sed -i 's|"far"|"mc"|g' "`$STAGE_DIR/opt/gtermbox/users.json" 2>/dev/null || true

for bin in /bin/sh /bin/bash /usr/bin/bash /usr/bin/env /usr/bin/python3 /usr/bin/openssl /bin/ls /bin/cat /bin/echo /usr/bin/mc /usr/bin/nano; do
    if [ -e "`$bin" ]; then
        mkdir -p "`$STAGE_DIR`$(dirname "`$bin")"
        cp -L "`$bin" "`$STAGE_DIR`$bin"
    fi
done

if [ -d /opt/microsoft/powershell/7 ]; then
    mkdir -p "`$STAGE_DIR/opt/microsoft/powershell"
    cp -a /opt/microsoft/powershell/7 "`$STAGE_DIR/opt/microsoft/powershell/"
    ln -sf /opt/microsoft/powershell/7/pwsh "`$STAGE_DIR/usr/bin/pwsh"
fi
if [ -d /usr/share/mc ]; then
    mkdir -p "`$STAGE_DIR/usr/share"
    cp -a /usr/share/mc "`$STAGE_DIR/usr/share/"
fi
if [ -d /usr/lib/mc ]; then
    mkdir -p "`$STAGE_DIR/usr/lib"
    cp -a /usr/lib/mc "`$STAGE_DIR/usr/lib/"
fi
if [ -d /etc/mc ]; then
    cp -a /etc/mc "`$STAGE_DIR/etc/"
fi
if [ -d /lib/terminfo ]; then
    mkdir -p "`$STAGE_DIR/lib"
    cp -a /lib/terminfo "`$STAGE_DIR/lib/"
fi
if [ -d /usr/share/terminfo ]; then
    mkdir -p "`$STAGE_DIR/usr/share"
    cp -a /usr/share/terminfo "`$STAGE_DIR/usr/share/"
fi

if [ -d /usr/lib/python3.12 ]; then
    mkdir -p "`$STAGE_DIR/usr/lib"
    cp -a /usr/lib/python3.12 "`$STAGE_DIR/usr/lib/"
fi
if [ -d /usr/lib/python3 ]; then
    mkdir -p "`$STAGE_DIR/usr/lib"
    cp -a /usr/lib/python3 "`$STAGE_DIR/usr/lib/"
fi

for lib in `$(ldd '$WslReleaseDir/GTermBoxServer' '$WslReleaseDir/ManageUsers' '$WslLibsDir/libls-qpack.so' '/lib/x86_64-linux-gnu/libmsquic.so.2.6.4' /bin/bash /usr/bin/python3 /usr/bin/openssl /bin/ls /bin/cat /usr/bin/mc /usr/bin/nano /opt/microsoft/powershell/7/pwsh 2>/dev/null | grep -oE '/[^ ]+\.so[^ ]*' | sort -u) /lib/x86_64-linux-gnu/libpthread.so.0 /lib/x86_64-linux-gnu/libdl.so.2 /lib/x86_64-linux-gnu/librt.so.1 /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libstdc++.so.6 /lib/x86_64-linux-gnu/libicuuc.so* /lib/x86_64-linux-gnu/libicui18n.so* /lib/x86_64-linux-gnu/libicudata.so* /lib/x86_64-linux-gnu/libnss_files.so.2 /lib/x86_64-linux-gnu/libnss_dns.so.2 /lib/x86_64-linux-gnu/libresolv.so.2 /lib/x86_64-linux-gnu/libatomic.so.1; do
    if [ -e "`$lib" ]; then
        mkdir -p "`$STAGE_DIR`$(dirname "`$lib")"
        cp -L "`$lib" "`$STAGE_DIR`$lib"
    fi
done

if [ -d /usr/lib/x86_64-linux-gnu/ossl-modules ]; then
    cp -a /usr/lib/x86_64-linux-gnu/ossl-modules "`$STAGE_DIR/usr/lib/x86_64-linux-gnu/"
fi
if [ -d /etc/ssl/certs ]; then
    cp -a /etc/ssl/certs "`$STAGE_DIR/etc/ssl/"
fi
if [ -d /usr/share/zoneinfo ]; then
    mkdir -p "`$STAGE_DIR/usr/share"
    cp -a /usr/share/zoneinfo "`$STAGE_DIR/usr/share/"
fi
if [ -e /etc/localtime ]; then
    cp -a /etc/localtime "`$STAGE_DIR/etc/localtime"
fi
if [ -e /etc/timezone ]; then
    cp -a /etc/timezone "`$STAGE_DIR/etc/timezone"
fi

cat <<'EOF' > "`$STAGE_DIR/etc/passwd"
root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF

cat <<'EOF' > "`$STAGE_DIR/etc/group"
root:x:0:
nogroup:x:65534:
EOF

cat <<'EOF' > "`$STAGE_DIR/etc/nsswitch.conf"
passwd: files
group: files
hosts: files dns
EOF

mkdir -p "`$STAGE_DIR/root"
tar --owner=0 --group=0 -C "`$STAGE_DIR" -cf '$wslRootfsTar' .
rm -rf "`$STAGE_DIR"
"@

    $stageScriptUnix = $stageScript -replace "`r`n", "`n"
    $stageShPath = Join-Path $stagingRoot "stage_rootfs.sh"
    [System.IO.File]::WriteAllText($stageShPath, $stageScriptUnix, (New-Object System.Text.UTF8Encoding($false)))
    $wslStageSh = wsl -d $WslDistro -u $WslUser -- wslpath -a ($stageShPath -replace '\\', '/')

    wsl -d $WslDistro -u $WslUser -- bash "$wslStageSh"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create Linux rootfs archive from WSL2."
    }

    Copy-Item (Join-Path $scriptDir "Dockerfile") (Join-Path $stagingRoot "Dockerfile") -Force

    Write-Host "[2/3] Running docker build..."
    docker build -t $ImageName $stagingRoot
    if ($LASTEXITCODE -ne 0) {
        throw "Docker build failed."
    }

    Write-Host "[3/3] Docker image '$ImageName' built successfully."
}
finally {
    if (Test-Path $stagingRoot) {
        Remove-Item -Recurse -Force $stagingRoot
    }
}
