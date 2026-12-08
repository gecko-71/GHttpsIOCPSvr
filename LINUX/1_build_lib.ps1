param(
    [Alias("Lib", "Target")]
    [ValidateSet("all", "ls-qpack", "qpack", "msquic", "quic", "uring", "liburing", "openssl", "ssl", "/?", "-?", "-h", "/h", "help", "--help")]
    [string]$Library = "all",
    [Alias("Force")]
    [switch]$ForceRebuild,
    [switch]$VerifyOnly,
    [string]$Distro = "Ubuntu-24.04",
    [string]$LinuxUser = "ghttps",
    [string]$WorkDir = "/home/ghttps/work",
    [Alias("h", "?")]
    [switch]$Help
)

$ErrorActionPreference = "Stop"

if ($Help -or ($Library -in @('/?', '-?', '-h', '/h', 'help', '--help'))) {
    Write-Host "================================================================================"
    Write-Host "1_build_lib.ps1 - Linux Shared Libraries Manager for GHttpsIOCPSvr"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\LINUX\1_build_lib.ps1 [-Library <all|ls-qpack|msquic|uring|openssl>] [-Force] [-VerifyOnly] [-Distro <name>] [-LinuxUser <user>] [-WorkDir <path>] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Library, -Lib, -Target <name>  Target library to check or compile."
    Write-Host "                                  Values:"
    Write-Host "                                    all       (default) All 4 libraries"
    Write-Host "                                    ls-qpack  LiteSpeed QPACK library (libls-qpack.so)"
    Write-Host "                                    msquic    Microsoft QUIC library (libmsquic.so.2)"
    Write-Host "                                    uring     Linux io_uring library (liburing.so)"
    Write-Host "                                    openssl   OpenSSL 3.5 libraries (libssl.so.3, libcrypto.so.3, ML-DSA/ML-KEM PQC)"
    Write-Host "  -Force, -ForceRebuild           Forces downloading and recompiling the library from source."
    Write-Host "  -VerifyOnly                     Verifies the presence and status of libraries without building."
    Write-Host "  -Distro <name>                  Target WSL2 distribution name (default: 'Ubuntu-24.04')."
    Write-Host "  -LinuxUser <user>               Linux username to execute build commands (default: 'ghttps')."
    Write-Host "  -WorkDir <path>                 Linux working directory path (default: '/home/ghttps/work')."
    Write-Host "  -Help, -h, -?                   Displays this help message."
    Write-Host ""
    Write-Host "Examples:"
    Write-Host "  .\LINUX\1_build_lib.ps1 -Help"
    Write-Host "  .\LINUX\1_build_lib.ps1 -VerifyOnly"
    Write-Host "  .\LINUX\1_build_lib.ps1 -Library ls-qpack -VerifyOnly"
    Write-Host "  .\LINUX\1_build_lib.ps1 -Library ls-qpack -Force"
    Write-Host "  .\LINUX\1_build_lib.ps1 -Lib uring -Force"
    Write-Host "  .\LINUX\1_build_lib.ps1 -Library all -Force"
    Write-Host "================================================================================"
    exit 0
}

$normalizedLib = $Library.ToLowerInvariant()
if ($normalizedLib -in @("qpack", "ls-qpack")) {
    $normalizedLib = "ls-qpack"
} elseif ($normalizedLib -in @("quic", "msquic")) {
    $normalizedLib = "msquic"
} elseif ($normalizedLib -in @("uring", "liburing")) {
    $normalizedLib = "uring"
} elseif ($normalizedLib -in @("ssl", "openssl")) {
    $normalizedLib = "openssl"
} else {
    $normalizedLib = "all"
}

$forceVal = if ($ForceRebuild) { "1" } else { "0" }
$verifyVal = if ($VerifyOnly) { "1" } else { "0" }

$wslShare = "\\wsl.localhost\$Distro$($WorkDir -replace '/', '\')"
$srcSh = Join-Path $PSScriptRoot "1_build_lib.sh"
if ((Test-Path $srcSh) -and (Test-Path $wslShare)) {
    $dstSh = Join-Path $wslShare "1_build_lib.sh"
    Copy-Item -Path $srcSh -Destination $dstSh -Force
    $msquicSrcSh = Join-Path $PSScriptRoot "build_msquic_openssl35_wsl.sh"
    if (Test-Path $msquicSrcSh) {
        $dstMsquic = Join-Path $wslShare "build_msquic_openssl35_wsl.sh"
        Copy-Item -Path $msquicSrcSh -Destination $dstMsquic -Force
    }
    & wsl.exe -d $Distro -u $LinuxUser -- bash -c "sed -i 's/\r$//' '$WorkDir/1_build_lib.sh' '$WorkDir/build_msquic_openssl35_wsl.sh' 2>/dev/null; chmod 0755 '$WorkDir/1_build_lib.sh' '$WorkDir/build_msquic_openssl35_wsl.sh' 2>/dev/null || true"
}

$cmd = "cd '$WorkDir' && if [ ! -f ./1_build_lib.sh ] && [ -f ./LINUX/1_build_lib.sh ]; then cp -f ./LINUX/1_build_lib.sh ./ && chmod 0755 ./1_build_lib.sh; fi && ./1_build_lib.sh '$normalizedLib' '$forceVal' '$verifyVal'"

& wsl.exe -d $Distro -u $LinuxUser -- bash -lc $cmd
exit $LASTEXITCODE
