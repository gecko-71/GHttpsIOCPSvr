param(
    [Alias("h", "?")]
    [switch]$Help,
    [ValidateSet("Release", "Debug", "CustomDebug", "FastDebug", "FastRelease", "Heaptrc", "/?", "-?", "-h", "/h", "help", "--help")]
    [string]$Config = "Release",
    [string]$Filter = "*",
    [switch]$Clean,
    [string]$Distro = "Ubuntu-24.04",
    [string]$LinuxUser = "ghttps",
    [string]$WorkDir = "/home/ghttps/work",
    [string]$FpcPrefix = "/home/ghttps/fpc-3.3.1"
)

$ErrorActionPreference = "Stop"

if ($Help -or ($Config -in @('/?', '-?', '-h', '/h', 'help', '--help'))) {
    Write-Host "================================================================================"
    Write-Host "2_build_github_app.ps1 - Build Core GitHub Applications and All Demos"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\2_build_github_app.ps1 [-Config <Release|Debug|Heaptrc>] [-Filter <pattern>]"
    Write-Host "                           [-Clean] [-Distro <name>] [-LinuxUser <user>] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Config <Release|Debug|Heaptrc>  Build configuration (default: 'Release')."
    Write-Host "  -Filter <pattern>                Wildcard filter for application names (default: '*')."
    Write-Host "  -Clean                           Cleans units directory before compilation."
    Write-Host "  -Distro <name>                   Target WSL2 distribution name (default: 'Ubuntu-24.04')."
    Write-Host "  -LinuxUser <user>                Linux username (default: 'ghttps')."
    Write-Host "  -Help, -h, -?, /?                Displays this help message."
    Write-Host ""
    Write-Host "Included projects:"
    Write-Host "  - GHttpsIOCPSvr, GHttpsIOCPSvrWebSocket, GHttpsIOCPSvrWebTransport"
    Write-Host "  - GTermBox (GTermBoxServer, ManageUsers)"
    Write-Host "  - DEMO2 (MldsaHttpsServerSSL, MldsaHttpsClient, MldsaJwtServer, MldsaJwtClient)"
    Write-Host "  - All 12 projects from DEMO/AllDemos.groupproj"
    Write-Host ""
    Write-Host "Examples:"
    Write-Host "  .\2_build_github_app.ps1                       # Compile all GitHub apps & demos"
    Write-Host "  .\2_build_github_app.ps1 -Filter 'GHttps*'    # Compile only core servers"
    Write-Host "  .\2_build_github_app.ps1 -Config Debug -Clean  # Clean Debug build"
    Write-Host "================================================================================"
    exit 0
}

$cleanVal = if ($Clean) { "1" } else { "0" }

$setupScript = Join-Path $PSScriptRoot "0_setup_wsl2_fpc_github.ps1"
if (Test-Path $setupScript) {
    & $setupScript -Sync -Distro $Distro -LinuxUser $LinuxUser -WorkDir $WorkDir
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

$cmd = "cd '$WorkDir' && export FPC_PREFIX='$FpcPrefix' && ./2_build_github_app.sh '$Config' '$Filter' '$cleanVal'"

& wsl.exe -d $Distro -u $LinuxUser -- bash -lc $cmd
exit $LASTEXITCODE
