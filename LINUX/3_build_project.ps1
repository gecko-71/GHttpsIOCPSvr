param(
    [Alias("h", "?")]
    [switch]$Help,
    [string]$Project = "",
    [switch]$All,
    [string]$Filter = "*",
    [ValidateSet("Release", "Debug", "CustomDebug", "FastDebug", "FastRelease", "Heaptrc")]
    [string]$Config = "Release",
    [switch]$Clean,
    [string]$Distro = "Ubuntu-24.04",
    [string]$LinuxUser = "ghttps",
    [string]$WorkDir = "/home/ghttps/work",
    [string]$FpcPrefix = "/home/ghttps/fpc-3.3.1"
)

$ErrorActionPreference = "Stop"

if ($Help -or ($Project -in @('/?', '-?', '-h', '/h', 'help', '--help'))) {
    Write-Host "================================================================================"
    Write-Host "3_build_project.ps1 - Compile Single Project via FPC 3.3.1 in WSL2"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\3_build_project.ps1 [-Project <name>] [-Config <Release|Debug|Heaptrc>]"
    Write-Host "                        [-Clean] [-All] [-Distro <name>] [-LinuxUser <user>] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Project <name>                  Project name or file path (e.g. 'GHttpsIOCPSvr')."
    Write-Host "                                   If omitted, an interactive selection menu is displayed."
    Write-Host "  -Config <Release|Debug|Heaptrc>  Compilation mode (default: 'Release')."
    Write-Host "  -Clean                           Removes units output cache before building."
    Write-Host "  -All                             Compiles all projects in AllPrjGroup.groupproj."
    Write-Host "  -Filter <pattern>                Filter when used with -All."
    Write-Host "  -Distro <name>                   Target WSL2 distribution name (default: 'Ubuntu-24.04')."
    Write-Host "  -LinuxUser <user>                Linux username (default: 'ghttps')."
    Write-Host "  -Help, -h, -?, /?                Displays this help message."
    Write-Host ""
    Write-Host "Examples:"
    Write-Host "  .\3_build_project.ps1                                # Opens interactive selection menu"
    Write-Host "  .\3_build_project.ps1 -Project GHttpsIOCPSvr         # Compiles GHttpsIOCPSvr (Release)"
    Write-Host "  .\3_build_project.ps1 -Project GHttpsIOCPSvr -Config Debug -Clean"
    Write-Host "  .\3_build_project.ps1 -All                           # Compiles all projects"
    Write-Host "================================================================================"
    exit 0
}

if ($All -or ($Project.Trim() -ieq "all") -or ($Project.Trim() -ieq "0")) {
    $batchScript = Join-Path $PSScriptRoot "2_build_all_app_test.ps1"
    $batchArgs = @{
        Config    = $Config
        Filter    = $Filter
        Distro    = $Distro
        LinuxUser = $LinuxUser
        WorkDir   = $WorkDir
        FpcPrefix = $FpcPrefix
    }
    if ($Clean) {
        $batchArgs["Clean"] = $true
    }
    & $batchScript @batchArgs
    exit $LASTEXITCODE
}

$cleanVal = if ($Clean) { "1" } else { "0" }

$setupScript = Join-Path $PSScriptRoot "0_setup_wsl2_fpc_test.ps1"
if (Test-Path $setupScript) {
    & $setupScript -Sync -Distro $Distro -LinuxUser $LinuxUser -WorkDir $WorkDir
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

$cmd = "cd '$WorkDir' && export FPC_PREFIX='$FpcPrefix' && ./3_build_project.sh '$Project' '$Config' '$cleanVal'"

& wsl.exe -d $Distro -u $LinuxUser -- bash -lc $cmd
exit $LASTEXITCODE
