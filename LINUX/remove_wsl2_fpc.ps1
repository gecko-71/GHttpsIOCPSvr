param(
    [Alias("h", "?")]
    [switch]$Help,
    [string]$Distro = "Ubuntu-24.04",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$helpTokens = @('/?', '-?', '-h', '/h', 'help', '--help', '--h', '-help')
if ($Help -or ($Distro -in $helpTokens) -or ($args -and ($args | Where-Object { $_ -in $helpTokens }))) {
    Write-Host "================================================================================"
    Write-Host "remove_wsl2_fpc.ps1 - Unregister and Delete WSL2 Distribution Image"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\remove_wsl2_fpc.ps1 [-Distro <name>] [-Force] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Distro <name>   Target WSL2 Linux distribution to delete (default: 'Ubuntu-24.04')."
    Write-Host "  -Force           Terminates running instance before unregistering."
    Write-Host "  -Help, -h, -?    Displays this help message."
    Write-Host ""
    Write-Host "Examples:"
    Write-Host "  .\remove_wsl2_fpc.ps1"
    Write-Host "  .\remove_wsl2_fpc.ps1 -Distro Ubuntu-24.04"
    Write-Host "================================================================================"
    exit 0
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Error "wsl.exe not found. Windows Subsystem for Linux (WSL2) is not available."
    exit 1
}

function Get-RegisteredWslDistros {
    $rawList = & wsl.exe -l -q 2>$null
    $items = @()
    if ($null -ne $rawList) {
        $items = $rawList | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ -ne "" }
    }
    return $items
}

Write-Host ("=" * 80)
Write-Host "REMOVING WSL2 DISTRIBUTION IMAGE"
Write-Host "Target Distro: $Distro"
Write-Host ("=" * 80)

$distros = Get-RegisteredWslDistros
if ($distros -contains $Distro) {
    Write-Host "Terminating WSL2 distribution '$Distro'..."
    & wsl.exe --terminate $Distro 2>$null | Out-Null
    Start-Sleep -Seconds 1

    Write-Host "Unregistering and deleting WSL2 distribution '$Distro'..."
    & wsl.exe --unregister $Distro
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to unregister WSL2 distribution '$Distro' (exit code $LASTEXITCODE)."
        exit $LASTEXITCODE
    }

    Start-Sleep -Seconds 2
    $remaining = Get-RegisteredWslDistros
    if ($remaining -contains $Distro) {
        Write-Error "WSL2 distribution '$Distro' is still registered after unregister."
        exit 1
    }
    Write-Host "[OK] WSL2 distribution '$Distro' has been deleted."
} else {
    Write-Host "WSL2 distribution '$Distro' is not registered. Nothing to remove."
}

Write-Host ""
Write-Host ("=" * 80)
Write-Host "Verification: Registered WSL2 distributions:"
& wsl.exe -l -v
Write-Host ("=" * 80)

exit 0
