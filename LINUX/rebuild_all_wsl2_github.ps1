param(
    [int]$DelaySeconds = 20
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Scripts = @(
    "remove_wsl2_fpc.ps1",
    "0_setup_wsl2_fpc_github.ps1",
    "1_build_lib.ps1",
    "2_build_github_app.ps1"
)

for ($i = 0; $i -lt $Scripts.Count; $i++) {
    $ScriptName = $Scripts[$i]
    $ScriptPath = Join-Path $ScriptDir $ScriptName

    if (-not (Test-Path $ScriptPath)) {
        throw "Script not found: $ScriptPath"
    }

    Write-Host ""
    Write-Host ("=" * 80) -ForegroundColor Cyan
    Write-Host "[$($i + 1)/$($Scripts.Count)] Running $ScriptName ..." -ForegroundColor Cyan
    Write-Host ("=" * 80) -ForegroundColor Cyan

    & $ScriptPath
    if ($LASTEXITCODE -ne 0) {
        throw "Script '$ScriptName' failed with exit code $LASTEXITCODE"
    }

    if ($i -lt ($Scripts.Count - 1)) {
        Write-Host ""
        Write-Host "Waiting $DelaySeconds seconds before next script..." -ForegroundColor Yellow
        Start-Sleep -Seconds $DelaySeconds
    }
}

Write-Host ""
Write-Host ("=" * 80) -ForegroundColor Green
Write-Host "ALL SCRIPTS COMPLETED SUCCESSFULLY" -ForegroundColor Green
Write-Host ("=" * 80) -ForegroundColor Green
