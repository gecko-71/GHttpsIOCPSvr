param(
    [Alias("h", "?")]
    [switch]$Help,
    [string]$Distro = "Ubuntu-24.04",
    [string]$LinuxUser = "ghttps",
    [string]$WorkDir = "/home/ghttps/work",
    [switch]$AsRoot,
    [switch]$Mc,
    [switch]$NewWindow,
    [string]$Command = ""
)

$ErrorActionPreference = "Stop"

if ($Help -or ($Distro -in @('/?', '-?', '-h', '/h', 'help', '--help'))) {
    Write-Host "================================================================================"
    Write-Host "5_open_terminal.ps1 - Open WSL2 Linux Interactive Terminal or File Manager"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\5_open_terminal.ps1 [-Mc] [-NewWindow] [-AsRoot] [-Command <cmd>] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Mc               Directly opens Midnight Commander (mc) file manager."
    Write-Host "  -NewWindow        Opens terminal in a new window (Windows Terminal or PowerShell)."
    Write-Host "  -AsRoot           Opens shell as root administrator."
    Write-Host "  -Command <cmd>    Executes a one-time command inside WSL2."
    Write-Host "  -Distro <name>    Target WSL2 distribution name (default: 'Ubuntu-24.04')."
    Write-Host "  -LinuxUser <user> Linux username (default: 'ghttps')."
    Write-Host "  -WorkDir <path>   Initial working directory (default: '/home/ghttps/work')."
    Write-Host "  -Help, -h, -?, /? Displays this help message."
    Write-Host "================================================================================"
    exit 0
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Error "wsl.exe not found. Please enable Windows Subsystem for Linux (WSL2) first."
    exit 1
}

$targetUser = if ($AsRoot) { "root" } else { $LinuxUser }

$shellCmd = if ($Mc) {
    "mc"
} elseif (-not [string]::IsNullOrWhiteSpace($Command)) {
    $Command
} else {
    "exec bash -l"
}

if ($NewWindow) {
    $hasWt = [bool](Get-Command wt.exe -ErrorAction SilentlyContinue)
    if ($hasWt) {
        $wtArgs = "-p `"$Distro`" wsl.exe -d $Distro -u $targetUser --cd `"$WorkDir`" bash -lc `"$shellCmd`""
        Start-Process wt.exe -ArgumentList $wtArgs
    } else {
        $psCmd = "wsl.exe -d $Distro -u $targetUser --cd `"$WorkDir`" bash -lc `"$shellCmd`""
        Start-Process powershell.exe -ArgumentList "-NoExit", "-Command", $psCmd
    }
    Write-Host "WSL2 terminal launched in new window (user: $targetUser, dir: $WorkDir)."
    exit 0
}

Write-Host "Connecting to WSL2 '$Distro' as user '$targetUser' in '$WorkDir'..."
& wsl.exe -d $Distro -u $targetUser --cd $WorkDir bash -lc $shellCmd
exit $LASTEXITCODE
