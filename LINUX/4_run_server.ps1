param(
    [Alias("h", "?")]
    [switch]$Help,
    [string]$Server = "",
    [ValidateSet("http", "dual", "https", "/?", "-?", "-h", "/h", "help", "--help")]
    [string]$Mode = "dual",
    [int]$HttpPort = 8080,
    [int]$HttpsPort = 8443,
    [ValidateSet("epoll", "iouring")]
    [string]$IoBackend = "epoll",
    [string]$TlsCert = "",
    [string]$TlsKey = "",
    [string]$TlsKeyPass = "",
    [int]$Threads = 0,
    [switch]$LogStdout,
    [switch]$NoLog,
    [switch]$DevAllowWeakKeyPerms,
    [switch]$BuildIfMissing,
    [string[]]$ExtraArgs = @(),
    [string]$Distro = "Ubuntu-24.04",
    [string]$LinuxUser = "ghttps",
    [string]$WorkDir = "/home/ghttps/work"
)

$ErrorActionPreference = "Stop"

if ($Help -or ($Server -in @('/?', '-?', '-h', '/h', 'help', '--help')) -or ($Mode -in @('/?', '-?', '-h', '/h', 'help', '--help'))) {
    Write-Host "================================================================================"
    Write-Host "4_run_server.ps1 - Launch Server Executable in WSL2 Linux"
    Write-Host "================================================================================"
    Write-Host ""
    Write-Host "Syntax:"
    Write-Host "  .\4_run_server.ps1 [-Server <name>] [-Mode <dual|http|https>] [-HttpPort <port>]"
    Write-Host "                     [-HttpsPort <port>] [-IoBackend <epoll|iouring>] [-LogStdout]"
    Write-Host "                     [-BuildIfMissing] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Server <name>            Server name or binary (e.g. 'GHttpsIOCPSvr')."
    Write-Host "                            If omitted, an interactive menu of compiled binaries is shown."
    Write-Host "  -Mode <dual|http|https>   Protocol mode: 'dual' (default), 'http', or 'https'."
    Write-Host "  -HttpPort <port>          HTTP port number (default: 8080)."
    Write-Host "  -HttpsPort <port>         HTTPS port number (default: 8443)."
    Write-Host "  -IoBackend <epoll|iouring> I/O backend: 'epoll' (default) or 'iouring'."
    Write-Host "  -LogStdout                Directs server log output to stdout."
    Write-Host "  -BuildIfMissing           Automatically compiles binary if missing in bin/."
    Write-Host "  -Help, -h, -?, /?         Displays this help message."
    Write-Host ""
    Write-Host "Examples:"
    Write-Host "  .\4_run_server.ps1                                             # Menu of binaries"
    Write-Host "  .\4_run_server.ps1 -Server GHttpsIOCPSvr -Mode dual -LogStdout # Run dual HTTP/HTTPS"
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

if ([string]::IsNullOrWhiteSpace($Server)) {
    $binsRaw = & wsl.exe -d $Distro -u $LinuxUser -- bash -lc "find '$WorkDir/bin' -maxdepth 1 -type f -executable -printf '%f\n' 2>/dev/null | sort"
    $bins = @()
    if ($null -ne $binsRaw) {
        $bins = $binsRaw | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
    }
    if ($bins.Count -eq 0) {
        Write-Error "No compiled Linux executables found in $WorkDir/bin. Run 3_build_project.ps1 first."
        exit 1
    }
    Write-Host "Available compiled Linux binaries in ${WorkDir}/bin:"
    for ($i = 0; $i -lt $bins.Count; $i++) {
        $idxStr = "{0,2}" -f ($i + 1)
        Write-Host "  [$idxStr] $($bins[$i])"
    }
    $choice = Read-Host "Enter server number or name"
    if ([string]::IsNullOrWhiteSpace($choice)) {
        Write-Error "No server selected."
        exit 1
    }
    if ($choice -match "^\d+$") {
        $num = [int]$choice
        if ($num -lt 1 -or $num -gt $bins.Count) {
            Write-Error "Invalid selection number: $num"
            exit 1
        }
        $Server = $bins[$num - 1]
    }
    else {
        $Server = $choice.Trim()
    }
}

$serverName = [System.IO.Path]::GetFileName($Server.Trim())
if ($serverName -match "\.(dpr|dproj|exe)$") {
    $serverName = [System.IO.Path]::GetFileNameWithoutExtension($serverName)
}

$existsRc = Invoke-WslScript -TargetDistro $Distro -User $LinuxUser -ScriptText 'test -x "$1/bin/$2"' -ScriptArgs @($WorkDir, $serverName)
if ($existsRc -ne 0) {
    if ($BuildIfMissing) {
        $buildScript = Join-Path $PSScriptRoot "3_build_project.ps1"
        & $buildScript -Project $serverName -Distro $Distro -LinuxUser $LinuxUser -WorkDir $WorkDir
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Auto-build of '$serverName' failed."
            exit $LASTEXITCODE
        }
    }
    else {
        Write-Error "Executable '$WorkDir/bin/$serverName' not found. Build it with 3_build_project.ps1 or pass -BuildIfMissing."
        exit 1
    }
}

$certWsl = ""
$keyWsl = ""
if (-not [string]::IsNullOrWhiteSpace($TlsCert)) {
    $certWsl = Convert-ToWslPath -WinPath $TlsCert
}
if (-not [string]::IsNullOrWhiteSpace($TlsKey)) {
    $keyWsl = Convert-ToWslPath -WinPath $TlsKey
}

$cliArgs = @("-mode:$Mode")
if ($Mode -ne "https") {
    $cliArgs += "-httpport:$HttpPort"
}
if ($Mode -ne "http") {
    $cliArgs += "-httpsport:$HttpsPort"
    if ([string]::IsNullOrWhiteSpace($certWsl)) {
        $certWsl = "$WorkDir/certs/dev_server.crt"
    }
    if ([string]::IsNullOrWhiteSpace($keyWsl)) {
        $keyWsl = "$WorkDir/certs/dev_server.key"
    }
    $cliArgs += "-tlscert:$certWsl"
    $cliArgs += "-tlskey:$keyWsl"
    if (-not [string]::IsNullOrWhiteSpace($TlsKeyPass)) {
        $cliArgs += "-tlskeypass:$TlsKeyPass"
    }
}
$cliArgs += "-iobackend:$IoBackend"
if ($Threads -gt 0) {
    $cliArgs += "-threads:$Threads"
}
if ($LogStdout) {
    $cliArgs += "-log-stdout"
}
if ($NoLog) {
    $cliArgs += "-nolog"
}
if ($DevAllowWeakKeyPerms) {
    $cliArgs += "-dev-allow-weak-key-perms"
}
foreach ($ea in $ExtraArgs) {
    if (-not [string]::IsNullOrWhiteSpace($ea)) {
        $cliArgs += $ea
    }
}

$runBash = @'
WORK_DIR="$1"
SERVER_NAME="$2"
MODE="$3"
CERT_PATH="$4"
KEY_PATH="$5"
shift 5

if [ "$MODE" != "http" ] && [ "$CERT_PATH" = "$WORK_DIR/certs/dev_server.crt" ] && [ "$KEY_PATH" = "$WORK_DIR/certs/dev_server.key" ]; then
  if [ ! -f "$CERT_PATH" ] || [ ! -f "$KEY_PATH" ]; then
    mkdir -p "$WORK_DIR/certs"
    openssl req -x509 -newkey rsa:2048 -keyout "$KEY_PATH" -out "$CERT_PATH" -days 365 -nodes -subj "/CN=localhost" >/dev/null 2>&1
    chmod 600 "$KEY_PATH"
    echo "Generated development self-signed TLS certificate in $WORK_DIR/certs/"
  fi
fi

mkdir -p "$WORK_DIR/run/$SERVER_NAME"
cd "$WORK_DIR/run/$SERVER_NAME"

for d in "$WORK_DIR"/DEMO/*; do
  if [ -d "$d/www" ]; then
    d_base=$(basename "$d")
    clean_srv=$(echo "$SERVER_NAME" | sed 's/^D[0-9]*_//; s/Server$//; s/^G//')
    clean_d=$(echo "$d_base" | sed 's/^[0-9]*_//; s/Server$//')
    if [ "$d_base" = "$SERVER_NAME" ] || echo "$d_base" | grep -qi "$clean_srv" || echo "$SERVER_NAME" | grep -qi "$clean_d"; then
      rm -rf "$WORK_DIR/run/$SERVER_NAME/www"
      cp -rf "$d/www" "$WORK_DIR/run/$SERVER_NAME/www"
      mkdir -p "$WORK_DIR/bin"
      rm -rf "$WORK_DIR/bin/www"
      cp -rf "$d/www" "$WORK_DIR/bin/www"
      break
    fi
  fi
done


export LD_LIBRARY_PATH="$WORK_DIR/libs:${LD_LIBRARY_PATH:-}"
exec "$WORK_DIR/bin/$SERVER_NAME" "$@"
'@

Write-Host ("Starting Linux server '{0}' in WSL2 ({1}) -> {2}" -f $serverName, $Distro, ($cliArgs -join " "))
$rc = Invoke-WslScript -TargetDistro $Distro -User $LinuxUser -ScriptText $runBash -ScriptArgs (@($WorkDir, $serverName, $Mode, $certWsl, $keyWsl) + $cliArgs)
exit $rc
