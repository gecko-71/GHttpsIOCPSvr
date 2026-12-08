[CmdletBinding()]
param(
    [switch]$VerifyOnly,
    [switch]$SkipUserRoot,
    [string]$TlsProvider = $env:GHTTPS_TLS_PROVIDER,
    [switch]$CleanPemFiles
)

$ErrorActionPreference = 'Continue'

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$SubjectPattern = '(^|,\s*)CN=(localhost|admin|usr\d+|mallory|GHttpsIOCP-DemoRootCA|Demo[A-Za-z]*Client|GTermBox[^,]*|\d{1,3}(\.\d{1,3}){3})(,|$)'
$ExcludedFriendlyNames = @('IIS Express Development Certificate', 'ASP.NET Core HTTPS development certificate')
$StoreNames = @('GHttpsIOCPSvr', 'GMcpSvr', 'My', 'Root', 'CA', 'TrustedPeople', 'ExpiredStore', 'TestExpiredStore', 'PyTestExpiredStore')

function Remove-CertificateKey([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    if (-not $Cert.HasPrivateKey) { return }
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
        if ($rsa -is [System.Security.Cryptography.RSACng]) {
            $rsa.Key.Delete()
            return
        } elseif ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $rsa.PersistKeyInCsp = $false
            $rsa.Clear()
            return
        }
    } catch {
    }
    try {
        $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Cert)
        if ($ecdsa -is [System.Security.Cryptography.ECDsaCng]) {
            $ecdsa.Key.Delete()
        }
    } catch {
    }
}

$Mode = 'REMOVING'
if ($VerifyOnly) { $Mode = 'VERIFYING' }

Write-Host '=========================================================================' -ForegroundColor Yellow
Write-Host "      $Mode GHttpsIOCPSvr / GTermBox CERTIFICATES" -ForegroundColor Yellow
Write-Host '=========================================================================' -ForegroundColor Yellow

$Removed = 0
$Failed = 0
$Remaining = 0
$MachineStoreCerts = @{}

foreach ($Location in @('LocalMachine', 'CurrentUser')) {
    if ($Location -eq 'LocalMachine' -and -not $IsAdmin -and -not $VerifyOnly) {
        Write-Host 'Skipping LocalMachine stores (Administrator rights required).' -ForegroundColor DarkYellow
    }
    foreach ($StoreName in $StoreNames) {
        if ($Location -eq 'CurrentUser' -and $StoreName -eq 'Root' -and $SkipUserRoot) { continue }
        $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, $Location)
        $Flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
        if ($VerifyOnly -or ($Location -eq 'LocalMachine' -and -not $IsAdmin)) {
            $Flags = $Flags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly
        } else {
            $Flags = $Flags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
        }
        try { $Store.Open($Flags) } catch { continue }
        try {
            $Targets = @($Store.Certificates | Where-Object { $_.Subject -match $SubjectPattern -and $ExcludedFriendlyNames -notcontains $_.FriendlyName })
            foreach ($Cert in $Targets) {
                $Label = "{0}\{1} {2} [{3}] expires {4:yyyy-MM-dd}" -f $Location, $StoreName, $Cert.Subject, $Cert.Thumbprint, $Cert.NotAfter
                if ($Location -eq 'LocalMachine') {
                    $MachineStoreCerts["$StoreName|$($Cert.Thumbprint)"] = $true
                }
                if ($VerifyOnly -or ($Location -eq 'LocalMachine' -and -not $IsAdmin)) {
                    Write-Host "  FOUND   $Label" -ForegroundColor Red
                    $Remaining++
                    continue
                }
                try {
                    $Store.Remove($Cert)
                    Remove-CertificateKey $Cert
                    Write-Host "  REMOVED $Label" -ForegroundColor Cyan
                    $Removed++
                } catch {
                    if (-not $IsAdmin -and $MachineStoreCerts.ContainsKey("$StoreName|$($Cert.Thumbprint)")) {
                        Write-Host "  SKIPPED $Label (inherited from LocalMachine)" -ForegroundColor DarkYellow
                    } else {
                        Write-Host "  FAILED  $Label : $($_.Exception.Message)" -ForegroundColor DarkYellow
                        $Failed++
                    }
                }
            }
        } finally {
            $Store.Close()
        }
    }
}

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { 'tpSchannel' } else { $TlsProvider }
$ShouldHandleFiles = $CleanPemFiles -or ($EffectiveTlsProvider -match '(?i)openssl')
if ($ShouldHandleFiles) {
    $LocalCertRelPaths = @(
        'localhost.cer',
        'localhost.crt',
        'localhost.key',
        'server.crt',
        'server.key',
        'server.sha256',
        'server_rsa.crt',
        'server_rsa.key',
        'server_mldsa.crt',
        'server_mldsa.key',
        'server_ecdsa.crt',
        'server_ecdsa.key',
        'server_prev.crt',
        'server_prev.key',
        'server_hashes.json',
        'mcp_server.crt',
        'mcp_server.key',
        'mcp_server_rsa.crt',
        'mcp_server_rsa.key',
        'mcp_server_mldsa.crt',
        'mcp_server_mldsa.key'
    )
    $TargetDirs = @(
        '.',
        'certs',
        'Win64\Debug\certs',
        'Win64\Release\certs',
        'GTermBox\Win64\Debug\certs',
        'GTermBox\Win64\Release\certs',
        'test_jeden\Win64\Debug\certs',
        'testy\Win64\Debug\certs',
        'GMcpSvr\Win64\Debug\certs',
        'benchmark_suite\servers\ghttps_bench\Win64\Debug\certs',
        'benchmark_suite\servers\ghttps_bench\Win64\Release\certs',
        'benchmark_suite\servers\indy_bench\Win64\Debug\certs',
        'benchmark_suite\servers\horse_bench\Win64\Debug\certs',
        'DEMO\01_StaticAndSpaServer\Win64\Debug\certs',
        'DEMO\02_JwtSecurityWafServer\Win64\Debug\certs',
        'DEMO\03_HighSpeedFileStreamServer\Win64\Debug\certs',
        'DEMO\04_WebSocketChatAndTelemetryServer\Win64\Debug\certs',
        'DEMO\05_Http3QuicSpeedServer\Win64\Debug\certs',
        'DEMO\06_TriProtocolHybridServer\Win64\Debug\certs',
        'DEMO\08_MorseAudioServer\Win64\Debug\certs',
        'DEMO\09_MoveServer\Win64\Debug\certs',
        'DEMO\10_mTLSAuthServerAndClient\Win64\Debug\certs',
        'DEMO\11_mTLSAuthSimpleServerAndClient\Win64\Debug\certs',
        'DEMO2\01_MldsaHttpsDemo\Win64\Debug\certs',
        'DEMO2\02_MldsaJwtDemo\Win64\Debug\certs'
    )
    foreach ($relDir in $TargetDirs) {
        $dirPath = Join-Path $PSScriptRoot $relDir
        if (-not (Test-Path $dirPath)) { continue }
        foreach ($relFile in $LocalCertRelPaths) {
            $candPath = Join-Path $dirPath $relFile
            if (Test-Path $candPath) {
                if ($VerifyOnly) {
                    Write-Host "  FOUND FILE $candPath" -ForegroundColor Red
                    $Remaining++
                } else {
                    try {
                        Remove-Item -Path $candPath -Force -ErrorAction Stop
                        Write-Host "  REMOVED FILE $candPath" -ForegroundColor Cyan
                        $Removed++
                    } catch {
                        Write-Host "  FAILED FILE $candPath : $($_.Exception.Message)" -ForegroundColor DarkYellow
                        $Failed++
                    }
                }
            }
        }
    }
}

Write-Host '-------------------------------------------------------------------------' -ForegroundColor Yellow
if ($VerifyOnly) {
    if ($Remaining -eq 0) {
        Write-Host 'CLEAN: no project certificates found in any certificate store.' -ForegroundColor Green
        exit 0
    }
    Write-Host "NOT CLEAN: $Remaining project certificate(s) still present." -ForegroundColor Red
    exit 1
}
Write-Host "Removed: $Removed  Failed: $Failed" -ForegroundColor Green
Write-Host '=========================================================================' -ForegroundColor Yellow
if ($Failed -gt 0) { exit 1 }
exit 0
