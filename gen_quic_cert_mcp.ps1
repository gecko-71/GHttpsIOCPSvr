param(
    [string]$TlsProvider = $env:GHTTPS_TLS_PROVIDER,
    [string]$ExportDir = "",
    [ValidateSet("RSA","RSA3072","ECDSA","ECDSA-P256","ECDSA-P384","Ed25519","ML-DSA-44","ML-DSA-65","ML-DSA-87","DualCert","TriCert")][string]$KeyType = "RSA"
)

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { "tpSchannel" } else { $TlsProvider }

function Invoke-GSecGenMcpCert([string]$Kind, [int]$Days, [string]$OutCrt, [string]$OutKey) {
    $candidates = @(
        (Join-Path $PSScriptRoot "GSecLib\tests\Win64\Debug\GSecLibTest.exe"),
        (Join-Path $PSScriptRoot "GSecLib\tests\Win64\Release\GSecLibTest.exe"),
        (Join-Path $PSScriptRoot "Win64\Debug\GSecLibTest.exe"),
        (Join-Path $PSScriptRoot "Win64\Release\GSecLibTest.exe")
    )
    $exe = $null
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            $exe = $c
            break
        }
    }
    if (-not $exe) {
        Write-Error "GSecLibTest.exe not found for KeyType=$Kind."
        Exit 1
    }
    $outDir = Split-Path -Parent $OutCrt
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $binDir = Join-Path $PSScriptRoot "bin"
    $oldPath = $env:PATH
    if (Test-Path $binDir) {
        $env:PATH = "$binDir;$oldPath"
    }
    try {
        & $exe --gen-cert $Kind localhost $Days $OutCrt $OutKey | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Error "GSecLibTest --gen-cert failed for $Kind (exit=$LASTEXITCODE)"
            Exit $LASTEXITCODE
        }
    } finally {
        $env:PATH = $oldPath
    }
}

$IsPqcOrMulti = $KeyType -in @("ECDSA","ECDSA-P256","ECDSA-P384","RSA3072","Ed25519","ML-DSA-44","ML-DSA-65","ML-DSA-87","DualCert","TriCert")
if ($IsPqcOrMulti) {
    $ExportTargets = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($ExportDir)) {
        $resolvedExport = if ([System.IO.Path]::IsPathRooted($ExportDir)) { $ExportDir } else { Join-Path $PSScriptRoot $ExportDir }
        $ExportTargets.Add($resolvedExport)
    } else {
        $ExportTargets.Add((Join-Path $PSScriptRoot "certs"))
    }
    foreach ($t in ($ExportTargets | Select-Object -Unique)) {
        if ($KeyType -eq "DualCert") {
            Invoke-GSecGenMcpCert "ECDSA" 1825 (Join-Path $t "mcp_server.crt") (Join-Path $t "mcp_server.key")
            Invoke-GSecGenMcpCert "RSA" 1825 (Join-Path $t "mcp_server_rsa.crt") (Join-Path $t "mcp_server_rsa.key")
        } elseif ($KeyType -eq "TriCert") {
            Invoke-GSecGenMcpCert "ECDSA" 1825 (Join-Path $t "mcp_server.crt") (Join-Path $t "mcp_server.key")
            Invoke-GSecGenMcpCert "RSA" 1825 (Join-Path $t "mcp_server_rsa.crt") (Join-Path $t "mcp_server_rsa.key")
            Invoke-GSecGenMcpCert "ML-DSA-65" 1825 (Join-Path $t "mcp_server_mldsa.crt") (Join-Path $t "mcp_server_mldsa.key")
        } else {
            Invoke-GSecGenMcpCert $KeyType 1825 (Join-Path $t "mcp_server.crt") (Join-Path $t "mcp_server.key")
        }
    }
    Write-Host "Generated MCP PEM certificates ($KeyType, TLS Profile: $EffectiveTlsProvider)"
    Exit 0
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Get-ChildItem Cert:\CurrentUser\GMcpSvr -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "*CN=localhost*" -or $_.FriendlyName -eq "GMcpSvr" } | Remove-Item -Force -ErrorAction SilentlyContinue
if ($isAdmin) {
    Get-ChildItem Cert:\LocalMachine\GMcpSvr -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "*CN=localhost*" -or $_.FriendlyName -eq "GMcpSvr" } | Remove-Item -Force -ErrorAction SilentlyContinue
}

$baseStore = if ($isAdmin) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }

$cert = New-SelfSignedCertificate `
    -DnsName 'localhost', '127.0.0.1' `
    -CertStoreLocation $baseStore `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -KeyExportPolicy Exportable `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1,1.3.6.1.5.5.7.3.2') `
    -NotAfter (Get-Date).AddYears(5) `
    -FriendlyName "GMcpSvr"

if (-not $cert) {
    Write-Error "Failed to generate certificate."
    Exit 1
}

$destStoreCU = New-Object System.Security.Cryptography.X509Certificates.X509Store("GMcpSvr", "CurrentUser")
$destStoreCU.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
$destStoreCU.Add($cert)
$destStoreCU.Close()

if ($isAdmin) {
    try {
        $destStoreLM = New-Object System.Security.Cryptography.X509Certificates.X509Store("GMcpSvr", "LocalMachine")
        $destStoreLM.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $destStoreLM.Add($cert)
        $destStoreLM.Close()
    } catch {}
}

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { "tpSchannel" } else { $TlsProvider }

function Export-McpCertPairToDir([string]$TargetOutDir, $CertObj) {
    if (-not (Test-Path $TargetOutDir)) {
        New-Item -ItemType Directory -Path $TargetOutDir -Force | Out-Null
    }
    $b64 = [System.Convert]::ToBase64String($CertObj.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    $crtPem = "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n"
    [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "mcp_server.crt"), $crtPem, [System.Text.Encoding]::ASCII)

    try {
        $expRsaKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($CertObj)
        if ($expRsaKey) {
            $pkcs8Bytes = $null
            if ($expRsaKey.PSObject.Methods['ExportPkcs8PrivateKey']) {
                $pkcs8Bytes = $expRsaKey.ExportPkcs8PrivateKey()
            } elseif ($expRsaKey -is [System.Security.Cryptography.RSACng]) {
                $pkcs8Bytes = $expRsaKey.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
            }
            if ($pkcs8Bytes) {
                $k64 = [System.Convert]::ToBase64String($pkcs8Bytes, [System.Base64FormattingOptions]::InsertLineBreaks)
                $keyPem = "-----BEGIN PRIVATE KEY-----`n$k64`n-----END PRIVATE KEY-----`n"
                [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "mcp_server.key"), $keyPem, [System.Text.Encoding]::ASCII)
            }
        }
    } catch {
        Write-Warning "OpenSSL PEM key export note: $($_.Exception.Message)"
    }
}

$ExportTargets = New-Object System.Collections.Generic.List[string]
if (-not [string]::IsNullOrWhiteSpace($ExportDir)) {
    $ResolvedExportDir = if ([System.IO.Path]::IsPathRooted($ExportDir)) { $ExportDir } else { Join-Path $PSScriptRoot $ExportDir }
    $ExportTargets.Add($ResolvedExportDir)
} else {
    $ExportTargets.Add((Join-Path $PSScriptRoot "certs"))
    if ($EffectiveTlsProvider -match '(?i)openssl') {
        $ExportTargets.Add((Join-Path $PSScriptRoot "test_certs"))
    }
    foreach ($relBin in @("Win64\Debug", "Win64\Release", "GMcpSvr\Win64\Debug", "GMcpSvr\Win64\Release")) {
        $absBin = Join-Path $PSScriptRoot $relBin
        if (Test-Path $absBin) {
            $ExportTargets.Add((Join-Path $absBin "certs"))
        }
    }
}

foreach ($outTarget in ($ExportTargets | Select-Object -Unique)) {
    Export-McpCertPairToDir $outTarget $cert
}

try {
    $rsaKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    if ($rsaKey -and $rsaKey.Key) {
        $keyName = $rsaKey.Key.UniqueName
        $keyPaths = @(
            "$env:ProgramData\Microsoft\Crypto\Keys\$keyName",
            "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys\$keyName",
            "$env:APPDATA\Microsoft\Crypto\Keys\$keyName",
            "$env:APPDATA\Microsoft\Crypto\RSA\$keyName"
        )
        foreach ($kp in $keyPaths) {
            if (Test-Path $kp) {
                $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
                & icacls.exe $kp /remove "*S-1-1-0" "*S-1-5-32-545" /Q | Out-Null
                & icacls.exe $kp /grant "*S-1-5-18:(R)" "*S-1-5-32-544:(R)" "*$($currentUser.Value):(R)" /Q | Out-Null
                $acl = Get-Acl -Path $kp
                $rulesToRemove = @($acl.Access | Where-Object { $_.IdentityReference.Value -match 'S-1-1-0|Everyone|Wszyscy|S-1-5-32-545|BUILTIN\\Users' })
                foreach ($r in $rulesToRemove) {
                    [void]$acl.RemoveAccessRule($r)
                }
                $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
                $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, 'Read', 'Allow')))
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, 'Read', 'Allow')))
                if ($currentUser) {
                    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUser, 'Read', 'Allow')))
                }
                Set-Acl -Path $kp -AclObject $acl
            }
        }
    }
} catch {
    Write-Warning "Key ACL configuration note: $_"
}

Write-Host "New CNG MCP certificate generated successfully." -ForegroundColor Green
Write-Host "Store Name:  GMcpSvr" -ForegroundColor Cyan
Write-Host "TLS Profile: $EffectiveTlsProvider" -ForegroundColor Cyan
Write-Host "Subject:     $($cert.Subject)" -ForegroundColor Cyan
Write-Host "Thumbprint:  $($cert.Thumbprint)" -ForegroundColor Yellow
Write-Host "Valid Until: $($cert.NotAfter)" -ForegroundColor Green
