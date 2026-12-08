param(
    [string]$ServerIp = $env:TEST_SERVER_BIND_IP,
    [string]$TlsProvider = $env:GHTTPS_TLS_PROVIDER,
    [string]$ExportDir = "",
    [ValidateSet("ECDSA","ECDSA-P256","ECDSA-P384","RSA","RSA3072","Ed25519","ML-DSA-44","ML-DSA-65","ML-DSA-87","DualCert","TriCert")][string]$KeyType = "ECDSA",
    [switch]$RotateOverlap
)

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { "tpSchannel" } else { $TlsProvider }

function Invoke-GSecGenW3cCert([string]$Kind, [int]$Days, [string]$OutCrt, [string]$OutKey) {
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

$IsPqcOrMulti = $KeyType -in @("ECDSA-P384","RSA3072","Ed25519","ML-DSA-44","ML-DSA-65","ML-DSA-87","DualCert","TriCert")
if ($IsPqcOrMulti) {
    $ExportTargets = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($ExportDir)) {
        $resolvedExport = if ([System.IO.Path]::IsPathRooted($ExportDir)) { $ExportDir } else { Join-Path $PSScriptRoot $ExportDir }
        $ExportTargets.Add($resolvedExport)
    } else {
        $ExportTargets.Add((Join-Path $PSScriptRoot "certs"))
        $ExportTargets.Add((Join-Path $PSScriptRoot "Win64\Debug\certs"))
        $ExportTargets.Add((Join-Path $PSScriptRoot "Win64\Release\certs"))
    }
    foreach ($t in ($ExportTargets | Select-Object -Unique)) {
        if ($RotateOverlap -and (Test-Path (Join-Path $t "server.crt"))) {
            Copy-Item -Path (Join-Path $t "server.crt") -Destination (Join-Path $t "server_prev.crt") -Force
            if (Test-Path (Join-Path $t "server.key")) {
                Copy-Item -Path (Join-Path $t "server.key") -Destination (Join-Path $t "server_prev.key") -Force
            }
        }
        if ($KeyType -eq "DualCert") {
            Invoke-GSecGenW3cCert "ECDSA" 14 (Join-Path $t "server.crt") (Join-Path $t "server.key")
            Invoke-GSecGenW3cCert "RSA" 14 (Join-Path $t "server_rsa.crt") (Join-Path $t "server_rsa.key")
        } elseif ($KeyType -eq "TriCert") {
            Invoke-GSecGenW3cCert "ECDSA" 14 (Join-Path $t "server.crt") (Join-Path $t "server.key")
            Invoke-GSecGenW3cCert "RSA" 14 (Join-Path $t "server_rsa.crt") (Join-Path $t "server_rsa.key")
            Invoke-GSecGenW3cCert "ML-DSA-65" 14 (Join-Path $t "server_mldsa.crt") (Join-Path $t "server_mldsa.key")
        } else {
            Invoke-GSecGenW3cCert $KeyType 14 (Join-Path $t "server.crt") (Join-Path $t "server.key")
        }
        if ($RotateOverlap) {
            $hashesList = @()
            foreach ($cf in @((Join-Path $t "server.crt"), (Join-Path $t "server_prev.crt"))) {
                if (Test-Path $cf) {
                    $pemTxt = [System.IO.File]::ReadAllText($cf)
                    $b64Clean = ($pemTxt -replace '-----BEGIN CERTIFICATE-----', '' -replace '-----END CERTIFICATE-----', '' -replace '\s+', '')
                    if ($b64Clean) {
                        $derBytes = [System.Convert]::FromBase64String($b64Clean)
                        $hBytes = [System.Security.Cryptography.SHA256]::Create().ComputeHash($derBytes)
                        $hashesList += ([System.BitConverter]::ToString($hBytes).Replace('-', '').ToLowerInvariant())
                    }
                }
            }
            $jsonHashes = ConvertTo-Json -InputObject @($hashesList | Select-Object -Unique) -Compress
            [System.IO.File]::WriteAllText((Join-Path $t "server_hashes.json"), $jsonHashes, [System.Text.Encoding]::ASCII)
        }
    }
    Write-Host "Generated W3C WT PEM certificates ($KeyType, 14 days, TLS Profile: $EffectiveTlsProvider)"
    Exit 0
}

Write-Host "--- Generating W3C WebTransport Certificate (ECDSA P-256, 14 days) ---" -ForegroundColor Cyan

$detectedIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
    Select-Object -ExpandProperty IPAddress)

$dnsNames = @('localhost', '127.0.0.1')
if ($detectedIps) { $dnsNames += $detectedIps }
if ($ServerIp) { $dnsNames += $ServerIp }
$dnsNames = @($dnsNames | Select-Object -Unique)
$primaryIp = if ($ServerIp) { $ServerIp } elseif ($detectedIps.Count -gt 0) { $detectedIps[0] } else { '127.0.0.1' }

if (-not $RotateOverlap) {
    Get-ChildItem Cert:\LocalMachine\GHttpsIOCPSvr -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like "*CN=$primaryIp*" -or $_.Subject -like "*CN=localhost*" -or $_.FriendlyName -eq "GHttpsIOCPSvr" } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

$notBefore = (Get-Date).AddDays(-1)
$notAfter  = (Get-Date).AddDays(13)

if ($KeyType -eq "RSA") {
    $cert = New-SelfSignedCertificate `
        -DnsName $dnsNames `
        -CertStoreLocation 'Cert:\LocalMachine\My' `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature, KeyEncipherment `
        -KeyExportPolicy Exportable `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
        -NotBefore $notBefore `
        -NotAfter $notAfter `
        -FriendlyName "GHttpsIOCPSvr"
} else {
    $cert = New-SelfSignedCertificate `
        -DnsName $dnsNames `
        -CertStoreLocation 'Cert:\LocalMachine\My' `
        -KeyAlgorithm ECDSA_nistP256 `
        -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature `
        -KeyExportPolicy Exportable `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
        -NotBefore $notBefore `
        -NotAfter $notAfter `
        -FriendlyName "GHttpsIOCPSvr"
}

if (-not $cert) {
    Write-Error "Failed to generate certificate. Ensure PowerShell is running as Administrator."
    Exit 1
}

$destStoreLM = New-Object System.Security.Cryptography.X509Certificates.X509Store('GHttpsIOCPSvr', 'LocalMachine')
$destStoreLM.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
$destStoreLM.Add($cert)
$destStoreLM.Close()

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { "tpSchannel" } else { $TlsProvider }

function Export-W3cCertPairToDir([string]$TargetOutDir, $CertObj) {
    if (-not (Test-Path $TargetOutDir)) {
        New-Item -ItemType Directory -Path $TargetOutDir -Force | Out-Null
    }
    $prevHashHex = $null
    if ($RotateOverlap -and (Test-Path (Join-Path $TargetOutDir "server.crt"))) {
        Copy-Item -Path (Join-Path $TargetOutDir "server.crt") -Destination (Join-Path $TargetOutDir "server_prev.crt") -Force
        if (Test-Path (Join-Path $TargetOutDir "server.key")) {
            Copy-Item -Path (Join-Path $TargetOutDir "server.key") -Destination (Join-Path $TargetOutDir "server_prev.key") -Force
        }
        try {
            $prevPem = [System.IO.File]::ReadAllText((Join-Path $TargetOutDir "server_prev.crt"))
            $prevB64 = ($prevPem -replace '-----BEGIN CERTIFICATE-----', '' -replace '-----END CERTIFICATE-----', '' -replace '\s+', '')
            if ($prevB64) {
                $prevDer = [System.Convert]::FromBase64String($prevB64)
                $prevHashHex = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($prevDer)).Replace('-', '').ToLowerInvariant()
            }
        } catch {}
    }
    $cerOut = Join-Path $TargetOutDir "localhost.cer"
    [System.IO.File]::WriteAllBytes($cerOut, $CertObj.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    $b64 = [System.Convert]::ToBase64String($CertObj.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    $crtPem = "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n"
    [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "server.crt"), $crtPem, [System.Text.Encoding]::ASCII)

    try {
        $pkcs8Bytes = $null
        $ecExport = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($CertObj)
        if ($ecExport) {
            if ($ecExport.PSObject.Methods['ExportPkcs8PrivateKey']) {
                $pkcs8Bytes = $ecExport.ExportPkcs8PrivateKey()
            } elseif ($ecExport -is [System.Security.Cryptography.ECDsaCng]) {
                $pkcs8Bytes = $ecExport.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
            }
        } else {
            $rsaExport = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($CertObj)
            if ($rsaExport) {
                if ($rsaExport.PSObject.Methods['ExportPkcs8PrivateKey']) {
                    $pkcs8Bytes = $rsaExport.ExportPkcs8PrivateKey()
                } elseif ($rsaExport -is [System.Security.Cryptography.RSACng]) {
                    $pkcs8Bytes = $rsaExport.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
                }
            }
        }
        if ($pkcs8Bytes) {
            $k64 = [System.Convert]::ToBase64String($pkcs8Bytes, [System.Base64FormattingOptions]::InsertLineBreaks)
            $keyPem = "-----BEGIN PRIVATE KEY-----`n$k64`n-----END PRIVATE KEY-----`n"
            [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "server.key"), $keyPem, [System.Text.Encoding]::ASCII)
        }
    } catch {
        Write-Warning "OpenSSL PEM key export note: $($_.Exception.Message)"
    }

    if ($RotateOverlap) {
        $curHashHex = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($CertObj.RawData)).Replace('-', '').ToLowerInvariant()
        $hashArr = @($curHashHex)
        if ($prevHashHex -and ($prevHashHex -ne $curHashHex)) {
            $hashArr += $prevHashHex
        }
        [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "server_hashes.json"), (ConvertTo-Json -InputObject $hashArr -Compress), [System.Text.Encoding]::ASCII)
    }
}

$ExportTargets = New-Object System.Collections.Generic.List[string]
if (-not [string]::IsNullOrWhiteSpace($ExportDir)) {
    $ResolvedExportDir = if ([System.IO.Path]::IsPathRooted($ExportDir)) { $ExportDir } else { Join-Path $PSScriptRoot $ExportDir }
    $ExportTargets.Add($ResolvedExportDir)
    if ((Test-Path (Join-Path $ResolvedExportDir "GTermBoxServer.exe")) -or (Test-Path (Join-Path $ResolvedExportDir "GHttpsIOCPSvr.exe"))) {
        $ExportTargets.Add((Join-Path $ResolvedExportDir "certs"))
    }
} else {
    $ExportTargets.Add((Join-Path $PSScriptRoot "certs"))
    if ($EffectiveTlsProvider -match '(?i)openssl') {
        $ExportTargets.Add((Join-Path $PSScriptRoot "test_certs"))
    }
    $RelBinDirs = @(
        "Win64\Debug",
        "Win64\Release",
        "GTermBox\Win64\Debug",
        "GTermBox\Win64\Release",
        "test_jeden\Win64\Debug",
        "testy\Win64\Debug",
        "GMcpSvr\Win64\Debug",
        "benchmark_suite\servers\ghttps_bench\Win64\Debug",
        "benchmark_suite\servers\ghttps_bench\Win64\Release",
        "benchmark_suite\servers\indy_bench\Win64\Debug",
        "benchmark_suite\servers\horse_bench\Win64\Debug",
        "DEMO\01_StaticAndSpaServer\Win64\Debug",
        "DEMO\02_JwtSecurityWafServer\Win64\Debug",
        "DEMO\03_HighSpeedFileStreamServer\Win64\Debug",
        "DEMO\04_WebSocketChatAndTelemetryServer\Win64\Debug",
        "DEMO\05_Http3QuicSpeedServer\Win64\Debug",
        "DEMO\06_TriProtocolHybridServer\Win64\Debug",
        "DEMO\08_MorseAudioServer\Win64\Debug",
        "DEMO\09_MoveServer\Win64\Debug",
        "DEMO\10_mTLSAuthServerAndClient\Win64\Debug",
        "DEMO\11_mTLSAuthSimpleServerAndClient\Win64\Debug",
        "DEMO2\01_MldsaHttpsDemo\Win64\Debug",
        "DEMO2\02_MldsaJwtDemo\Win64\Debug"
    )
    foreach ($relBin in $RelBinDirs) {
        $absBin = Join-Path $PSScriptRoot $relBin
        if (Test-Path $absBin) {
            $ExportTargets.Add((Join-Path $absBin "certs"))
        }
    }
}

foreach ($outTarget in ($ExportTargets | Select-Object -Unique)) {
    Export-W3cCertPairToDir $outTarget $cert
    Write-Host "PEM certificate and key exported to: $outTarget" -ForegroundColor Cyan
}

try {
    $cngUniqueName = $null
    $ecdsaKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
    if ($ecdsaKey -and $ecdsaKey.Key -and $ecdsaKey.Key.UniqueName) {
        $cngUniqueName = $ecdsaKey.Key.UniqueName
    } else {
        $rsaKeyAcl = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        if ($rsaKeyAcl -and $rsaKeyAcl.Key -and $rsaKeyAcl.Key.UniqueName) {
            $cngUniqueName = $rsaKeyAcl.Key.UniqueName
        }
    }
    if ($cngUniqueName) {
        $keyPath = "$env:ProgramData\Microsoft\Crypto\Keys\" + $cngUniqueName
        if (Test-Path $keyPath) {
            $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            & icacls.exe $keyPath /remove "*S-1-1-0" /Q | Out-Null
            & icacls.exe $keyPath /grant "*S-1-5-18:(R)" "*S-1-5-32-544:(R)" "*$($currentUser.Value):(R)" /Q | Out-Null
            $acl = Get-Acl -Path $keyPath
            $rulesToRemove = @($acl.Access | Where-Object { $_.IdentityReference.Value -match 'S-1-1-0|Everyone|Wszyscy' })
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
            Set-Acl -Path $keyPath -AclObject $acl
            Write-Host "CNG private key permissions successfully configured (SYSTEM, Administrators and installing user $env:USERNAME)." -ForegroundColor Green
        }
    }
} catch {
    Write-Warning "Key ACL configuration note: $_"
}

$sha256 = [System.Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)
$hashArrayStr = '[' + (($sha256 | ForEach-Object { $_.ToString() }) -join ', ') + ']'
$hashHexStr = [System.BitConverter]::ToString($sha256).Replace('-', '')

Write-Host "`nSuccess! Certificate generated in compliance with W3C WebTransport:" -ForegroundColor Green
Write-Host "Thumbprint (SHA-1): " $cert.Thumbprint -ForegroundColor Yellow
Write-Host "TLS Profile:        " $EffectiveTlsProvider -ForegroundColor Cyan
Write-Host "Valid from:         " $cert.NotBefore
Write-Host "Valid to:           " $cert.NotAfter
Write-Host "Algorithm:          ECDSA P-256 (secp256r1) [W3C Compliant]" -ForegroundColor Cyan
Write-Host "SHA-256 Hex:        " $hashHexStr -ForegroundColor Cyan
Write-Host "SHA-256 Array:      " $hashArrayStr -ForegroundColor Cyan
Write-Host "`nCertificate is installed in Cert:\LocalMachine\GHttpsIOCPSvr." -ForegroundColor Green
