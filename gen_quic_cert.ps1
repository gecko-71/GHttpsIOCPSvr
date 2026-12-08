param(
    [string]$ServerIp = $env:TEST_SERVER_BIND_IP,
    [string]$TlsProvider = $env:GHTTPS_TLS_PROVIDER,
    [string]$ExportDir = "",
    [ValidateSet("ECDSA","ECDSA-P256","ECDSA-P384","RSA","RSA3072","Ed25519","ML-DSA-44","ML-DSA-65","ML-DSA-87","DualCert","TriCert")][string]$KeyType = "ECDSA"
)

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { "tpSchannel" } else { $TlsProvider }

function Invoke-GSecGenCert([string]$Kind, [int]$Days, [string]$OutCrt, [string]$OutKey) {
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
        if ($KeyType -eq "DualCert") {
            Invoke-GSecGenCert "ECDSA" 14 (Join-Path $t "server.crt") (Join-Path $t "server.key")
            Invoke-GSecGenCert "RSA" 14 (Join-Path $t "server_rsa.crt") (Join-Path $t "server_rsa.key")
        } elseif ($KeyType -eq "TriCert") {
            Invoke-GSecGenCert "ECDSA" 14 (Join-Path $t "server.crt") (Join-Path $t "server.key")
            Invoke-GSecGenCert "RSA" 14 (Join-Path $t "server_rsa.crt") (Join-Path $t "server_rsa.key")
            Invoke-GSecGenCert "ML-DSA-65" 14 (Join-Path $t "server_mldsa.crt") (Join-Path $t "server_mldsa.key")
        } else {
            Invoke-GSecGenCert $KeyType 14 (Join-Path $t "server.crt") (Join-Path $t "server.key")
        }
    }
    Write-Host "Generated QUIC/TLS PEM certificates ($KeyType, TLS Profile: $EffectiveTlsProvider)"
    Exit 0
}

$detectedIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
    Select-Object -ExpandProperty IPAddress)

$dnsNames = @('localhost', '127.0.0.1')
if ($detectedIps) { $dnsNames += $detectedIps }
if ($ServerIp) { $dnsNames += $ServerIp }
$dnsNames = @($dnsNames | Select-Object -Unique)

Get-ChildItem Cert:\LocalMachine\GHttpsIOCPSvr, Cert:\CurrentUser\GHttpsIOCPSvr -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like "*CN=localhost*" -or $_.FriendlyName -eq "GHttpsIOCPSvr" } |
    Remove-Item -Force -ErrorAction SilentlyContinue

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

$destStoreLM = New-Object System.Security.Cryptography.X509Certificates.X509Store("GHttpsIOCPSvr", "LocalMachine")
$destStoreLM.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
$destStoreLM.Add($cert)
$destStoreLM.Close()

$EffectiveTlsProvider = if ([string]::IsNullOrWhiteSpace($TlsProvider)) { "tpSchannel" } else { $TlsProvider }

function Export-QuicCertPairToDir([string]$TargetOutDir, $CertObj) {
    if (-not (Test-Path $TargetOutDir)) {
        New-Item -ItemType Directory -Path $TargetOutDir -Force | Out-Null
    }
    $cerOut = Join-Path $TargetOutDir "localhost.cer"
    [System.IO.File]::WriteAllBytes($cerOut, $CertObj.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    $b64 = [System.Convert]::ToBase64String($CertObj.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    $crtPem = "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n"
    [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "server.crt"), $crtPem, [System.Text.Encoding]::ASCII)

    try {
        $pkcs8Bytes = $null
        $ecKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($CertObj)
        if ($ecKey) {
            if ($ecKey.PSObject.Methods['ExportPkcs8PrivateKey']) {
                $pkcs8Bytes = $ecKey.ExportPkcs8PrivateKey()
            } elseif ($ecKey -is [System.Security.Cryptography.ECDsaCng]) {
                $pkcs8Bytes = $ecKey.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
            }
        } else {
            $rsaKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($CertObj)
            if ($rsaKey) {
                if ($rsaKey.PSObject.Methods['ExportPkcs8PrivateKey']) {
                    $pkcs8Bytes = $rsaKey.ExportPkcs8PrivateKey()
                } elseif ($rsaKey -is [System.Security.Cryptography.RSACng]) {
                    $pkcs8Bytes = $rsaKey.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
                }
            }
        }
        if ($pkcs8Bytes) {
            $k64 = [System.Convert]::ToBase64String($pkcs8Bytes, [System.Base64FormattingOptions]::InsertLineBreaks)
            $keyPem = "-----BEGIN PRIVATE KEY-----`n$k64`n-----END PRIVATE KEY-----`n"
            [System.IO.File]::WriteAllText((Join-Path $TargetOutDir "server.key"), $keyPem, [System.Text.Encoding]::ASCII)
        }
    } catch {
        Write-Warning "OpenSSL PEM key export info: $($_.Exception.Message)"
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
    Export-QuicCertPairToDir $outTarget $cert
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
        $keyName = $cngUniqueName
        $keyPath = "$env:ProgramData\Microsoft\Crypto\Keys\$keyName"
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
            Write-Host "Granted restricted Read permission for private key file: $keyPath"
        }
    }
} catch {
    Write-Host "Key ACL info: $($_.Exception.Message)"
}

Write-Host "New CNG W3C WebTransport certificate generated and ready in GHttpsIOCPSvr store (TLS Profile: $EffectiveTlsProvider)"
Write-Host "Thumbprint: $($cert.Thumbprint)"
