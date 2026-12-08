param(
    [ValidateSet("all", "ls-qpack", "msquic", "msquicssl", "openssl")]
    [string]$Library = "all",
    [switch]$KeepTemp
)

$ErrorActionPreference = "Continue"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outputDir = $scriptDir
$tmpDir = Join-Path $scriptDir "_build_tmp"

if (-not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
}

if (-not (Test-Path $tmpDir)) {
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
}

function Import-VcVars64 {
    if (Get-Command nmake -ErrorAction SilentlyContinue) {
        return $true
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $vcvars = $null
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($vsPath) {
            $cand = Join-Path ($vsPath | Select-Object -First 1) "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path $cand) {
                $vcvars = $cand
            }
        }
    }
    if (-not $vcvars) {
        $manualCandidates = @(
            "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat",
            "C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat",
            "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
            "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
            "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
            "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
            "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
        )
        foreach ($mc in $manualCandidates) {
            if (Test-Path $mc) {
                $vcvars = $mc
                break
            }
        }
    }
    if (-not $vcvars) {
        return $false
    }
    $envDump = & cmd.exe /c "`"$vcvars`" >nul 2>&1 && set"
    if ($LASTEXITCODE -ne 0) {
        return $false
    }
    foreach ($line in $envDump) {
        $idx = $line.IndexOf("=")
        if ($idx -gt 0) {
            $k = $line.Substring(0, $idx)
            $v = $line.Substring($idx + 1)
            [System.Environment]::SetEnvironmentVariable($k, $v, "Process")
        }
    }
    return [bool](Get-Command nmake -ErrorAction SilentlyContinue)
}

function Ensure-NasmInPath {
    if (Get-Command nasm -ErrorAction SilentlyContinue) {
        return $true
    }
    $nasmDirs = @()
    $nasmDirs += Join-Path $env:ProgramFiles "NASM"
    $nasmDirs += (Get-ChildItem -Path $env:ProgramFiles -Directory -Filter "nasm*" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $nasmDirs += Join-Path $env:LOCALAPPDATA "bin\NASM"
    foreach ($nd in $nasmDirs) {
        if ($nd -and (Test-Path (Join-Path $nd "nasm.exe"))) {
            $env:PATH = "$nd;$env:PATH"
            return $true
        }
    }
    return $false
}

function Convert-ToMsysPath {
    param([string]$WinPath)
    $p = $WinPath -replace "\\", "/"
    if ($p -match "^([A-Za-z]):/(.*)$") {
        return "/" + $Matches[1].ToLower() + "/" + $Matches[2]
    }
    return $p
}

function New-MsvcImportLibFromDll {
    param(
        [string]$DllPath,
        [string]$OutLibPath,
        [string]$WorkDir
    )
    $dumpbinCmd = Get-Command dumpbin -ErrorAction SilentlyContinue
    $libCmd = Get-Command lib -ErrorAction SilentlyContinue
    if (-not $dumpbinCmd -or -not $libCmd) {
        return $false
    }
    $dllName = Split-Path -Leaf $DllPath
    $defPath = Join-Path $WorkDir ($dllName + ".def")
    $exports = & $dumpbinCmd.Source /EXPORTS $DllPath
    if ($LASTEXITCODE -ne 0) {
        return $false
    }
    $defLines = New-Object System.Collections.Generic.List[string]
    $defLines.Add("LIBRARY $dllName")
    $defLines.Add("EXPORTS")
    foreach ($line in $exports) {
        if ($line -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+([A-Za-z0-9_@$?]+)') {
            $defLines.Add("  " + $Matches[1])
        }
    }
    if ($defLines.Count -le 2) {
        return $false
    }
    [System.IO.File]::WriteAllLines($defPath, $defLines, [System.Text.Encoding]::ASCII)
    & $libCmd.Source /NOLOGO /MACHINE:X64 "/DEF:$defPath" "/OUT:$OutLibPath" | Out-Null
    return ($LASTEXITCODE -eq 0 -and (Test-Path $OutLibPath))
}

$buildLsQpack = ($Library -eq "all" -or $Library -eq "ls-qpack")
$buildOpenssl = ($Library -eq "all" -or $Library -eq "openssl" -or $Library -eq "msquic" -or $Library -eq "msquicssl")
$buildMsquic = ($Library -eq "all" -or $Library -eq "msquic")
$buildMsquicSsl = ($Library -eq "all" -or $Library -eq "msquic" -or $Library -eq "msquicssl")

Write-Host ("=" * 80)
Write-Host "WINDOWS NATIVE LIBRARIES BUILDER"
Write-Host "Target: $Library"
Write-Host "Output: $outputDir"
Write-Host ("=" * 80)

$vcReady = Import-VcVars64
$nasmReady = Ensure-NasmInPath
$msysBash = "C:\msys64\usr\bin\bash.exe"
$msysGcc = "C:\msys64\mingw64\bin\gcc.exe"
$msysReady = (Test-Path $msysBash) -and (Test-Path $msysGcc)

Write-Host ("Toolchain: MSVC/vcvars64={0} | NASM={1} | MSYS2-mingw64={2}" -f $vcReady, $nasmReady, $msysReady)

if ($buildLsQpack) {
    Write-Host "[1/4] Building ls-qpack.dll..."
    $lsqpackDir = Join-Path $tmpDir "ls-qpack"
    if (Test-Path $lsqpackDir) {
        Remove-Item $lsqpackDir -Recurse -Force
    }

    & git clone --depth 1 https://github.com/litespeedtech/ls-qpack.git $lsqpackDir
    if ($LASTEXITCODE -eq 0) {
        $cmakeBuildDir = Join-Path $lsqpackDir "build"
        & cmake -S $lsqpackDir -B $cmakeBuildDir -A x64 "-DCMAKE_POLICY_VERSION_MINIMUM=3.5" -DCMAKE_BUILD_TYPE=Release -DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=ON -DBUILD_SHARED_LIBS=ON -DLSQPACK_BIN=OFF
        if ($LASTEXITCODE -eq 0) {
            & cmake --build $cmakeBuildDir --config Release
            $foundDll = Get-ChildItem -Path $cmakeBuildDir -Filter "ls-qpack.dll" -Recurse | Select-Object -First 1
            if ($foundDll) {
                Copy-Item -Path $foundDll.FullName -Destination $outputDir -Force
                Write-Host "  [OK] ls-qpack.dll -> $outputDir\ls-qpack.dll"
            }
        }
    }
}

$opensslIncDir = $null
$opensslLibDir = $null

if ($buildOpenssl) {
    Write-Host "[2/4] Building OpenSSL 3.5 (libcrypto-3-x64.dll & libssl-3-x64.dll)..."
    $opensslBuilt = $false
    $opensslDir = Join-Path $tmpDir "openssl"
    if (Test-Path $opensslDir) {
        Remove-Item $opensslDir -Recurse -Force
    }

    $strawberryPerl = "C:\Strawberry\perl\bin\perl.exe"
    $hasStrawberryPerl = Test-Path $strawberryPerl

    if (-not $nasmReady) {
        Write-Warning "NASM not found in PATH or C:\Program Files\nasm*. OpenSSL 3.5 source build requires NASM."
    }

    $clonedOpenssl = $false
    if (($hasStrawberryPerl -and $vcReady -and $nasmReady) -or ($msysReady -and $nasmReady)) {
        try {
            & git clone --depth 1 -b openssl-3.5 https://github.com/openssl/openssl.git $opensslDir
            if ($LASTEXITCODE -eq 0) {
                $clonedOpenssl = $true
            }
        } catch {
            Write-Warning "Failed to clone OpenSSL 3.5 from GitHub: $($_.Exception.Message)"
        }
        if (-not $clonedOpenssl) {
            $localOpenssl = Join-Path $scriptDir "..\http3_src\sources\msquic_full\submodules\openssl"
            if (Test-Path (Join-Path $localOpenssl ".git")) {
                if (Test-Path $opensslDir) {
                    Remove-Item $opensslDir -Recurse -Force
                }
                Write-Host "  Using local OpenSSL 3.5 repository: $localOpenssl"
                & git clone --no-hardlinks $localOpenssl $opensslDir
                if ($LASTEXITCODE -eq 0) {
                    $clonedOpenssl = $true
                }
            }
        }
    } else {
        Write-Warning "Missing toolchain for OpenSSL 3.5 source build: need (Strawberry Perl + Visual Studio vcvars64 + NASM) or (MSYS2 mingw64 + NASM)."
    }

    if ($clonedOpenssl -and $hasStrawberryPerl -and $vcReady -and $nasmReady) {
        Write-Host "  Building OpenSSL 3.5 via MSVC (VC-WIN64A + Strawberry Perl)..."
        try {
            Push-Location $opensslDir
            try {
                & $strawberryPerl Configure VC-WIN64A shared no-tests no-docs no-makedepend
                if ($LASTEXITCODE -eq 0) {
                    & nmake build_libs
                    $foundCrypto = Get-ChildItem -Path $opensslDir -Filter "libcrypto-3-x64.dll" -Recurse | Select-Object -First 1
                    $foundSsl = Get-ChildItem -Path $opensslDir -Filter "libssl-3-x64.dll" -Recurse | Select-Object -First 1
                    if ($foundCrypto -and $foundSsl) {
                        Copy-Item -Path $foundCrypto.FullName -Destination $outputDir -Force
                        Copy-Item -Path $foundSsl.FullName -Destination $outputDir -Force
                        $opensslIncDir = Join-Path $opensslDir "include"
                        $opensslLibDir = $opensslDir
                        $opensslBuilt = $true
                        Write-Host "  [OK] OpenSSL 3.5 compiled via MSVC."
                    }
                }
            } finally {
                Pop-Location
            }
        } catch {
            Write-Warning "MSVC OpenSSL 3.5 build failed: $($_.Exception.Message)"
        }
    }

    if ($clonedOpenssl -and (-not $opensslBuilt) -and $msysReady -and $nasmReady) {
        Write-Host "  Building OpenSSL 3.5 via MSYS2 MinGW-w64..."
        try {
            $msysOpensslDir = Convert-ToMsysPath $opensslDir
            $nasmDir = Split-Path -Parent (Get-Command nasm).Source
            $msysNasmDir = Convert-ToMsysPath $nasmDir
            $bashCmd = "set -e; export PATH='/mingw64/bin:/usr/bin:${msysNasmDir}:'`"`$PATH`"; cd '$msysOpensslDir'; perl ./Configure mingw64 shared no-tests no-docs -static-libgcc; make -j`$(nproc) build_libs"
            & $msysBash -lc $bashCmd
            if ($LASTEXITCODE -eq 0) {
                $foundCrypto = Join-Path $opensslDir "libcrypto-3-x64.dll"
                $foundSsl = Join-Path $opensslDir "libssl-3-x64.dll"
                if ((Test-Path $foundCrypto) -and (Test-Path $foundSsl)) {
                    Copy-Item -Path $foundCrypto -Destination $outputDir -Force
                    Copy-Item -Path $foundSsl -Destination $outputDir -Force
                    $opensslIncDir = Join-Path $opensslDir "include"
                    $extLibDir = Join-Path $tmpDir "openssl_msvc_libs"
                    New-Item -ItemType Directory -Path $extLibDir -Force | Out-Null
                    if ($vcReady) {
                        $okC = New-MsvcImportLibFromDll -DllPath $foundCrypto -OutLibPath (Join-Path $extLibDir "libcrypto.lib") -WorkDir $extLibDir
                        $okS = New-MsvcImportLibFromDll -DllPath $foundSsl -OutLibPath (Join-Path $extLibDir "libssl.lib") -WorkDir $extLibDir
                        if ($okC -and $okS) {
                            $opensslLibDir = $extLibDir
                            Write-Host "  [OK] Generated MSVC import libs (libcrypto.lib, libssl.lib) for msquicSSL.dll."
                        } else {
                            Write-Warning "Could not generate MSVC import libs from MinGW OpenSSL DLLs."
                        }
                    }
                    $opensslBuilt = $true
                    Write-Host "  [OK] OpenSSL 3.5 compiled via MSYS2 MinGW-w64."
                }
            }
        } catch {
            Write-Warning "MSYS2 MinGW-w64 OpenSSL 3.5 build failed: $($_.Exception.Message)"
        }
    }

    if (-not $opensslBuilt) {
        $sslCandidates = @(
            (Join-Path $scriptDir "..\Win64\Release"),
            (Join-Path $scriptDir "..\Win64\Debug"),
            (Join-Path $scriptDir "..\http3_src\sources\msquic_full\submodules\openssl\build_mingw64")
        )
        foreach ($cand in $sslCandidates) {
            $fCrypto = Join-Path $cand "libcrypto-3-x64.dll"
            $fSsl = Join-Path $cand "libssl-3-x64.dll"
            if ((Test-Path $fCrypto) -and (Test-Path $fSsl)) {
                Copy-Item -Path $fCrypto -Destination $outputDir -Force
                Copy-Item -Path $fSsl -Destination $outputDir -Force
                Write-Host "  [OK] OpenSSL 3.5 libraries deployed from fallback: $cand"
                $opensslBuilt = $true
                break
            }
        }
    }
}

$msquicDir = Join-Path $tmpDir "msquic"
$msquicCloned = $false

if ($buildMsquic -or $buildMsquicSsl) {
    if (Test-Path $msquicDir) {
        Remove-Item $msquicDir -Recurse -Force
    }
    try {
        & git clone --depth 1 https://github.com/microsoft/msquic.git $msquicDir
        if ($LASTEXITCODE -eq 0) {
            $msquicCloned = $true
        }
    } catch {
        Write-Warning "Failed to clone msquic from GitHub: $($_.Exception.Message)"
    }
    if (-not $msquicCloned) {
        $localMsquic = Join-Path $scriptDir "..\http3_src\sources\msquic_full"
        if (Test-Path (Join-Path $localMsquic ".git")) {
            if (Test-Path $msquicDir) {
                Remove-Item $msquicDir -Recurse -Force
            }
            Write-Host "  Using local msquic repository: $localMsquic"
            & git clone --no-hardlinks $localMsquic $msquicDir
            if ($LASTEXITCODE -eq 0) {
                $msquicCloned = $true
            }
        }
    }
    if ($msquicCloned) {
        $localXdp = Join-Path $scriptDir "..\http3_src\sources\msquic_full\submodules\xdp-for-windows"
        $targetXdp = Join-Path $msquicDir "submodules\xdp-for-windows"
        if (Test-Path (Join-Path $localXdp "published\external\xdp\wincommon.h")) {
            if (Test-Path $targetXdp) {
                Remove-Item $targetXdp -Recurse -Force
            }
            Copy-Item -Path $localXdp -Destination $targetXdp -Recurse -Force
            $targetXdpGit = Join-Path $targetXdp ".git"
            if (Test-Path $targetXdpGit) {
                Remove-Item $targetXdpGit -Recurse -Force
            }
        } else {
            & git -C $msquicDir submodule update --init --depth 1 submodules/xdp-for-windows
        }
    }
}

if ($buildMsquic) {
    Write-Host "[3/4] Building msquic.dll (SChannel)..."
    $msquicBuilt = $false
    if ($msquicCloned) {
        try {
            $msquicBuildDir = Join-Path $msquicDir "build_schannel"
            & cmake -S $msquicDir -B $msquicBuildDir -A x64 -DCMAKE_BUILD_TYPE=Release -DQUIC_BUILD_SHARED=ON -DQUIC_ENABLE_LOGGING=OFF -DQUIC_SOURCE_LINK=OFF -DQUIC_BUILD_TEST=OFF -DQUIC_BUILD_PERF=OFF -DQUIC_BUILD_TOOLS=OFF -DQUIC_TLS_LIB=schannel -DCMAKE_C_FLAGS="/wd28020 /WX-"
            if ($LASTEXITCODE -eq 0) {
                & cmake --build $msquicBuildDir --config Release --target msquic
                $foundMsquic = Get-ChildItem -Path $msquicBuildDir -Filter "msquic.dll" -Recurse | Select-Object -First 1
                if ($foundMsquic) {
                    Copy-Item -Path $foundMsquic.FullName -Destination (Join-Path $outputDir "msquic.dll") -Force
                    $msquicBuilt = $true
                    Write-Host "  [OK] msquic.dll -> $outputDir\msquic.dll"
                }
            }
        } catch {
            Write-Warning "msquic (SChannel) source build failed: $($_.Exception.Message)"
        }
    }

    if (-not $msquicBuilt) {
        $candidatePaths = @(
            (Join-Path $scriptDir "..\Win64\Release\msquic.dll"),
            (Join-Path $scriptDir "..\Win64\Debug\msquic.dll"),
            (Join-Path $scriptDir "..\http3_src\sources\msquic_full\build_perf\bin\Release\msquic.dll")
        )
        foreach ($cp in $candidatePaths) {
            if (Test-Path $cp) {
                Copy-Item -Path $cp -Destination (Join-Path $outputDir "msquic.dll") -Force
                Write-Host "  [OK] msquic.dll deployed from fallback: $cp"
                $msquicBuilt = $true
                break
            }
        }
    }
}

if ($buildMsquicSsl) {
    Write-Host "[4/4] Building msquicSSL.dll (OpenSSL 3.5)..."
    $msquicSslBuilt = $false
    $msquicSslDest = Join-Path $outputDir "msquicSSL.dll"

    if ($msquicCloned -and $opensslIncDir -and $opensslLibDir -and (Test-Path (Join-Path $opensslLibDir "libcrypto.lib")) -and (Test-Path (Join-Path $opensslLibDir "libssl.lib"))) {
        try {
            $msquicSslBuildDir = Join-Path $msquicDir "build_openssl"
            $incArg = $opensslIncDir -replace "\\", "/"
            $libArg = $opensslLibDir -replace "\\", "/"
            & cmake -S $msquicDir -B $msquicSslBuildDir -A x64 `
                -DQUIC_TLS_LIB=openssl `
                -DQUIC_USE_EXTERNAL_OPENSSL=ON `
                "-DQUIC_OPENSSL_INCLUDE_DIR=$incArg" `
                "-DQUIC_OPENSSL_LIB_DIR=$libArg" `
                -DQUIC_BUILD_SHARED=ON `
                -DQUIC_ENABLE_LOGGING=OFF `
                -DQUIC_SOURCE_LINK=OFF `
                -DQUIC_BUILD_TEST=OFF `
                -DQUIC_BUILD_TOOLS=OFF `
                -DQUIC_BUILD_PERF=OFF `
                -DCMAKE_C_FLAGS="/wd28020 /WX-"
            if ($LASTEXITCODE -eq 0) {
                $vcxproj = Join-Path $msquicSslBuildDir "src\bin\msquic.vcxproj"
                if (Test-Path $vcxproj) {
                    $vcxContent = [System.IO.File]::ReadAllText($vcxproj)
                    if ($vcxContent.Contains("/DEPENDENTLOADFLAG:0x800")) {
                        $vcxContent = $vcxContent.Replace("/DEPENDENTLOADFLAG:0x800", "/DEPENDENTLOADFLAG:0xA00")
                        [System.IO.File]::WriteAllText($vcxproj, $vcxContent)
                    }
                }
                & cmake --build $msquicSslBuildDir --config Release --target msquic
                $foundMsquicSsl = Get-ChildItem -Path $msquicSslBuildDir -Filter "msquic.dll" -Recurse | Select-Object -First 1
                if ($foundMsquicSsl) {
                    Copy-Item -Path $foundMsquicSsl.FullName -Destination $msquicSslDest -Force
                    $msquicSslBuilt = $true
                    Write-Host "  [OK] msquicSSL.dll -> $msquicSslDest"
                }
            }
        } catch {
            Write-Warning "msquicSSL.dll source build failed: $($_.Exception.Message)"
        }
    } else {
        Write-Warning "Skipping msquicSSL.dll source build: OpenSSL 3.5 headers or MSVC import libs (libcrypto.lib, libssl.lib) not available."
    }

    if (-not $msquicSslBuilt) {
        $msquicSslCandidate = @(
            (Join-Path $scriptDir "..\Win64\Release\msquicSSL.dll"),
            (Join-Path $scriptDir "..\Win64\Debug\msquicSSL.dll"),
            (Join-Path $scriptDir "..\http3_src\sources\msquic_full\build_openssl\bin\Release\msquic.dll")
        )
        foreach ($sp in $msquicSslCandidate) {
            if (Test-Path $sp) {
                Copy-Item -Path $sp -Destination $msquicSslDest -Force
                Write-Host "  [OK] msquicSSL.dll deployed from fallback: $sp"
                $msquicSslBuilt = $true
                break
            }
        }
    }
}

if (-not $KeepTemp) {
    if (Test-Path $tmpDir) {
        Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host ("=" * 80)
Write-Host "BUILT LIBRARIES IN $outputDir :"
$expectedDlls = @()
if ($buildLsQpack) { $expectedDlls += "ls-qpack.dll" }
if ($buildOpenssl) { $expectedDlls += @("libcrypto-3-x64.dll", "libssl-3-x64.dll") }
if ($buildMsquic) { $expectedDlls += "msquic.dll" }
if ($buildMsquicSsl) { $expectedDlls += "msquicSSL.dll" }

$missingCount = 0
foreach ($dllName in $expectedDlls) {
    $full = Join-Path $outputDir $dllName
    if (Test-Path $full) {
        $fi = Get-Item $full
        $fv = $fi.VersionInfo.FileVersion
        Write-Host ("  [OK]      {0,-22} Size={1,10}  Ver={2}" -f $dllName, $fi.Length, $fv)
    } else {
        Write-Host ("  [MISSING] {0}" -f $dllName) -ForegroundColor Red
        $missingCount++
    }
}
Write-Host ("=" * 80)

if ($missingCount -gt 0) {
    exit 1
}
exit 0
