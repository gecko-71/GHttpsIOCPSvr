# GHttpsServerIOCP - A Multi-Protocol HTTP, HTTPS, WebSocket, HTTP/3 & WebTransport Server in Delphi

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/Q1W32C2W49)

This server is built in Delphi using an asynchronous and multithreaded architecture, with full cross-platform compilation support for **Linux x86_64** via **Free Pascal Compiler (FPC 3.3.1, `-Mdelphi`)**. On Windows, the server utilizes I/O Completion Ports (IOCP) and the native Windows TLS/SSL stack (SChannel, including Windows 11 CNG ML-DSA-65 support) alongside an optional **OpenSSL 3.5** (`tpOpenSSL`) engine; on Linux, it runs natively on `epoll` and `io_uring` I/O backends with **OpenSSL 3.5** (`libssl.so.3` / `libcrypto.so.3`), `libmsquic.so.2`, `libls-qpack.so`, and RFC 6455 WebSockets, ensuring high throughput, minimal latency, and enterprise-grade classical and post-quantum security.

It serves as a high-performance foundation for REST APIs, real-time WebSocket communication, next-generation HTTP/3 services, ultra-low-latency WebTransport applications, and post-quantum (FIPS 204 ML-DSA / FIPS 203 ML-KEM) TLS 1.3 and JWT deployments across both Windows and Linux (including WSL2 and Docker environments).

---

## Key Features

*   **Hybrid Multi-Protocol Architecture:**
    *   **HTTP/1.1 (TCP):** High-speed plaintext HTTP engine with zero-cost TLS bypass.
    *   **HTTPS (TLS 1.3 / 1.2):** Native Windows SChannel SSPI integration by default (`tpSchannel`, zero external TLS dependencies, Windows CNG certificate store integration, including Windows 11 CNG ML-DSA-65 support) with an optional **OpenSSL 3.5** (`tpOpenSSL`) engine loaded dynamically on demand from file-based PEM certificates (`certs\server.crt` / `server.key`) and ALPN negotiation.
    *   **WebSocket (`ws://` and `wss://`):** Fully asynchronous RFC 6455 implementation with framing, ping/pong heartbeats, fragmentation support, origin validation, and custom route handlers.
    *   **HTTP/3 over QUIC (UDP):** HTTP/3 engine powered by Microsoft `msquic.dll` / `msquicSSL.dll` / `libmsquic.so.2` and LiteSpeed QPACK header compression (`ls-qpack`). Seamless `Alt-Svc` header advertisement for automatic browser upgrades.
    *   **WebTransport over HTTP/3 (RFC 9220):** Bidirectional transport over QUIC, supporting unidirectional and bidirectional streams, datagrams (RFC 9297), origin checks, and dedicated CONNECT session multiplexing.
*   **Flexible Protocol Operating Modes:**
    *   **Dual-Stack Mode (`-mode:dual`):** Simultaneous listening on plaintext HTTP (default: `8080`) and encrypted HTTPS (default: `8443`) within a unified I/O engine. Supports optional automatic `301 Moved Permanently` redirects (`-redirect`).
    *   **HTTP-Only Mode (`-mode:http`):** Operates without any SSL/TLS certificates or TLS engine overhead. Ideal for internal microservices, proxies, or reverse-proxy backends.
    *   **HTTPS-Only Mode (`-mode:https`):** Purely encrypted TLS 1.3/1.2 (`SChannel` or `OpenSSL 3.5` when `tpOpenSSL` is active) on port `8443` + HTTP/3 (UDP `8443`). Plaintext HTTP requests are rejected with `400 Bad Request`.
*   **Persistent Connections (Keep-Alive):**
    *   HTTP/1.1 Keep-Alive with reusable pooled buffers.
    *   Configurable idle-timeout sweeper in a dedicated monitor thread.
*   **Post-Quantum Cryptography (PQC) & Security Profiles (`GSecLib`):**
    *   **TLS 1.3 Post-Quantum Signatures (FIPS 204):** Native support for **ML-DSA-44**, **ML-DSA-65**, and **ML-DSA-87** server and client certificates in `tpOpenSSL` (OpenSSL 3.5 on Windows and Linux), plus **ML-DSA-65** support in Windows 11 SChannel/CNG (`GSchannelTlsManager.pas` / `EnsureSchannelMlDsaCertificate`).
    *   **Hybrid Post-Quantum Key Exchange (FIPS 203):** Support for `X25519MLKEM768` alongside `X25519` and `prime256v1`.
    *   **Security Profiles & Policies:** Configurable `TSecurityProfile` (`spCompat`, `spModern`, `spStrict`) and `TSigAlgPolicy` (`saDefault`, `saMlDsa44`, `saMlDsa65`, `saMlDsa87`, `saRsaPss256`, `saEcdsaP256`, `saEd25519`), plus multi-certificate deployments (primary + secondary/tertiary certificates, e.g., ECDSA + ML-DSA-65), CRL, and OCSP stapling options.
*   **Enterprise Security & Web Application Firewall (WAF):**
    *   **Mutual TLS (mTLS) & Zero-Trust Client Authentication:**
        *   Full two-way cryptographic verification across HTTPS (TCP: SChannel and OpenSSL 3.5, including classical RSA/ECDSA and full **ML-DSA-44/65/87** PKI chains) and HTTP/3 (QUIC / MsQuic).
        *   Flexible enforcement policies: disabled (`mtlsDisabled`), optional (`mtlsOptional`), and required (`mtlsRequired`), plus custom whitelist/revocation validation via `OnValidateClientCertificate`.
        *   Deep X.509 v3 client identity extraction: Common Name (CN), Subject, Issuer, Serial Number, validity dates, SHA-256 thumbprint, and Subject Alternative Names (SAN).
        *   Reverse-proxy identity propagation compatible with standard conventions (`X-Forwarded-Tls-Client-Cert-Info`).
        *   **Standards Compliance:**
            *   **RFC 8446:** TLS 1.3 Mutual Authentication (§4.3.2 CertificateRequest, §4.4.2 Certificate, §4.4.3 CertificateVerify).
            *   **RFC 5246:** TLS 1.2 Client Certificate mutual exchange and validation (§7.4.4, §7.4.6).
            *   **RFC 9001:** QUIC TLS encapsulation and client authentication (§4.4 Client Authentication).
            *   **RFC 5280:** X.509 v3 certificate structure, Subject Alternative Names (SAN), and Client Authentication EKU (OID 1.3.6.1.5.5.7.3.2).
            *   **FIPS 204 / FIPS 203:** ML-DSA-44/65/87 digital signatures and hybrid ML-KEM key exchange via OpenSSL 3.5.
    *   **JWT (JSON Web Token) Manager (`src\GJWTManager.pas` + `GSecLib\GSec.Jwt.pas`):**
        *   Symmetric HMAC (`HS256`, `HS384`, `HS512`), classical asymmetric (`ES256`, `EdDSA`, `RS256`), and post-quantum **`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`** (`EnableRfc9964Jwt`) signing and verification.
        *   Built-in `jti` replay protection, token revocation store, rate limiting, and clock-skew validation.
    *   Request sanitization & WAF: Protection against path traversal, HTTP Request Smuggling, header injection, and malformed chunk framing.
*   **Advanced Content & Streaming:**
    *   High-speed file streaming via chunked I/O (`otWriteChunk`) for multi-gigabyte downloads.
    *   Asynchronous multipart form data uploads (`multipart/form-data`) with disk streaming.
    *   **In-RAM HLS Live Broadcast Engine:** Native Delphi MPEG-TS parser and dynamic M3U8 generator (RFC 8216) with real-time PCR/PTS/DTS timeline rewriting and multi-client master synchronization (see `DEMO\09_MoveServer`).

---

## Requirements & Dependencies

### Windows (Win64 / Delphi)
*   **Architecture:** 64-bit only (Win64).
*   **Delphi:** Version 10.4 Sydney, 11 Alexandria, 12 Athens (or newer) — 64-bit Windows compiler.
*   **Operating System & SChannel (`tpSchannel`) Requirements:**
    SChannel is built into Windows (there is no standalone installer); supported TLS features depend directly on the Windows build:
    *   **TLS 1.2 (RSA / ECDSA, `SCH_CREDENTIALS` v5 / CNG):** 64-bit Windows 10, Windows Server 2019, or newer.
    *   **TLS 1.3 (RSA / ECDSA) & HTTP/3 (`msquic.dll` SChannel):** 64-bit Windows 11 (Build 22000+), Windows Server 2022, or newer (Windows 10 does not support TLS 1.3 server-side in SChannel).
    *   **Post-Quantum Cryptography (PQC) in [Windows Schannel](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-ssl-schannel-ssp-overview) (TLS 1.3):** OS-level PQC support was introduced in updates for **Windows 11 (24H2, 25H2, 26H1, 26H2)** and **Windows Server 2025**:
        *   **ML-DSA Certificate Authentication (`saMlDsa44`, `saMlDsa65`, `saMlDsa87` in `tpSchannel`, e.g. `MldsaHttpsServerScannal.exe`):** Explicitly supported by `GHttpsIOCPSvr` via CNG (`NCryptCreatePersistedKey('ML-DSA')`) and `SCH_CREDENTIALS` v5 with TLS 1.3 (`SP_PROT_TLS1_3_SERVER`); verified on **Windows 11 26H2, Build 26300.9974**.
        *   **ML-KEM Key Exchange (Hybrid & Pure PQC) in `tpSchannel`:** Negotiated by Windows SChannel according to OS policy (`Enable-TlsEccCurve` / Group Policy; PQC groups such as `X25519_mlkem768` are disabled by default in Windows). For explicit server-side group/policy control (`CustomGroupsList`, `EnablePqcHybridKeyExchange`, full `spStrict`) or on older Windows 10/11/Server builds without OS-level PQC SChannel support, use **`tpOpenSSL` (OpenSSL 3.5)**.
*   **Native 64-bit Binaries (Included / Self-Compiled):**
    *   `msquic.dll` (Microsoft MsQuic x64 with SChannel TLS support — used for HTTP/3 & WebTransport in default `tpSchannel` mode).
    *   `msquicSSL.dll` (Microsoft MsQuic x64 built with **OpenSSL 3.5** — used for HTTP/3 & WebTransport when `tpOpenSSL` is active, without SChannel).
    *   `ls-qpack.dll` (LiteSpeed QPACK x64 header compression — for HTTP/3 & WebTransport).
    *   `libcrypto-3-x64.dll` & `libssl-3-x64.dll` (**OpenSSL 3.5** x64 — optional, dynamically loaded when `TlsProvider = tpOpenSSL`, `-tls:tpOpenSSL`, `GHTTPS_TLS_PROVIDER=tpOpenSSL`, or `GSecLib` PQC/OpenSSL operations are used).

### Linux (x86_64 / Free Pascal Compiler)
*   **Architecture:** 64-bit (`x86_64-linux`).
*   **Compiler:** Free Pascal Compiler (`fpc`) **3.3.1** in Delphi mode (`-Mdelphi`).
*   **Operating System:** Linux `x86_64` (tested on Ubuntu 24.04 LTS, WSL2, and Docker).
*   **Native Shared Libraries (Provisioned via `LINUX/1_build_lib.ps1` / `LINUX/1_build_lib.sh` or `LIB/build_libs_linux.sh`):**
    *   `libssl.so.3` & `libcrypto.so.3` (**OpenSSL 3.5** — required for HTTPS `tpOpenSSL`, ML-DSA/ML-KEM PQC, and `GTermBox` cryptography; installed into `/home/ghttps/openssl-3.5` by `LINUX/1_build_lib.sh`).
    *   `libmsquic.so.2` (Microsoft MsQuic built with OpenSSL 3.5 TLS — for HTTP/3 & WebTransport).
    *   `libls-qpack.so` (LiteSpeed QPACK header compression — for HTTP/3 & WebTransport).
    *   `liburing.so.2` & `liburing-ffi.so` (`liburing-dev` — for the `io_uring` I/O backend; falls back automatically to `epoll` when unavailable).
*   **Build & Certificate Tooling:** `gcc` / `g++`, `cmake`, `ninja-build`, `make`, `pkg-config`, `git`, and **OpenSSL 3.5** CLI (used by `./gen_quic_cert.sh`, `./gen_w3c_wt_cert.sh`, `./gen_mtls_test_certs.sh`, `./gen_quic_cert_mcp.sh`, and ML-DSA mTLS tests).

---

### Library Directories in Project Root (Windows Delphi)

By default, `src\GLogger.inc` uses the built-in zero-dependency **`GLOGGER_BACKEND_FAST`** engine (both on Windows Delphi and Linux FPC). The following third-party directories in the project root are used by Delphi `.dproj` search paths:

*   **`FastMM5`** ([github.com/pleriche/FastMM5](https://github.com/pleriche/FastMM5)) — Memory manager and leak detector enabled in Delphi `Debug` builds (`{$IF DEFINED(DCC) AND DEFINED(DEBUG)}`). Not required on Linux FPC (`cmem` / FPC native memory manager is used).
*   **`QuickLib`** ([github.com/exilon/QuickLib](https://github.com/exilon/QuickLib)) & **`QuickLogger`** ([github.com/exilon/QuickLogger](https://github.com/exilon/QuickLogger)) — **Optional** (Delphi only): only needed if you manually switch `src\GLogger.inc` from `GLOGGER_BACKEND_FAST` to `GLOGGER_BACKEND_QUICKLOGGER`.

---

## Repository Structure & Demos

*   **Core Server & Libraries:**
    *   `src\` — Core HTTP/1.1, HTTPS (`GSchannelTlsManager.pas`, `GOpenSslTlsEngine.pas`, `GLinuxTlsManager.pas`), WebSocket (`GWebSocket.pas`), JWT (`GJWTManager.pas`), WAF/CORS/IP security (`GIpSecurityAndCors.pas`), logging (`GLogger.pas`, `GLogger.inc`), and I/O workers (`GIocpWorkerEngine.pas`, `GLinuxWorkerEngine.pas`).
    *   `Http3DelphiV3\` — HTTP/3, QPACK (`ls-qpack`), MsQuic bindings, and WebTransport (RFC 9220) implementation.
    *   `GSecLib\` — Shared post-quantum & modern security library.
    *   `PortableIO\` — Cross-platform async I/O abstraction (Windows IOCP/RIO/WSAPoll, Linux `epoll` / `io_uring`) with tests and benchmarks.
    *   `GTermBox\` — Web-based terminal/admin application (`GTermBoxServer.dproj`, `ManageUsers.dproj`).
*   **Standard Demos (`DEMO\`):**
    *   `01_StaticAndSpaServer` — Static file & Single Page Application server.
    *   `02_JwtSecurityWafServer` — JWT authentication & WAF security demo.
    *   `03_HighSpeedFileStreamServer` — Chunked multi-gigabyte file streaming.
    *   `04_WebSocketChatAndTelemetryServer` — Async WebSocket chat and telemetry.
    *   `05_Http3QuicSpeedServer` — HTTP/3 over QUIC server.
    *   `06_TriProtocolHybridServer` — Combined HTTP/1.1 + WebSocket + HTTP/3 server.
    *   `08_MorseAudioServer` — Audio streaming demo.
    *   `09_MoveServer` — In-RAM HLS live broadcast & WebTransport streaming server.
    *   `10_mTLSAuthServerAndClient` — Mutual TLS server & client demo.
    *   `11_mTLSAuthSimpleServerAndClient` — Minimal Mutual TLS server & client example.
*   **Post-Quantum Demos (`DEMO2\`):**
    *   `01_MldsaHttpsDemo` — TLS 1.3 + **ML-DSA-65** HTTPS demo: `MldsaHttpsServerSSL.dproj` (`tpOpenSSL`, OpenSSL 3.5), `MldsaHttpsServerScannal.dproj` (`tpSchannel`, Windows 11 CNG ML-DSA-65, default port `28444`), and `MldsaHttpsClient.dproj` (default port `28443`; pass `127.0.0.1 28444` to target the SChannel server).
    *   `02_MldsaJwtDemo` — HTTPS (`tpOpenSSL`) server and client issuing and verifying **ML-DSA-65** JWT tokens (`MldsaJwtServer.dproj`, `MldsaJwtClient.dproj`).
*   **Documentation (`HowTo\`):**
    *   [HowTo_GLogger_Configuration_and_Switching_Logging.md](HowTo/HowTo_GLogger_Configuration_and_Switching_Logging.md) — Configuring, switching, and disabling `GLogger`.
    *   [HowTo_HTTP_Server.md](HowTo/HowTo_HTTP_Server.md) — Building an HTTP-only server.
    *   [HowTo_HTTPS_Server.md](HowTo/HowTo_HTTPS_Server.md) — Building an HTTPS / HTTP/3 server (SChannel & OpenSSL 3.5).
    *   [HowTo_OpenSSL_Server_and_JWT_Authentication.md](HowTo/HowTo_OpenSSL_Server_and_JWT_Authentication.md) — OpenSSL 3.5 configuration and JWT authentication.

---

### Unified Logging (`GLogger`) — Switching & Adding Loggers

All projects use `src\GLogger.pas` (`GLog` / `Logger`) configured via `src\GLogger.inc` (see [HowTo_GLogger_Configuration_and_Switching_Logging.md](HowTo/HowTo_GLogger_Configuration_and_Switching_Logging.md) for full details).

**1. Switching Logger in `src\GLogger.inc`:**

Built-in async UTF-8 logger (default, zero external dependencies):
```pascal
{$IFNDEF GLOGGER_OVERRIDE}
  {$DEFINE GLOGGER_BACKEND_FAST}
{$ENDIF}
```
`Quick.Logger` (optional, Delphi only — or copy `src\GLoggerQUICKLOGGER.inc` to `src\GLogger.inc`):
```pascal
{$IFNDEF GLOGGER_OVERRIDE}
  {$DEFINE GLOGGER_BACKEND_QUICKLOGGER}
{$ENDIF}
```
Custom logger (`IGLogSink`):
```pascal
{$IFNDEF GLOGGER_OVERRIDE}
  {$DEFINE GLOGGER_BACKEND_CUSTOM}
{$ENDIF}
```
Disabled logger (compile-time NoOp):
```pascal
{$IFNDEF GLOGGER_OVERRIDE}
  {$DEFINE GLOGGER_DISABLED}
{$ENDIF}
```

**2. Adding a Third-Party Logger (`IGLogSink`):**
1.  Set `{$DEFINE GLOGGER_BACKEND_CUSTOM}` in `src\GLogger.inc`.
2.  Implement `IGLogSink`:
    ```pascal
    type
      TMyCustomSink = class(TInterfacedObject, IGLogSink)
      public
        procedure WriteLog(ALevel: TGLogLevel; const AMsg: string);
        procedure Flush;
      end;
    ```
3.  Register at startup:
    ```pascal
    GLog.SetCustomSink(TMyCustomSink.Create);
    GLog.Configure(Cfg);
    ```

---

## Native Dependencies: msquic.dll, msquicSSL.dll, ls-qpack.dll & OpenSSL 3.5

HTTP/3 and WebTransport require `ls-qpack.dll` plus the MsQuic library matching your active TLS provider:
- **`tpSchannel` (default on Windows):** uses `msquic.dll` (SChannel TLS) and certificates from the Windows Certificate Store (`LocalMachine\GHttpsIOCPSvr`).
- **`tpOpenSSL` (optional on Windows, always active on Linux):** uses `msquicSSL.dll`, `libcrypto-3-x64.dll`, and `libssl-3-x64.dll` (**OpenSSL 3.5**) placed alongside your compiled `.exe`, together with file-based PEM certificates (`certs\server.crt` and `certs\server.key`). Selection between `msquic.dll` and `msquicSSL.dll` is automatic in `Http3DelphiV3\Quic.Server.pas` (`TQuicServer.Start`).

### 1. `msquic.dll` (Microsoft MsQuic — SChannel Mode `tpSchannel`)
High-performance IETF QUIC transport protocol implementation by Microsoft compiled with Windows SChannel (`-DQUIC_TLS_LIB=schannel`).

*   **Download Pre-built Binaries:**
    Official GitHub releases: [github.com/microsoft/msquic/releases](https://github.com/microsoft/msquic/releases)  
    Download the Windows x64 release package with **SChannel** TLS support (e.g. `msquic_windows_x64_Release_schannel.zip`) and extract `msquic.dll`.
*   **Building from Local Repository Sources (Recommended, MsQuic v2.7.0):**  
    *Requirements:* Visual Studio 2022 (Desktop development with C++), CMake (>= 3.20).
    ```powershell
    cd http3_src\sources\msquic_full
    cmake -B build_perf -G "Visual Studio 17 2022" -A x64 -DQUIC_TLS_LIB=schannel -DQUIC_BUILD_SHARED=ON -DQUIC_ENABLE_LOGGING=OFF
    cmake --build build_perf --config Release --target msquic
    ```
    *Output binary:* `http3_src\sources\msquic_full\build_perf\bin\Release\msquic.dll`
*   **Building from Upstream Source:**  
    *Requirements:* Visual Studio 2022 (Desktop development with C++), CMake (>= 3.20), Git.
    ```bash
    git clone --recursive https://github.com/microsoft/msquic.git
    cd msquic
    cmake -B build_perf -G "Visual Studio 17 2022" -A x64 -DQUIC_TLS_LIB=schannel -DQUIC_BUILD_SHARED=ON -DQUIC_ENABLE_LOGGING=OFF
    cmake --build build_perf --config Release --target msquic
    ```
    *Output binary:* `build_perf\bin\Release\msquic.dll`  
    *(Note: In `tpSchannel` mode, `Http3DelphiV3\MsQuic.Certificate.pas` loads credentials via `QUIC_CREDENTIAL_TYPE_CERTIFICATE_CONTEXT` from the Windows Certificate Store).*

### 1b. `msquicSSL.dll` (Microsoft MsQuic — OpenSSL 3.5 Mode `tpOpenSSL`)
Dedicated OpenSSL 3.5-backed MsQuic binary (`-DQUIC_TLS_LIB=openssl`) used automatically when `tpOpenSSL` is active (`-tls:tpOpenSSL`, `GHTTPS_TLS_PROVIDER=tpOpenSSL`, or `Server.TlsProvider := tpOpenSSL`). It links dynamically against `libssl-3-x64.dll` and `libcrypto-3-x64.dll` and loads `certs\server.crt` / `certs\server.key` directly via `QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE` with zero SChannel or Windows Certificate Store usage.

*   **Building `msquicSSL.dll` from Local Repository Sources (against OpenSSL 3.5 DLLs):**
    1. Build OpenSSL 3.5 (`libcrypto-3-x64.dll` & `libssl-3-x64.dll`) as shown in Section 3 below, and generate MSVC import libraries (`libcrypto.lib` and `libssl.lib`) from the DLL exports (`dumpbin /EXPORTS` + `lib /MACHINE:X64 /DEF:...`).
    2. Configure and build `msquic` with external OpenSSL 3.5:
       ```powershell
       cd http3_src\sources\msquic_full
       cmake -B build_openssl -G "Visual Studio 17 2022" -A x64 `
         -DQUIC_TLS_LIB=openssl `
         -DQUIC_USE_EXTERNAL_OPENSSL=ON `
         -DQUIC_OPENSSL_INCLUDE_DIR=<merged_openssl_include_dir> `
         -DQUIC_OPENSSL_LIB_DIR=<openssl_import_libs_dir> `
         -DQUIC_BUILD_SHARED=ON -DQUIC_ENABLE_LOGGING=OFF `
         -DQUIC_BUILD_TEST=OFF -DQUIC_BUILD_TOOLS=OFF -DQUIC_BUILD_PERF=OFF
       # Important: replace /DEPENDENTLOADFLAG:0x800 with /DEPENDENTLOADFLAG:0xA00 in build_openssl\src\bin\msquic.vcxproj
       # so msquicSSL.dll can load libssl-3-x64.dll and libcrypto-3-x64.dll from the executable directory.
       cmake --build build_openssl --config Release --target msquic
       ```
    3. Copy the resulting `http3_src\sources\msquic_full\build_openssl\bin\Release\msquic.dll` as **`msquicSSL.dll`** alongside `libssl-3-x64.dll`, `libcrypto-3-x64.dll`, `msquic.dll`, and `ls-qpack.dll` in your target `.exe` output directory.

### 2. `ls-qpack.dll` (LiteSpeed QPACK v2.7.0)
High-efficiency QPACK header compression (RFC 9204) for HTTP/3 streams.

*   **Download Source:**
    Official GitHub repository: [github.com/litespeedtech/ls-qpack](https://github.com/litespeedtech/ls-qpack) (Release tag `v2.7.0`).
*   **Building from Source:**  
    *Requirements:* Visual Studio 2022 (Desktop development with C++), CMake (>= 3.16), Git.
    ```bash
    git clone --recursive -b v2.7.0 https://github.com/litespeedtech/ls-qpack.git
    cd ls-qpack
    mkdir build && cd build
    cmake -G "Visual Studio 17 2022" -A x64 -DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=ON ..
    cmake --build . --config Release
    ```
    *Output binary:* `build\Release\ls-qpack.dll`  
    *(Note: The `-DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=ON` flag is required on Windows so that CMake exports all C functions into the DLL without modifying source headers).*

### 3. `libcrypto-3-x64.dll` & `libssl-3-x64.dll` (OpenSSL 3.5 — `tpOpenSSL` & PQC Engine)
Self-compiled 64-bit **OpenSSL 3.5** shared libraries used when `tpOpenSSL` is selected instead of the default Windows SChannel engine (`tpSchannel`), and required for ML-DSA / ML-KEM post-quantum operations. No external MSYS2/GCC runtime DLLs are required at runtime when built with `-static-libgcc` (`mingw64`) or MSVC `/MT`.

*   **Method A — Building from Local Repository Sources via MSYS2 MinGW-w64 + NASM (Recommended):**  
    *Requirements:* MSYS2 (`mingw-w64-x86_64-gcc`, `make`, `perl`), NASM (`>= 2.15`).
    ```powershell
    & "C:\msys64\usr\bin\bash.exe" -lc '
      set -e
      export PATH="/mingw64/bin:/usr/bin:/c/Program Files/nasm-2.16.01:$PATH"
      cd http3_src/sources/msquic_full/submodules/openssl
      mkdir -p build_mingw64 && cd build_mingw64
      perl ../Configure mingw64 shared no-tests no-docs
      make -j$(nproc) build_libs
    '
    ```
    *Output binaries:*
    *   `http3_src\sources\msquic_full\submodules\openssl\build_mingw64\libcrypto-3-x64.dll`
    *   `http3_src\sources\msquic_full\submodules\openssl\build_mingw64\libssl-3-x64.dll`

*   **Method B — Building from Local or Upstream Sources via Visual Studio 2022 (`VC-WIN64A`):**  
    *Requirements:* Visual Studio 2022 (x64 Native Tools Command Prompt / `vcvars64.bat`), Strawberry Perl, NASM.
    ```bat
    git clone --depth 1 -b openssl-3.5 https://github.com/openssl/openssl.git
    cd openssl
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    perl Configure VC-WIN64A shared no-tests no-docs no-makedepend
    nmake build_libs
    ```
    *Output binaries:* `libcrypto-3-x64.dll` and `libssl-3-x64.dll` in the OpenSSL build root directory.

*   **Activating OpenSSL 3.5 at Runtime (`tpOpenSSL`):**
    *   Programmatically before `Server.Start`: `Server.TlsProvider := tpOpenSSL;` (with explicit `Server.TlsCertFile` / `Server.TlsKeyFile` / `Server.TlsKeyPassword`, or automatic file-only discovery of `<ExeDir>\certs\server.crt` and `<ExeDir>\certs\server.key`). In `tpOpenSSL` mode, **Windows Certificate Stores and SChannel are never used** (HTTP/3 uses `msquicSSL.dll` with `QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE`).
    *   Via CLI switch (supported across all servers, demos, and tools in the repository): `-tls:tpOpenSSL` (or `--tls tpOpenSSL` / `--tpOpenSSL`), optionally paired with `--cert <path>` and `--key <path>`.
    *   Via environment variable: `set GHTTPS_TLS_PROVIDER=tpOpenSSL` (PowerShell: `$env:GHTTPS_TLS_PROVIDER="tpOpenSSL"`), and optionally `GHTTPS_TLS_CERT_FILE` / `GHTTPS_TLS_KEY_FILE`.

### 4. Linux Shared Libraries (`libmsquic.so.2`, `libls-qpack.so`, `liburing.so.2` & OpenSSL 3.5)
On Linux (`x86_64`), all TLS, HTTP/3, WebTransport, and `io_uring` dependencies use native ELF shared objects (`.so`). The active TLS provider on Linux is always `tpOpenSSL` backed by **OpenSSL 3.5**.

*   **Automated Linux / WSL2 Provisioning (Recommended — `LINUX/1_build_lib.ps1` / `LINUX/1_build_lib.sh`):**  
    Builds and verifies **OpenSSL 3.5** (installed under `/home/ghttps/openssl-3.5` with ML-DSA/ML-KEM PQC support), `libmsquic.so.2`, `libls-qpack.so`, and `liburing.so`:
    ```powershell
    .\LINUX\1_build_lib.ps1
    .\LINUX\1_build_lib.ps1 -VerifyOnly
    ```
    Or directly inside Linux / WSL2:
    ```bash
    ./LINUX/1_build_lib.sh all
    ./LINUX/1_build_lib.sh all --verify
    ```
*   **Standalone Source Build into `LIB/` (`LIB/build_libs_linux.sh`):**  
    *Requirements:* `gcc` / `g++`, `cmake`, `ninja-build`, `make`, `pkg-config`, `git`, `curl`, `ca-certificates`.
    ```bash
    cd LIB
    chmod +x build_libs_linux.sh
    ./build_libs_linux.sh all
    ```
    *Output binaries in `LIB/`:* `libls-qpack.so`, `liburing.so` / `liburing.so.2`, `libmsquic.so` / `libmsquic.so.2`, `libssl.so.3`, `libcrypto.so.3` (OpenSSL 3.5).

### Deployment Requirement
*   **Windows:** `msquic.dll` (for `tpSchannel`) and `ls-qpack.dll` must be present in the same directory as the compiled server binary (e.g. `Win64\Debug\` or `Win64\Release\`). When using `tpOpenSSL` or PQC/ML-DSA demos, also place `msquicSSL.dll`, `libcrypto-3-x64.dll`, and `libssl-3-x64.dll` (OpenSSL 3.5) in the executable directory and provide `certs\server.crt` + `certs\server.key` (or pass explicit `--cert` / `--key` paths).
*   **Linux (`x86_64`):** Place `libmsquic.so.2`, `libls-qpack.so`, `libssl.so.3`, `libcrypto.so.3` (OpenSSL 3.5), and `liburing.so.2` / `liburing-ffi.so` alongside the ELF binary (automatically copied by `LINUX/3_build_project.sh` and `build_*.sh`, or available via `LD_LIBRARY_PATH` / `/home/ghttps/openssl-3.5/lib64`), and ensure PEM certificates exist in `certs/server.crt` and `certs/server.key` with private key permissions `chmod 0600`.

---

## Getting Started: Running the Server

### 1. SSL/TLS Certificates Management (Required for HTTPS, HTTP/3 & WebTransport)

Depending on your target protocol and client environment, choose the appropriate certificate script:

#### Option A: WebTransport & Browser Streaming (Recommended for DEMO 09 & Chrome/Edge)
Browser WebTransport implementations (Google Chrome, Microsoft Edge) strictly enforce **W3C WebTransport Specification Section 3.3** (`serverCertificateHashes`):
*   **Key Algorithm**: **ECDSA P-256 (`secp256r1`)** (RSA keys are explicitly forbidden by W3C for hash verification).
*   **Validity Period**: **Maximum 14 days** (2 weeks).
*   **Hash**: SHA-256 fingerprint verified by the client via `/api/certificate-hash`.

To generate a W3C-compliant certificate (and export `certs/server.crt` + `certs/server.key` for `tpOpenSSL` across all build directories):
```powershell
# Windows SChannel (Run PowerShell as Administrator)
.\gen_w3c_wt_cert.ps1

# Windows OpenSSL 3.5 file-only mode (exports server.crt / server.key to certs\ directories)
.\gen_w3c_wt_cert.ps1 -ServerIp 127.0.0.1 -TlsProvider tpOpenSSL
```
```bash
# Linux / WSL2 / Docker (OpenSSL ECDSA P-256, 14 days, chmod 0600 on private keys)
./gen_w3c_wt_cert.sh
```
*(Enables WebTransport connections in standard Chrome/Edge without any developer flags).*

#### Option B: General HTTPS & HTTP/3 QUIC (API & Benchmark Tools)
For standard HTTPS (TLS 1.3/1.2 via Windows SChannel or `tpOpenSSL`) and HTTP/3 QUIC CLI benchmark tools (`aioquic`, `h3bench`, `curl -k`):
*   **Key Algorithm**: ECDSA P-256 (`secp256r1`) / SHA-256.
*   **Validity Period**: 14 days (W3C WebTransport compliant).

To generate and export the QUIC/HTTPS certificate:
```powershell
# Windows (Run PowerShell as Administrator; add -TlsProvider tpOpenSSL to populate test_certs\ and certs\)
.\gen_quic_cert.ps1
```
```bash
# Linux / WSL2 / Docker (OpenSSL ECDSA P-256, distributes to certs/ and all build output directories)
./gen_quic_cert.sh
```
*(For GMcpSvr MCP server instance, use `.\gen_quic_cert_mcp.ps1` on Windows or `./gen_quic_cert_mcp.sh` on Linux).*

*   **Certificate Storage & Key Security:**
    *   **Windows Certificate Store (`tpSchannel`):** The certificate is installed into `Cert:\LocalMachine\GHttpsIOCPSvr`.
    *   **PEM Files (`tpOpenSSL`):** `server.crt` and `server.key` are exported to `certs/` directories alongside the compiled binaries; `tpOpenSSL` reads only these PEM files.
    *   **Private Key Permissions (CNG on Windows / POSIX `0600` on Linux):** On Windows, both scripts remove `Everyone` (`S-1-1-0`) and configure restricted `Read` ACLs on the CNG private key file in `%ProgramData%\Microsoft\Crypto\Keys\` exclusively for `SYSTEM` (`S-1-5-18`), `Administrators` (`S-1-5-32-544`), and the installing user. On Linux, all `.sh` scripts enforce `chmod 0600` on `*.key` files (verified at startup by `fpStat`).

#### Option C: Mutual TLS (mTLS) Test Certificates
To generate test CA, server, and client certificates for mTLS verification in `test_certs/`:
```powershell
# Windows
.\gen_mtls_test_certs.ps1
```
```bash
# Linux / WSL2 / Docker
./gen_mtls_test_certs.sh
```

#### Remove / Clean Certificates:
To remove generated test certificates from Windows Certificate Stores and/or clean `certs/` and `test_certs/` PEM/CER files:
```powershell
# Windows Certificate Stores (Run PowerShell as Administrator)
.\remove_certs.ps1

# Also remove exported PEM/CER files in certs\ directories
.\remove_certs.ps1 -TlsProvider tpOpenSSL -CleanPemFiles
```
```bash
# Linux / WSL2 / Docker (add --verify-only to check without deleting)
./remove_certs.sh
./remove_certs.sh --verify-only
```
*(Note: In `-mode:http`, no certificates are needed).*

---

### 2. Build & Launch

**Windows (RAD Studio / Delphi Win64):**
Open a server project in RAD Studio / Delphi:
*   `GHttpsIOCPSvrWebTransport.dproj` — Complete multi-protocol server (HTTP/1.1, HTTPS, WebSocket, HTTP/3, WebTransport).
*   `GHttpsIOCPSvrWebSocket.dproj` — HTTP/1.1, HTTPS, WebSocket, HTTP/3.
*   `GHttpsIOCPSvr.dproj` — Core HTTP/1.1, HTTPS, HTTP/3.

Or build from the command line:
```powershell
.\RunBuild.exe -p GHttpsIOCPSvrWebTransport.dproj -c Debug -t Win64
# or in RAD Studio Command Prompt:
msbuild GHttpsIOCPSvrWebTransport.dproj /t:Build /p:Config=Release;Platform=Win64
```

**Linux / WSL2 (Free Pascal Compiler 3.3.1):**
```powershell
# From Windows PowerShell (WSL2 automated setup, libraries, and full build):
.\LINUX\1_build_lib.ps1
.\LINUX\2_build_all_app_test.ps1
```
```bash
# Directly inside Linux / WSL2 (single project build):
./LINUX/3_build_project.sh GHttpsIOCPSvrWebTransport Release
```

---

### 3. Command-Line Options (CLI)

```bash
# Run in Dual-Stack mode (HTTP: 8080 + HTTPS: 8443 + HTTP/3: 8443)
GHttpsIOCPSvrWebTransport.exe -mode:dual -httpport:8080 -httpsport:8443

# Run in HTTP-Only mode (No certificate required, plaintext & ws://)
GHttpsIOCPSvrWebTransport.exe -mode:http -httpport:8080

# Run in HTTPS-Only mode with Keep-Alive disabled
GHttpsIOCPSvrWebTransport.exe -mode:https -httpsport:8443 -nokeepalive

# Dual-Stack with automatic 301 Redirect from HTTP to HTTPS
GHttpsIOCPSvrWebTransport.exe -mode:dual -redirect

# Maximum performance benchmark mode (Disable logging)
GHttpsIOCPSvrWebTransport.exe -mode:dual -nolog

# Use self-compiled OpenSSL 3.5 engine (tpOpenSSL) instead of default SChannel (tpSchannel)
GHttpsIOCPSvrWebTransport.exe -mode:dual -tls:tpOpenSSL

# Enable Mutual TLS (mTLS) with custom CA certificate bundle (disabled | optional | required)
GHttpsIOCPSvrWebTransport.exe -mode:https -tls:tpOpenSSL -mtls:required -cacert:test_certs/ca.crt

# Bind all listeners (or individual HTTP/HTTPS/HTTP3 listeners) to specific IPv4 addresses
GHttpsIOCPSvrWebTransport.exe -mode:dual -bind:127.0.0.1
GHttpsIOCPSvrWebTransport.exe -mode:dual -httpbind:127.0.0.1 -httpsbind:192.168.1.10 -http3bind:192.168.1.10

# Run as a background daemon without interactive console input
GHttpsIOCPSvrWebTransport.exe -mode:dual -daemon

# Override Windows Certificate Store name or TLS certificate Subject name
GHttpsIOCPSvrWebTransport.exe -mode:dual -certstore:GHttpsIOCPSvr -subject:localhost

# Configure SNI, ALPN, allowed WebSocket/WebTransport origins, IP timeout, and startup retries
GHttpsIOCPSvrWebTransport.exe -mode:https -sni:localhost -alpn:h3,http/1.1 -ws-origins:https://localhost:8443 -wt-origins:https://localhost:8443 -iptimeout:300 -retry:3

# View CLI Help
GHttpsIOCPSvrWebTransport.exe -help
```

---

## Code Examples: Building Applications

### 1. Initializing the Multi-Protocol Server
```pascal
program MyServerApp;

{$APPTYPE CONSOLE}

uses
  {$IFDEF FPC}
  cmem,
  cthreads,
  cwstring,
  SysUtils,
  {$ELSE}
  {$IFDEF DEBUG}
  FASTMM5,
  {$ENDIF}
  System.SysUtils,
  {$ENDIF}
  System.JSON,
  GLogger in 'src/GLogger.pas',
  GHttpsServerIOCP in 'src/GHttpsServerIOCP.pas',
  GRequest in 'src/GRequest.pas',
  GResponse in 'src/GResponse.pas';

var
  Server: TGHttpsServerIOCP;
begin
  Server := TGHttpsServerIOCP.Create(
    8443, 'localhost', 'GHttpsIOCPSvr',
    'MySecretJwtKey1234567890!',
    2000, 1000000,
    DEFAULT_MAX_REQUEST_HEDER_SIZE,
    DEFAULT_MAX_REQUEST_SIZE,
    DEFAULT_MAX_RESPONSE_SIZE,
    DEFAULT_CHUNK_SIZE,
    50, 85, True, True,
    8080, haServeNormally
  );
  try
    Server.EnableHttp3 := True;
    Server.EnableKeepAlive := True;

    Server.Start;
    Writeln('Server running. Press Enter to stop...');
    Readln;
    Server.Stop;
  finally
    Server.Free;
  end;
end.
```

---

### 2. Registering REST Endpoints
```pascal
Server.RegisterEndpointProc('/api/status', hmGET,
  procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
  var
    Json: TJSONObject;
  begin
    Json := TJSONObject.Create;
    try
      Json.AddPair('status', 'online');
      Json.AddPair('time', FormatDateTime('yyyy-mm-dd hh:nn:ss', Now));
      AResponse.AddJSONContent(Json.ToJSON);
    finally
      Json.Free;
    end;
  end
);
```

---

### 3. Registering WebSockets (`ws://` & `wss://`)
```pascal
Server.RegisterWebSocketRoute('/chat',
  procedure(AServer: TGHttpsServerIOCP; Session: TWebSocketSession; const MessageText: string; Opcode: TWebSocketOpcode)
  begin
    if Opcode = wsOpText then
    begin
      Session.SendText('Echo: ' + MessageText);
      AServer.TriggerWebSocketWrite(Session);
    end;
  end
);
```

---

### 4. Registering WebTransport Routes (HTTP/3 QUIC)
```pascal
var
  OnSessionReady: TWebTransportSessionProc;
  OnStreamData: TWebTransportStreamProc;
  OnDatagram: TWebTransportDatagramProc;
  OnSessionClosed: TWebTransportClosedProc;
begin
  OnSessionReady :=
    procedure(Session: PWTSessionContext)
    begin
      Writeln('WebTransport session opened: ' + UIntToStr(Session.SessionId));
    end;

  OnStreamData :=
    procedure(Session: PWTSessionContext; Stream: HQUIC; const Data: TBytes)
    begin
      Session.SendOnStream(Stream, Data);
    end;

  OnDatagram :=
    procedure(Session: PWTSessionContext; const Data: TBytes)
    begin
      Session.SendDatagram(Data);
    end;

  OnSessionClosed :=
    procedure(SessionId: TWTSessionId)
    begin
      Writeln('WebTransport session closed: ' + UIntToStr(SessionId));
    end;

  Server.RegisterWebTransportRoute(
    '/live-transport',
    OnSessionReady,
    OnStreamData,
    OnDatagram,
    OnSessionClosed
  );
end;
```

---

## Performance Benchmarks (`k6` / `xk6-http3`)

Measured on Windows 11

### HTTP (Plaintext)

| # | Server | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors | RAM (MB) |
| :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | kestrel | 32818.30 | 2.52 | 5.23 | 8.47 | 0.0% | 67.72 |
| **2** | **ghttps** | 29619.90 | 2.86 | 6.02 | 9.82 | 0.0% | 32.97 |
| **3** | nginx | 27271.95 | 3.25 | 8.65 | 12.50 | 0.0% | 137.49 |
| **4** | caddy | 25694.47 | 3.34 | 8.21 | 13.08 | 0.0% | 49.14 |
| **5** | indy | 6515.88 | 3.42 | 54.64 | 75.07 | 0.0% | 15.73 |
| **6** | horse | 5891.47 | 5.66 | 57.10 | 76.89 | 17.14% | 18.00 |

### HTTPS — Keep-Alive

| # | Server | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors | RAM (MB) |
| :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | kestrel | 27825.06 | 3.44 | 6.02 | 8.63 | 0.0% | 107.27 |
| **2** | **ghttps** | 26300.56 | 3.51 | 6.29 | 10.57 | 0.0% | 35.44 |
| **3** | caddy | 24601.95 | 3.52 | 8.34 | 13.70 | 0.0% | 54.62 |
| **4** | nginx | 16493.68 | 5.37 | 12.31 | 18.92 | 0.0% | 139.74 |
| **5** | indy | 6964.48 | 2.28 | 56.17 | 76.66 | 0.0% | 19.42 |
| **6** | horse | 6364.80 | 3.56 | 56.70 | 76.07 | 9.34% | 22.07 |

### HTTPS — Handshake (`Connection: close`)

| # | Server | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors | RAM (MB) |
| :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | horse | 2835.81 | 0.00 | 14.56 | 27.27 | 56.98% | 34.42 |
| **2** | indy | 2818.44 | 0.00 | 13.77 | 25.72 | 53.85% | 31.68 |
| **3** | **ghttps** | 2012.66 | 11.62 | 23.51 | 33.30 | 0.0% | 35.66 |
| **4** | kestrel | 1523.03 | 12.04 | 24.78 | 31.80 | 0.0% | 106.07 |
| **5** | caddy | 1491.87 | 3.00 | 11.56 | 16.92 | 0.0% | 50.30 |
| **6** | nginx | 75.12 | 13.29 | 27.32 | 163.69 | 0.0% | 138.40 |

### HTTP/3 (QUIC)

| # | Server | Status | RPS (Avg) | p50 (ms) | p95 (ms) | p99 (ms) | Errors | Peak RAM (MB) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **#1** | <nobr>`quicgo`</nobr> | ok | 13945.91 | 1.0 | 3.0 | 6.0 | 0.0% | 19.38 |
| **#2** | <nobr>`caddy`</nobr> | ok | 11532.02 | 1.0 | 4.0 | 6.0 | 0.0% | 45.12 |
| **#3** | <nobr>`ghttps`</nobr> | ok | 10211.2 | 1.0 | 7.0 | 24.0 | 0.0% | 38.65 |
| **#4** | <nobr>`traefik`</nobr> | ok | 8117.4 | 2.0 | 5.0 | 8.0 | 0.0% | 137.7 |
| **#5** | <nobr>`kestrel`</nobr> | ok | 7523.92 | 2.0 | 6.0 | 9.0 | 0.0% | 93.84 |
| **#6** | <nobr>`aioquic_wt`</nobr> | ok | 1239.57 | 16.0 | 20.0 | 24.0 | 0.0% | 44.99 |

---

## Support the Project

`GHttpsServerIOCP` is free and open-source under the MIT License. If this project saves you time or helps with your work and you'd like to support further development, updates, and post-quantum security features, feel free to buy me a coffee on Ko-fi:

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/Q1W32C2W49)

---

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) and source headers for details.

Copyright (c) 2026 GECKO-71.
