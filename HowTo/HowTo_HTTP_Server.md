# HowTo: Creating an HTTP / HTTPS Server (`TGHttpsServerIOCP`) and a Simple Endpoint

This document describes all parameters required to create and configure the `TGHttpsServerIOCP` server (`src\GHttpsServerIOCP.pas`) and register a simple endpoint.

---

## 1. `TGHttpsServerIOCP.Create` Constructor Parameters

```pascal
constructor Create(
  APort: Word = 443;
  ASubjectName: String = '';
  ACertificateStore: String = 'GHttpsIOCPSvr';
  ASecretKey: String = 'Abcd1234Efgh5678Ijkl9012Mnop3456Qrst7890Uvwx1234Yz!';
  AMaxConnections: Integer = 2000;
  AMaxRequestsPerSecond: Integer = DEFAULT_MAXREQUESTSPERSECOND;
  AMaxRequestHederSize: Int64 = DEFAULT_MAX_REQUEST_HEDER_SIZE;
  AMaxRequestSize: Int64 = DEFAULT_MAX_REQUEST_SIZE;
  AMaxResponseSize: Int64 = DEFAULT_MAX_RESPONSE_SIZE;
  AChunkSize: Integer = DEFAULT_CHUNK_SIZE;
  AMinFreeMemoryMb: Cardinal = 50;
  AMaxMemoryLoadPercent: Byte = 95;
  AMonitorRun: Boolean = True;
  AEnableKeepAlive: Boolean = True;
  AHttpPort: Word = 0;
  AHttpAction: THttpActionOnDualMode = haServeNormally;
  AWorkerThreadCount: Integer = 0
);
```

### Table of All 17 Parameters

| No. | Parameter | Type | Default Value | Description |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `APort` | `Word` | `443` | **HTTPS** port. A value of `0` disables HTTPS (HTTP-Only mode when `AHttpPort > 0`). |
| 2 | `ASubjectName` | `String` | `''` | Certificate Subject (CN) looked up in the Windows certificate store (Schannel). |
| 3 | `ACertificateStore` | `String` | `'GHttpsIOCPSvr'` | Name of the Windows certificate store (for Schannel / HTTP/3). |
| 4 | `ASecretKey` | `String` | `'Abcd1234...'` | HMAC secret key for the internal `TJWTManager`. |
| 5 | `AMaxConnections` | `Integer` | `2000` | Maximum number of concurrent connections (`OverlappedEx` pool size). |
| 6 | `AMaxRequestsPerSecond` | `Integer` | `DEFAULT_MAXREQUESTSPERSECOND` | Requests-per-second limit per IP (rate limiting). |
| 7 | `AMaxRequestHederSize` | `Int64` | `DEFAULT_MAX_REQUEST_HEDER_SIZE` | Maximum HTTP request header size (in bytes). |
| 8 | `AMaxRequestSize` | `Int64` | `DEFAULT_MAX_REQUEST_SIZE` | Maximum HTTP request body size (in bytes). |
| 9 | `AMaxResponseSize` | `Int64` | `DEFAULT_MAX_RESPONSE_SIZE` | Maximum HTTP response size (in bytes). |
| 10 | `AChunkSize` | `Integer` | `DEFAULT_CHUNK_SIZE` | Transfer buffer/chunk size (in bytes). |
| 11 | `AMinFreeMemoryMb` | `Cardinal` | `50` | Minimum required free RAM (MB) monitored by the server. |
| 12 | `AMaxMemoryLoadPercent` | `Byte` | `95` | Maximum allowed RAM load in percent (`%`). |
| 13 | `AMonitorRun` | `Boolean` | `True` | Enables the server health and memory monitoring thread. |
| 14 | `AEnableKeepAlive` | `Boolean` | `True` | Enables HTTP Keep-Alive connection handling. |
| 15 | `AHttpPort` | `Word` | `0` | Plain **HTTP** port. A value of `0` disables plain HTTP (HTTPS-Only mode). |
| 16 | `AHttpAction` | `THttpActionOnDualMode` | `haServeNormally` | Behavior of the HTTP port in Dual-Stack mode: `haServeNormally` (serves normally) or `haRedirectToHttps` (redirects to HTTPS). |
| 17 | `AWorkerThreadCount` | `Integer` | `0` | Number of IOCP/epoll worker threads (`0` = selected automatically). |

### Selecting the Protocol Mode (`ProtocolMode`)

The server operating mode is determined automatically in the constructor based on `APort` and `AHttpPort`:
- **HTTPS-Only (`pmHttpsOnly`)**: `APort > 0` and `AHttpPort = 0`
- **HTTP-Only (`pmHttpOnly`)**: `APort = 0` and `AHttpPort > 0`
- **HTTP + HTTPS (`pmDualHttpAndHttps`)**: `APort > 0` and `AHttpPort > 0`

---

## 2. Additional Properties and Methods Before `Server.Start`

Key settings configured on the `Server` instance before calling `Server.Start`:

### Networking and Binding
- `Server.BindAddress` (`string`) — listening IP address (e.g., `'127.0.0.1'` or `'0.0.0.0'`). Optionally separate `HttpBindAddress`, `HttpsBindAddress`, and `Http3BindAddress`.

### TLS, Security Profiles, and HTTP/3
- `Server.SetSSLShutdownOptions(EnableGraceful: Boolean; TimeoutMs: Cardinal = 500)` — configures graceful TLS session shutdown (`close_notify`); `True, 200` enables sending the shutdown alert with a `200 ms` timeout (default `500 ms`).
- `Server.EnableHttp3 := False;` (`Boolean`) — enables (`True`) or disables (`False`) the HTTP/3 (QUIC over UDP) server running alongside HTTPS on the HTTPS port.
- `Server.TlsProvider := tpOpenSSL;` (`TTlsProvider`) — selects the server TLS engine:
  - `tpSchannel` — native Windows Schannel (uses the Windows certificate store),
  - `tpOpenSSL` — OpenSSL 3.x / 3.5 engine (Windows and Linux, uses PEM files or store).
- `Server.SecurityProfile := spModern;` (`TSecurityProfile`) — sets the TLS cryptographic profile (cipher suites, minimum TLS version, key exchange groups):
  - `spCompat` — maximum compatibility (TLS 1.2 + TLS 1.3),
  - `spModern` — recommended modern profile (TLS 1.2 + TLS 1.3, strong groups and ciphers),
  - `spStrict` — strict profile (TLS 1.3 only, strict algorithms and PQC hybrid groups such as `X25519MLKEM768`, no fallback).
- `Server.SigAlgPolicy := saMlDsa65;` (`TSigAlgPolicy`) — enforces or restricts the certificate/TLS handshake signature algorithm using an enumerated type:
  - `saDefault` — profile default policy,
  - `saMlDsa44`, `saMlDsa65`, `saMlDsa87` — post-quantum ML-DSA signatures,
  - `saRsaPss256` — RSA-PSS SHA-256,
  - `saEcdsaP256` — ECDSA P-256 SHA-256,
  - `saEd25519` — Ed25519.
- `Server.TlsCertFile`, `Server.TlsKeyFile`, `Server.TlsKeyPassword` (`string`) — paths to the PEM certificate and private key (plus optional key password) for `tpOpenSSL`.

---

## 3. Registering a Very Simple Endpoint

An endpoint is registered with `RegisterEndpointProc` (using an anonymous procedure) or `RegisterEndpoint` (using an object method):

```pascal
procedure RegisterEndpointProc(
  const APath: string;
  AMethod: THttpMethod;
  AHandler: TEndpointEventProc;
  AAuthorizationType: TAuthorizationType = atNone
);
```

Available HTTP methods (`THttpMethod`): `hmGET`, `hmPOST`, `hmPUT`, `hmDELETE`, `hmHEAD`, `hmOPTIONS`, `hmPATCH`.

### Endpoint Handler Parameters
```pascal
procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
```
- `Sender` (`TObject`) — the object invoking the event (callback source).
- `ARequest` (`const TRequest`) — incoming HTTP request (including method, `RequestInfo.Path`, query parameters, `Headers`, request body `GetBodyString`, and mTLS client certificate data).
- `AResponse` (`const TResponse`) — HTTP response object (including `SetStatus`, `AddHeader`, `AddJSONContent`, `SetContent`, `SetNotFound`).
- `AServer` (`TGHttpsServerIOCP`) — reference to the server instance handling the request (provides access to `AServer.JWTManager`, server settings, and methods without global variables).

### Complete Example of an HTTP-Only Server with a Simple `GET /hello` Endpoint

```pascal
var
  Server: TGHttpsServerIOCP;
begin
  Server := TGHttpsServerIOCP.Create(
    0,
    '127.0.0.1',
    'GHttpsIOCPSvr',
    'YourSecretKey_Min32Characters!!',
    2000,
    1000000,
    65536,
    10485760,
    104857600,
    65536,
    50,
    95,
    True,
    True,
    8080
  );
  try
    Server.BindAddress := '127.0.0.1';
    Server.EnableHttp3 := False;

    Server.RegisterEndpointProc('/hello', hmGET,
      procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
      begin
        AResponse.SetStatus(200);
        AResponse.AddJSONContent('{"message":"Hello from GHttpsIOCPSvr!"}');
      end);

    if Server.Start then
    begin
      Writeln('Server listening on http://127.0.0.1:8080/hello');
      Readln;
      Server.Stop;
    end;
  finally
    Server.Free;
  end;
end;
```
