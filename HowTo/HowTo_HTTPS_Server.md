# HowTo: Creating an HTTPS Server (`TGHttpsServerIOCP`) and a Simple Endpoint

This document describes the parameters for creating an **HTTPS** server (`TGHttpsServerIOCP`, `src\GHttpsServerIOCP.pas`), configuring TLS and certificates, and registering a simple endpoint.

---

## 1. `TGHttpsServerIOCP.Create` Constructor Parameters in HTTPS Mode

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

### Key Parameters for HTTPS-Only Mode (`pmHttpsOnly`)

| No. | Parameter | Type | Default Value | Role in an HTTPS Server |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `APort` | `Word` | `443` | **HTTPS** port (e.g., `443`, `8443`, `28443`). Must be `> 0`. |
| 2 | `ASubjectName` | `String` | `''` | Certificate Subject (CN) looked up in the Windows certificate store (used for `tpSchannel` and HTTP/3). |
| 3 | `ACertificateStore` | `String` | `'GHttpsIOCPSvr'` | Windows certificate store name (for `tpSchannel` / HTTP/3). |
| 4 | `ASecretKey` | `String` | `'Abcd1234...'` | HMAC secret key for the internal `TJWTManager`. |
| 5 | `AMaxConnections` | `Integer` | `2000` | Maximum number of concurrent TLS connections (`OverlappedEx` pool size). |
| 6 | `AMaxRequestsPerSecond` | `Integer` | `DEFAULT_MAXREQUESTSPERSECOND` | Requests-per-second limit per IP (rate limiting). |
| 7 | `AMaxRequestHederSize` | `Int64` | `DEFAULT_MAX_REQUEST_HEDER_SIZE` | Maximum request header size (in bytes). |
| 8 | `AMaxRequestSize` | `Int64` | `DEFAULT_MAX_REQUEST_SIZE` | Maximum request body size (in bytes). |
| 9 | `AMaxResponseSize` | `Int64` | `DEFAULT_MAX_RESPONSE_SIZE` | Maximum response size (in bytes). |
| 10 | `AChunkSize` | `Integer` | `DEFAULT_CHUNK_SIZE` | Data transfer buffer/chunk size (in bytes). |
| 11 | `AMinFreeMemoryMb` | `Cardinal` | `50` | Minimum required free RAM (MB). |
| 12 | `AMaxMemoryLoadPercent` | `Byte` | `95` | Maximum allowed RAM load (`%`). |
| 13 | `AMonitorRun` | `Boolean` | `True` | Enables the server resource monitoring thread. |
| 14 | `AEnableKeepAlive` | `Boolean` | `True` | Enables HTTP Keep-Alive over HTTPS connections. |
| 15 | `AHttpPort` | `Word` | `0` | Leaving this as `0` disables plain HTTP and runs the server over HTTPS only (`pmHttpsOnly`). |
| 16 | `AHttpAction` | `THttpActionOnDualMode` | `haServeNormally` | When `AHttpPort > 0` (Dual-Stack): `haRedirectToHttps` redirects HTTP traffic to HTTPS, while `haServeNormally` serves both ports. |
| 17 | `AWorkerThreadCount` | `Integer` | `0` | Number of IOCP/epoll worker threads (`0` = automatic). |

---

## 2. Configuring TLS, Certificates, and Security Before `Server.Start`

### Networking and TLS Session Shutdown
- `Server.BindAddress` (`string`) — listening IP address (e.g., `'127.0.0.1'` or `'0.0.0.0'`). Optionally separate `HttpsBindAddress` and `Http3BindAddress`.
- `Server.SetSSLShutdownOptions(EnableGraceful: Boolean; TimeoutMs: Cardinal = 500)` — enables graceful TLS session shutdown (`close_notify`) with the specified wait timeout (e.g., `True, 200` ms).
- `Server.EnableHttp3 := False;` (`Boolean`) — disables (`False`) or enables (`True`) HTTP/3 (QUIC/UDP) on the same port as HTTPS.

### TLS Engine, Security Profile, and Certificates
- `Server.TlsProvider := tpOpenSSL;` (`TTlsProvider`) — selects the TLS implementation:
  - `tpSchannel` — native Windows Schannel (requires a certificate in the Windows store specified by `ASubjectName` and `ACertificateStore`),
  - `tpOpenSSL` — OpenSSL 3.x / 3.5 engine (Windows and Linux, uses PEM files).
- `Server.SecurityProfile := spModern;` (`TSecurityProfile`) — TLS cryptographic profile:
  - `spCompat` — maximum compatibility (TLS 1.2 + TLS 1.3),
  - `spModern` — recommended profile (TLS 1.2 + TLS 1.3, strong cipher suites and groups),
  - `spStrict` — TLS 1.3 only with strict algorithms/groups (e.g., `X25519MLKEM768`, no fallback).
- `Server.SigAlgPolicy := saMlDsa65;` (`TSigAlgPolicy`) — TLS signature algorithm policy:
  - `saDefault`, `saMlDsa44`, `saMlDsa65`, `saMlDsa87`, `saRsaPss256`, `saEcdsaP256`, `saEd25519`.
- `Server.TlsCertFile`, `Server.TlsKeyFile`, `Server.TlsKeyPassword` (`string`) — paths to the PEM certificate and private key (plus optional key password) for `tpOpenSSL`.

### Mutual TLS Authentication — mTLS (Optional)
- `Server.mTLSMode` (`TmTLSMode`): `mtlsDisabled` (default), `mtlsOptional` (client certificate optional), `mtlsRequired` (client certificate required).
- `Server.LoadCACertificate(CaFilePath)` (`Boolean`) — loads a trusted CA certificate for verifying mTLS clients.

---

## 3. Registering a Very Simple Endpoint

An endpoint is registered with `RegisterEndpointProc` or `RegisterEndpoint`:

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
- `ARequest` (`const TRequest`) — incoming HTTPS request (including `RequestInfo.Path`, `Headers`, body `GetBodyString`, and mTLS client certificate data `ClientCertificate`).
- `AResponse` (`const TResponse`) — HTTPS response object (`SetStatus`, `AddHeader`, `AddJSONContent`, `SetContent`, `SetNotFound`).
- `AServer` (`TGHttpsServerIOCP`) — reference to the server instance handling the request (access to `AServer.JWTManager` and server properties).

### Complete Example of an HTTPS-Only Server (`tpOpenSSL`) with a Simple `GET /hello` Endpoint

```pascal
var
  Server: TGHttpsServerIOCP;
begin
  Server := TGHttpsServerIOCP.Create(
    8443,
    '127.0.0.1',
    'GHttpsIOCPSvr',
    'YourSecretKey_Min32Characters!!',
    2000,
    1000000
  );
  try
    Server.BindAddress := '127.0.0.1';
    Server.SetSSLShutdownOptions(True, 200);
    Server.EnableHttp3 := False;
    Server.TlsProvider := tpOpenSSL;
    Server.SecurityProfile := spModern;
    Server.SigAlgPolicy := saDefault;
    Server.TlsCertFile := 'certs/server.crt';
    Server.TlsKeyFile := 'certs/server.key';

    Server.RegisterEndpointProc('/hello', hmGET,
      procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
      begin
        AResponse.SetStatus(200);
        AResponse.AddJSONContent('{"message":"Hello from HTTPS GHttpsIOCPSvr!"}');
      end);

    if Server.Start then
    begin
      Writeln('HTTPS Server listening on https://127.0.0.1:8443/hello');
      Readln;
      Server.Stop;
    end;
  finally
    Server.Free;
  end;
end;
```
