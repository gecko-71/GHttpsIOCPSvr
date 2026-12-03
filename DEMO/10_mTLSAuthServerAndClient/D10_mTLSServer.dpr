{
  MIT License

  Copyright (c) (c) 2026 GECKO-71

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
}
program D10_mTLSServer;

{$IFDEF FPC}
  {$I GPlatform.inc}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$APPTYPE CONSOLE}
{$ENDIF}

{$IFNDEF FPC}
  {$R *.res}
{$ENDIF}

uses
  {$IFDEF FPC}
  {$IFNDEF FPC_HEAPTRC}
    cmem,
  {$ENDIF}
    cthreads,
    cwstring,
  {$ENDIF}
  {$IF DEFINED(DCC) AND DEFINED(DEBUG)}
  FASTMM5,
  {$IFEND}
  GLogger,
  {$IFDEF FPC}
  SysUtils,
  Classes,
  DateUtils,
  SyncObjs,
  {$ELSE}
  System.SysUtils,
  System.Classes,
  System.DateUtils,
  System.SyncObjs,
  {$ENDIF}
  System.IOUtils,
  System.JSON,
  {$IFDEF MSWINDOWS}
  Winapi.Windows,
  Winapi.WinSock2,
  {$ENDIF}
  WinApiAdditions in '..\..\src\WinApiAdditions.pas',
  GPlatformCompat in '..\..\src\GPlatformCompat.pas',
  GHttpsServerIOCP in '..\..\src\GHttpsServerIOCP.pas',
  GWebSocket in '..\..\src\GWebSocket.pas',
  GJWTManager in '..\..\src\GJWTManager.pas',
  GRequest in '..\..\src\GRequest.pas',
  GRequestBody in '..\..\src\GRequestBody.pas',
  GResponse in '..\..\src\GResponse.pas',
  OverlappedExPool in '..\..\src\OverlappedExPool.pas';

var
  HttpPortParam: Integer = 8090;
  HttpsPortParam: Integer = 8453;
  CertStoreNameParam: string = 'GHttpsIOCPSvr';
  mTLSModeParam: TmTLSMode = mtlsRequired;
  mTLSModeStr: string = 'required';
  PinnedThumbprint: string = '';

function LoadPinnedThumbprint(const CertsDir: string): string;
var
  ShaPath: string;
{$IFDEF MSWINDOWS}
  CrtPath: string;
  RawBytes, CertBuf: TBytes;
  AnsiStr: AnsiString;
  BinLen, HashLen: DWORD;
  CertCtx: PCCERT_CONTEXT;
  HashBuf: array[0..31] of Byte;
  HexStr: string;
  I: Integer;
{$ENDIF}
begin
  Result := '';
  ShaPath := GPathCombine(CertsDir, 'client_pinned.sha256');
  if GFileExists(ShaPath) then
  begin
    Result := UpperCase(Trim(GReadAllTextUtf8(ShaPath)));
    if Result <> '' then
      Exit;
  end;
{$IFDEF MSWINDOWS}
  CrtPath := GPathCombine(CertsDir, 'client_pinned.crt');
  if GFileExists(CrtPath) then
  begin
    RawBytes := GReadAllBytes(CrtPath);
    if Length(RawBytes) > 0 then
    begin
      SetString(AnsiStr, PAnsiChar(@RawBytes[0]), Length(RawBytes));
      if Pos('-----BEGIN CERTIFICATE-----', string(AnsiStr)) > 0 then
      begin
        BinLen := 0;
        if CryptStringToBinary(PAnsiChar(AnsiStr), Length(AnsiStr), CRYPT_STRING_BASE64HEADER, nil, BinLen, nil, nil) and (BinLen > 0) then
        begin
          SetLength(CertBuf, BinLen);
          if CryptStringToBinary(PAnsiChar(AnsiStr), Length(AnsiStr), CRYPT_STRING_BASE64HEADER, @CertBuf[0], BinLen, nil, nil) then
            CertCtx := CertCreateCertificateContext(X509_ASN_ENCODING or PKCS_7_ASN_ENCODING, @CertBuf[0], BinLen)
          else
            CertCtx := nil;
        end
        else
          CertCtx := nil;
      end
      else
        CertCtx := CertCreateCertificateContext(X509_ASN_ENCODING or PKCS_7_ASN_ENCODING, @RawBytes[0], Length(RawBytes));

      if CertCtx <> nil then
      try
        HashLen := SizeOf(HashBuf);
        if CertGetCertificateContextProperty(CertCtx, CERT_SHA256_HASH_PROP_ID, @HashBuf[0], HashLen) then
        begin
          HexStr := '';
          for I := 0 to Integer(HashLen) - 1 do
            HexStr := HexStr + IntToHex(HashBuf[I], 2);
          Result := HexStr;
        end;
      finally
        CertFreeCertificateContext(CertCtx);
      end;
    end;
  end;
{$ENDIF}
end;

var
  Server: TGHttpsServerIOCP;
  ServerCertsDir: string;
  CaCertFile: string;
  FallbackDir: string;
  PinnedCertFile: string;
begin
  try
    SetInOutRes(0);

    ServerCertsDir := GPathCombine(GExtractFilePath(GParamStr(0)), 'cercts_server');
    if not GDirectoryExists(ServerCertsDir) then
    begin
      FallbackDir := GPathCombine(GExtractFilePath(GParamStr(0)), 'certs_server');
      if GDirectoryExists(FallbackDir) then
        ServerCertsDir := FallbackDir;
    end;

    CaCertFile := GPathCombine(ServerCertsDir, 'test_root_ca.crt');
    PinnedThumbprint := LoadPinnedThumbprint(ServerCertsDir);

    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'D10_mTLSServer.log'), True, True);

    Logger.Info('============================================================');
    Logger.Info('  GHttpsIOCPSvr DEMO 10: mTLS Mutual Authentication Server');
    Logger.Info('============================================================');
    Logger.Info('  Plaintext HTTP Port: %d', [HttpPortParam]);
    Logger.Info('  Secure HTTPS Port:   %d', [HttpsPortParam]);
    Logger.Info('  Server Cert Store:   %s', [CertStoreNameParam]);
    Logger.Info('  Server Certs Dir:    %s', [ServerCertsDir]);
    Logger.Info('  Hierarchical CA:     %s', [CaCertFile]);
    Logger.Info('  Direct Trust SHA-256:%s', [PinnedThumbprint]);
    Logger.Info('  Active mTLS Level:   %s', [mTLSModeStr]);
    Logger.Info('============================================================');

    Server := TGHttpsServerIOCP.Create(HttpsPortParam, '0.0.0.0',
                                       CertStoreNameParam,
                                      'SuperSecretDemo10MtlsKey1234567890!',
                                      2000, 1000000,
                                      DEFAULT_MAX_REQUEST_HEDER_SIZE,
                                      DEFAULT_MAX_REQUEST_SIZE,
                                      DEFAULT_MAX_RESPONSE_SIZE,
                                      DEFAULT_CHUNK_SIZE,
                                      50, 95, True, True, HttpPortParam,
                                      haServeNormally);
    try
      Server.SetSSLShutdownOptions(True, 200);
      Server.EnableHttp3 := False;
      Server.EnableTLSSessionResumption := False;
      Server.mTLSMode := mTLSModeParam;
{$IFNDEF MSWINDOWS}
      if GFileExists(GPathCombine(ServerCertsDir, 'server.crt')) and
         GFileExists(GPathCombine(ServerCertsDir, 'server.key')) then
      begin
        Server.TlsCertFile := GPathCombine(ServerCertsDir, 'server.crt');
        Server.TlsKeyFile := GPathCombine(ServerCertsDir, 'server.key');
      end;
{$ENDIF}

      if GFileExists(CaCertFile) then
      begin
        Server.LoadCACertificate(CaCertFile);
        Logger.Info('Loaded trusted mTLS Root CA from: %s', [CaCertFile]);
      end
      else
        Logger.Warn('Trusted CA certificate file not found: %s', [CaCertFile]);

      PinnedCertFile := GPathCombine(ServerCertsDir, 'client_pinned.crt');
      if GFileExists(PinnedCertFile) then
      begin
        if Server.AddTrustedCertificate(PinnedCertFile) then
          Logger.Info('Loaded direct trust pinned certificate from: %s', [PinnedCertFile])
        else
          Logger.Warn('Failed to add pinned certificate: %s', [PinnedCertFile]);
      end
      else
        Logger.Warn('Pinned certificate file not found: %s', [PinnedCertFile]);

      Server.OnValidateClientCertificate :=
        function(const CertInfo: TGClientCertInfo): Boolean
        begin
          if (PinnedThumbprint <> '') and GSameTextASCII(CertInfo.ThumbprintSHA256, PinnedThumbprint) then
          begin
            Logger.Info('[AUTH] Client %s authorized via DIRECT TRUST (SHA-256: %s)', [CertInfo.CommonName, CertInfo.ThumbprintSHA256]);
            Exit(True);
          end;

          if CertInfo.IsVerified then
          begin
            Logger.Info('[AUTH] Client %s authorized via ROOT CA (Issuer: %s)', [CertInfo.CommonName, CertInfo.Issuer]);
            Exit(True);
          end;

          Logger.Warn('[AUTH] Client %s REJECTED: Not signed by trusted CA and not matching pinned thumbprint', [CertInfo.CommonName]);
          Result := False;
        end;

      Server.RegisterEndpointProc('/api/client-identity', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer: TGHttpsServerIOCP)
        var
          JObj: TJSONObject;
          TraefikInfoStr: string;
        begin
          JObj := TJSONObject.Create;
          try
            JObj.AddPair('status', 'success');
            JObj.AddPair('has_certificate', TJSONBool.Create(ARequest.ClientCertificate.HasCertificate));
            JObj.AddPair('is_verified', TJSONBool.Create(ARequest.ClientCertificate.IsVerified));
            JObj.AddPair('common_name', ARequest.ClientCertificate.CommonName);
            JObj.AddPair('subject', ARequest.ClientCertificate.Subject);
            JObj.AddPair('issuer', ARequest.ClientCertificate.Issuer);
            JObj.AddPair('san', ARequest.ClientCertificate.SAN);
            JObj.AddPair('serial_number', ARequest.ClientCertificate.SerialNumber);
            JObj.AddPair('thumbprint_sha256', ARequest.ClientCertificate.ThumbprintSHA256);
            if ARequest.ClientCertificate.ValidFrom > 0 then
              JObj.AddPair('valid_from', DateToISO8601(ARequest.ClientCertificate.ValidFrom))
            else
              JObj.AddPair('valid_from', '');
            if ARequest.ClientCertificate.ValidTo > 0 then
              JObj.AddPair('valid_to', DateToISO8601(ARequest.ClientCertificate.ValidTo))
            else
              JObj.AddPair('valid_to', '');
            JObj.AddPair('validation_error', ARequest.ClientCertificate.ValidationError);
            JObj.AddPair('raw_cert_base64', ARequest.ClientCertificate.RawCertBase64);

            TraefikInfoStr := '';
            if ARequest.ClientCertificate.HasCertificate then
            begin
              TraefikInfoStr := 'Subject="CN=' + ARequest.ClientCertificate.CommonName + '";Issuer="CN=' + ARequest.ClientCertificate.Issuer + '";SerialNumber="' + ARequest.ClientCertificate.SerialNumber + '"';
              if ARequest.ClientCertificate.SAN <> '' then
                TraefikInfoStr := TraefikInfoStr + ';SAN="' + ARequest.ClientCertificate.SAN + '"';
            end;
            JObj.AddPair('x_forwarded_tls_client_cert_info', TraefikInfoStr);

            AResponse.SetStatus(200);
            AResponse.AddJSONContent(JObj.ToJSON);
          finally
            JObj.Free;
          end;
        end
      );

      Server.RegisterEndpointProc('/api/secure-m2m', hmPOST,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer: TGHttpsServerIOCP)
        var
          Json: TJSONObject;
        begin
          if (not ARequest.ClientCertificate.HasCertificate) or (not ARequest.ClientCertificate.IsVerified) then
          begin
            AResponse.SetForbidden('Client certificate required or untrusted');
            Exit;
          end;

          Json := TJSONObject.Create;
          try
            Json.AddPair('status', 'm2m_authorized');
            Json.AddPair('authenticated_client', ARequest.ClientCertificate.CommonName);
            Json.AddPair('issuer', ARequest.ClientCertificate.Issuer);
            Json.AddPair('received_payload', ARequest.BodyAsString);
            Json.AddPair('timestamp', DateToISO8601(Now));

            AResponse.SetStatus(200);
            AResponse.AddJSONContent(Json.ToJSON);
          finally
            Json.Free;
          end;
        end
      );

      Server.RegisterEndpointProc('/api/public', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer: TGHttpsServerIOCP)
        begin
          AResponse.SetStatus(200);
          AResponse.AddJSONContent('{"status":"public_access_granted","info":"Open information endpoint"}');
        end
      );

      if not Server.Start then
      begin
        Writeln('[ERROR] Failed to start mTLS server on ports ', HttpPortParam, ' / ', HttpsPortParam);
        ExitCode := 1;
        Exit;
      end;

      Logger.Info('[INFO] Server is running.');
      Logger.Info('  Endpoints: /api/client-identity, /api/secure-m2m, /api/public');
      Logger.Info('  Press [ENTER] to stop the server.');
      Logger.Info('------------------------------------------------------------');

{$IFDEF MSWINDOWS}
      try
        Readln;
      except
        while Server.Running do
          Sleep(500);
      end;
{$ELSE}
      GInitShutdownSignalPipe;
      try
        GWaitShutdownSignal;
      finally
        GCloseShutdownSignalPipe;
      end;
{$ENDIF}

      Logger.Info('[INFO] Shutting down mTLS server...');
      Server.Stop;
      Logger.Info('[INFO] Server stopped cleanly.');
    finally
      Server.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln('[ERROR] Fatal exception: ', string(E.Message));
      ExitCode := 1;
    end;
  end;
end.
