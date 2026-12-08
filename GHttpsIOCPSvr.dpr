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

program GHttpsIOCPSvr;

{$IFDEF FPC}
  {$I GPlatform.inc}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$APPTYPE CONSOLE}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$R *.res}
{$ENDIF}

uses
{$IFDEF FPC}
{$IFNDEF FPC_HEAPTRC}
  cmem,
{$ENDIF}
  cthreads,
  cwstring,
  fpmonitor,
{$ENDIF}
{$IF DEFINED(DCC) AND DEFINED(DEBUG) AND DEFINED(MSWINDOWS)}
  FASTMM5,
{$IFEND}
{$IFDEF FPC}
  GSec.Types,
  GSec.OpenSsl,
  GSec.Jwt,
{$ELSE}
  GSec.Types in 'GSecLib\GSec.Types.pas',
  GSec.OpenSsl in 'GSecLib\GSec.OpenSsl.pas',
  GSec.Jwt in 'GSecLib\GSec.Jwt.pas',
{$ENDIF}
  GPlatformCompat in 'src\GPlatformCompat.pas',
  GLogger in 'src\GLogger.pas',
{$IFDEF FPC}
  SysUtils,
  Classes,
  System.NetEncoding,
  StrUtils,
  System.IOUtils,
  System.JSON,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Classes,
  Winapi.Windows,
  System.NetEncoding,
  System.StrUtils,
  System.IOUtils,
  System.JSON,
  System.Generics.Collections,
{$ENDIF}
{$IF DEFINED(MSWINDOWS) OR DEFINED(LINUX_ENABLE_WS)}
  GWebSocket in 'src\GWebSocket.pas',
{$IFEND}
  GHttpsServerIOCP in 'src\GHttpsServerIOCP.pas',
  GJWTManager in 'src\GJWTManager.pas',
  GRequest in 'src\GRequest.pas',
  GRequestBody in 'src\GRequestBody.pas',
  GResponse in 'src\GResponse.pas',
  OverlappedExPool in 'src\OverlappedExPool.pas',
  WinApiAdditions in 'src\WinApiAdditions.pas'
{$IF DEFINED(MSWINDOWS) OR DEFINED(LINUX_ENABLE_HTTP3)}
  ,
  LsQpack.Loader in 'Http3DelphiV3\ls-qpack\LsQpack.Loader.pas',
  LsQpack.Types in 'Http3DelphiV3\ls-qpack\LsQpack.Types.pas',
  Http3.Connection in 'Http3DelphiV3\Http3.Connection.pas',
  Http3.Frames in 'Http3DelphiV3\Http3.Frames.pas',
  Http3.Request in 'Http3DelphiV3\Http3.Request.pas',
  Http3.Response in 'Http3DelphiV3\Http3.Response.pas',
  Http3.Server in 'Http3DelphiV3\Http3.Server.pas',
  Http3.Types in 'Http3DelphiV3\Http3.Types.pas',
  MsQuic.ApiTable in 'Http3DelphiV3\MsQuic.ApiTable.pas',
  MsQuic.Certificate in 'Http3DelphiV3\MsQuic.Certificate.pas',
  MsQuic.Configuration in 'Http3DelphiV3\MsQuic.Configuration.pas',
  MsQuic.Errors in 'Http3DelphiV3\MsQuic.Errors.pas',
  MsQuic.Listener in 'Http3DelphiV3\MsQuic.Listener.pas',
  MsQuic.Loader in 'Http3DelphiV3\MsQuic.Loader.pas',
  MsQuic.Registration in 'Http3DelphiV3\MsQuic.Registration.pas',
  MsQuic.Types in 'Http3DelphiV3\MsQuic.Types.pas',
  Quic.Server in 'Http3DelphiV3\Quic.Server.pas',
  WebTransport.Server in 'Http3DelphiV3\WebTransport.Server.pas',
  WebTransport.Session in 'Http3DelphiV3\WebTransport.Session.pas',
  WebTransport.Types in 'Http3DelphiV3\WebTransport.Types.pas'
{$IFEND}
  ;

procedure ConfigureFastMM;
begin
{$IF DEFINED(DCC) AND DEFINED(DEBUG)}
  FastMM_EnterDebugMode;
  FastMM_MessageBoxEvents := [];
  FastMM_LogToFileEvents := FastMM_LogToFileEvents + [mmetUnexpectedMemoryLeakDetail,
                            mmetUnexpectedMemoryLeakSummary,
                            mmetDebugBlockDoubleFree,
                            mmetDebugBlockReallocOfFreedBlock];
{$IFEND}
end;

procedure PrepareTestFile(const ASubDir, AFileName: string; AFileSizeInBytes: Int64);
var
  BaseDir, FullFilePath: string;
  FileStream: TFileStream;
  Buffer: TBytes;
  BufferSize, NumWrites, RemainingBytes, i: Int64;
begin
  BaseDir := GPathCombine(GExtractFilePath(GParamStr(0)), ASubDir);
  FullFilePath := GPathCombine(BaseDir, AFileName);
  if GFileExists(FullFilePath) then
    Exit;

  try
    if not GDirectoryExists(BaseDir) then
      GForceDirectories(BaseDir);
    FileStream := TFileStream.Create({$IFDEF FPC}AnsiString(UTF8Encode(FullFilePath)){$ELSE}FullFilePath{$ENDIF}, fmCreate);
    try
      BufferSize := 65536;
      SetLength(Buffer, BufferSize);
      FillChar(Buffer[0], BufferSize, $AA);
      NumWrites := AFileSizeInBytes div BufferSize;
      RemainingBytes := AFileSizeInBytes mod BufferSize;
      for i := 1 to NumWrites do
        FileStream.WriteBuffer(Buffer[0], BufferSize);

      if RemainingBytes > 0 then
        FileStream.WriteBuffer(Buffer[0], RemainingBytes);
    finally
      FileStream.Free;
    end;
  except
    on E: Exception do
    begin
      Logger.Error(GFormat('Failed to generate test file "%s". Error: %s', [FullFilePath, string(E.Message)]));
      if GFileExists(FullFilePath) then
        GDeleteFile(FullFilePath);
      raise;
    end;
  end;
end;

procedure PrintUsage;
begin
  Writeln('================================================================');
  Writeln('  GHttpsIOCPSvr - High Performance Hybrid IOCP Server');
  Writeln('  Supported Protocols: HTTP/1.1, HTTPS (TLS 1.3/1.2), HTTP/3 QUIC');
  Writeln('================================================================');
  Writeln('COMMAND LINE SWITCHES (CLI):');
  Writeln('  -mode:http | dual | https     Select operating mode (default: dual)');
  Writeln('                                 http:  Plain HTTP/1.1 only (no SSL certificate required)');
  Writeln('                                 dual:  Simultaneous HTTP + HTTPS on two separate ports');
  Writeln('                                 https: HTTPS (TLS 1.3/1.2) + HTTP/3 only');
  Writeln('  -httpport:<port>              Port for plaintext HTTP (default: 8080)');
  Writeln('  -httpsport:<port>             Port for encrypted HTTPS TLS (default: 8443)');
  Writeln('  -bind:<ip>                    Bind ALL listeners (HTTP, HTTPS, WebSocket, HTTP/3, WebTransport) to one IPv4 address (default: all)');
  Writeln('  -httpbind:<ip>                Bind plain HTTP + ws:// listener only to the given IPv4 address');
  Writeln('  -httpsbind:<ip>               Bind HTTPS + wss:// listener only to the given IPv4 address');
  Writeln('  -http3bind:<ip>               Bind HTTP/3 + WebTransport (UDP/QUIC) listener only to the given IPv4 address');
  Writeln('  -redirect                     Automatically redirect plain HTTP to HTTPS (301)');
  Writeln('  -keepalive / -nokeepalive     Enable or disable persistent Keep-Alive connections');
  Writeln('  -nolog                        Disable all logging (maximum performance)');
  Writeln('  -log-stdout                   Write logs to stdout only (systemd/journald)');
  Writeln('  -certstore:<name>             Windows Certificate Store name (default: GHttpsIOCPSvr)');
  Writeln('  -subject:<name>               TLS Certificate Subject name (default: ' + GetPrimaryIPv4Address + ')');
  Writeln('  -tls:tpSchannel | tpOpenSSL   Select TLS engine provider (default: tpSchannel)');
  Writeln('  -help / -h / -?               Display this help message');
  Writeln('----------------------------------------------------------------');
  Writeln('SERVER CONTROL:');
  Writeln('  [ENTER]                       Graceful server shutdown');
  Writeln('================================================================');
end;

const
   DOWNLOAD_DIR = 'download';
   DOWNLAD_FILE = 'largefile_10mb.bin';

var
  LoggingDisabled: Boolean;
{$IFDEF LINUX}
  LogStdoutParam: Boolean;
{$ENDIF}
  CertStoreName: string;
  SubjectNameParam: string;
  KeepAliveParam: Boolean;
  HttpsPortParam: Word;
  HttpPortParam: Word;
  HttpActionParam: THttpActionOnDualMode;
  BindParam: string;
  HttpBindParam: string;
  HttpsBindParam: string;
  Http3BindParam: string;
  TlsCertFileParam: string;
  TlsKeyFileParam: string;
  TlsKeyPasswordParam: string;
{$IFDEF LINUX}
  UseIOUringParam: Boolean;
  AllowWeakKeyPermsParam: Boolean;
{$ENDIF}
  ParamIdx: Integer;
  Param: string;
  CleanParam: string;
  Key: string;
  Val: string;
  SepPos: Integer;
  Server: TGHttpsServerIOCP;

begin
{$IFDEF FPC}
  InOutRes := 0;
{$ELSE}
  SetInOutRes(0);
{$ENDIF}
{$IFDEF LINUX}
  GIgnoreSigPipeAndSigHup;
  GInitShutdownSignalPipe;
{$ENDIF}
  if FindCmdLineSwitch('help', True) or FindCmdLineSwitch('h', True) or
     FindCmdLineSwitch('?', True) or FindCmdLineSwitch('-help', True) then
  begin
    PrintUsage;
    Exit;
  end;

  PrepareTestFile(DOWNLOAD_DIR, DOWNLAD_FILE, 10 * 1024 * 1024);
  ConfigureFastMM;
  try
    LoggingDisabled := FindCmdLineSwitch('nolog', True) or
                       FindCmdLineSwitch('disable-log', True) or
                       FindCmdLineSwitch('no-log', True);

{$IFDEF LINUX}
    LogStdoutParam := FindCmdLineSwitch('log-stdout', True);
    if LogStdoutParam then
      GLog.InitDefault('', not LoggingDisabled, True, True, 50, False, 60)
    else
      GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'GHttpsIOCPSvr.log'), not LoggingDisabled, True, True, 50, False, 60);
{$ELSE}
    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'GHttpsIOCPSvr.log'), not LoggingDisabled, True, True, 50, False, 60);
{$ENDIF}

    CertStoreName := 'GHttpsIOCPSvr';
    SubjectNameParam := GetPrimaryIPv4Address;
    KeepAliveParam := not (FindCmdLineSwitch('nokeepalive', True) or
                           FindCmdLineSwitch('no-keepalive', True) or
                           FindCmdLineSwitch('disable-keepalive', True));

    if FindCmdLineSwitch('keepalive', True) or
       FindCmdLineSwitch('keep-alive', True) or
       FindCmdLineSwitch('enable-keepalive', True) then
      KeepAliveParam := True;

    HttpsPortParam := 8443;
    HttpPortParam := 8080;
    HttpActionParam := haServeNormally;
    BindParam := '';
    HttpBindParam := '';
    HttpsBindParam := '';
    Http3BindParam := '';
    TlsCertFileParam := '';
    TlsKeyFileParam := '';
    TlsKeyPasswordParam := '';
{$IFDEF LINUX}
    UseIOUringParam := False;
    AllowWeakKeyPermsParam := FindCmdLineSwitch('dev-allow-weak-key-perms', True);
{$ENDIF}

    for ParamIdx := 1 to ParamCount do
    begin
      Param := GParamStr(ParamIdx);
      if (Length(Param) > 1) and ((Param[1] = '-') or (Param[1] = '/')) then
      begin
        CleanParam := Copy(Param, 2, MaxInt);
        Key := CleanParam;
        Val := '';
        SepPos := Pos(':', CleanParam);
        if SepPos = 0 then SepPos := Pos('=', CleanParam);
        if SepPos > 0 then
        begin
          Key := Copy(CleanParam, 1, SepPos - 1);
          Val := Copy(CleanParam, SepPos + 1, MaxInt);
        end
        else if (ParamIdx < ParamCount) and (Length(GParamStr(ParamIdx + 1)) > 0) and (not ((GParamStr(ParamIdx + 1)[1] = '-') or (GParamStr(ParamIdx + 1)[1] = '/'))) then
        begin
          Val := GParamStr(ParamIdx + 1);
        end;

        if GSameTextASCII(Key, 'mode') then
        begin
          if GSameTextASCII(Val, 'http') or GSameTextASCII(Val, 'httponly') then
          begin
            HttpsPortParam := 0;
            if HttpPortParam = 0 then HttpPortParam := 8080;
          end
          else if GSameTextASCII(Val, 'https') or GSameTextASCII(Val, 'httpsonly') then
          begin
            HttpsPortParam := 8443;
            HttpPortParam := 0;
          end
          else if GSameTextASCII(Val, 'dual') or GSameTextASCII(Val, 'dualstack') then
          begin
            if HttpsPortParam = 0 then HttpsPortParam := 8443;
            if HttpPortParam = 0 then HttpPortParam := 8080;
          end;
        end
        else if GSameTextASCII(Key, 'httponly') or GSameTextASCII(Key, 'http-only') then
        begin
          HttpsPortParam := 0;
          if HttpPortParam = 0 then HttpPortParam := 8080;
        end
        else if GSameTextASCII(Key, 'httpsonly') or GSameTextASCII(Key, 'https-only') then
        begin
          HttpPortParam := 0;
          if HttpsPortParam = 0 then HttpsPortParam := 8443;
        end
        else if GSameTextASCII(Key, 'port') or GSameTextASCII(Key, 'httpsport') or GSameTextASCII(Key, 'https-port') then
        begin
          if Length(Val) > 0 then HttpsPortParam := GStrToIntDef(Val, HttpsPortParam);
        end
        else if GSameTextASCII(Key, 'httpport') or GSameTextASCII(Key, 'http-port') then
        begin
          if Length(Val) > 0 then HttpPortParam := GStrToIntDef(Val, HttpPortParam);
        end
        else if GSameTextASCII(Key, 'certstore') or GSameTextASCII(Key, 'cert-store') or GSameTextASCII(Key, 'store') then
        begin
          if Length(Val) > 0 then CertStoreName := Val;
        end
        else if GSameTextASCII(Key, 'subject') or GSameTextASCII(Key, 'cert') then
        begin
          if Length(Val) > 0 then SubjectNameParam := Val;
        end
        else if GSameTextASCII(Key, 'bind') or GSameTextASCII(Key, 'bind-address') then
        begin
          BindParam := Val;
        end
        else if GSameTextASCII(Key, 'httpbind') or GSameTextASCII(Key, 'http-bind') then
        begin
          HttpBindParam := Val;
        end
        else if GSameTextASCII(Key, 'httpsbind') or GSameTextASCII(Key, 'https-bind') then
        begin
          HttpsBindParam := Val;
        end
        else if GSameTextASCII(Key, 'http3bind') or GSameTextASCII(Key, 'http3-bind') then
        begin
          Http3BindParam := Val;
        end
        else if GSameTextASCII(Key, 'redirect') or GSameTextASCII(Key, 'redirect-to-https') then
        begin
          HttpActionParam := haRedirectToHttps;
        end
        else if GSameTextASCII(Key, 'tlscert') or GSameTextASCII(Key, 'tls-cert') then
        begin
          if Length(Val) > 0 then TlsCertFileParam := Val;
        end
        else if GSameTextASCII(Key, 'tlskey') or GSameTextASCII(Key, 'tls-key') then
        begin
          if Length(Val) > 0 then TlsKeyFileParam := Val;
        end
        else if GSameTextASCII(Key, 'tlskeypass') or GSameTextASCII(Key, 'tls-key-pass') then
        begin
          TlsKeyPasswordParam := Val;
        end
{$IFDEF LINUX}
        else if GSameTextASCII(Key, 'iobackend') or GSameTextASCII(Key, 'io-backend') then
        begin
          if GSameTextASCII(Val, 'iouring') or GSameTextASCII(Val, 'io_uring') then
            UseIOUringParam := True
          else if GSameTextASCII(Val, 'epoll') then
            UseIOUringParam := False;
        end
{$ENDIF};
      end;
    end;

    Logger.Info('================================================================');
    Logger.Info('  GHttpsIOCPSvr - High Performance Hybrid IOCP Server');
    Logger.Info('  Protocols: HTTP/1.1, HTTPS (TLS 1.3/1.2), HTTP/3 QUIC');
    Logger.Info('================================================================');
    Logger.Info('SERVER CONTROL:');
    Logger.Info('  Press [ENTER] in this console window to gracefully shut down.');
    Logger.Info('----------------------------------------------------------------');
    Logger.Info('ACTIVE CONFIGURATION:');
    if (HttpsPortParam > 0) and (HttpPortParam > 0) then
      Logger.Info('  Mode:            DUAL-STACK (Simultaneous HTTP + HTTPS)')
    else if HttpsPortParam > 0 then
      Logger.Info('  Mode:            HTTPS-ONLY (TLS 1.3/1.2 SChannel + HTTP/3)')
    else
      Logger.Info('  Mode:            HTTP-ONLY (Plaintext, No SSL certificate required)');
    Logger.Info(GFormat('  HTTPS Port:      %d', [HttpsPortParam]));
    Logger.Info(GFormat('  HTTP Port:       %d', [HttpPortParam]));
    Logger.Info(GFormat('  HTTP->HTTPS 301: %s', [GBoolToStr(HttpActionParam = haRedirectToHttps, True)]));
    Logger.Info(GFormat('  Keep-Alive:      %s', [GBoolToStr(KeepAliveParam, True)]));
    Logger.Info(GFormat('  Cert Store:      %s (Subject: %s)', [CertStoreName, SubjectNameParam]));
    Logger.Info(GFormat('  TLS Provider:    %s', [TlsProviderToString(GetConfiguredTlsProvider(tpSchannel))]));
    Logger.Info('----------------------------------------------------------------');
    Logger.Info('CLI SWITCHES GUIDE:');
    Logger.Info('  -mode:http|dual|https  -httpport:<port>  -httpsport:<port>');
    Logger.Info('  -redirect              -keepalive|-nokeepalive  -nolog');
    Logger.Info('  -certstore:<name>      -subject:<name>          -help');
    Logger.Info('  -tls:tpSchannel|tpOpenSSL');
    Logger.Info('  -bind:<ip>  -httpbind:<ip>  -httpsbind:<ip>  -http3bind:<ip>');
    Logger.Info('================================================================');
    Logger.Info('Starting server...');

    Server := TGHttpsServerIOCP.Create(HttpsPortParam, SubjectNameParam,
                               CertStoreName,
                               'Abcd1234Efgh5678Ijkl9012Mnop3456Qrst7890Uvwx1234Yz!',
                               2000,
                               1000000,
                               DEFAULT_MAX_REQUEST_HEDER_SIZE,
                               DEFAULT_MAX_REQUEST_SIZE,
                               DEFAULT_MAX_RESPONSE_SIZE,
                               DEFAULT_CHUNK_SIZE,
                               50,
                               85,
                               True,
                               KeepAliveParam,
                               HttpPortParam,
                               HttpActionParam);
    try
      Server.SetSSLShutdownOptions(True, 200);
      Server.EnableKeepAlive := KeepAliveParam;
      if TlsCertFileParam <> '' then
        Server.TlsCertFile := TlsCertFileParam;
      if TlsKeyFileParam <> '' then
        Server.TlsKeyFile := TlsKeyFileParam;
      if TlsKeyPasswordParam <> '' then
        Server.TlsKeyPassword := TlsKeyPasswordParam;
{$IFDEF LINUX}
      Server.UseIOUringBackend := UseIOUringParam;
      Server.AllowWeakKeyPerms := AllowWeakKeyPermsParam;
{$ENDIF}
{$IF DEFINED(MSWINDOWS) OR DEFINED(LINUX_ENABLE_HTTP3)}
      Server.EnableHttp3 := True;
{$IFEND}
      Server.BindAddress := BindParam;
      Server.HttpBindAddress := HttpBindParam;
      Server.HttpsBindAddress := HttpsBindParam;
      Server.Http3BindAddress := Http3BindParam;
      if (BindParam <> '') or (HttpBindParam <> '') or (HttpsBindParam <> '') or (Http3BindParam <> '') then
        Logger.Info(GFormat('Bind addresses: all="%s" http="%s" https="%s" http3="%s"',
          [BindParam, HttpBindParam, HttpsBindParam, Http3BindParam]));

{$IF DEFINED(MSWINDOWS) OR DEFINED(LINUX_ENABLE_WS)}
      Server.RegisterWebSocketRoute('/chat',
        procedure(AServer: TGHttpsServerIOCP; Session: TWebSocketSession; const MessageText: string; Opcode: TWebSocketOpcode)
        begin
          if Opcode = wsOpText then
            Session.SendText(MessageText);
          AServer.TriggerWebSocketWrite(Session);
        end
      );

      Server.RegisterWebSocketRoute('/ws');
{$IFEND}

{$IF DEFINED(MSWINDOWS) OR DEFINED(LINUX_ENABLE_HTTP3)}
      Server.RegisterWebTransportRoute(
        '/webtransport',
        nil, 
        procedure(Session: PWTSessionContext; Stream: HQUIC; const Data: TBytes)
        begin
          Session.SendOnStream(Stream, Data);
        end,
        procedure(Session: PWTSessionContext; const Data: TBytes)
        begin
          Session.SendDatagram(Data);
        end,
        nil  
      );

      Server.RegisterWebTransportRoute(
        '/wt',
        nil, 
        procedure(Session: PWTSessionContext; Stream: HQUIC; const Data: TBytes)
        begin
          Session.SendOnStream(Stream, Data);
        end,
        procedure(Session: PWTSessionContext; const Data: TBytes)
        begin
          Session.SendDatagram(Data);
        end,
        nil 
      );
{$IFEND}

      Server.RegisterEndpointProc('/status', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer: TGHttpsServerIOCP)
        var
          Json: TJSONObject;
        begin
          Json := TJSONObject.Create;
          try
            Json.AddPair('status', 'ok');
            Json.AddPair('time', FormatDateTime('yyyy-mm-dd hh:nn:ss', Now));
            Json.AddPair('server', 'GHttpsIOCPSvr-Hybrid');
            Json.AddPair('keepalive', TJSONBool.Create(AServer.EnableKeepAlive));
            AResponse.AddJSONContent(Json.ToJSON);
          finally
            Json.Free;
          end;
        end
      );

      Server.RegisterEndpointProc('/api/protocol', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer: TGHttpsServerIOCP)
        var
          Json: TJSONObject;
        begin
          Json := TJSONObject.Create;
          try
            Json.AddPair('server', 'GHttpsIOCPSvr-QuadProtocolHybrid');
            Json.AddPair('protocols_active', 'HTTP/1.1 + HTTPS (TLS 1.3/1.2) + WebSocket + HTTP/3 QUIC + WebTransport');
            Json.AddPair('alt_svc', GFormat('h3=":%d"; ma=86400', [HttpsPortParam]));
            AResponse.AddJSONContent(Json.ToJSON);
          finally
            Json.Free;
          end;
        end
      );

      Server.RegisterEndpointProc('/', hmGET,
      procedure(Sender: TObject; const ARequest: TRequest;
                                 const AResponse: TResponse;
                                 AServer:TGHttpsServerIOCP)
      var
        Html: string;
      begin
        Html := GFormat(
          '<!DOCTYPE html>' +
          '<html lang="en">' +
          '<head>' +
            '<meta charset="UTF-8">' +
            '<title>HTTPS IOCP Server</title>' +
            '<style>body { font-family: sans-serif; text-align: center; padding-top: 5em; color: #444; }</style>' +
          '</head>' +
          '<body>' +
            '<h1>GHttpsIOCPSvr Hybrid Server is Running</h1>' +
            '<p>Connection successful. The server is operational.</p>' +
            '<p>Server time is: %s UTC</p>' +
          '</body>' +
          '</html>',
           [FormatDateTime('yyyy-mm-dd hh:nn:ss', Now)]
        );
        AResponse.AddHTMLContent(Html);
      end);

      Server.RegisterEndpointProc('/login', hmPOST,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer:TGHttpsServerIOCP)
        var
          RequestBody: string;
          JsonRequest, CustomClaims, JsonResponse: TJSONObject;
          Username, Password, Token: string;
        begin
          if not GStartsTextASCII('application/json', ARequest.Headers.ContentType) then
          begin
            AResponse.SetBadRequest('Invalid Content-Type. Expected application/json.');
            Exit;
          end;
          RequestBody := ARequest.BodyAsString;
          if RequestBody = '' then
          begin
            AResponse.SetBadRequest('Request body cannot be empty.');
            Exit;
          end;
          JsonRequest := nil;
          try
            try
              JsonRequest := TJSONObject.ParseJSONValue(RequestBody) as TJSONObject;
              if not Assigned(JsonRequest) then
              begin
                AResponse.SetBadRequest('Invalid JSON format.');
                Exit;
              end;
              Username := JsonRequest.GetValue<string>('username', '');
              Password := JsonRequest.GetValue<string>('password', '');
              if (Username = 'admin') and (Password = 'password123') then
              begin
                CustomClaims := TJSONObject.Create;
                try
                  CustomClaims.AddPair('role', TJSONString.Create('administrator'));
                  CustomClaims.AddPair('department', TJSONString.Create('IT'));
                  Token := AServer.JWTManager.CreateToken(Username, CustomClaims);
                  if Token <> '' then
                  begin
                    JsonResponse := TJSONObject.Create;
                    try
                      JsonResponse.AddPair('token_type', TJSONString.Create('Bearer'));
                      JsonResponse.AddPair('access_token', TJSONString.Create(Token));
                      JsonResponse.AddPair('expires_in', TJSONNumber.Create(AServer.JWTManager.TokenExpiration * 60));
                      AResponse.AddJSONContent(JsonResponse.ToJSON);
                    finally
                      JsonResponse.Free;
                    end;
                  end
                  else
                  begin
                    AResponse.SetInternalServerError('Failed to generate JWT token.');
                  end;
                finally
                  CustomClaims.Free;
                end;
              end
              else
              begin
                AResponse.SetUnauthorized('Invalid username or password.');
              end;
            except
              on E: Exception do
              begin
                AResponse.SetBadRequest('Error processing request: ' + string(E.Message));
              end;
            end;
          finally
            if Assigned(JsonRequest) then
              JsonRequest.Free;
          end;
        end
      );

      Server.RegisterEndpointProc('/echo', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer:TGHttpsServerIOCP)
        var
          ResponseStr: string;
          Pair: TPair<string, string>;
        begin
          ResponseStr := '<html><body><h1>Echo Parameters</h1><ul>';
          ResponseStr := ResponseStr + '<li>Method: GET</li>';

          for Pair in ARequest.RequestInfo.QueryParameters do
          begin
             ResponseStr := ResponseStr + GFormat('<p><li>%s = %s</li></p>',
                           [Pair.Key, Pair.Value]);
          end;
          ResponseStr := ResponseStr + '</ul></body></html>';
          AResponse.SetStatus(200);
          AResponse.AddTextContent('text/html; charset=utf-8', ResponseStr);
        end, atNone);

      Server.RegisterEndpointProc('/echojson', hmPOST,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer:TGHttpsServerIOCP)
        var
          JsonValue: TJSONValue;
        begin
          if not GStartsTextASCII('application/json', ARequest.Headers.ContentType) then
          begin
            AResponse.SetBadRequest('Invalid Content-Type header. Expected ''application/json''.');
            Exit;
          end;
          if ARequest.BodyAsString = '' then
          begin
            AResponse.SetBadRequest('Request body cannot be empty.');
            Exit;
          end;
          JsonValue := nil;
          try
            JsonValue := TJSONObject.ParseJSONValue(ARequest.BodyAsString);
            try
              if not Assigned(JsonValue) then
              begin
                AResponse.SetBadRequest('The provided body is not valid JSON.');
                Exit;
              end;
              AResponse.AddJSONContent(ARequest.BodyAsString);
            except
              on E: EJSONParseException do
              begin
                AResponse.SetBadRequest('Error parsing JSON: ' + string(E.Message));
              end;
              on E: Exception do
              begin
                AResponse.SetInternalServerError('An unexpected error occurred: ' + string(E.Message));
              end;
            end;
          finally
            if Assigned(JsonValue) then
              JsonValue.Free;
          end;
        end, atJWTBearer);

      Server.RegisterEndpointProc('/large', hmGET,
      procedure(Sender: TObject; const ARequest: TRequest;
                                 const AResponse: TResponse;
                                       AServer:TGHttpsServerIOCP)
      var
        FilePath: string;
      begin
        FilePath := GPathCombine(GExtractFilePath(GParamStr(0)), DOWNLOAD_DIR, DOWNLAD_FILE);
        if not GFileExists(FilePath) then
        begin
          AResponse.SetNotFound('The requested file could not be found on the server.');
          Exit;
        end;
        try
          AResponse.AddFileStreamContent('application/octet-stream', FilePath);
        except
          on E: Exception do
          begin
            AResponse.SetInternalServerError('An error occurred while trying to serve the file: ' + string(E.Message));
          end;
        end;
      end);

      Server.RegisterEndpointProc('/upload', hmPOST,
        procedure(Sender: TObject; const ARequest: TRequest;
                                 const AResponse: TResponse;
                                       AServer:TGHttpsServerIOCP)
        var
          UploadDir: string;
          SavedFilesCount: Integer;
          i: Integer;
          Part: TBodyPart;
          FilePart: TBinaryBodyPart;
          OriginalFileName, Ext, UniqueFileName, DestFilePath, GuidStr: string;
          NewGuid: TGUID;
          JsonRoot, JsonFileResult, JsonField: TJSONObject;
          JsonFilesArray, JsonFieldsArray: TJSONArray;
          HasErrors: Boolean;
        begin
          UploadDir := GPathCombine(GExtractFilePath(GParamStr(0)), 'uploads');
          SavedFilesCount := 0;
          HasErrors := False;
          JsonRoot := TJSONObject.Create;
          JsonFilesArray := TJSONArray.Create;
          JsonFieldsArray := TJSONArray.Create;
          try
            if not GDirectoryExists(UploadDir) then
               GForceDirectories(UploadDir);
            if ARequest.BodyPartCount > 0 then
            begin
              for i := 0 to ARequest.BodyPartCount - 1 do
              begin
                Part := ARequest.GetBodyPart(i);
                if Assigned(Part) then
                begin
                  if (Part is TBinaryBodyPart) and (TBinaryBodyPart(Part).FileName <> '') then
                  begin
                    FilePart := TBinaryBodyPart(Part);
                    OriginalFileName := GExtractFileName(FilePart.FileName);
                    Ext := GExtractFileExt(OriginalFileName);
                    if CreateGUID(NewGuid) = S_OK then
                      GuidStr := StringReplace(GUIDToString(NewGuid), '-', '', [rfReplaceAll])
                    else
                      GuidStr := GIntToStr(Random(MaxInt));
                    UniqueFileName := FormatDateTime('yyyymmddhhnnsszzz', Now) + '_' + GuidStr + Ext;
                    DestFilePath := GPathCombine(UploadDir, UniqueFileName);
                    JsonFileResult := TJSONObject.Create;
                    JsonFileResult.AddPair('original_name', OriginalFileName);
                    try
                      if FilePart.MoveTo(DestFilePath) then
                      begin
                        JsonFileResult.AddPair('status', 'saved');
                        JsonFileResult.AddPair('saved_as', UniqueFileName);
                        JsonFileResult.AddPair('size_bytes', TJSONNumber.Create(FilePart.Size));
                        Inc(SavedFilesCount);
                      end
                      else
                      begin
                        JsonFileResult.AddPair('status', 'error');
                        JsonFileResult.AddPair('error_message', FilePart.ErrorMessage);
                        HasErrors := True;
                      end;
                    except
                      on E: Exception do
                      begin
                        JsonFileResult.AddPair('status', 'exception');
                        JsonFileResult.AddPair('error_message', string(E.Message));
                        HasErrors := True;
                      end;
                    end;
                    JsonFilesArray.Add(JsonFileResult);
                  end
                  else
                  begin
                    JsonField := TJSONObject.Create;
                    JsonField.AddPair(Part.Name, Part.AsString);
                    JsonFieldsArray.Add(JsonField);
                  end;
                end;
              end;
            end;
            if HasErrors then
            begin
              JsonRoot.AddPair('status', 'error');
              JsonRoot.AddPair('message', GFormat('%d file(s) saved, but some errors occurred.', [SavedFilesCount]));
              AResponse.SetInternalServerError();
            end
            else
            begin
              JsonRoot.AddPair('status', 'success');
              JsonRoot.AddPair('message', GFormat('Successfully saved %d file(s).', [SavedFilesCount]));
            end;
            JsonRoot.AddPair('files_processed', JsonFilesArray);
            JsonRoot.AddPair('form_fields', JsonFieldsArray);
            AResponse.AddJSONContent(JsonRoot.ToJSON);
          finally
            JsonRoot.Free;
          end;
        end
      );

      Server.RegisterEndpointProc('/api/metrics', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest;
                                   const AResponse: TResponse;
                                   AServer: TGHttpsServerIOCP)
        var
          MetricsJson: TJSONObject;
        begin
          MetricsJson := TJSONObject.Create;
          try
            MetricsJson.AddPair('pool_count', TJSONNumber.Create(AServer.OverlappedPool.Count));
            MetricsJson.AddPair('total_created', TJSONNumber.Create(AServer.OverlappedPool.TotalCreated));
            MetricsJson.AddPair('active_connections', TJSONNumber.Create(AServer.ActiveConnections));
            AResponse.AddJSONContent(MetricsJson.ToJSON);
          finally
            MetricsJson.Free;
          end;
        end
      );

      Server.Start;
      if not Server.Running then
      begin
        Logger.Error('CRITICAL: Server startup failed (e.g. missing certificate). Exiting application.');
        ExitCode := 1;
        Exit;
      end;

      Logger.Info('================================================================');
      Logger.Info('  SERVER STARTED SUCCESSFULLY AND READY FOR TRAFFIC');
      Logger.Info('================================================================');
      if HttpsPortParam > 0 then
      begin
        Logger.Info(GFormat('  [HTTPS TLS]    https://%s:%d/status', [SubjectNameParam, HttpsPortParam]));
        Logger.Info(GFormat('  [WebSocket]    wss://%s:%d/chat', [SubjectNameParam, HttpsPortParam]));
        Logger.Info(GFormat('  [HTTP/3 QUIC]  UDP Port %d (Alt-Svc h3 enabled)', [HttpsPortParam]));
        Logger.Info(GFormat('  [WebTransport] https://%s:%d/webtransport', [SubjectNameParam, HttpsPortParam]));
      end;
      if HttpPortParam > 0 then
      begin
        Logger.Info(GFormat('  [HTTP Plain]   http://%s:%d/status', [SubjectNameParam, HttpPortParam]));
        Logger.Info(GFormat('  [WebSocket]    ws://%s:%d/chat', [SubjectNameParam, HttpPortParam]));
      end;
      Logger.Info('----------------------------------------------------------------');
      Logger.Info('  CONTROL: Press [ENTER] in console window to gracefully stop the server.');
      Logger.Info('================================================================');

{$IFDEF LINUX}
      Logger.Info('CONTROL: Press [ENTER] in interactive terminal or send SIGTERM/SIGINT to stop gracefully.');
      GWaitShutdownSignal;
      GCloseShutdownSignalPipe;
{$ELSE}
      if FindCmdLineSwitch('daemon') then
      begin
        Logger.Info('Running in daemon mode. Press Ctrl+C or kill process to stop.');
        while Server.Running do
          Sleep(1000);
      end
      else
      begin
        try
          Readln;
        except
          on E: EInOutError do
          begin
            while Server.Running do
              Sleep(1000);
          end;
        end;
      end;
{$ENDIF}
      Server.Stop;
    finally
      Server.Free;
    end;
    Logger.Info('Program completed');
  except
    on E: Exception do
    begin
      Writeln('Error: ' + string(E.ClassName) +  ': ' + string(E.Message));
      Logger.Error('Error: ' + string(E.ClassName) +  ': ' + string(E.Message));
    end;
  end;
end.
