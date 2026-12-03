program D01_StaticAndSpaServer;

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
{$ENDIF}
  {$IF DEFINED(DCC) AND DEFINED(DEBUG) AND DEFINED(MSWINDOWS)}
  FASTMM5,
  {$IFEND}
  GLogger,
{$IFDEF FPC}
  SysUtils,
  GPlatformCompat,
  Classes,
  StrUtils,
  System.IOUtils,
  System.JSON,
  Math,
  DateUtils,
  SyncObjs,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  GPlatformCompat,
  System.Classes,
  System.StrUtils,
  System.IOUtils,
  System.JSON,
  System.Math,
  System.DateUtils,
  System.SyncObjs,
  System.Generics.Collections,
{$ENDIF}
  GHttpsServerIOCP in '..\..\src\GHttpsServerIOCP.pas',
  GWebSocket in '..\..\src\GWebSocket.pas',
  GJWTManager in '..\..\src\GJWTManager.pas',
  GRequest in '..\..\src\GRequest.pas',
  GRequestBody in '..\..\src\GRequestBody.pas',
  GResponse in '..\..\src\GResponse.pas',
  OverlappedExPool in '..\..\src\OverlappedExPool.pas',
  WinApiAdditions in '..\..\src\WinApiAdditions.pas';

var
  SERVER_HOST: string = '';
const
  SERVER_PORT = 8081;
  CertStoreName = 'GHttpsIOCPSvr';

var
  GStartTime: TDateTime;
  GRequestsProcessed: Int64 = 0;
  Server: TGHttpsServerIOCP;
  StaticHandler: TEndpointEventProc;

procedure ConfigureFastMM;
begin
{$IF DEFINED(DCC) AND DEFINED(DEBUG) AND DEFINED(MSWINDOWS)}
  FastMM_EnterDebugMode;
  FastMM_MessageBoxEvents := [];
  FastMM_LogToFileEvents := FastMM_LogToFileEvents + [mmetUnexpectedMemoryLeakDetail,
                            mmetUnexpectedMemoryLeakSummary,
                            mmetDebugBlockDoubleFree,
                            mmetDebugBlockReallocOfFreedBlock];
{$IFEND}
end;

function TryServeStaticFile(const FilePath: string; const ARequest: TRequest; const AResponse: TResponse): Boolean;
var
  Ext: string;
  ContentType: string;
  FileBytes: TBytes;
  ETagVal: string;
begin
  Result := False;
  if not GFileExists(FilePath) then
     Exit;

  Ext := GLowerCaseASCII(GExtractFileExt(FilePath));
  if Ext = '.html' then
     ContentType := 'text/html; charset=utf-8'
  else if Ext = '.css' then
     ContentType := 'text/css'
  else if Ext = '.js' then
     ContentType := 'application/javascript'
  else if Ext = '.png' then
     ContentType := 'image/png'
  else if Ext = '.jpg' then
     ContentType := 'image/jpeg'
  else if Ext = '.svg' then
     ContentType := 'image/svg+xml'
  else if Ext = '.json' then
     ContentType := 'application/json'
  else
     ContentType := 'application/octet-stream';

  FileBytes := GReadAllBytes(FilePath);
  ETagVal := GFormat('"%d-%d"', [Length(FileBytes), DateTimeToUnix(GGetLastWriteTime(FilePath))]);

  if (ARequest.Headers.GetHeader('If-None-Match') = ETagVal) then
  begin
    AResponse.SetStatus(304);
    AResponse.AddHeader('ETag', ETagVal);
    AResponse.AddHeader('Cache-Control', 'public, max-age=3600');
    Exit(True);
  end;

  AResponse.SetStatus(200);
  AResponse.AddHeader('ETag', ETagVal);
  AResponse.AddHeader('Cache-Control', 'public, max-age=3600');
  AResponse.AddBinaryContent(ContentType, FileBytes);
  Result := True;
end;

begin
  SERVER_HOST := GetPrimaryIPv4Address;
  ConfigureFastMM;
  try
    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'D01_StaticAndSpaServer.log'), True, True, True, 50, False, 10);

    GStartTime := Now;

    Logger.Info('=====================================================');
    Logger.Info('  DEMO 01: Static File Server & SPA Fallback Router');
    Logger.Info('=====================================================');

    Server := TGHttpsServerIOCP.Create(SERVER_PORT, SERVER_HOST,
                                           CertStoreName,
                                           'Abcd1234Efgh5678Ijkl9012Mnop3456Qrst7890Uvwx1234Yz!',
                                           2000,
                                           1000000);
    try
      Server.SetSSLShutdownOptions(True, 200);
{$IFDEF MSWINDOWS}
      Server.TlsProvider := GetConfiguredTlsProvider(tpSchannel);
      if Server.TlsProvider = tpOpenSSL then
      begin
        Server.TlsCertFile := GetConfiguredTlsCertFile;
        Server.TlsKeyFile := GetConfiguredTlsKeyFile;
        if (Server.TlsCertFile = '') or (Server.TlsKeyFile = '') then
        begin
          Server.TlsCertFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'localhost.crt'));
          Server.TlsKeyFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'localhost.key'));
          if not GFileExists(Server.TlsCertFile) then
          begin
            Server.TlsCertFile := GPathCombine('certs', 'localhost.crt');
            Server.TlsKeyFile := GPathCombine('certs', 'localhost.key');
          end;
          if not GFileExists(Server.TlsCertFile) then
          begin
            Server.TlsCertFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'server.crt'));
            Server.TlsKeyFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'server.key'));
          end;
          if not GFileExists(Server.TlsCertFile) then
          begin
            Server.TlsCertFile := GPathCombine('certs', 'server.crt');
            Server.TlsKeyFile := GPathCombine('certs', 'server.key');
          end;
        end;
      end;
{$ELSE}
      Server.TlsProvider := tpOpenSSL;
      Server.TlsCertFile := GetConfiguredTlsCertFile;
      Server.TlsKeyFile := GetConfiguredTlsKeyFile;
      if (Server.TlsCertFile = '') or (Server.TlsKeyFile = '') then
      begin
        Server.TlsCertFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'localhost.crt'));
        Server.TlsKeyFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'localhost.key'));
        if not GFileExists(Server.TlsCertFile) then
        begin
          Server.TlsCertFile := GPathCombine('certs', 'localhost.crt');
          Server.TlsKeyFile := GPathCombine('certs', 'localhost.key');
        end;
        if not GFileExists(Server.TlsCertFile) then
        begin
          Server.TlsCertFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'server.crt'));
          Server.TlsKeyFile := GPathCombine(GExtractFilePath(GParamStr(0)), GPathCombine('certs', 'server.key'));
        end;
        if not GFileExists(Server.TlsCertFile) then
        begin
          Server.TlsCertFile := GPathCombine('certs', 'server.crt');
          Server.TlsKeyFile := GPathCombine('certs', 'server.key');
        end;
      end;
{$ENDIF}

      Server.RegisterEndpointProc('/api/status', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          JsonObj: TJSONObject;
          UptimeSec: Int64;
          ActiveWsCount: Integer;
          SessionList: TList<TWebSocketSession>;
          Session: TWebSocketSession;
        begin
          TInterlocked.Increment(GRequestsProcessed);
          UptimeSec := SecondsBetween(Now, GStartTime);
          ActiveWsCount := 0;

          if Assigned(AServer.WebSocketManager) then
          begin
            SessionList := AServer.WebSocketManager.AcquireSessionList;
            try
              ActiveWsCount := SessionList.Count;
            finally
              for Session in SessionList do
                  Session.Release;
              SessionList.Free;
            end;
          end;

          JsonObj := TJSONObject.Create;
          try
            JsonObj.AddPair('status', 'online');
            JsonObj.AddPair('server', 'GHttpsIOCPSvr-StaticAndSpa');
            JsonObj.AddPair('uptime_seconds', TJSONNumber.Create(UptimeSec));
            JsonObj.AddPair('requests_processed', TJSONNumber.Create(GRequestsProcessed));
            JsonObj.AddPair('active_connections', TJSONNumber.Create(ActiveWsCount));

            AResponse.SetStatus(200);
            AResponse.AddHeader('Cache-Control', 'no-cache');
            AResponse.AddJSONContent(JsonObj.ToJSON);
          finally
            JsonObj.Free;
          end;
        end);

      StaticHandler :=
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          ReqPath, LocalPath, WebRootDir, ExeDir, RelPath: string;
        begin
          TInterlocked.Increment(GRequestsProcessed);
          ExeDir := GExtractFilePath(GParamStr(0));
          WebRootDir := GPathCombine(ExeDir, 'www');
          if not GDirectoryExists(WebRootDir) then
            WebRootDir := GGetFullPath(GPathCombine(ExeDir, '..\..\www'));
          if not GDirectoryExists(WebRootDir) then
            WebRootDir := GGetFullPath(GPathCombine(ExeDir, '..\..\DEMO\01_StaticAndSpaServer\www'));
          if not GDirectoryExists(WebRootDir) then
            WebRootDir := GGetFullPath('DEMO\01_StaticAndSpaServer\www');
          if not GDirectoryExists(WebRootDir) then
            WebRootDir := GGetFullPath('www');

          ReqPath := ARequest.RequestInfo.Path;
          RelPath := ReqPath;
          while (RelPath <> '') and ((RelPath[1] = '/') or (RelPath[1] = '\')) do
            Delete(RelPath, 1, 1);
          RelPath := StringReplace(RelPath, '/', '\', [rfReplaceAll]);

          if RelPath = '' then
            LocalPath := GPathCombine(WebRootDir, 'index.html')
          else
            LocalPath := GPathCombine(WebRootDir, RelPath);

          if not TryServeStaticFile(LocalPath, ARequest, AResponse) then
          begin
            LocalPath := GPathCombine(WebRootDir, 'index.html');
            if not TryServeStaticFile(LocalPath, ARequest, AResponse) then
            begin
              AResponse.SetNotFound('Static assets directory not found.');
            end;
          end;
        end;
      Server.RegisterEndpointProc('/', hmGET, StaticHandler);
      Server.RegisterEndpointProc('/*', hmGET, StaticHandler);

      if Server.Start then
      begin
        Writeln;
        Writeln;
        Logger.Info(GFormat('SERVER STARTED: https://%s:%d/ (Host: %s, Port: %d)', [SERVER_HOST, SERVER_PORT, SERVER_HOST, SERVER_PORT]));
        Logger.Info('Press [ENTER] to stop the demo server...');
        Readln;
        Server.Stop;
      end
      else
      begin
        Writeln;
        Writeln(GFormat('CRITICAL ERROR: Failed to start server on https://%s:%d/', [SERVER_HOST, SERVER_PORT]));
        Writeln;
        Logger.Error(GFormat('Failed to start HTTPS IOCP server on host %s port %d.', [SERVER_HOST, SERVER_PORT]));
      end;
    finally
      Server.Free;
    end;

    Logger.Info('Server stopped successfully.');
  except
    on E: Exception do
    begin
      Logger.Error('Critical server error: ' + string(E.ClassName) + ': ' + string(E.Message));
    end;
  end;
end.








