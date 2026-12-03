program D06_TriProtocolHybridServer;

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
  StrUtils,
  Math,
  DateUtils,
  {$ELSE}
  System.SysUtils,
  System.Classes,
  System.StrUtils,
  System.Math,
  System.DateUtils,
  {$ENDIF}
  System.IOUtils,
  System.JSON,
  {$IFDEF MSWINDOWS}
  Winapi.WinSock2,
  {$ENDIF}
  GHttpsServerIOCP in '..\..\src\GHttpsServerIOCP.pas',
  GWebSocket in '..\..\src\GWebSocket.pas',
  GJWTManager in '..\..\src\GJWTManager.pas',
  GRequest in '..\..\src\GRequest.pas',
  GRequestBody in '..\..\src\GRequestBody.pas',
  GResponse in '..\..\src\GResponse.pas',
  OverlappedExPool in '..\..\src\OverlappedExPool.pas',
  {$IFDEF MSWINDOWS}
  WinApiAdditions in '..\..\src\WinApiAdditions.pas',
  {$ENDIF}
  GPlatformCompat in '..\..\src\GPlatformCompat.pas';

var
  SERVER_HOST: string = '';
const
  SERVER_PORT = 18444;
  CertStoreName = 'GHttpsIOCPSvr';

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

function TryServeStaticFile(const FilePath: string; const ARequest: TRequest; const AResponse: TResponse): Boolean;
var
  Ext: string;
  ContentType: string;
  FileBytes: TBytes;
  ETagVal: string;
begin
  Result := False;
  if not GFileExists(FilePath) then Exit;

  Ext := GLowerCaseASCII(GExtractFileExt(FilePath));
  if Ext = '.html' then
     ContentType := 'text/html; charset=utf-8'
  else if Ext = '.css' then
     ContentType := 'text/css'
  else if Ext = '.js' then
     ContentType := 'application/javascript'
  else if Ext = '.png' then
     ContentType := 'image/png'
  else
     ContentType := 'application/octet-stream';

  FileBytes := GReadAllBytes(FilePath);
  ETagVal := GFormat('"%d-%d"', [Length(FileBytes), DateTimeToUnix(GGetLastWriteTime(FilePath))]);

  if (ARequest.Headers.GetHeader('If-None-Match') = ETagVal) then
  begin
    AResponse.SetStatus(304);
    AResponse.AddHeader('ETag', ETagVal);
    Exit(True);
  end;

  AResponse.SetStatus(200);
  AResponse.AddHeader('ETag', ETagVal);
  AResponse.AddHeader('Alt-Svc', GFormat('h3=":%d"; ma=86400', [SERVER_PORT]));
  AResponse.AddBinaryContent(ContentType, FileBytes);
  Result := True;
end;

var
  Server: TGHttpsServerIOCP;
  StaticHandler: TEndpointEventProc;
begin
  SERVER_HOST := GetPrimaryIPv4Address;
  ConfigureFastMM;
  try
    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'D06_TriProtocolHybridServer.log'), True, True, True, 50, False, 10);

    Logger.Info('=====================================================');
    Logger.Info('  DEMO 06: Tri-Protocol Hybrid Server (H1 + H3 + WS)');
    Logger.Info('=====================================================');

    Server := TGHttpsServerIOCP.Create(SERVER_PORT, SERVER_HOST, CertStoreName, 'Abcd1234Efgh5678Ijkl9012Mnop3456Qrst7890Uvwx1234Yz!', 2000, 1000000);
    try
      Server.SetSSLShutdownOptions(True, 200);
      Server.EnableHttp3 := True;

      Server.RegisterWebSocketRoute('/ws',
        procedure(AServer: TGHttpsServerIOCP; Session: TWebSocketSession; const MessageText: string; Opcode: TWebSocketOpcode)
        begin
          AServer.BroadcastWebSocket('{"protocol":"WebSocket","message":"Tri-Protocol Hub Active"}');
        end);

      Server.RegisterEndpointProc('/api/protocol', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          JSONResp: TJSONObject;
        begin
          JSONResp := TJSONObject.Create;
          try
            JSONResp.AddPair('server', 'GHttpsIOCPSvr-TriProtocolHybridDemo');
            JSONResp.AddPair('protocols_active', 'HTTP/1.1 + HTTP/3 QUIC + WebSocket');
            JSONResp.AddPair('alt_svc', GFormat('h3=":%d"; ma=86400', [SERVER_PORT]));
            JSONResp.AddPair('remote_ip', string(inet_ntoa(ARequest.RemoteAddr.sin_addr)));

            AResponse.SetStatus(200);
            AResponse.AddHeader('Alt-Svc', GFormat('h3=":%d"; ma=86400', [SERVER_PORT]));
            AResponse.AddJSONContent(JSONResp.ToJSON);
          finally
            JSONResp.Free;
          end;
        end);

      Server.RegisterEndpointProc('/api/broadcast', hmPOST,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          JSONResp: TJSONObject;
        begin
          AServer.BroadcastWebSocket('{"event":"tri_protocol_broadcast","msg":"Event triggered over REST API"}');

          JSONResp := TJSONObject.Create;
          try
            JSONResp.AddPair('status', 'broadcast_sent');
            JSONResp.AddPair('target', 'WebSocket Subscribers');

            AResponse.SetStatus(200);
            AResponse.AddJSONContent(JSONResp.ToJSON);
          finally
            JSONResp.Free;
          end;
        end);

      Server.RegisterEndpointProc('/api/status', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          JSONResp: TJSONObject;
        begin
          JSONResp := TJSONObject.Create;
          try
            JSONResp.AddPair('status', 'online');
            JSONResp.AddPair('server', 'GHttpsIOCPSvr-TriProtocolHybridDemo');

            AResponse.SetStatus(200);
            AResponse.AddJSONContent(JSONResp.ToJSON);
          finally
            JSONResp.Free;
          end;
        end);

      StaticHandler :=
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          WebRootDir, RequestedPath, FullPath: string;
        begin
          WebRootDir := GPathCombine(GExtractFilePath(GParamStr(0)), 'www');
          RequestedPath := ARequest.RequestInfo.Path;
          if (RequestedPath = '/') or (RequestedPath = '') then
            RequestedPath := '/index.html';

          FullPath := GPathCombine(WebRootDir, StringReplace(RequestedPath.TrimLeft(['/', '\']), '/', '\', [rfReplaceAll]));
          if TryServeStaticFile(FullPath, ARequest, AResponse) then
             Exit;

          FullPath := GPathCombine(WebRootDir, 'index.html');
          if not TryServeStaticFile(FullPath, ARequest, AResponse) then
          begin
            AResponse.SetNotFound('404 Not Found - DEMO 11 Tri-Protocol Hybrid Server');
          end;
        end;
      Server.RegisterEndpointProc('/', hmGET, StaticHandler);
      Server.RegisterEndpointProc('/*', hmGET, StaticHandler);

      if Server.Start then
      begin
        Writeln;
        Writeln;
        Logger.Info(GFormat('SERVER STARTED: https://%s:%d/ (Host: %s, Port: %d)', [SERVER_HOST, SERVER_PORT, SERVER_HOST, SERVER_PORT]));
        Logger.Info('Press [ENTER] to stop the server...');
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








