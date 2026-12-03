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
unit GLinuxWorkerEngine;

{$I GPlatform.inc}

interface

{$IFDEF LINUX}
uses
  SysUtils,
  Classes,
  Math,
  StrUtils,
  SyncObjs,
  Generics.Collections,
  GLogger,
  GPlatformCompat,
  GRequest,
  GResponse,
  OverlappedExPool,
  WinApiAdditions,
  GHttpsServerTypes,
  GLinuxTlsManager,
  GIpSecurityAndCors,
{$IFDEF LINUX_ENABLE_WS}
  GWebSocket,
  GWebSocketBridge,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net,
  PortableIO.Connection,
  PortableIO.Service,
  PortableIO.Engine;

const
  RESPONSE_CHUNK_SIZE = 16384;

type
  TIocpProcessHttpRequestProc = reference to procedure(OverlappedEx: POverlappedEx);
{$IFDEF LINUX_ENABLE_WS}
  TIocpWebSocketRouteMessageProc = reference to procedure(const HandlerIntf: IInterface; Session: TWebSocketSession; const MsgStr: string; Opcode: TWebSocketOpcode);
  TIocpWebSocketRawRouteMessageProc = reference to procedure(const HandlerIntf: IInterface; Session: TWebSocketSession; DataPtr: PByte; DataLen: Integer; Opcode: TWebSocketOpcode);
  TIocpWebSocketGlobalMessageProc = reference to function(Session: TWebSocketSession; const MsgStr: string; Opcode: TWebSocketOpcode): Boolean;
{$ENDIF}

  TIocpWorkerEngine = class
  private
    FListenSocket: TGSocket;
    FListenSocketHTTP: TGSocket;
    FCompletionPort: THandle;
    FPort: Word;
    FHttpsPort: Word;
    FHttpPort: Word;
    FBindAddress: string;
    FHttpBindAddress: string;
    FHttpsBindAddress: string;
    FHttp3BindAddress: string;
    FProtocolMode: TServerProtocolMode;
    FHttpAction: THttpActionOnDualMode;
    FRunning: Boolean;
    FActiveConnections: Int64;
    FMaxConnections: Integer;
    FOverlappedPool: TOverlappedExPool;
    FMaxRequestHederSize: Integer;
    FMaxRequestSize: Int64;
    FMaxResponseSize: Int64;
    FChunkSize: Integer;
    FMonitorRun: Boolean;
    FRejectNewConnections: LongInt;
    FTargetAcceptCount: Integer;
    FRequestsPerSecondCounter: LongInt;
    FMaxRequestsPerSecond: Integer;
    FActiveOverlapped: TDictionary<POverlappedEx, Byte>;
    FConnMap: TDictionary<POverlappedEx, TIOConnection>;
    FActiveOverlappedLock: TCriticalSection;
    FWorkerThreadCount: Integer;
    FEnableKeepAlive: Boolean;
    FKeepAliveTimeoutMs: Cardinal;
    FMaxKeepAliveRequests: Integer;
    FAllowedFileExtensions: TStringList;
    FBlockedMimeTypes: TStringList;
    FTlsManager: TSchannelTlsManager;
    FIpSecurity: TIpSecurityTracker;
    FOnProcessHttpRequest: TIocpProcessHttpRequestProc;
{$IFDEF LINUX_ENABLE_WS}
    FWebSocketBridge: TWebSocketServerBridge;
    FOnWebSocketRouteMessage: TIocpWebSocketRouteMessageProc;
    FOnWebSocketRawRouteMessage: TIocpWebSocketRawRouteMessageProc;
    FOnWebSocketGlobalMessage: TIocpWebSocketGlobalMessageProc;
{$ENDIF}
    FHttpEngine: TPortableIOEngine;
    FHttpsEngine: TPortableIOEngine;
    FUseIOUringBackend: Boolean;
    FFallbackFromIOUringToEPoll: Boolean;
    procedure HandleConnectionRead(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer; AIsTLS: Boolean);
    procedure HandleConnectionDisconnect(AConnection: TIOConnection; AReason: TIODisconnectReason);
    function ResolveBackendKind: TIOBackendKind;
    function CreateAndStartEngine(APort: Word; const ABindAddr: string; AIsTLS: Boolean;
      ABackendKind: TIOBackendKind; var AEngine: TPortableIOEngine): Boolean;
    function InitializeRequestProcessing(OverlappedEx: POverlappedEx; AConnection: TIOConnection; AIsTLS: Boolean): Boolean;
{$IFDEF LINUX_ENABLE_WS}
    procedure DispatchWebSocketPlaintext(AOverlapped: POverlappedEx; ADataPtr: PByte; ADataLen: Integer);
{$ENDIF}
  public
    constructor Create(
      APort: Word;
      AMaxConnections: Integer;
      AMaxRequestsPerSecond: Integer;
      AMaxRequestHederSize: Int64;
      AMaxRequestSize: Int64;
      AMaxResponseSize: Int64;
      AChunkSize: Integer;
      AMinFreeMemoryMb: Cardinal;
      AMaxMemoryLoadPercent: Byte;
      AMonitorRun: Boolean;
      AEnableKeepAlive: Boolean;
      AHttpPort: Word;
      AHttpAction: THttpActionOnDualMode;
      AWorkerThreadCount: Integer;
      ATlsManager: TSchannelTlsManager;
      AIpSecurity: TIpSecurityTracker
    );
    destructor Destroy; override;
    function StartLinux: Boolean;
    procedure StopLinux;
    procedure CleanupConnectionWithReason(AOverlapped: POverlappedEx; const AReason: string);
    procedure CleanupOverlappedEx(OverlappedEx: POverlappedEx);
    function IsRequestComplete(Request: TRequest): Boolean;
    function EffectiveHttpBindAddress: string;
    function EffectiveHttpsBindAddress: string;
    function EffectiveHttp3BindAddress: string;
    procedure ContinueSendingResponse(OverlappedEx: POverlappedEx);
{$IFDEF LINUX_ENABLE_WS}
    function SendOverlappedRawData(AOverlapped: POverlappedEx; AData: Pointer; ALen: Integer): Boolean;
{$ENDIF}
    function CompletionPortPtr: PHandle;
    function ActiveConnectionsPtr: PInt64;
    function RunningPtr: PBoolean;
    function RejectNewConnectionsPtr: PLongInt;
    function MaxConnectionsPtr: PInteger;
    function RequestsPerSecondCounterPtr: PLongInt;
    function MaxRequestHederSizePtr: PInteger;
    function MaxRequestSizePtr: PInt64;
    property ListenSocket: TGSocket read FListenSocket write FListenSocket;
    property ListenSocketHTTP: TGSocket read FListenSocketHTTP write FListenSocketHTTP;
    property CompletionPort: THandle read FCompletionPort write FCompletionPort;
    property Port: Word read FPort write FPort;
    property HttpsPort: Word read FHttpsPort write FHttpsPort;
    property HttpPort: Word read FHttpPort write FHttpPort;
    property BindAddress: string read FBindAddress write FBindAddress;
    property HttpBindAddress: string read FHttpBindAddress write FHttpBindAddress;
    property HttpsBindAddress: string read FHttpsBindAddress write FHttpsBindAddress;
    property Http3BindAddress: string read FHttp3BindAddress write FHttp3BindAddress;
    property ProtocolMode: TServerProtocolMode read FProtocolMode write FProtocolMode;
    property HttpAction: THttpActionOnDualMode read FHttpAction write FHttpAction;
    property Running: Boolean read FRunning write FRunning;
    property ActiveConnections: Int64 read FActiveConnections write FActiveConnections;
    property MaxConnections: Integer read FMaxConnections write FMaxConnections;
    property OverlappedPool: TOverlappedExPool read FOverlappedPool;
    property MaxRequestHederSize: Integer read FMaxRequestHederSize write FMaxRequestHederSize;
    property MaxRequestSize: Int64 read FMaxRequestSize write FMaxRequestSize;
    property MaxResponseSize: Int64 read FMaxResponseSize write FMaxResponseSize;
    property ChunkSize: Integer read FChunkSize write FChunkSize;
    property MonitorRun: Boolean read FMonitorRun write FMonitorRun;
    property RejectNewConnections: LongInt read FRejectNewConnections write FRejectNewConnections;
    property TargetAcceptCount: Integer read FTargetAcceptCount write FTargetAcceptCount;
    property RequestsPerSecondCounter: LongInt read FRequestsPerSecondCounter write FRequestsPerSecondCounter;
    property MaxRequestsPerSecond: Integer read FMaxRequestsPerSecond write FMaxRequestsPerSecond;
    property ActiveOverlapped: TDictionary<POverlappedEx, Byte> read FActiveOverlapped;
    property ActiveOverlappedLock: TCriticalSection read FActiveOverlappedLock;
    property WorkerThreadCount: Integer read FWorkerThreadCount write FWorkerThreadCount;
    property EnableKeepAlive: Boolean read FEnableKeepAlive write FEnableKeepAlive;
    property KeepAliveTimeoutMs: Cardinal read FKeepAliveTimeoutMs write FKeepAliveTimeoutMs;
    property MaxKeepAliveRequests: Integer read FMaxKeepAliveRequests write FMaxKeepAliveRequests;
    property AllowedFileExtensions: TStringList read FAllowedFileExtensions;
    property BlockedMimeTypes: TStringList read FBlockedMimeTypes;
    property UseIOUringBackend: Boolean read FUseIOUringBackend write FUseIOUringBackend;
    property FallbackFromIOUringToEPoll: Boolean read FFallbackFromIOUringToEPoll;
{$IFDEF LINUX_ENABLE_WS}
    property WebSocketBridge: TWebSocketServerBridge read FWebSocketBridge write FWebSocketBridge;
    property OnWebSocketRouteMessage: TIocpWebSocketRouteMessageProc read FOnWebSocketRouteMessage write FOnWebSocketRouteMessage;
    property OnWebSocketRawRouteMessage: TIocpWebSocketRawRouteMessageProc read FOnWebSocketRawRouteMessage write FOnWebSocketRawRouteMessage;
    property OnWebSocketGlobalMessage: TIocpWebSocketGlobalMessageProc read FOnWebSocketGlobalMessage write FOnWebSocketGlobalMessage;
{$ENDIF}
    property OnProcessHttpRequest: TIocpProcessHttpRequestProc read FOnProcessHttpRequest write FOnProcessHttpRequest;
  end;
{$ENDIF}

implementation

{$IFDEF LINUX}
constructor TIocpWorkerEngine.Create(
  APort: Word;
  AMaxConnections: Integer;
  AMaxRequestsPerSecond: Integer;
  AMaxRequestHederSize: Int64;
  AMaxRequestSize: Int64;
  AMaxResponseSize: Int64;
  AChunkSize: Integer;
  AMinFreeMemoryMb: Cardinal;
  AMaxMemoryLoadPercent: Byte;
  AMonitorRun: Boolean;
  AEnableKeepAlive: Boolean;
  AHttpPort: Word;
  AHttpAction: THttpActionOnDualMode;
  AWorkerThreadCount: Integer;
  ATlsManager: TSchannelTlsManager;
  AIpSecurity: TIpSecurityTracker
);
begin
  inherited Create;
  FListenSocket := INVALID_GSOCKET;
  FListenSocketHTTP := INVALID_GSOCKET;
  FCompletionPort := 0;
  FPort := APort;
  FHttpsPort := APort;
  FHttpPort := AHttpPort;
  FBindAddress := '';
  FHttpBindAddress := '';
  FHttpsBindAddress := '';
  FHttp3BindAddress := '';
  FRunning := False;
  FActiveConnections := 0;
  FMaxConnections := AMaxConnections;
  FMaxRequestsPerSecond := AMaxRequestsPerSecond;
  FMaxRequestHederSize := Integer(AMaxRequestHederSize);
  FMaxRequestSize := AMaxRequestSize;
  FMaxResponseSize := AMaxResponseSize;
  FChunkSize := AChunkSize;
  FMonitorRun := AMonitorRun;
  FEnableKeepAlive := AEnableKeepAlive;
  FHttpAction := AHttpAction;
  FWorkerThreadCount := AWorkerThreadCount;
  if FWorkerThreadCount <= 0 then
    FWorkerThreadCount := 4;
  FTlsManager := ATlsManager;
  FIpSecurity := AIpSecurity;
  FKeepAliveTimeoutMs := 30000;
  FMaxKeepAliveRequests := 100000;
  FRejectNewConnections := 0;
  FTargetAcceptCount := 16;
  FRequestsPerSecondCounter := 0;
  if (FPort > 0) and (FHttpPort > 0) then
    FProtocolMode := pmDualHttpAndHttps
  else if FHttpPort > 0 then
    FProtocolMode := pmHttpOnly
  else
    FProtocolMode := pmHttpsOnly;
  if AMaxConnections > 0 then
    FOverlappedPool := TOverlappedExPool.Create(Min(256, AMaxConnections), Max(AMaxConnections * 2, 2000))
  else
    FOverlappedPool := TOverlappedExPool.Create(256, 4000);
  FActiveOverlapped := TDictionary<POverlappedEx, Byte>.Create;
  FConnMap := TDictionary<POverlappedEx, TIOConnection>.Create;
  FActiveOverlappedLock := TCriticalSection.Create;
  FAllowedFileExtensions := TStringList.Create;
  FBlockedMimeTypes := TStringList.Create;
  FHttpEngine := nil;
  FHttpsEngine := nil;
  FUseIOUringBackend := False;
  FFallbackFromIOUringToEPoll := False;
end;

destructor TIocpWorkerEngine.Destroy;
begin
  StopLinux;
  FreeAndNil(FAllowedFileExtensions);
  FreeAndNil(FBlockedMimeTypes);
  FreeAndNil(FConnMap);
  FreeAndNil(FActiveOverlapped);
  FreeAndNil(FActiveOverlappedLock);
  FreeAndNil(FOverlappedPool);
  inherited Destroy;
end;

function TIocpWorkerEngine.EffectiveHttpBindAddress: string;
begin
  if Trim(FHttpBindAddress) <> '' then
    Result := Trim(FHttpBindAddress)
  else
    Result := Trim(FBindAddress);
end;

function TIocpWorkerEngine.EffectiveHttpsBindAddress: string;
begin
  if Trim(FHttpsBindAddress) <> '' then
    Result := Trim(FHttpsBindAddress)
  else
    Result := Trim(FBindAddress);
end;

function TIocpWorkerEngine.EffectiveHttp3BindAddress: string;
begin
  if Trim(FHttp3BindAddress) <> '' then
    Result := Trim(FHttp3BindAddress)
  else
    Result := Trim(FBindAddress);
end;

function TIocpWorkerEngine.CompletionPortPtr: PHandle;
begin
  Result := @FCompletionPort;
end;

function TIocpWorkerEngine.ActiveConnectionsPtr: PInt64;
begin
  Result := @FActiveConnections;
end;

function TIocpWorkerEngine.RunningPtr: PBoolean;
begin
  Result := @FRunning;
end;

function TIocpWorkerEngine.RejectNewConnectionsPtr: PLongInt;
begin
  Result := @FRejectNewConnections;
end;

function TIocpWorkerEngine.MaxConnectionsPtr: PInteger;
begin
  Result := @FMaxConnections;
end;

function TIocpWorkerEngine.RequestsPerSecondCounterPtr: PLongInt;
begin
  Result := @FRequestsPerSecondCounter;
end;

function TIocpWorkerEngine.MaxRequestHederSizePtr: PInteger;
begin
  Result := @FMaxRequestHederSize;
end;

function TIocpWorkerEngine.MaxRequestSizePtr: PInt64;
begin
  Result := @FMaxRequestSize;
end;

function TIocpWorkerEngine.IsRequestComplete(Request: TRequest): Boolean;
begin
  Result := Assigned(Request) and Request.CheckComplete;
end;

function TIocpWorkerEngine.ResolveBackendKind: TIOBackendKind;
begin
  FFallbackFromIOUringToEPoll := False;
  if FUseIOUringBackend then
  begin
    if GetEnvironmentVariable('GHTTPS_FORCE_IOURING_ENOSYS') = '1' then
    begin
      FFallbackFromIOUringToEPoll := True;
      Logger.Warn('[IO] io_uring unavailable (ENOSYS simulated), falling back to epoll');
      Result := bkEPoll;
    end
    else
      Result := bkIOUring;
  end
  else
    Result := bkEPoll;
end;

function TIocpWorkerEngine.CreateAndStartEngine(APort: Word; const ABindAddr: string; AIsTLS: Boolean;
  ABackendKind: TIOBackendKind; var AEngine: TPortableIOEngine): Boolean;
var
  EffBind: string;
  ProtoLabel: string;
  EffectiveWorkers: Integer;
begin
  Result := False;
  EffBind := ABindAddr;
  if EffBind = '' then
    EffBind := '0.0.0.0';
  if AIsTLS then
    ProtoLabel := 'HTTPS'
  else
    ProtoLabel := 'HTTP';

  EffectiveWorkers := FWorkerThreadCount;

  AEngine := TPortableIOEngine.Create(APort, EffectiveWorkers, EffBind, ABackendKind);
  AEngine.OnProcessHttpRequest :=
    procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer)
    begin
      HandleConnectionRead(AConnection, ABuffer, ACount, AIsTLS);
    end;
  AEngine.OnDisconnect :=
    procedure(AConnection: TIOConnection; AReason: TIODisconnectReason)
    begin
      HandleConnectionDisconnect(AConnection, AReason);
    end;
  AEngine.OnBackendFailed :=
    procedure(AWorkerIndex: Integer)
    begin
      FFallbackFromIOUringToEPoll := True;
      Logger.Warn('[IO] Worker %d reported backend failure', [AWorkerIndex]);
    end;
  if not AEngine.Start then
  begin
    Logger.Error('[START-FAILED] Could not bind %s TCP socket on %s:%d.', [ProtoLabel, EffBind, APort]);
    FreeAndNil(AEngine);
    Exit(False);
  end;
  if (ABackendKind = bkIOUring) and (AEngine.FailedWorkerCount > 0) then
  begin
    FFallbackFromIOUringToEPoll := True;
    Logger.Warn('[IO] io_uring backend initialization failed (%d workers) on %s, restarting with epoll', [AEngine.FailedWorkerCount, ProtoLabel]);
    AEngine.Stop;
    FreeAndNil(AEngine);
    AEngine := TPortableIOEngine.Create(APort, EffectiveWorkers, EffBind, bkEPoll);
    AEngine.OnProcessHttpRequest :=
      procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer)
      begin
        HandleConnectionRead(AConnection, ABuffer, ACount, AIsTLS);
      end;
    AEngine.OnDisconnect :=
      procedure(AConnection: TIOConnection; AReason: TIODisconnectReason)
      begin
        HandleConnectionDisconnect(AConnection, AReason);
      end;
    if not AEngine.Start then
    begin
      Logger.Error('[START-FAILED] Fallback epoll bind failed on %s %s:%d.', [ProtoLabel, EffBind, APort]);
      FreeAndNil(AEngine);
      Exit(False);
    end;
  end;
  if FFallbackFromIOUringToEPoll or (ABackendKind = bkEPoll) then
    Logger.Info('%s server listening on %s:%d (backend=epoll)', [ProtoLabel, EffBind, APort])
  else
    Logger.Info('%s server listening on %s:%d (backend=io_uring)', [ProtoLabel, EffBind, APort]);
  Result := True;
end;

function TIocpWorkerEngine.StartLinux: Boolean;
var
  BackendKind: TIOBackendKind;
begin
  Result := False;
  if FRunning then
    Exit(True);

  GIgnoreSigPipeAndSigHup;
  BackendKind := ResolveBackendKind;

  if (FProtocolMode in [pmHttpOnly, pmDualHttpAndHttps]) and (FHttpPort > 0) then
  begin
    if not CreateAndStartEngine(FHttpPort, EffectiveHttpBindAddress, False, BackendKind, FHttpEngine) then
    begin
      StopLinux;
      Exit(False);
    end;
  end;

  if (FProtocolMode in [pmHttpsOnly, pmDualHttpAndHttps]) and (FHttpsPort > 0) then
  begin
    if not CreateAndStartEngine(FHttpsPort, EffectiveHttpsBindAddress, True, BackendKind, FHttpsEngine) then
    begin
      StopLinux;
      Exit(False);
    end;
  end;

  FRunning := True;
  Result := True;
end;

procedure TIocpWorkerEngine.StopLinux;
var
  ActiveKeys: TArray<POverlappedEx>;
  Ov: POverlappedEx;
  Pair: TPair<POverlappedEx, Byte>;
  Idx: Integer;
begin
  if not FRunning and (FHttpEngine = nil) and (FHttpsEngine = nil) then
    Exit;

  FRunning := False;

  if Assigned(FHttpEngine) then
  begin
    FHttpEngine.Stop;
    FreeAndNil(FHttpEngine);
  end;

  if Assigned(FHttpsEngine) then
  begin
    FHttpsEngine.Stop;
    FreeAndNil(FHttpsEngine);
  end;

  if Assigned(FActiveOverlappedLock) and Assigned(FActiveOverlapped) then
  begin
    FActiveOverlappedLock.Enter;
    try
      SetLength(ActiveKeys, FActiveOverlapped.Count);
      Idx := 0;
      for Pair in FActiveOverlapped do
      begin
        ActiveKeys[Idx] := Pair.Key;
        Inc(Idx);
      end;
      FConnMap.Clear;
      FActiveOverlapped.Clear;
    finally
      FActiveOverlappedLock.Leave;
    end;

    for Ov in ActiveKeys do
      CleanupOverlappedEx(Ov);
  end;
  FActiveConnections := 0;
end;

{$IFDEF LINUX_ENABLE_WS}
function TIocpWorkerEngine.SendOverlappedRawData(AOverlapped: POverlappedEx; AData: Pointer; ALen: Integer): Boolean;
var
  Conn: TIOConnection;
begin
  Result := False;
  if (AOverlapped = nil) or (AData = nil) or (ALen <= 0) then
    Exit;
  Conn := TIOConnection(AOverlapped^.ConnectionRef);
  if Assigned(Conn) and (Conn.OwnerService <> nil) then
    Result := TIOService(Conn.OwnerService).PostWrite(Conn, AData, ALen);
end;

procedure TIocpWorkerEngine.DispatchWebSocketPlaintext(AOverlapped: POverlappedEx; ADataPtr: PByte; ADataLen: Integer);
var
  WsSession: TWebSocketSession;
  CloseConn: Boolean;
  MsgArray: TArray<TBytes>;
  MsgOpcodes: TArray<TWebSocketOpcode>;
  MsgIdx: Integer;
  MsgBytes: TBytes;
  Opcode: TWebSocketOpcode;
  MsgStr: string;
  Handled: Boolean;
begin
  if (AOverlapped = nil) or (ADataPtr = nil) or (ADataLen <= 0) then
    Exit;
  WsSession := TWebSocketSession(AOverlapped^.WebSocketSession);
  if (not Assigned(WsSession)) or (WsSession.InCleanup <> 0) then
    Exit;

  CloseConn := False;
  try
    MsgArray := WsSession.ProcessIncomingPlaintextPtr(ADataPtr, ADataLen, CloseConn);
    MsgOpcodes := WsSession.LastMessageOpcodes;

    for MsgIdx := 0 to High(MsgArray) do
    begin
      if WsSession.InCleanup <> 0 then
        Break;
      MsgBytes := MsgArray[MsgIdx];
      if MsgIdx < Length(MsgOpcodes) then
        Opcode := MsgOpcodes[MsgIdx]
      else
        Opcode := WsSession.LastReceivedOpcode;

      if Assigned(WsSession.CachedRawRouteHandler) and (Opcode in [wsOpText, wsOpBinary]) then
      begin
        if Assigned(FOnWebSocketRawRouteMessage) then
        begin
          if Length(MsgBytes) > 0 then
            FOnWebSocketRawRouteMessage(WsSession.CachedRawRouteHandler, WsSession, @MsgBytes[0], Length(MsgBytes), Opcode)
          else
            FOnWebSocketRawRouteMessage(WsSession.CachedRawRouteHandler, WsSession, nil, 0, Opcode);
          Continue;
        end;
      end;

      if Opcode in [wsOpText, wsOpBinary] then
      begin
        MsgStr := '';
        if Opcode = wsOpText then
        begin
          try
            MsgStr := TEncoding.UTF8.GetString(MsgBytes);
          except
            on E: Exception do
              MsgStr := TEncoding.Default.GetString(MsgBytes);
          end;
        end;
        Handled := False;
        if Assigned(WsSession.CachedRouteHandler) and Assigned(FOnWebSocketRouteMessage) then
        begin
          Handled := True;
          FOnWebSocketRouteMessage(WsSession.CachedRouteHandler, WsSession, MsgStr, Opcode);
        end;
        if (not Handled) and Assigned(FOnWebSocketGlobalMessage) and (WsSession.InCleanup = 0) then
          Handled := FOnWebSocketGlobalMessage(WsSession, MsgStr, Opcode);
        if Opcode = wsOpText then
        begin
          if (not Handled) and (WsSession.InCleanup = 0) and Assigned(FWebSocketBridge) then
            FWebSocketBridge.BroadcastWebSocket(MsgStr);
        end
        else if Opcode = wsOpBinary then
        begin
          if (WsSession.InCleanup = 0) and Assigned(FWebSocketBridge) then
          begin
            WsSession.SendBinary(MsgBytes);
            FWebSocketBridge.TriggerWebSocketWrite(WsSession);
          end;
        end;
      end;
    end;

    if (WsSession.InCleanup = 0) and Assigned(FWebSocketBridge) then
      FWebSocketBridge.TriggerWebSocketWrite(WsSession);

    if CloseConn and Assigned(FWebSocketBridge) then
    begin
      if WsSession.CloseReceived then
        FWebSocketBridge.CleanupWebSocketSession(WsSession, 'Client sent Close frame')
      else
        FWebSocketBridge.CleanupWebSocketSession(WsSession, 'WebSocket protocol error');
    end;
  except
    on E: Exception do
    begin
      Logger.Error('Exception in WebSocket read handler: %s: %s', [E.ClassName, E.Message]);
      if Assigned(FWebSocketBridge) then
        FWebSocketBridge.CleanupWebSocketSession(WsSession, 'Exception in WebSocket handler: ' + E.Message);
    end;
  end;
end;
{$ENDIF}

function TIocpWorkerEngine.InitializeRequestProcessing(OverlappedEx: POverlappedEx; AConnection: TIOConnection; AIsTLS: Boolean): Boolean;
var
  RemoteAddr: TGSockAddrIn;
  AnsiIP: AnsiString;
begin
  Result := False;
  if not Assigned(OverlappedEx) then
    Exit;
  FillChar(RemoteAddr, SizeOf(RemoteAddr), 0);
  RemoteAddr.sin_family := 2;
  if AConnection <> nil then
  begin
    RemoteAddr.sin_port := IoHtons(AConnection.RemoteEndpoint.Port);
    AnsiIP := AnsiString(AConnection.RemoteEndpoint.IP);
    if AnsiIP <> '' then
      RemoteAddr.sin_addr := IoInetAddr(AnsiIP);
    if Length(AnsiIP) < SizeOf(OverlappedEx^.ClientIP) then
    begin
      if Length(AnsiIP) > 0 then
        Move(PAnsiChar(AnsiIP)^, OverlappedEx^.ClientIP[0], Length(AnsiIP));
      OverlappedEx^.ClientIP[Length(AnsiIP)] := #0;
    end
    else
      OverlappedEx^.ClientIP[0] := #0;
    OverlappedEx^.ListenerPort := AConnection.LocalEndpoint.Port;
  end;
  OverlappedEx^.IsTLS := AIsTLS;
  if OverlappedEx^.Request = nil then
  begin
    OverlappedEx^.Request := TRequest.Create(OverlappedEx^.Socket, RemoteAddr, FMaxRequestHederSize, FMaxRequestSize);
    OverlappedEx^.Request.AllowedFileExtensions.Assign(FAllowedFileExtensions);
    OverlappedEx^.Request.BlockedMimeTypes.Assign(FBlockedMimeTypes);
  end
  else
    OverlappedEx^.Request.Reset;
  Result := True;
end;

procedure TIocpWorkerEngine.HandleConnectionRead(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer; AIsTLS: Boolean);
var
  Ov: POverlappedEx;
  Offset: Integer;
  ChunkLen: Integer;
  HasPlaintext: Boolean;
  FatalError: Boolean;
  ErrorText: string;
  PlainCurLen: Integer;
  PlainExcess: Int64;
  PlainHttpResponse: string;
  PlainRespBytes: TBytes;
{$IFDEF LINUX_ENABLE_WS}
  WsEncBytes: TBytes;
  WsPlainBytes: TBytes;
  WsConsumed: Integer;
  WsStatus: Integer;
  WsSess: TWebSocketSession;
{$ENDIF}
begin
  if (AConnection = nil) or (ABuffer = nil) or (ACount <= 0) then
    Exit;

  Ov := POverlappedEx(AConnection.UserData);
  if Ov = nil then
  begin
    if Assigned(FIpSecurity) and (AConnection.RemoteEndpoint.IP <> '') then
    begin
      if not FIpSecurity.TrackIPConnect(AConnection.RemoteEndpoint.IP) then
      begin
        Logger.Warn('New connection from %s REJECTED: per-IP connection limit reached (%d).',
          [AConnection.RemoteEndpoint.IP, FIpSecurity.MaxConnectionsPerIP]);
        if AConnection.OwnerService <> nil then
          TIOService(AConnection.OwnerService).CloseConnection(AConnection, drServerError);
        Exit;
      end;
    end;
    if AConnection.SendQueue <> nil then
      AConnection.SendQueue.HighWatermark := Max(Int64(2147483648), FMaxResponseSize * 2);
    Ov := FOverlappedPool.Acquire;
    Ov^.Socket := AConnection.Socket;
    Ov^.OpType := otRead;
    Ov^.LastActivityTime := GGetTickCount64;
    Ov^.KeepAliveRequestsCount := 0;
    Ov^.KeepAliveActive := False;
    InitializeRequestProcessing(Ov, AConnection, AIsTLS);
    AConnection.UserData := Ov;
    Ov^.ConnectionRef := AConnection;
    FActiveOverlappedLock.Enter;
    try
      FActiveOverlapped.AddOrSetValue(Ov, 1);
    finally
      FActiveOverlappedLock.Leave;
    end;
    TInterlocked.Increment(FActiveConnections);
  end;

  Ov^.LastActivityTime := GGetTickCount64;
  Ov^.BytesTransferred := Cardinal(ACount);

{$IFDEF LINUX_ENABLE_WS}
  if (Ov^.OpType = otWebSocketRead) and Assigned(Ov^.WebSocketSession) then
  begin
    WsSess := TWebSocketSession(Ov^.WebSocketSession);
    if not AIsTLS then
      DispatchWebSocketPlaintext(Ov, PByte(ABuffer), ACount)
    else
    begin
      SetLength(WsEncBytes, ACount);
      Move(ABuffer^, WsEncBytes[0], ACount);
      WsConsumed := 0;
      WsStatus := 0;
      if Assigned(FTlsManager) and FTlsManager.DecryptReceivedData(Ov^, WsEncBytes, WsPlainBytes, WsConsumed, WsStatus) then
      begin
        if Length(WsPlainBytes) > 0 then
          DispatchWebSocketPlaintext(Ov, @WsPlainBytes[0], Length(WsPlainBytes));
        if (AConnection.UserData <> nil) and (WsStatus = 1) and Assigned(Ov^.WebSocketSession) and Assigned(FWebSocketBridge) then
          FWebSocketBridge.CleanupWebSocketSession(WsSess, 'TLS peer closed connection');
      end
      else if Assigned(Ov^.WebSocketSession) and Assigned(FWebSocketBridge) then
        FWebSocketBridge.CleanupWebSocketSession(WsSess, 'TLS decrypt error on WebSocket');
    end;
    Exit;
  end;
{$ENDIF}

  if not Assigned(Ov^.Request) then
    InitializeRequestProcessing(Ov, AConnection, AIsTLS);

  if not AIsTLS then
  begin
    if Length(Ov^.ClientReceiveBuffer) = 0 then
    begin
      Ov^.Request.AppendDataPtr(PByte(ABuffer), ACount);
      if IsRequestComplete(Ov^.Request) and
         (not Ov^.Request.IsChunkedTransfer) and
         (Ov^.Request.HeadersEndPos > 0) and
         (Ov^.Request.ExpectedBodySize >= 0) then
      begin
        PlainExcess := Ov^.Request.TotalBytesReceived - (Int64(Ov^.Request.HeadersEndPos) + Ov^.Request.ExpectedBodySize);
        if (PlainExcess > 0) and (PlainExcess <= ACount) then
        begin
          SetLength(Ov^.ClientReceiveBuffer, Integer(PlainExcess));
          Move(PByte(ABuffer)[ACount - Integer(PlainExcess)], Ov^.ClientReceiveBuffer[0], Integer(PlainExcess));
        end;
      end;
    end
    else
    begin
      PlainCurLen := Length(Ov^.ClientReceiveBuffer);
      SetLength(Ov^.ClientReceiveBuffer, PlainCurLen + ACount);
      Move(ABuffer^, Ov^.ClientReceiveBuffer[PlainCurLen], ACount);
      Ov^.Request.AppendDataPtr(@Ov^.ClientReceiveBuffer[0], Length(Ov^.ClientReceiveBuffer));
      if IsRequestComplete(Ov^.Request) and
         (not Ov^.Request.IsChunkedTransfer) and
         (Ov^.Request.HeadersEndPos > 0) and
         (Ov^.Request.ExpectedBodySize >= 0) then
      begin
        PlainExcess := Ov^.Request.TotalBytesReceived - (Int64(Ov^.Request.HeadersEndPos) + Ov^.Request.ExpectedBodySize);
        if (PlainExcess > 0) and (PlainExcess <= Length(Ov^.ClientReceiveBuffer)) then
          Ov^.ClientReceiveBuffer := Copy(Ov^.ClientReceiveBuffer, Length(Ov^.ClientReceiveBuffer) - Integer(PlainExcess), Integer(PlainExcess))
        else
          SetLength(Ov^.ClientReceiveBuffer, 0);
      end
      else
        SetLength(Ov^.ClientReceiveBuffer, 0);
    end;

    while (AConnection.UserData <> nil) and (Ov^.Request <> nil) and (IsRequestComplete(Ov^.Request) or (not Ov^.Request.CanAcceptMoreData)) do
    begin
      TInterlocked.Increment(FRequestsPerSecondCounter);
      if (not Assigned(Ov^.Response)) and Assigned(FOnProcessHttpRequest) then
        FOnProcessHttpRequest(Ov);
      if (AConnection.UserData = nil) or Assigned(Ov^.Response) or (Ov^.OpType = otWebSocketRead) then
        Exit;
      if Length(Ov^.ClientReceiveBuffer) = 0 then
        Break;
      if not Assigned(Ov^.Request) then
        InitializeRequestProcessing(Ov, AConnection, False);
      Ov^.Request.AppendDataPtr(@Ov^.ClientReceiveBuffer[0], Length(Ov^.ClientReceiveBuffer));
      if IsRequestComplete(Ov^.Request) and
         (not Ov^.Request.IsChunkedTransfer) and
         (Ov^.Request.HeadersEndPos > 0) and
         (Ov^.Request.ExpectedBodySize >= 0) then
      begin
        PlainExcess := Ov^.Request.TotalBytesReceived - (Int64(Ov^.Request.HeadersEndPos) + Ov^.Request.ExpectedBodySize);
        if (PlainExcess > 0) and (PlainExcess <= Length(Ov^.ClientReceiveBuffer)) then
          Ov^.ClientReceiveBuffer := Copy(Ov^.ClientReceiveBuffer, Length(Ov^.ClientReceiveBuffer) - Integer(PlainExcess), Integer(PlainExcess))
        else
          SetLength(Ov^.ClientReceiveBuffer, 0);
      end
      else
        SetLength(Ov^.ClientReceiveBuffer, 0);
    end;
    Exit;
  end;

  if not Assigned(FTlsManager) then
  begin
    CleanupConnectionWithReason(Ov, 'TLS manager is nil');
    Exit;
  end;

  Offset := 0;
  while Offset < ACount do
  begin
    if AConnection.UserData = nil then
      Exit;
    ChunkLen := ACount - Offset;
    if ChunkLen > SizeOf(Ov^.Buffer) then
      ChunkLen := SizeOf(Ov^.Buffer);
    Move(Pointer(NativeUInt(ABuffer) + NativeUInt(Offset))^, Ov^.Buffer[0], ChunkLen);
    Inc(Offset, ChunkLen);

    if not Ov^.SSLContextValid then
    begin
      if (Ov^.OpenSSLHandle = nil) and (ChunkLen >= 4) and (Ov^.Buffer[0] in [71, 80, 72, 68, 79, 67]) then
      begin
        PlainHttpResponse :=
          'HTTP/1.1 400 Bad Request' + #13#10 +
          'Content-Type: text/html; charset=utf-8' + #13#10 +
          'Connection: close' + #13#10 +
          'Content-Length: 178' + #13#10#13#10 +
          '<html>' + #13#10 +
          '<head><title>400 Bad Request</title></head>' + #13#10 +
          '<body>' + #13#10 +
          '<center><h1>400 Bad Request</h1></center>' + #13#10 +
          '<hr><center>The plain HTTP request was sent to HTTPS port</center>' + #13#10 +
          '</body>' + #13#10 +
          '</html>';
        PlainRespBytes := TEncoding.UTF8.GetBytes(PlainHttpResponse);
        if Length(PlainRespBytes) > 0 then
          TIOService(AConnection.OwnerService).PostWrite(AConnection, @PlainRespBytes[0], Length(PlainRespBytes));
        if AConnection.HasPendingSend then
          AConnection.CloseAfterSend := True
        else
          CleanupConnectionWithReason(Ov, 'Plain HTTP request sent to HTTPS port');
        Exit;
      end;
      FTlsManager.ProcessSSLHandshakeStep(Ov^, Cardinal(ChunkLen));
      if Ov^.SSLOutputSize > 0 then
      begin
        if not TIOService(AConnection.OwnerService).PostWrite(AConnection, @Ov^.SSLOutputBuffer[0], Integer(Ov^.SSLOutputSize)) then
        begin
          CleanupConnectionWithReason(Ov, 'PostWrite failed during TLS handshake');
          Exit;
        end;
        Ov^.SSLOutputSize := 0;
      end;
      if not Ov^.SSLContextValid then
      begin
        if not Ov^.SSLNeedsMoreData then
        begin
          CleanupConnectionWithReason(Ov, 'TLS handshake failed');
          Exit;
        end;
        Continue;
      end;
      ChunkLen := 0;
    end;

    HasPlaintext := False;
    FatalError := False;
    ErrorText := '';
    if not Assigned(Ov^.Request) then
      InitializeRequestProcessing(Ov, AConnection, True);
    FTlsManager.DecryptRequestChunk(Ov^, Cardinal(ChunkLen), Ov^.Request, HasPlaintext, FatalError, ErrorText);
    if FatalError then
    begin
      CleanupConnectionWithReason(Ov, ErrorText);
      Exit;
    end;

    while (Ov^.Request <> nil) and (IsRequestComplete(Ov^.Request) or (not Ov^.Request.CanAcceptMoreData)) do
    begin
      if Ov^.IsTLS then
        Ov^.Request.ClientCertificate := Ov^.ClientCertInfo;
      TInterlocked.Increment(FRequestsPerSecondCounter);
      if (not Assigned(Ov^.Response)) and Assigned(FOnProcessHttpRequest) then
        FOnProcessHttpRequest(Ov);
      if (AConnection.UserData = nil) or Assigned(Ov^.Response) then
        Exit;
      if not FTlsManager.HasPendingRxData(Ov^) then
        Break;
      HasPlaintext := False;
      FatalError := False;
      ErrorText := '';
      FTlsManager.DecryptRequestChunk(Ov^, 0, Ov^.Request, HasPlaintext, FatalError, ErrorText);
      if FatalError then
      begin
        CleanupConnectionWithReason(Ov, ErrorText);
        Exit;
      end;
      if not HasPlaintext then
        Break;
    end;
  end;
end;

procedure TIocpWorkerEngine.HandleConnectionDisconnect(AConnection: TIOConnection; AReason: TIODisconnectReason);
var
  Ov: POverlappedEx;
  Removed: Boolean;
{$IFDEF LINUX_ENABLE_WS}
  WsSess: TWebSocketSession;
{$ENDIF}
begin
  if AConnection = nil then
    Exit;
  Ov := POverlappedEx(AConnection.UserData);
  if Ov = nil then
    Exit;
  AConnection.UserData := nil;
  Ov^.ConnectionRef := nil;
  Removed := False;
  FActiveOverlappedLock.Enter;
  try
    if FActiveOverlapped.ContainsKey(Ov) then
    begin
      FActiveOverlapped.Remove(Ov);
      Removed := True;
    end;
  finally
    FActiveOverlappedLock.Leave;
  end;
  if Removed then
  begin
    TInterlocked.Decrement(FActiveConnections);
    if Assigned(FIpSecurity) and (AConnection.RemoteEndpoint.IP <> '') then
      FIpSecurity.TrackIPDisconnect(AConnection.RemoteEndpoint.IP);
  end;
{$IFDEF LINUX_ENABLE_WS}
  if (Ov^.OpType in [otWebSocketRead, otWebSocketWrite]) and Assigned(Ov^.WebSocketSession) and Assigned(FWebSocketBridge) then
  begin
    WsSess := TWebSocketSession(Ov^.WebSocketSession);
    Ov^.WebSocketSession := nil;
    WsSess.ReadOverlapped := nil;
    FWebSocketBridge.CleanupWebSocketSession(WsSess, 'Client disconnected');
  end;
{$ENDIF}
  CleanupOverlappedEx(Ov);
end;

procedure TIocpWorkerEngine.CleanupOverlappedEx(OverlappedEx: POverlappedEx);
begin
  if not Assigned(OverlappedEx) then
    Exit;
  OverlappedEx^.ConnectionRef := nil;
  OverlappedEx^.WebSocketSession := nil;
  if Assigned(FTlsManager) then
    FTlsManager.ReleaseConnectionContext(OverlappedEx^);
  if Assigned(OverlappedEx^.Request) then
    FreeAndNil(OverlappedEx^.Request);
  if Assigned(OverlappedEx^.Response) then
    FreeAndNil(OverlappedEx^.Response);
  if Assigned(OverlappedEx^.CachedResponse) then
    FreeAndNil(OverlappedEx^.CachedResponse);
  SetLength(OverlappedEx^.ClientReceiveBuffer, 0);
  if Assigned(GOverlappedTlsCleanupProc) then
    GOverlappedTlsCleanupProc(OverlappedEx^);
  FOverlappedPool.Release(OverlappedEx);
end;

procedure TIocpWorkerEngine.CleanupConnectionWithReason(AOverlapped: POverlappedEx; const AReason: string);
var
  Conn: TIOConnection;
  Removed: Boolean;
begin
  if not Assigned(AOverlapped) then
    Exit;
  Conn := TIOConnection(AOverlapped^.ConnectionRef);
  AOverlapped^.ConnectionRef := nil;
  if Assigned(Conn) then
    Conn.UserData := nil;
  Removed := False;
  FActiveOverlappedLock.Enter;
  try
    if FActiveOverlapped.ContainsKey(AOverlapped) then
    begin
      FActiveOverlapped.Remove(AOverlapped);
      Removed := True;
    end;
  finally
    FActiveOverlappedLock.Leave;
  end;
  if Removed then
  begin
    TInterlocked.Decrement(FActiveConnections);
    if Assigned(FIpSecurity) and Assigned(Conn) and (Conn.RemoteEndpoint.IP <> '') then
      FIpSecurity.TrackIPDisconnect(Conn.RemoteEndpoint.IP);
  end;
  if Assigned(Conn) and (Conn.OwnerService <> nil) then
    TIOService(Conn.OwnerService).CloseConnection(Conn, drClientClose);
  CleanupOverlappedEx(AOverlapped);
end;

function libc_shutdown_linux(s: Integer; how: Integer): Integer; cdecl; external 'libc.so.6' name 'shutdown';

procedure TIocpWorkerEngine.ContinueSendingResponse(OverlappedEx: POverlappedEx);
var
  Conn: TIOConnection;
  Response: TResponse;
  BytesRead: Integer;
  OutLen: Integer;
  FatalError: Boolean;
  OldResp: TResponse;
  IsErrorResponse: Boolean;
  DrainBuf: array[0..4095] of Byte;
  DrainIter: Integer;
  TotalSent: Integer;
  IsBlocked: Boolean;
begin
  if not Assigned(OverlappedEx) or not Assigned(OverlappedEx^.Response) then
  begin
    CleanupConnectionWithReason(OverlappedEx, 'No response in ContinueSendingResponse');
    Exit;
  end;

  Conn := TIOConnection(OverlappedEx^.ConnectionRef);
  if (Conn = nil) or (Conn.OwnerService = nil) then
  begin
    CleanupConnectionWithReason(OverlappedEx, 'Connection already closed');
    Exit;
  end;

  Response := OverlappedEx^.Response;
  if OverlappedEx^.IsTLS then
  begin
    if not Assigned(FTlsManager) then
    begin
      CleanupConnectionWithReason(OverlappedEx, 'TLS manager is nil in ContinueSendingResponse');
      Exit;
    end;
    while not Response.IsComplete do
    begin
      OutLen := 0;
      FatalError := False;
      if not FTlsManager.EncryptResponseChunks(OverlappedEx^, Response, OutLen, FatalError) then
      begin
        CleanupConnectionWithReason(OverlappedEx, 'TLS EncryptResponseChunks failed');
        Exit;
      end;
      if FatalError then
      begin
        CleanupConnectionWithReason(OverlappedEx, 'TLS fatal error in EncryptResponseChunks');
        Exit;
      end;
      if OutLen > 0 then
      begin
        if not TIOService(Conn.OwnerService).PostWrite(Conn, @OverlappedEx^.SSLOutputBuffer[0], OutLen) then
        begin
          CleanupConnectionWithReason(OverlappedEx, 'PostWrite failed (TLS)');
          Exit;
        end;
      end
      else if not Response.IsComplete then
      begin
        CleanupConnectionWithReason(OverlappedEx, 'TLS response stalled');
        Exit;
      end;
    end;
  end
  else
  begin
    while not Response.IsComplete do
    begin
      BytesRead := Response.ReadNextChunk(@OverlappedEx^.SSLOutputBuffer[0], SizeOf(OverlappedEx^.SSLOutputBuffer));
      if BytesRead <= 0 then
      begin
        if Response.IsComplete then
          Break;
        CleanupConnectionWithReason(OverlappedEx, 'Response streaming error');
        Exit;
      end;
      if not TIOService(Conn.OwnerService).PostWrite(Conn, @OverlappedEx^.SSLOutputBuffer[0], BytesRead) then
      begin
        CleanupConnectionWithReason(OverlappedEx, 'PostWrite failed');
        Exit;
      end;
      Response.UpdateSentBytes(BytesRead);
      if (Conn.SendQueue <> nil) and (Conn.SendQueue.PendingBytes > 524288) then
      begin
        TotalSent := 0;
        IsBlocked := False;
        while Conn.HasPendingSend and (not IsBlocked) do
          Conn.DrainSend(TotalSent, IsBlocked);
      end;
    end;
  end;

{$IFDEF LINUX_ENABLE_WS}
  if Response.Status = hsSwitchingProtocols then
  begin
    if Assigned(FWebSocketBridge) then
      FWebSocketBridge.TransitionToWebSocket(OverlappedEx);
    Exit;
  end;
{$ENDIF}

  if FEnableKeepAlive and Response.KeepAlive and (OverlappedEx^.KeepAliveRequestsCount < FMaxKeepAliveRequests) then
  begin
    OldResp := OverlappedEx^.Response;
    OverlappedEx^.Response := nil;
    if Assigned(OldResp) then
    begin
      if not Assigned(OverlappedEx^.CachedResponse) then
        OverlappedEx^.CachedResponse := OldResp
      else
        OldResp.Free;
    end;
    if Assigned(OverlappedEx^.Request) then
      OverlappedEx^.Request.Reset;
    Inc(OverlappedEx^.KeepAliveRequestsCount);
    OverlappedEx^.KeepAliveActive := True;
    OverlappedEx^.LastActivityTime := GGetTickCount64;
  end
  else
  begin
    if OverlappedEx^.IsTLS and Assigned(FTlsManager) then
    begin
      OverlappedEx^.SSLOutputSize := 0;
      FTlsManager.PerformGracefulSSLShutdown(OverlappedEx^);
      if OverlappedEx^.SSLOutputSize > 0 then
        TIOService(Conn.OwnerService).PostWrite(Conn, @OverlappedEx^.SSLOutputBuffer[0], Integer(OverlappedEx^.SSLOutputSize));
    end;
    IsErrorResponse := Assigned(OverlappedEx^.Response) and (Integer(OverlappedEx^.Response.Status) >= 400);
    if Assigned(OverlappedEx^.Response) then
      FreeAndNil(OverlappedEx^.Response);
    if Conn.HasPendingSend then
      Conn.CloseAfterSend := True
    else if IsErrorResponse and (Conn.Socket <> INVALID_IO_SOCKET) then
    begin
      libc_shutdown_linux(Conn.Socket, 1);
      for DrainIter := 1 to 32 do
      begin
        if IoRecv(Conn.Socket, DrainBuf[0], SizeOf(DrainBuf), $40) <= 0 then
          Break;
      end;
    end
    else
      CleanupConnectionWithReason(OverlappedEx, 'Transfer completed');
  end;
end;
{$ENDIF}

end.
