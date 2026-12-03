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
unit PortableIO.Engine;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$H+}
  {$IF FPC_FULLVERSION >= 30301}
    {$MODESWITCH ANONYMOUSFUNCTIONS}
    {$MODESWITCH FUNCTIONREFERENCES}
  {$ENDIF}
{$ENDIF}

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
  Winapi.WinSock2,
  Winapi.MMSystem,
  PortableIO.Backend.Windows,
  PortableIO.Backend.Windows.IOCP,
  PortableIO.Backend.Windows.RIO,
{$ENDIF}
{$IFDEF FPC}
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Classes,
  System.SyncObjs,
  System.Generics.Collections,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net,
  PortableIO.Backend,
  PortableIO.Backend.Linux,
  PortableIO.Backend.Linux.IOUring,
  PortableIO.Connection,
  PortableIO.Service;

type
  TPortableIOEngine = class;

  TAcceptedSocketInfo = record
    Socket: TIOSocket;
    RemoteIP: string;
    RemotePort: Word;
  end;

  TPortableIOWorkerThread = class(TThread)
  private
    FEngine: TPortableIOEngine;
    FWorkerIndex: Integer;
    FService: TIOService;
    FNewSocketsQueue: TQueue<TAcceptedSocketInfo>;
    FNewSocketsLock: TCriticalSection;
    FNewPendingCount: Integer;

    procedure ProcessNewSockets;
    procedure HandleWorkerAccept(Sender: TObject; AConnection: TIOConnection);
    procedure HandleWorkerRead(Sender: TObject; AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
    procedure HandleWorkerDisconnect(Sender: TObject; AConnection: TIOConnection; AReason: TIODisconnectReason);
    procedure HandleWorkerError(Sender: TObject; AConnection: TIOConnection; AErrorCode: Integer; const AMessage: string);
    procedure HandleWorkerBackendFailed(Sender: TObject);
  protected
    procedure Execute; override;
  public
    constructor Create(AEngine: TPortableIOEngine; AIndex: Integer; ABackendKind: TIOBackendKind = bkDefault);
    destructor Destroy; override;

    procedure DispatchNewSocket(const ASocketInfo: TAcceptedSocketInfo);

    property WorkerIndex: Integer read FWorkerIndex;
    property Service: TIOService read FService;
  end;

  TPortableIOAcceptorThread = class(TThread)
  private
    FEngine: TPortableIOEngine;
  protected
    procedure Execute; override;
  public
    constructor Create(AEngine: TPortableIOEngine);
  end;

{$IFDEF FPC}
  {$IF FPC_FULLVERSION >= 30301}
  TEngineProcessHttpRequestProc = reference to procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TEngineFastProcessHttpProc = procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TEngineDisconnectProc = reference to procedure(AConnection: TIOConnection; AReason: TIODisconnectReason);
  TEngineBackendFailedProc = reference to procedure(AWorkerIndex: Integer);
  {$ELSE}
  TEngineProcessHttpRequestProc = procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TEngineFastProcessHttpProc = procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TEngineDisconnectProc = procedure(AConnection: TIOConnection; AReason: TIODisconnectReason);
  TEngineBackendFailedProc = procedure(AWorkerIndex: Integer);
  {$ENDIF}
{$ELSE}
  TEngineProcessHttpRequestProc = reference to procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TEngineFastProcessHttpProc = procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TEngineDisconnectProc = reference to procedure(AConnection: TIOConnection; AReason: TIODisconnectReason);
  TEngineBackendFailedProc = reference to procedure(AWorkerIndex: Integer);
{$ENDIF}

  TPortableIOEngine = class
  private
    FWSAStarted: Boolean;
    FPort: Word;
    FBindAddress: string;
    FListenSocket: TIOSocket;
    FWorkerThreadCount: Integer;
    FBackendKind: TIOBackendKind;
    FWorkers: TList<TPortableIOWorkerThread>;
    FAcceptorThread: TPortableIOAcceptorThread;
    FRunning: Boolean;
    FNextWorkerIdx: Integer;
    FActiveConnections: Int64;
    FTotalAccepted: Int64;
    FTimerPeriodActive: Boolean;

    FOnProcessHttpRequest: TEngineProcessHttpRequestProc;
    FOnFastProcessHttp: TEngineFastProcessHttpProc;
    FOnDisconnect: TEngineDisconnectProc;
    FOnBackendFailed: TEngineBackendFailedProc;

    function CreateListenSocket: Boolean;
    procedure CloseListenSocket;
    procedure EnsureTimerPeriod(Active: Boolean);
  public
    constructor Create(APort: Word; AWorkerThreadCount: Integer = 0; const ABindAddress: string = '0.0.0.0'; ABackendKind: TIOBackendKind = bkDefault);
    destructor Destroy; override;

    function Start: Boolean;
    procedure Stop;

    procedure DistributeAcceptedSocket(AClientSocket: TIOSocket; const ARemoteIP: string; ARemotePort: Word);
    function PostWrite(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean;
    function PostWriteTo(AService: Pointer; ASocket: TIOSocket; AConnectionId: UInt64; const AData: Pointer; ALength: Integer): Boolean;
    procedure CloseConnection(AConnection: TIOConnection; AReason: TIODisconnectReason = drClientClose);
    procedure CloseGraceful(AConnection: TIOConnection);
    function GetWorker(AIndex: Integer): TPortableIOWorkerThread;
    function FailedWorkerCount: Integer;

    property Port: Word read FPort;
    property BoundPort: Word read FPort;
    property BindAddress: string read FBindAddress;
    property WorkerThreadCount: Integer read FWorkerThreadCount;
    property BackendKind: TIOBackendKind read FBackendKind write FBackendKind;
    property Running: Boolean read FRunning;
    property ActiveConnections: Int64 read FActiveConnections;
    property TotalAccepted: Int64 read FTotalAccepted;

    property OnProcessHttpRequest: TEngineProcessHttpRequestProc read FOnProcessHttpRequest write FOnProcessHttpRequest;
    property OnFastProcessHttp: TEngineFastProcessHttpProc read FOnFastProcessHttp write FOnFastProcessHttp;
    property OnDisconnect: TEngineDisconnectProc read FOnDisconnect write FOnDisconnect;
    property OnBackendFailed: TEngineBackendFailedProc read FOnBackendFailed write FOnBackendFailed;
  end;

implementation

{$IFDEF MSWINDOWS}
function timeBeginPeriod(uPeriod: UINT): MMRESULT; stdcall; external 'winmm.dll';
function timeEndPeriod(uPeriod: UINT): MMRESULT; stdcall; external 'winmm.dll';
{$ENDIF}

constructor TPortableIOWorkerThread.Create(AEngine: TPortableIOEngine; AIndex: Integer; ABackendKind: TIOBackendKind);
var
  Backend: IIOBackend;
{$IFDEF MSWINDOWS}
  RioBackend: TWinRIOBackend;
{$ENDIF}
begin
  inherited Create(True);
  FEngine := AEngine;
  FWorkerIndex := AIndex;
{$IFDEF MSWINDOWS}
  case ABackendKind of
    bkRIO:
    begin
      RioBackend := TWinRIOBackend.Create;
      if RioBackend.Initialized then
        Backend := RioBackend
      else
      begin
        RioBackend.Free;
        Backend := TWinWSAPollBackend.Create;
      end;
    end;
    bkIOCP:
      Backend := TWinIOCPBackend.Create;
  else
    Backend := TWinWSAPollBackend.Create;
  end;
{$ELSE}
  case ABackendKind of
    bkIOUring:
      Backend := TLinuxIOUringBackend.Create;
  else
    Backend := TLinuxEPollBackend.Create;
  end;
{$ENDIF}
  FService := TIOService.Create(Backend);
  FService.OnAccept := HandleWorkerAccept;
  FService.OnRead := HandleWorkerRead;
  if Assigned(FEngine.FOnFastProcessHttp) then
    FService.OnFastRead := FEngine.FOnFastProcessHttp;
  FService.OnWriteComplete := nil;
  FService.OnDisconnect := HandleWorkerDisconnect;
  FService.OnError := HandleWorkerError;
  FService.OnBackendFailed := HandleWorkerBackendFailed;
  FNewSocketsQueue := TQueue<TAcceptedSocketInfo>.Create;
  FNewSocketsLock := TCriticalSection.Create;
  FNewPendingCount := 0;
  FreeOnTerminate := False;
end;

destructor TPortableIOWorkerThread.Destroy;
var
  PendingSockInfo: TAcceptedSocketInfo;
begin
  if Assigned(FService) then
    FreeAndNil(FService);
  if Assigned(FNewSocketsQueue) then
  begin
    while FNewSocketsQueue.Count > 0 do
    begin
      PendingSockInfo := FNewSocketsQueue.Dequeue;
      if PendingSockInfo.Socket <> INVALID_IO_SOCKET then
        IoCloseSocket(PendingSockInfo.Socket);
    end;
    FreeAndNil(FNewSocketsQueue);
  end;
  if Assigned(FNewSocketsLock) then
    FreeAndNil(FNewSocketsLock);
  inherited Destroy;
end;

procedure TPortableIOWorkerThread.DispatchNewSocket(const ASocketInfo: TAcceptedSocketInfo);
begin
  FNewSocketsLock.Enter;
  try
    FNewSocketsQueue.Enqueue(ASocketInfo);
  finally
    FNewSocketsLock.Leave;
  end;
  IoAtomicIncrement(FNewPendingCount);
  FService.WakeUp;
end;

procedure TPortableIOWorkerThread.ProcessNewSockets;
var
  LocalList: array of TAcceptedSocketInfo;
  Count: Integer;
  Idx: Integer;
  RemoteEP: TIOEndpoint;
  LocalEP: TIOEndpoint;
  Conn: TIOConnection;
begin
  if FNewPendingCount = 0 then
    Exit;

  FNewSocketsLock.Enter;
  try
    Count := FNewSocketsQueue.Count;
    IoAtomicExchange(FNewPendingCount, 0);
    if Count = 0 then
      Exit;
    SetLength(LocalList, Count);
    for Idx := 0 to Count - 1 do
      LocalList[Idx] := FNewSocketsQueue.Dequeue;
  finally
    FNewSocketsLock.Leave;
  end;

  LocalEP := CreateEndpoint(FEngine.BindAddress, FEngine.Port);
  for Idx := 0 to Count - 1 do
  begin
    RemoteEP := CreateEndpoint(LocalList[Idx].RemoteIP, LocalList[Idx].RemotePort);
    Conn := FService.AdoptConnection(LocalList[Idx].Socket, RemoteEP, LocalEP);
    if Conn <> nil then
      IoAtomicIncrement(FEngine.FActiveConnections);
  end;
end;

procedure TPortableIOWorkerThread.HandleWorkerAccept(Sender: TObject; AConnection: TIOConnection);
begin
  IoAtomicIncrement(FEngine.FActiveConnections);
end;

procedure TPortableIOWorkerThread.HandleWorkerRead(Sender: TObject; AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
begin
  if Assigned(FEngine.FOnFastProcessHttp) then
    FEngine.FOnFastProcessHttp(AConnection, ABuffer, ACount)
  else if Assigned(FEngine.FOnProcessHttpRequest) then
    FEngine.FOnProcessHttpRequest(AConnection, ABuffer, ACount);
end;

procedure TPortableIOWorkerThread.HandleWorkerBackendFailed(Sender: TObject);
begin
  if Assigned(FEngine.FOnBackendFailed) then
    FEngine.FOnBackendFailed(FWorkerIndex);
end;

procedure TPortableIOWorkerThread.HandleWorkerDisconnect(Sender: TObject; AConnection: TIOConnection; AReason: TIODisconnectReason);
begin
  IoAtomicDecrement(FEngine.FActiveConnections);
  if Assigned(FEngine.FOnDisconnect) then
    FEngine.FOnDisconnect(AConnection, AReason);
end;

procedure TPortableIOWorkerThread.HandleWorkerError(Sender: TObject; AConnection: TIOConnection; AErrorCode: Integer; const AMessage: string);
begin
end;

procedure TPortableIOWorkerThread.Execute;
var
  Events: Integer;
{$IFDEF MSWINDOWS}
  IdleCycles: Integer;
  PollTimeout: Integer;
{$ENDIF}
begin
  FService.OwnerThreadId := ThreadID;
{$IFDEF MSWINDOWS}
  IdleCycles := 0;
  while not Terminated do
  begin
    if FNewPendingCount > 0 then
      ProcessNewSockets;

    if FService.ConnectionCount > 0 then
    begin
      Events := FService.Poll(1);
      if Events > 0 then
        IdleCycles := 0
      else
      begin
        Inc(IdleCycles);
        if IdleCycles > 16 then
          Sleep(1);
      end;
      Continue;
    end;

    Events := FService.Poll(0);
    if Events > 0 then
    begin
      IdleCycles := 0;
      Continue;
    end;

    Inc(IdleCycles);
    if IdleCycles < 8 then
      PollTimeout := 1
    else if IdleCycles < 32 then
      PollTimeout := 10
    else
      PollTimeout := 50;

    if FNewPendingCount > 0 then
      ProcessNewSockets;
    FService.Poll(PollTimeout);
  end;
{$ELSE}
  while not Terminated do
  begin
    if FNewPendingCount > 0 then
      ProcessNewSockets;
    Events := FService.Poll(20);
    if FNewPendingCount > 0 then
      ProcessNewSockets;
  end;
{$ENDIF}
end;

constructor TPortableIOAcceptorThread.Create(AEngine: TPortableIOEngine);
begin
  inherited Create(True);
  FEngine := AEngine;
  FreeOnTerminate := False;
end;

procedure TPortableIOAcceptorThread.Execute;
var
  ClientSock: TIOSocket;
  ClientAddr: TIOSockAddr;
  ClientAddrIn: TIOSockAddrIn absolute ClientAddr;
  ClientAddrLen: Integer;
  OptNoDelay: Integer;
  IPStr: string;
{$IFDEF MSWINDOWS}
  OptFastPath: DWORD;
  BytesRet: DWORD;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  while not Terminated do
  begin
    ClientAddrLen := SizeOf(ClientAddr);
    FillChar(ClientAddr, SizeOf(ClientAddr), 0);
    ClientSock := IoAccept(FEngine.FListenSocket, @ClientAddr, @ClientAddrLen);
    if ClientSock = INVALID_IO_SOCKET then
    begin
      if Terminated then
        Break;
      if (FEngine.FListenSocket = INVALID_IO_SOCKET) or
         (not IoWaitReadable(FEngine.FListenSocket, 50)) then
      begin
        if FEngine.FListenSocket = INVALID_IO_SOCKET then
          Sleep(1);
      end;
      Continue;
    end;

    OptNoDelay := 1;
    IoSetSockOpt(ClientSock, IO_IPPROTO_TCP, IO_TCP_NODELAY, @OptNoDelay, SizeOf(OptNoDelay));
    IoSetNonBlocking(ClientSock, True);

    OptFastPath := 1;
    BytesRet := 0;
    WSAIoctl(ClientSock, DWORD($98000010), @OptFastPath, SizeOf(OptFastPath), nil, 0, BytesRet, nil, nil);

    IPStr := IoInetNtoa(ClientAddrIn.sin_addr.s_addr);
    FEngine.DistributeAcceptedSocket(ClientSock, IPStr, IoNtohs(ClientAddrIn.sin_port));
  end;
{$ELSE}
  while not Terminated do
  begin
    if (FEngine.FListenSocket = INVALID_IO_SOCKET) or
       (not IoWaitReadable(FEngine.FListenSocket, 10)) then
    begin
      if Terminated then
        Break;
      if FEngine.FListenSocket = INVALID_IO_SOCKET then
        Sleep(1);
      Continue;
    end;

    IoUpdateFastTick;
    while not Terminated do
    begin
      ClientAddrLen := SizeOf(ClientAddr);
      FillChar(ClientAddr, SizeOf(ClientAddr), 0);
      ClientSock := IoAccept(FEngine.FListenSocket, @ClientAddr, @ClientAddrLen);
      if ClientSock = INVALID_IO_SOCKET then
        Break;

      OptNoDelay := 1;
      IoSetSockOpt(ClientSock, IO_IPPROTO_TCP, IO_TCP_NODELAY, @OptNoDelay, SizeOf(OptNoDelay));
      IoSetNonBlocking(ClientSock, True);

      IPStr := IoInetNtoa(ClientAddrIn.sin_addr.s_addr);
      FEngine.DistributeAcceptedSocket(ClientSock, IPStr, IoNtohs(ClientAddrIn.sin_port));
    end;
  end;
{$ENDIF}
end;

constructor TPortableIOEngine.Create(APort: Word; AWorkerThreadCount: Integer; const ABindAddress: string; ABackendKind: TIOBackendKind);
{$IFDEF MSWINDOWS}
var
  SysInfo: TSystemInfo;
  WSAData: TWSAData;
{$ENDIF}
begin
  inherited Create;
{$IFDEF MSWINDOWS}
  FWSAStarted := (WSAStartup($0202, WSAData) = 0);
{$ELSE}
  FWSAStarted := True;
{$ENDIF}
  FTimerPeriodActive := False;
  FPort := APort;
  FBindAddress := ABindAddress;
  if FBindAddress = '' then
    FBindAddress := '0.0.0.0';

  FBackendKind := ABackendKind;

  if AWorkerThreadCount <= 0 then
  begin
{$IFDEF MSWINDOWS}
    GetSystemInfo(SysInfo);
    FWorkerThreadCount := SysInfo.dwNumberOfProcessors;
{$ELSE}
    FWorkerThreadCount := TThread.ProcessorCount;
{$ENDIF}
    if FWorkerThreadCount < 2 then
      FWorkerThreadCount := 2;
  end
  else
    FWorkerThreadCount := AWorkerThreadCount;

  FListenSocket := INVALID_IO_SOCKET;
  FWorkers := TList<TPortableIOWorkerThread>.Create;
  FAcceptorThread := nil;
  FRunning := False;
  FNextWorkerIdx := 0;
  FActiveConnections := 0;
  FTotalAccepted := 0;
end;

destructor TPortableIOEngine.Destroy;
begin
  Stop;
  if Assigned(FWorkers) then
    FreeAndNil(FWorkers);
  EnsureTimerPeriod(False);
{$IFDEF MSWINDOWS}
  if FWSAStarted then
    WSACleanup;
{$ENDIF}
  inherited Destroy;
end;

procedure TPortableIOEngine.EnsureTimerPeriod(Active: Boolean);
begin
{$IFDEF MSWINDOWS}
  if Active and (not FTimerPeriodActive) then
  begin
    timeBeginPeriod(1);
    FTimerPeriodActive := True;
  end
  else if (not Active) and FTimerPeriodActive then
  begin
    timeEndPeriod(1);
    FTimerPeriodActive := False;
  end;
{$ENDIF}
end;

function TPortableIOEngine.CreateListenSocket: Boolean;
var
  Sock: TIOSocket;
  Addr: TIOSockAddr;
  AddrIn: TIOSockAddrIn absolute Addr;
  OptVal: Integer;
  AnsiIP: AnsiString;
{$IFDEF MSWINDOWS}
  OptFastPath: DWORD;
  BytesRet: DWORD;
{$ENDIF}
begin
  Result := False;
{$IFDEF MSWINDOWS}
  if FBackendKind = bkRIO then
    Sock := WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nil, 0, WSA_FLAG_OVERLAPPED or WSA_FLAG_REGISTERED_IO)
  else
    Sock := IoSocket(IO_AF_INET, IO_SOCK_STREAM, IO_IPPROTO_TCP);
{$ELSE}
  Sock := IoSocket(IO_AF_INET, IO_SOCK_STREAM, IO_IPPROTO_TCP);
{$ENDIF}
  if Sock = INVALID_IO_SOCKET then
    Exit;

  OptVal := 1;
  IoSetListenReuse(Sock);
  IoSetSockOpt(Sock, IO_IPPROTO_TCP, IO_TCP_NODELAY, @OptVal, SizeOf(OptVal));
  IoSetNonBlocking(Sock, True);

{$IFDEF MSWINDOWS}
  OptFastPath := 1;
  BytesRet := 0;
  WSAIoctl(Sock, DWORD($98000010), @OptFastPath, SizeOf(OptFastPath), nil, 0, BytesRet, nil, nil);
{$ENDIF}

  FillChar(Addr, SizeOf(Addr), 0);
  AddrIn.sin_family := IO_AF_INET;
  AddrIn.sin_port := IoHtons(FPort);

  if (FBindAddress = '') or (FBindAddress = '0.0.0.0') then
    AddrIn.sin_addr.s_addr := 0
  else
  begin
    AnsiIP := AnsiString(FBindAddress);
    AddrIn.sin_addr.s_addr := IoInetAddr(AnsiIP);
  end;

  if IoBind(Sock, Addr, SizeOf(Addr)) <> 0 then
  begin
    IoCloseSocket(Sock);
    Exit;
  end;

  if FPort = 0 then
    FPort := IoGetSocketPort(Sock);

  if IoListen(Sock, 4096) <> 0 then
  begin
    IoCloseSocket(Sock);
    Exit;
  end;

  FListenSocket := Sock;
  Result := True;
end;

procedure TPortableIOEngine.CloseListenSocket;
begin
  if FListenSocket <> INVALID_IO_SOCKET then
  begin
    IoCloseSocket(FListenSocket);
    FListenSocket := INVALID_IO_SOCKET;
  end;
end;

function TPortableIOEngine.Start: Boolean;
var
  Idx: Integer;
  Worker: TPortableIOWorkerThread;
  CpuCount: Integer;
begin
  Result := False;
  if FRunning then
    Exit(True);

  if not CreateListenSocket then
    Exit;

  CpuCount := TThread.ProcessorCount;
  if CpuCount <= 0 then
    CpuCount := 1;

  FWorkers.Clear;
  for Idx := 0 to FWorkerThreadCount - 1 do
  begin
    Worker := TPortableIOWorkerThread.Create(Self, Idx, FBackendKind);
{$IFDEF MSWINDOWS}
    SetThreadIdealProcessor(Worker.Handle, Idx mod CpuCount);
{$ENDIF}
    FWorkers.Add(Worker);
    Worker.Start;
  end;

  FAcceptorThread := TPortableIOAcceptorThread.Create(Self);
  FAcceptorThread.Start;

  EnsureTimerPeriod(True);
  FRunning := True;
  Result := True;
end;

procedure TPortableIOEngine.Stop;
var
  Idx: Integer;
  Worker: TPortableIOWorkerThread;
begin
  if not FRunning then
    Exit;

  EnsureTimerPeriod(False);
  FRunning := False;
  CloseListenSocket;

  if Assigned(FAcceptorThread) then
  begin
    FAcceptorThread.Terminate;
    FAcceptorThread.WaitFor;
    FreeAndNil(FAcceptorThread);
  end;

  for Idx := 0 to FWorkers.Count - 1 do
  begin
    Worker := FWorkers[Idx];
    Worker.Terminate;
    Worker.Service.WakeUp;
    Worker.WaitFor;
    Worker.Free;
  end;
  FWorkers.Clear;
end;

function TPortableIOEngine.FailedWorkerCount: Integer;
var
  Idx: Integer;
begin
  Result := 0;
  for Idx := 0 to FWorkers.Count - 1 do
    if FWorkers[Idx].Service.IsBackendFailed then
      Inc(Result);
end;

function TPortableIOEngine.GetWorker(AIndex: Integer): TPortableIOWorkerThread;
begin
  if (AIndex >= 0) and (AIndex < FWorkers.Count) then
    Result := FWorkers[AIndex]
  else
    Result := nil;
end;

procedure TPortableIOEngine.DistributeAcceptedSocket(AClientSocket: TIOSocket; const ARemoteIP: string; ARemotePort: Word);
var
  TargetWorker: TPortableIOWorkerThread;
  Idx: Integer;
  Step: Integer;
  SocketInfo: TAcceptedSocketInfo;
begin
  if FWorkers.Count = 0 then
  begin
    IoCloseSocket(AClientSocket);
    Exit;
  end;

  TargetWorker := nil;
  for Step := 0 to FWorkers.Count - 1 do
  begin
    Idx := FNextWorkerIdx;
    FNextWorkerIdx := (FNextWorkerIdx + 1) mod FWorkers.Count;
    if not FWorkers[Idx].Service.IsBackendFailed then
    begin
      TargetWorker := FWorkers[Idx];
      Break;
    end;
  end;

  if TargetWorker = nil then
  begin
    IoCloseSocket(AClientSocket);
    Exit;
  end;

  SocketInfo.Socket := AClientSocket;
  SocketInfo.RemoteIP := ARemoteIP;
  SocketInfo.RemotePort := ARemotePort;

{$IFDEF MSWINDOWS}
  AtomicIncrement(FTotalAccepted);
{$ELSE}
  Inc(FTotalAccepted);
{$ENDIF}
  TargetWorker.DispatchNewSocket(SocketInfo);
end;

function TPortableIOEngine.PostWrite(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean;
begin
  Result := False;
  if (AConnection = nil) or (AData = nil) or (ALength <= 0) then
    Exit;

  if AConnection.OwnerService <> nil then
    Result := TIOService(AConnection.OwnerService).PostWrite(AConnection, AData, ALength);
end;

function TPortableIOEngine.PostWriteTo(AService: Pointer; ASocket: TIOSocket; AConnectionId: UInt64; const AData: Pointer; ALength: Integer): Boolean;
begin
  Result := False;
  if (AService = nil) or (AData = nil) or (ALength <= 0) then
    Exit;

  Result := TIOService(AService).PostWriteTo(ASocket, AConnectionId, AData, ALength);
end;

procedure TPortableIOEngine.CloseConnection(AConnection: TIOConnection; AReason: TIODisconnectReason);
begin
  if AConnection = nil then
    Exit;

  if AConnection.OwnerService <> nil then
    TIOService(AConnection.OwnerService).CloseConnection(AConnection, AReason);
end;

procedure TPortableIOEngine.CloseGraceful(AConnection: TIOConnection);
begin
  if AConnection = nil then
    Exit;

  if AConnection.OwnerService <> nil then
    TIOService(AConnection.OwnerService).CloseGraceful(AConnection);
end;

end.
