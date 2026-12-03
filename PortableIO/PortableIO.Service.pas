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
unit PortableIO.Service;

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
  PortableIO.Backend.Windows,
{$ENDIF}
{$IFDEF FPC}
  SysUtils,
  Classes,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Classes,
  System.Generics.Collections,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net,
  PortableIO.Backend,
  PortableIO.Backend.Linux,
  PortableIO.Backend.Linux.IOUring,
{$IFDEF MSWINDOWS}
  PortableIO.Backend.Windows.RIO,
{$ENDIF}
  PortableIO.Connection,
  PortableIO.TimerWheel;

type
  TIOPendingWrite = record
    Socket: TIOSocket;
    ConnectionId: UInt64;
    Data: TBytes;
  end;

  TIOAcceptEvent = procedure(Sender: TObject; AConnection: TIOConnection) of object;
  TIOReadEvent = procedure(Sender: TObject; AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer) of object;
  TIOFastReadProc = procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TIOWriteCompleteEvent = procedure(Sender: TObject; AConnection: TIOConnection; ACount: Integer) of object;
  TIODisconnectEvent = procedure(Sender: TObject; AConnection: TIOConnection; AReason: TIODisconnectReason) of object;
  TIOBackendFailedEvent = procedure(Sender: TObject) of object;
  TIOErrorEvent = procedure(Sender: TObject; AConnection: TIOConnection; AErrorCode: Integer; const AMessage: string) of object;

  TIOService = class
  private
    FBackend: IIOBackend;
{$IFDEF MSWINDOWS}
    FWinPollBackend: TWinWSAPollBackend;
    FWinRIOBackend: TWinRIOBackend;
{$ENDIF}
    FLinuxEPollBackend: TLinuxEPollBackend;
    FLinuxIOUringBackend: TLinuxIOUringBackend;
    FListeners: TDictionary<TIOSocket, TIOEndpoint>;
    FConnections: TDictionary<TIOSocket, TIOConnection>;
    FTimerWheel: TIOTimerWheel;
    FEventBuffer: TArray<TIOBackendEvent>;
    FExpiredList: TIOConnectionList;
    FLastTimeoutCheckTick: UInt64;
    FLastPollTick: UInt64;
    FPollCycleCount: Cardinal;
    FDefaultBufferSize: Integer;
    FKeepAliveTimeoutMs: Cardinal;
    FIsRunning: Boolean;
    FOwnerThreadId: TThreadID;
    FPendingFreeList: TIOConnectionList;
    FPendingWrites: array[0..1] of TList<TIOPendingWrite>;
    FActiveWriteQueue: Integer;
    FPendingWritesCount: Integer;
{$IFDEF MSWINDOWS}
    FPendingWritesLock: _RTL_SRWLOCK;
{$ELSE}
    FPendingWritesLock: TRTLCriticalSection;
{$ENDIF}

    FOnAccept: TIOAcceptEvent;
    FOnRead: TIOReadEvent;
    FOnFastRead: TIOFastReadProc;
    FOnWriteComplete: TIOWriteCompleteEvent;
    FOnDisconnect: TIODisconnectEvent;
    FOnBackendFailed: TIOBackendFailedEvent;
    FBackendFailureReported: Boolean;
    FOnError: TIOErrorEvent;
    FOnDrain: TIODrainEvent;
    FDisconnectCallbackCount: Integer;
    FAdoptFailureCount: Integer;
    FCustomClock: TIOClockProc;
    function GetNowTick: UInt64; inline;

    procedure HandleAccept(AListenSocket: TIOSocket);
    procedure HandleWrite(AConnection: TIOConnection);
{$IFDEF MSWINDOWS}
    procedure HandleRioDrainTx(AConnection: TIOConnection);
{$ENDIF}
    procedure HandleDirectDisconnect(AConnection: TIOConnection; AReason: TIODisconnectReason);
    procedure DispatchDirectRead(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
    procedure ProcessPendingWrites;
    procedure EnqueuePendingWrite(const APending: TIOPendingWrite);
    procedure DrainPendingFree;
  public
    function InternalPostWrite(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean;
    procedure CheckTimeouts;
    constructor Create(ABackend: IIOBackend = nil; ADefaultBufferSize: Integer = DEFAULT_IO_BUFFER_SIZE);
    destructor Destroy; override;

    function Listen(const AIP: string; APort: Word; ABacklog: Integer = 4096): TIOSocket;
    procedure StopListen(AListenSocket: TIOSocket);
    function AdoptConnection(ASocket: TIOSocket; const ARemote: TIOEndpoint; const ALocal: TIOEndpoint): TIOConnection;

    function PostWrite(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean;
    function PostWriteBytes(AConnection: TIOConnection; const ABytes: TBytes): Boolean;
    function PostWriteTo(ASocket: TIOSocket; AConnectionId: UInt64; const AData: Pointer; ALength: Integer): Boolean;

    procedure CloseConnection(AConnection: TIOConnection; AReason: TIODisconnectReason = drClientClose);
    procedure CloseGraceful(AConnection: TIOConnection);
    procedure CancelSocket(ASocket: TIOSocket);

    function Poll(ATimeoutMs: Integer = 100): Integer;
    procedure Run(var AStopFlag: Boolean; APollTimeoutMs: Integer = 100);
    function WakeUp: Boolean;

    function ConnectionCount: Integer;
    function ListenerCount: Integer;
    function IsBackendFailed: Boolean;
    function BoundPort(AListenSocket: TIOSocket): Word;
    procedure SetCustomClock(AClock: TIOClockProc);

    property Backend: IIOBackend read FBackend;
    property DefaultBufferSize: Integer read FDefaultBufferSize write FDefaultBufferSize;
    property KeepAliveTimeoutMs: Cardinal read FKeepAliveTimeoutMs write FKeepAliveTimeoutMs;
    property IsRunning: Boolean read FIsRunning;
    property TimerWheel: TIOTimerWheel read FTimerWheel;
    property DisconnectCallbackCount: Integer read FDisconnectCallbackCount;
    property AdoptFailureCount: Integer read FAdoptFailureCount;

    property OnAccept: TIOAcceptEvent read FOnAccept write FOnAccept;
    property OnRead: TIOReadEvent read FOnRead write FOnRead;
    property OnFastRead: TIOFastReadProc read FOnFastRead write FOnFastRead;
    property OnWriteComplete: TIOWriteCompleteEvent read FOnWriteComplete write FOnWriteComplete;
    property OnDisconnect: TIODisconnectEvent read FOnDisconnect write FOnDisconnect;
    property OnBackendFailed: TIOBackendFailedEvent read FOnBackendFailed write FOnBackendFailed;
    property OnError: TIOErrorEvent read FOnError write FOnError;
    property OnDrain: TIODrainEvent read FOnDrain write FOnDrain;
    property OwnerThreadId: TThreadID read FOwnerThreadId write FOwnerThreadId;
  end;

implementation

constructor TIOService.Create(ABackend: IIOBackend; ADefaultBufferSize: Integer);
begin
  inherited Create;
  FDisconnectCallbackCount := 0;
  FAdoptFailureCount := 0;
  FCustomClock := nil;
  if ABackend <> nil then
  begin
    FBackend := ABackend;
{$IFDEF MSWINDOWS}
    FWinPollBackend := nil;
    FWinRIOBackend := nil;
    if (ABackend as TObject) is TWinRIOBackend then
      FWinRIOBackend := TWinRIOBackend(ABackend as TObject)
    else if (ABackend as TObject) is TWinWSAPollBackend then
      FWinPollBackend := TWinWSAPollBackend(ABackend as TObject);
{$ENDIF}
    if (ABackend as TObject) is TLinuxIOUringBackend then
    begin
      FLinuxIOUringBackend := TLinuxIOUringBackend(ABackend as TObject);
      FLinuxEPollBackend := nil;
    end
    else if (ABackend as TObject) is TLinuxEPollBackend then
    begin
      FLinuxEPollBackend := TLinuxEPollBackend(ABackend as TObject);
      FLinuxIOUringBackend := nil;
    end
    else
    begin
      FLinuxEPollBackend := nil;
      FLinuxIOUringBackend := nil;
    end;
  end
  else
  begin
{$IFDEF MSWINDOWS}
    FWinPollBackend := TWinWSAPollBackend.Create;
    FBackend := FWinPollBackend;
    FLinuxEPollBackend := nil;
{$ELSE}
    FLinuxEPollBackend := TLinuxEPollBackend.Create;
    FBackend := FLinuxEPollBackend;
{$ENDIF}
  end;

  FListeners := TDictionary<TIOSocket, TIOEndpoint>.Create;
  FConnections := TDictionary<TIOSocket, TIOConnection>.Create;
  FTimerWheel := TIOTimerWheel.Create(1024, 1000);
  FExpiredList := TIOConnectionList.Create;
  FLastTimeoutCheckTick := IoGetTickCount64;
  FLastPollTick := FLastTimeoutCheckTick;
  SetLength(FEventBuffer, 256);
  FDefaultBufferSize := ADefaultBufferSize;
  FKeepAliveTimeoutMs := 30000;
  FIsRunning := False;
  FOwnerThreadId := TThread.CurrentThread.ThreadID;
  FPendingFreeList := TIOConnectionList.Create;
  FPendingWrites[0] := TList<TIOPendingWrite>.Create;
  FPendingWrites[1] := TList<TIOPendingWrite>.Create;
  FActiveWriteQueue := 0;
  FPendingWritesCount := 0;
{$IFDEF MSWINDOWS}
  InitializeSRWLock(FPendingWritesLock);
{$ELSE}
  InitCriticalSection(FPendingWritesLock);
{$ENDIF}
end;

destructor TIOService.Destroy;
var
  Sock: TIOSocket;
  Conn: TIOConnection;
  ConnList: TIOConnectionList;
begin
  FIsRunning := False;

  DrainPendingFree;
  if Assigned(FPendingFreeList) then
    FreeAndNil(FPendingFreeList);
  if Assigned(FPendingWrites[0]) then
    FreeAndNil(FPendingWrites[0]);
  if Assigned(FPendingWrites[1]) then
    FreeAndNil(FPendingWrites[1]);

  if Assigned(FTimerWheel) then
    FreeAndNil(FTimerWheel);
  if Assigned(FExpiredList) then
    FreeAndNil(FExpiredList);

  ConnList := TIOConnectionList.Create;
  try
    for Conn in FConnections.Values do
      ConnList.Add(Conn);
    FConnections.Clear;
    for Conn in ConnList do
    begin
      Conn.State := csClosed;
      FBackend.UnregisterSocket(Conn.Socket);
      FBackend.CloseSocket(Conn.Socket);
      if Assigned(FOnDisconnect) then
      begin
        Inc(FDisconnectCallbackCount);
        FOnDisconnect(Self, Conn, drCancelled);
      end;
      Conn.Free;
    end;
  finally
    ConnList.Free;
  end;
  FConnections.Free;

  for Sock in FListeners.Keys do
  begin
    FBackend.UnregisterSocket(Sock);
    FBackend.CloseSocket(Sock);
  end;
  FListeners.Free;

  FBackend := nil;
{$IFNDEF MSWINDOWS}
  DoneCriticalSection(FPendingWritesLock);
{$ENDIF}
  inherited Destroy;
end;

function TIOService.GetNowTick: UInt64;
begin
  if Assigned(FCustomClock) then
    Result := FCustomClock
  else
    Result := IoGetTickCount64;
end;

procedure TIOService.SetCustomClock(AClock: TIOClockProc);
begin
  FCustomClock := AClock;
  FLastTimeoutCheckTick := GetNowTick;
  FLastPollTick := FLastTimeoutCheckTick;
  if FTimerWheel <> nil then
    FTimerWheel.SetCustomClock(AClock);
end;

function TIOService.BoundPort(AListenSocket: TIOSocket): Word;
begin
  Result := IoGetSocketPort(AListenSocket);
end;

function TIOService.Listen(const AIP: string; APort: Word; ABacklog: Integer): TIOSocket;
var
  Sock: TIOSocket;
  Addr: TIOSockAddr;
  AddrIn: TIOSockAddrIn absolute Addr;
  AnsiIP: AnsiString;
begin
  Result := INVALID_IO_SOCKET;
{$IFDEF MSWINDOWS}
  if FWinRIOBackend <> nil then
    Sock := IoSocketRio(IO_AF_INET, IO_SOCK_STREAM, IO_IPPROTO_TCP)
  else
    Sock := IoSocket(IO_AF_INET, IO_SOCK_STREAM, IO_IPPROTO_TCP);
{$ELSE}
  Sock := IoSocket(IO_AF_INET, IO_SOCK_STREAM, IO_IPPROTO_TCP);
{$ENDIF}
  if Sock = INVALID_IO_SOCKET then
    Exit;

  IoSetListenReuse(Sock);
  FBackend.SetNonBlocking(Sock, True);

  FillChar(Addr, SizeOf(Addr), 0);
  AddrIn.sin_family := IO_AF_INET;
  AddrIn.sin_port := IoHtons(APort);
  if (AIP = '') or (AIP = '0.0.0.0') then
    AddrIn.sin_addr.s_addr := 0
  else
  begin
    AnsiIP := AnsiString(AIP);
    AddrIn.sin_addr.s_addr := IoInetAddr(AnsiIP);
  end;

  if IoBind(Sock, Addr, SizeOf(Addr)) <> 0 then
  begin
    IoCloseSocket(Sock);
    Exit;
  end;

  if IoListen(Sock, ABacklog) <> 0 then
  begin
    IoCloseSocket(Sock);
    Exit;
  end;

  FListeners.Add(Sock, CreateEndpoint(AIP, APort));
  FBackend.RegisterSocket(Sock, [ioiRead], nil);
  Result := Sock;
end;

procedure TIOService.StopListen(AListenSocket: TIOSocket);
begin
  if FListeners.ContainsKey(AListenSocket) then
  begin
    FBackend.UnregisterSocket(AListenSocket);
    FBackend.CloseSocket(AListenSocket);
    FListeners.Remove(AListenSocket);
  end;
end;

function TIOService.AdoptConnection(ASocket: TIOSocket; const ARemote: TIOEndpoint; const ALocal: TIOEndpoint): TIOConnection;
var
  BytesRead: Integer;
  BufferSize: Integer;
begin
  FBackend.SetNonBlocking(ASocket, True);
  FBackend.SetTcpNoDelay(ASocket, True);
{$IFDEF MSWINDOWS}
  if FWinRIOBackend <> nil then
    BufferSize := 0
  else
    BufferSize := FDefaultBufferSize;
{$ELSE}
  BufferSize := FDefaultBufferSize;
{$ENDIF}
  Result := TIOConnection.Create(ASocket, ARemote, ALocal, BufferSize);
  Result.OwnerService := Pointer(Self);
  Result.FlushCorkHandler := Self.InternalPostWrite;
  Result.LastScheduledTick := GetNowTick;

  if not FBackend.RegisterSocket(ASocket, [ioiRead], Result) then
  begin
    Inc(FAdoptFailureCount);
    IoCloseSocket(ASocket);
    Result.Free;
    Result := nil;
    Exit;
  end;

  FConnections.Add(ASocket, Result);
  if FKeepAliveTimeoutMs > 0 then
    FTimerWheel.Schedule(Result, FKeepAliveTimeoutMs);

{$IFDEF MSWINDOWS}
  if FWinRIOBackend = nil then
  begin
{$ENDIF}
    if Result.RecvBufferSize > 0 then
    begin
      BytesRead := IoRecv(ASocket, Result.RecvBufferPtr^, Result.RecvBufferSize, 0);
      if BytesRead > 0 then
      begin
        Result.UpdateActivityWithTick(FLastPollTick);
        if Assigned(FOnFastRead) then
          FOnFastRead(Result, Result.RecvBufferPtr, BytesRead)
        else if Assigned(FOnRead) then
          FOnRead(Self, Result, Result.RecvBufferPtr, BytesRead);
      end;
    end;
{$IFDEF MSWINDOWS}
  end;
{$ENDIF}
end;

function TIOService.InternalPostWrite(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean;
var
  SentBytes: Integer;
  Err: Integer;
  Remaining: Integer;
  P: PByte;
begin
  Result := False;
  if (AConnection = nil) or (AConnection.State <> csConnected) or (AData = nil) or (ALength <= 0) then
    Exit;

  if AConnection.IsCongested then
    Exit;

  if AConnection.Corked then
  begin
    Result := AConnection.WriteCorked(AData, ALength);
    Exit;
  end;

  if not AConnection.HasPendingSend then
  begin
{$IFDEF MSWINDOWS}
    if FWinRIOBackend <> nil then
      SentBytes := FWinRIOBackend.Send(AConnection.Socket, AData, ALength)
    else
      SentBytes := IoSend(AConnection.Socket, PByte(AData)^, ALength, 0);
{$ELSE}
    SentBytes := IoSend(AConnection.Socket, PByte(AData)^, ALength, 0);
{$ENDIF}
    if SentBytes = ALength then
    begin
      AConnection.UpdateActivityWithTick(FLastPollTick);
      if Assigned(FOnWriteComplete) then
        FOnWriteComplete(Self, AConnection, SentBytes);
      if AConnection.CloseAfterSend then
      begin
{$IFDEF MSWINDOWS}
        if (FWinRIOBackend <> nil) and (not FWinRIOBackend.TxIdle(AConnection.Socket)) then
          FWinRIOBackend.MarkPendingTx(AConnection.Socket)
        else
{$ENDIF}
          CloseConnection(AConnection, drClientClose);
      end;
      Result := True;
      Exit;
    end
    else if SentBytes > 0 then
    begin
      AConnection.UpdateActivityWithTick(FLastPollTick);
      Remaining := ALength - SentBytes;
      P := PByte(AData);
      Inc(P, SentBytes);
      if not AConnection.EnqueueSend(P, Remaining) then
      begin
        CloseConnection(AConnection, drServerError);
        Exit(False);
      end;
{$IFDEF MSWINDOWS}
      if FWinRIOBackend <> nil then
        FWinRIOBackend.MarkPendingTx(AConnection.Socket)
      else
        FBackend.UpdateInterests(AConnection.Socket, [ioiRead, ioiWrite]);
{$ELSE}
      FBackend.UpdateInterests(AConnection.Socket, [ioiRead, ioiWrite]);
{$ENDIF}
      Result := True;
      Exit;
    end
    else
    begin
{$IFDEF MSWINDOWS}
      if (FWinRIOBackend <> nil) and (SentBytes = 0) then
      begin
        if not AConnection.EnqueueSend(AData, ALength) then
          Exit(False);
        FWinRIOBackend.MarkPendingTx(AConnection.Socket);
        Result := True;
        Exit;
      end;
{$ENDIF}
      Err := IoGetLastError;
      if Err = IO_EWOULDBLOCK then
      begin
        if not AConnection.EnqueueSend(AData, ALength) then
          Exit(False);
        FBackend.UpdateInterests(AConnection.Socket, [ioiRead, ioiWrite]);
        Result := True;
        Exit;
      end
      else
      begin
        CloseConnection(AConnection, drServerError);
        Exit;
      end;
    end;
  end
  else
  begin
    if not AConnection.EnqueueSend(AData, ALength) then
      Exit(False);
{$IFDEF MSWINDOWS}
    if FWinRIOBackend <> nil then
      FWinRIOBackend.MarkPendingTx(AConnection.Socket)
    else
      FBackend.UpdateInterests(AConnection.Socket, [ioiRead, ioiWrite]);
{$ELSE}
    FBackend.UpdateInterests(AConnection.Socket, [ioiRead, ioiWrite]);
{$ENDIF}
    Result := True;
  end;
end;

function TIOService.PostWrite(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean;
var
  PW: TIOPendingWrite;
begin
  Result := False;
  if (AConnection = nil) or (AConnection.State <> csConnected) or (AData = nil) or (ALength <= 0) then
    Exit;

  if AConnection.IsCongested then
    Exit;

  if (FOwnerThreadId = 0) or (TThread.CurrentThread.ThreadID = FOwnerThreadId) then
    Result := InternalPostWrite(AConnection, AData, ALength)
  else
  begin
    PW.Socket := AConnection.Socket;
    PW.ConnectionId := AConnection.ConnectionId;
    SetLength(PW.Data, ALength);
    Move(AData^, PW.Data[0], ALength);
    EnqueuePendingWrite(PW);
    FBackend.WakeUp;
    Result := True;
  end;
end;

procedure TIOService.EnqueuePendingWrite(const APending: TIOPendingWrite);
begin
{$IFDEF MSWINDOWS}
  AcquireSRWLockExclusive(FPendingWritesLock);
  try
    FPendingWrites[FActiveWriteQueue].Add(APending);
    AtomicIncrement(FPendingWritesCount);
  finally
    ReleaseSRWLockExclusive(FPendingWritesLock);
  end;
{$ELSE}
  EnterCriticalSection(FPendingWritesLock);
  try
    FPendingWrites[FActiveWriteQueue].Add(APending);
    Inc(FPendingWritesCount);
  finally
    LeaveCriticalSection(FPendingWritesLock);
  end;
{$ENDIF}
end;

function TIOService.PostWriteTo(ASocket: TIOSocket; AConnectionId: UInt64; const AData: Pointer; ALength: Integer): Boolean;
var
  PW: TIOPendingWrite;
  Conn: TIOConnection;
begin
  Result := False;
  if (AData = nil) or (ALength <= 0) then
    Exit;

  if (FOwnerThreadId = 0) or (TThread.CurrentThread.ThreadID = FOwnerThreadId) then
  begin
    if FConnections.TryGetValue(ASocket, Conn) and
       (Conn.ConnectionId = AConnectionId) and (not Conn.IsCongested) then
      Result := InternalPostWrite(Conn, AData, ALength);
    Exit;
  end;

  PW.Socket := ASocket;
  PW.ConnectionId := AConnectionId;
  SetLength(PW.Data, ALength);
  Move(AData^, PW.Data[0], ALength);
  EnqueuePendingWrite(PW);
  FBackend.WakeUp;
  Result := True;
end;

procedure TIOService.ProcessPendingWrites;
var
  DrainList: TList<TIOPendingWrite>;
  Count: Integer;
  Idx: Integer;
  DrainIdx: Integer;
  Conn: TIOConnection;
begin
  if FPendingWritesCount = 0 then
    Exit;

  DrainList := nil;
{$IFDEF MSWINDOWS}
  AcquireSRWLockExclusive(FPendingWritesLock);
  try
    DrainIdx := FActiveWriteQueue;
    if FPendingWrites[DrainIdx].Count > 0 then
    begin
      DrainList := FPendingWrites[DrainIdx];
      FActiveWriteQueue := 1 - DrainIdx;
      AtomicExchange(FPendingWritesCount, 0);
    end;
  finally
    ReleaseSRWLockExclusive(FPendingWritesLock);
  end;
{$ELSE}
  EnterCriticalSection(FPendingWritesLock);
  try
    DrainIdx := FActiveWriteQueue;
    if FPendingWrites[DrainIdx].Count > 0 then
    begin
      DrainList := FPendingWrites[DrainIdx];
      FActiveWriteQueue := 1 - DrainIdx;
      FPendingWritesCount := 0;
    end;
  finally
    LeaveCriticalSection(FPendingWritesLock);
  end;
{$ENDIF}

  if DrainList = nil then
    Exit;

  Count := DrainList.Count;
  for Idx := 0 to Count - 1 do
  begin
    if FConnections.TryGetValue(DrainList[Idx].Socket, Conn) then
    begin
      if (Conn.ConnectionId = DrainList[Idx].ConnectionId) and (Conn.State = csConnected) then
      begin
        if not InternalPostWrite(Conn, @DrainList[Idx].Data[0], Length(DrainList[Idx].Data)) then
          CloseConnection(Conn, drServerError);
      end;
    end;
  end;
  DrainList.Clear;
end;

function TIOService.PostWriteBytes(AConnection: TIOConnection; const ABytes: TBytes): Boolean;
begin
  Result := False;
  if Length(ABytes) > 0 then
    Result := PostWrite(AConnection, @ABytes[0], Length(ABytes));
end;

procedure TIOService.DrainPendingFree;
var
  Idx: Integer;
begin
  if (FPendingFreeList = nil) or (FPendingFreeList.Count = 0) then
    Exit;

  for Idx := 0 to FPendingFreeList.Count - 1 do
    FPendingFreeList[Idx].Free;
  FPendingFreeList.Clear;
end;

procedure TIOService.CloseConnection(AConnection: TIOConnection; AReason: TIODisconnectReason);
var
  Sock: TIOSocket;
begin
  if (AConnection = nil) or (AConnection.State = csClosed) then
    Exit;

  AConnection.State := csClosed;
  Sock := AConnection.Socket;
  if FConnections.ContainsKey(Sock) then
  begin
    FTimerWheel.Cancel(AConnection);
    FConnections.Remove(Sock);
    FBackend.UnregisterSocket(Sock);
    FBackend.CloseSocket(Sock);
  end
  else
    IoCloseSocket(Sock);

  if Assigned(FOnDisconnect) then
  begin
    Inc(FDisconnectCallbackCount);
    FOnDisconnect(Self, AConnection, AReason);
  end;

  FPendingFreeList.Add(AConnection);
end;

procedure TIOService.CloseGraceful(AConnection: TIOConnection);
begin
  if (AConnection = nil) or (AConnection.State = csClosed) then
    Exit;

  if AConnection.HasPendingSend then
    AConnection.CloseAfterSend := True
{$IFDEF MSWINDOWS}
  else if (FWinRIOBackend <> nil) and (not FWinRIOBackend.TxIdle(AConnection.Socket)) then
  begin
    AConnection.CloseAfterSend := True;
    FWinRIOBackend.MarkPendingTx(AConnection.Socket);
  end
{$ENDIF}
  else
    CloseConnection(AConnection, drClientClose);
end;

procedure TIOService.CancelSocket(ASocket: TIOSocket);
var
  Conn: TIOConnection;
begin
  if FConnections.TryGetValue(ASocket, Conn) then
    CloseConnection(Conn, drCancelled)
  else if FListeners.ContainsKey(ASocket) then
    StopListen(ASocket);
end;

procedure TIOService.HandleAccept(AListenSocket: TIOSocket);
var
  ClientSock: TIOSocket;
  ClientAddr: TIOSockAddr;
  ClientAddrIn: TIOSockAddrIn absolute ClientAddr;
  ClientAddrLen: Integer;
  RemoteEP, LocalEP: TIOEndpoint;
  Conn: TIOConnection;
  IPStr: string;
begin
  ClientAddrLen := SizeOf(ClientAddr);
  ClientSock := IoAccept(AListenSocket, @ClientAddr, @ClientAddrLen);
  if ClientSock = INVALID_IO_SOCKET then
    Exit;

  FBackend.SetNonBlocking(ClientSock, True);
  FBackend.SetTcpNoDelay(ClientSock, True);

  IPStr := IoInetNtoa(ClientAddrIn.sin_addr.s_addr);
  RemoteEP := CreateEndpoint(IPStr, IoNtohs(ClientAddrIn.sin_port));
  if not FListeners.TryGetValue(AListenSocket, LocalEP) then
    LocalEP := CreateEndpoint('0.0.0.0', 0);

  Conn := AdoptConnection(ClientSock, RemoteEP, LocalEP);
  if (Conn <> nil) and Assigned(FOnAccept) then
    FOnAccept(Self, Conn);
end;

procedure TIOService.HandleDirectDisconnect(AConnection: TIOConnection; AReason: TIODisconnectReason);
begin
  CloseConnection(AConnection, AReason);
end;

procedure TIOService.DispatchDirectRead(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
begin
  if AConnection <> nil then
    AConnection.UpdateActivityWithTick(FLastPollTick);
  if Assigned(FOnFastRead) then
    FOnFastRead(AConnection, ABuffer, ACount)
  else if Assigned(FOnRead) then
    FOnRead(Self, AConnection, ABuffer, ACount);
end;

procedure ServiceDispatchDirectRead(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
begin
  if (AConnection <> nil) and (AConnection.OwnerService <> nil) then
    TIOService(AConnection.OwnerService).DispatchDirectRead(AConnection, ABuffer, ACount);
end;

procedure TIOService.HandleWrite(AConnection: TIOConnection);
var
  TotalSent: Integer;
  IsBlocked: Boolean;
  Success: Boolean;
  WasCongested: Boolean;
begin
  TotalSent := 0;
  IsBlocked := False;
  WasCongested := AConnection.IsCongested;
  Success := AConnection.DrainSend(TotalSent, IsBlocked);
  if not Success then
  begin
    CloseConnection(AConnection, drServerError);
    Exit;
  end;

  if TotalSent > 0 then
  begin
    if Assigned(FOnWriteComplete) then
      FOnWriteComplete(Self, AConnection, TotalSent);
  end;

  if WasCongested and (not AConnection.IsCongested) then
  begin
    if Assigned(FOnDrain) then
      FOnDrain(Self, AConnection);
  end;

  if not AConnection.HasPendingSend then
  begin
    FBackend.UpdateInterests(AConnection.Socket, [ioiRead]);
    if AConnection.CloseAfterSend then
      CloseConnection(AConnection, drClientClose);
  end;
end;

{$IFDEF MSWINDOWS}
procedure TIOService.HandleRioDrainTx(AConnection: TIOConnection);
var
  ChunkPtr: Pointer;
  ChunkLen: Integer;
  SentBytes: Integer;
  TotalSent: Integer;
  WasCongested: Boolean;
begin
  if (AConnection = nil) or (AConnection.State <> csConnected) or (FWinRIOBackend = nil) then
    Exit;

  WasCongested := AConnection.IsCongested;
  TotalSent := 0;

  while AConnection.SendQueue.PeekHead(ChunkPtr, ChunkLen) do
  begin
    SentBytes := FWinRIOBackend.Send(AConnection.Socket, ChunkPtr, ChunkLen);
    if SentBytes > 0 then
    begin
      AConnection.NotifySendConsumed(SentBytes);
      Inc(TotalSent, SentBytes);
      if SentBytes < ChunkLen then
        Break;
    end
    else if SentBytes = 0 then
      Break
    else
    begin
      CloseConnection(AConnection, drServerError);
      Exit;
    end;
  end;

  if TotalSent > 0 then
  begin
    AConnection.UpdateActivityWithTick(FLastPollTick);
    if Assigned(FOnWriteComplete) then
      FOnWriteComplete(Self, AConnection, TotalSent);
  end;

  if WasCongested and (not AConnection.IsCongested) then
  begin
    if Assigned(FOnDrain) then
      FOnDrain(Self, AConnection);
  end;

  if not AConnection.HasPendingSend then
  begin
    if AConnection.CloseAfterSend then
    begin
      if FWinRIOBackend.TxIdle(AConnection.Socket) then
        CloseConnection(AConnection, drClientClose)
      else
        FWinRIOBackend.MarkPendingTx(AConnection.Socket);
      Exit;
    end;
    FWinRIOBackend.ClearPendingTx(AConnection.Socket);
  end;
end;
{$ENDIF}

procedure TIOService.CheckTimeouts;
var
  Idx: Integer;
  NowTick: UInt64;
  Conn: TIOConnection;
begin
  if (FKeepAliveTimeoutMs = 0) or (FTimerWheel = nil) then
    Exit;

  NowTick := GetNowTick;
  if NowTick < FLastTimeoutCheckTick + 500 then
    Exit;
  FLastTimeoutCheckTick := NowTick;

  FExpiredList.Clear;
  FTimerWheel.Advance(NowTick, FExpiredList);
  for Idx := 0 to FExpiredList.Count - 1 do
  begin
    Conn := FExpiredList[Idx];
    if Conn.State = csConnected then
    begin
      if Conn.IsTimedOut(NowTick, FKeepAliveTimeoutMs) then
        CloseConnection(Conn, drTimeout)
      else
        FTimerWheel.Schedule(Conn, FKeepAliveTimeoutMs - Cardinal(NowTick - Conn.LastActivityTick));
    end;
  end;
end;

function TIOService.Poll(ATimeoutMs: Integer): Integer;
var
  EventCount: Integer;
  Idx: Integer;
  PEv: PIOBackendEvent;
  Conn: TIOConnection;
  ConnList: TIOConnectionList;
  BufPtr: Pointer;
  BufSize: Integer;
  BytesRead: Integer;
  Err: Integer;
  DrainIter: Integer;
  ReadProc: PortableIO.Connection.TIOFastReadProc;
begin
  FLastPollTick := GetNowTick;

  if FPendingWritesCount > 0 then
    ProcessPendingWrites;

{$IFDEF MSWINDOWS}
  if (FWinRIOBackend <> nil) and FWinRIOBackend.Failed then
  begin
    if FConnections.Count > 0 then
    begin
      ConnList := TIOConnectionList.Create;
      try
        for Conn in FConnections.Values do
          ConnList.Add(Conn);
        for Conn in ConnList do
          CloseConnection(Conn, drServerError);
      finally
        ConnList.Free;
      end;
    end;
    if FPendingFreeList.Count > 0 then
      DrainPendingFree;
    if not FBackendFailureReported then
    begin
      FBackendFailureReported := True;
      if Assigned(FOnBackendFailed) then
        FOnBackendFailed(Self);
    end;
    if ATimeoutMs > 0 then
      Sleep(ATimeoutMs)
    else
      Sleep(1);
    Exit(0);
  end;

  if (FWinRIOBackend <> nil) and (Assigned(FOnFastRead) or Assigned(FOnRead)) and (FListeners.Count = 0) then
  begin
    ReadProc := ServiceDispatchDirectRead;
    Result := FWinRIOBackend.PollDirect(ATimeoutMs, ReadProc, HandleDirectDisconnect, HandleRioDrainTx);
    Inc(FPollCycleCount);
    if ((FPollCycleCount and $FF) = 0) or ((FLastPollTick - FLastTimeoutCheckTick) >= 500) then
      CheckTimeouts;
    if FPendingFreeList.Count > 0 then
      DrainPendingFree;
    Exit;
  end;

  if (FWinPollBackend <> nil) and (Assigned(FOnFastRead) or Assigned(FOnRead)) and (FListeners.Count = 0) then
  begin
    ReadProc := ServiceDispatchDirectRead;
    Result := FWinPollBackend.PollDirect(ATimeoutMs, ReadProc, HandleDirectDisconnect);
    Inc(FPollCycleCount);
    if ((FPollCycleCount and $FF) = 0) or ((FLastPollTick - FLastTimeoutCheckTick) >= 500) then
      CheckTimeouts;
    if FPendingFreeList.Count > 0 then
      DrainPendingFree;
    Exit;
  end;
{$ENDIF}

  if (FLinuxIOUringBackend <> nil) and (Assigned(FOnFastRead) or Assigned(FOnRead)) and (FListeners.Count = 0) then
  begin
    ReadProc := ServiceDispatchDirectRead;
    Result := FLinuxIOUringBackend.PollDirect(ATimeoutMs, ReadProc, HandleDirectDisconnect);
    Inc(FPollCycleCount);
    if ((FPollCycleCount and $FF) = 0) or ((FLastPollTick - FLastTimeoutCheckTick) >= 500) then
      CheckTimeouts;
    if FPendingFreeList.Count > 0 then
      DrainPendingFree;
    Exit;
  end;

  if (FLinuxEPollBackend <> nil) and (Assigned(FOnFastRead) or Assigned(FOnRead)) and (FListeners.Count = 0) then
  begin
    ReadProc := ServiceDispatchDirectRead;
    Result := FLinuxEPollBackend.PollDirect(ATimeoutMs, ReadProc, HandleDirectDisconnect);
    Inc(FPollCycleCount);
    if ((FPollCycleCount and $FF) = 0) or ((FLastPollTick - FLastTimeoutCheckTick) >= 500) then
      CheckTimeouts;
    if FPendingFreeList.Count > 0 then
      DrainPendingFree;
    Exit;
  end;

  EventCount := FBackend.Poll(ATimeoutMs, FEventBuffer);
  Result := EventCount;
  Inc(FPollCycleCount);
  if ((FPollCycleCount and $FF) = 0) or ((FLastPollTick - FLastTimeoutCheckTick) >= 500) then
    CheckTimeouts;

  if EventCount = 0 then
  begin
    DrainPendingFree;
    Exit;
  end;

  for Idx := 0 to EventCount - 1 do
  begin
    PEv := @FEventBuffer[Idx];
    Conn := TIOConnection(PEv.UserData);
    if Conn = nil then
    begin
      if (FListeners.Count > 0) and FListeners.ContainsKey(PEv.Socket) and PEv.CanRead then
        HandleAccept(PEv.Socket);
      Continue;
    end;

    if Conn.State <> csConnected then
      Continue;

    if PEv.IsHangup or PEv.HasError then
    begin
      CloseConnection(Conn, drClientClose);
      Continue;
    end;

    if PEv.CanRead then
    begin
      BufPtr := Conn.RecvBufferPtr;
      BufSize := Conn.RecvBufferSize;
      if BufSize <= 0 then
        Continue;

      if PEv.BytesTransferred > 0 then
      begin
        BytesRead := PEv.BytesTransferred;
        Conn.UpdateActivityWithTick(FLastPollTick);
        if Assigned(FOnFastRead) then
          FOnFastRead(Conn, BufPtr, BytesRead)
        else if Assigned(FOnRead) then
          FOnRead(Self, Conn, BufPtr, BytesRead);
        FBackend.UpdateInterests(Conn.Socket, [ioiRead]);
      end
      else
      begin
        for DrainIter := 1 to 4 do
        begin
          BytesRead := IoRecv(Conn.Socket, BufPtr^, BufSize, 0);
          if BytesRead > 0 then
          begin
            Conn.UpdateActivityWithTick(FLastPollTick);
            if Assigned(FOnFastRead) then
              FOnFastRead(Conn, BufPtr, BytesRead)
            else if Assigned(FOnRead) then
              FOnRead(Self, Conn, BufPtr, BytesRead);
            if (Conn.State <> csConnected) or (BytesRead < BufSize) then
              Break;
          end
          else
            Break;
        end;

        if Conn.State <> csConnected then
          Continue;

        if BytesRead = 0 then
        begin
          CloseConnection(Conn, drClientClose);
          Continue;
        end
        else if BytesRead < 0 then
        begin
          Err := IoGetLastError;
          if Err <> IO_EWOULDBLOCK then
          begin
            if (Err = 10054) or (Err = 10058) or (Err = 10053) or (Err = 104) or (Err = 32) then
              CloseConnection(Conn, drClientClose)
            else
              CloseConnection(Conn, drServerError);
            Continue;
          end;
        end;
      end;
    end;

    if PEv.CanWrite and (Conn.State = csConnected) then
      HandleWrite(Conn);
  end;

  DrainPendingFree;
end;

procedure TIOService.Run(var AStopFlag: Boolean; APollTimeoutMs: Integer);
begin
  FIsRunning := True;
  while FIsRunning and (not AStopFlag) do
    Poll(APollTimeoutMs);
  FIsRunning := False;
end;

function TIOService.WakeUp: Boolean;
begin
  Result := FBackend.WakeUp;
end;

function TIOService.ConnectionCount: Integer;
begin
  Result := FConnections.Count;
end;

function TIOService.ListenerCount: Integer;
begin
  Result := FListeners.Count;
end;

function TIOService.IsBackendFailed: Boolean;
begin
{$IFDEF MSWINDOWS}
  Result := (FWinRIOBackend <> nil) and FWinRIOBackend.Failed;
{$ELSE}
  Result := False;
{$ENDIF}
end;

end.
