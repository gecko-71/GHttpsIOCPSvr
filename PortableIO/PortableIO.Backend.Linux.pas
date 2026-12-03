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
unit PortableIO.Backend.Linux;

interface

uses
{$IFDEF FPC}
  SysUtils,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Generics.Collections,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net,
  PortableIO.Connection,
  PortableIO.Backend;

const
  EPOLLIN        = $00000001;
  EPOLLPRI       = $00000002;
  EPOLLOUT       = $00000004;
  EPOLLERR       = $00000008;
  EPOLLHUP       = $00000010;
  EPOLLRDHUP     = $00002000;
  EPOLLET        = LongWord($80000000);

  EPOLL_CTL_ADD  = 1;
  EPOLL_CTL_DEL  = 2;
  EPOLL_CTL_MOD  = 3;

  EFD_NONBLOCK   = $00000800;
  EFD_CLOEXEC    = $00080000;

  SO_REUSEPORT   = 15;

type
  epoll_data_t = record
    case Integer of
      0: (ptr: Pointer);
      1: (fd: Integer);
      2: (u32: Cardinal);
      3: (u64: UInt64);
  end;

  epoll_event = packed record
    events: Cardinal;
    data: epoll_data_t;
  end;
  Pepoll_event = ^epoll_event;

  TEPollRegistration = record
    Socket: TIOSocket;
    UserData: Pointer;
    Interests: TIOInterests;
  end;
  PEPollRegistration = ^TEPollRegistration;

  TLinuxEPollBackend = class(TInterfacedObject, IIOBackend)
  private
    FEpollFd: Integer;
    FWakeUpFd: Integer;
    FRegistrations: TDictionary<TIOSocket, PEPollRegistration>;
    FEventList: TArray<epoll_event>;
    FMaxEvents: Integer;
{$IFDEF LINUX}
    procedure EnsureCapacity(ACapacity: Integer);
    function InterestsToEpollEvents(AInterests: TIOInterests): Cardinal;
{$ENDIF}
  public
    constructor Create(AMaxEvents: Integer = 256);
    destructor Destroy; override;

    function RegisterSocket(ASocket: TIOSocket; AInterests: TIOInterests; AUserData: Pointer): Boolean;
    function UnregisterSocket(ASocket: TIOSocket): Boolean;
    function UpdateInterests(ASocket: TIOSocket; AInterests: TIOInterests): Boolean;
    function Poll(ATimeoutMs: Integer; var AEvents: TArray<TIOBackendEvent>): Integer;
    function WakeUp: Boolean;
    function CloseSocket(ASocket: TIOSocket): Boolean;
    function SetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean = True): Boolean;
    function SetTcpNoDelay(ASocket: TIOSocket; ANoDelay: Boolean = True): Boolean;
    function SetReusePort(ASocket: TIOSocket; AReusePort: Boolean = True): Boolean;
    function PollDirect(ATimeoutMs: Integer; AOnFastRead: TIOFastReadProc; AOnDisconnect: TIOCloseCallback): Integer;
    function GetBackendName: string;
  end;

implementation

{$IFDEF LINUX}
{$IFNDEF FPC}
uses
  Posix.SysSocket,
  Posix.Unistd,
  Posix.Fcntl;
{$ENDIF}

const
  libc = 'libc.so.6';

{$IFDEF FPC}
const
  F_GETFL = 3;
  F_SETFL = 4;
  O_NONBLOCK = 2048;
  SOL_SOCKET = 1;
  IPPROTO_TCP = 6;
  TCP_NODELAY = 1;

function __close(handle: Integer): Integer; cdecl; external libc name 'close';
function __read(handle: Integer; buf: Pointer; nbytes: Cardinal): Integer; cdecl; external libc name 'read';
function __write(handle: Integer; buf: Pointer; nbytes: Cardinal): Integer; cdecl; external libc name 'write';
function fcntl(fd: Integer; cmd: Integer; arg: Integer): Integer; cdecl; external libc name 'fcntl';
function setsockopt(s: Integer; level: Integer; optname: Integer; optval: Pointer; optlen: Cardinal): Integer; cdecl; external libc name 'setsockopt';
{$ENDIF}

function epoll_create1(flags: Integer): Integer; cdecl; external libc name 'epoll_create1';
function epoll_ctl(epfd: Integer; op: Integer; fd: Integer; event: Pepoll_event): Integer; cdecl; external libc name 'epoll_ctl';
function epoll_wait(epfd: Integer; events: Pepoll_event; maxevents: Integer; timeout: Integer): Integer; cdecl; external libc name 'epoll_wait';
function eventfd(initval: Cardinal; flags: Integer): Integer; cdecl; external libc name 'eventfd';
{$ENDIF}

constructor TLinuxEPollBackend.Create(AMaxEvents: Integer);
{$IFDEF LINUX}
var
  Ev: epoll_event;
{$ENDIF}
begin
  inherited Create;
  FMaxEvents := AMaxEvents;
  if FMaxEvents < 64 then
    FMaxEvents := 64;

  FRegistrations := TDictionary<TIOSocket, PEPollRegistration>.Create;
  SetLength(FEventList, FMaxEvents);

  FEpollFd := -1;
  FWakeUpFd := -1;

{$IFDEF LINUX}
  FEpollFd := epoll_create1(0);
  FWakeUpFd := eventfd(0, EFD_NONBLOCK or EFD_CLOEXEC);
  if (FEpollFd >= 0) and (FWakeUpFd >= 0) then
  begin
    Ev.events := EPOLLIN or EPOLLET;
    Ev.data.ptr := @FWakeUpFd;
    epoll_ctl(FEpollFd, EPOLL_CTL_ADD, FWakeUpFd, @Ev);
  end;
{$ENDIF}
end;

destructor TLinuxEPollBackend.Destroy;
var
  PReg: PEPollRegistration;
begin
{$IFDEF LINUX}
  if FWakeUpFd >= 0 then
  begin
    __close(FWakeUpFd);
    FWakeUpFd := -1;
  end;
  if FEpollFd >= 0 then
  begin
    __close(FEpollFd);
    FEpollFd := -1;
  end;
{$ENDIF}
  if Assigned(FRegistrations) then
  begin
    for PReg in FRegistrations.Values do
      Dispose(PReg);
    FreeAndNil(FRegistrations);
  end;
  SetLength(FEventList, 0);
  inherited Destroy;
end;

{$IFDEF LINUX}
procedure TLinuxEPollBackend.EnsureCapacity(ACapacity: Integer);
begin
  if Length(FEventList) < ACapacity then
    SetLength(FEventList, ACapacity);
end;

function TLinuxEPollBackend.InterestsToEpollEvents(AInterests: TIOInterests): Cardinal;
begin
  Result := EPOLLET or EPOLLRDHUP;
  if ioiRead in AInterests then
    Result := Result or EPOLLIN;
  if ioiWrite in AInterests then
    Result := Result or EPOLLOUT;
end;
{$ENDIF}

function TLinuxEPollBackend.RegisterSocket(ASocket: TIOSocket; AInterests: TIOInterests; AUserData: Pointer): Boolean;
var
  PReg: PEPollRegistration;
{$IFDEF LINUX}
  Ev: epoll_event;
{$ENDIF}
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

  if FRegistrations.ContainsKey(ASocket) then
    Exit;

  New(PReg);
  PReg.Socket := ASocket;
  PReg.UserData := AUserData;
  PReg.Interests := AInterests;
  FRegistrations.Add(ASocket, PReg);

{$IFDEF LINUX}
  if FEpollFd >= 0 then
  begin
    Ev.events := InterestsToEpollEvents(AInterests);
    Ev.data.ptr := PReg;
    Result := (epoll_ctl(FEpollFd, EPOLL_CTL_ADD, ASocket, @Ev) = 0);
  end;
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.UnregisterSocket(ASocket: TIOSocket): Boolean;
var
  PReg: PEPollRegistration;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

  if not FRegistrations.TryGetValue(ASocket, PReg) then
    Exit;

  FRegistrations.Remove(ASocket);
  Dispose(PReg);

{$IFDEF LINUX}
  if FEpollFd >= 0 then
    Result := (epoll_ctl(FEpollFd, EPOLL_CTL_DEL, ASocket, nil) = 0);
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.UpdateInterests(ASocket: TIOSocket; AInterests: TIOInterests): Boolean;
var
  PReg: PEPollRegistration;
{$IFDEF LINUX}
  Ev: epoll_event;
{$ENDIF}
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

  if not FRegistrations.TryGetValue(ASocket, PReg) then
    Exit;

  PReg.Interests := AInterests;

{$IFDEF LINUX}
  if FEpollFd >= 0 then
  begin
    Ev.events := InterestsToEpollEvents(AInterests);
    Ev.data.ptr := PReg;
    Result := (epoll_ctl(FEpollFd, EPOLL_CTL_MOD, ASocket, @Ev) = 0);
  end;
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.Poll(ATimeoutMs: Integer; var AEvents: TArray<TIOBackendEvent>): Integer;
{$IFDEF LINUX}
var
  NumReady: Integer;
  Idx: Integer;
  EventCount: Integer;
  EpEv: Pepoll_event;
  PReg: PEPollRegistration;
  WakeVal: UInt64;
begin
  Result := 0;
  if FEpollFd < 0 then
    Exit;

  NumReady := epoll_wait(FEpollFd, @FEventList[0], Length(FEventList), ATimeoutMs);
  if NumReady <= 0 then
    Exit;
  IoUpdateFastTick;

  if Length(AEvents) < NumReady then
    SetLength(AEvents, NumReady);

  EventCount := 0;
  for Idx := 0 to NumReady - 1 do
  begin
    EpEv := @FEventList[Idx];
    if (FWakeUpFd >= 0) and (EpEv.data.ptr = @FWakeUpFd) then
    begin
      __read(FWakeUpFd, @WakeVal, SizeOf(WakeVal));
      Continue;
    end;

    PReg := PEPollRegistration(EpEv.data.ptr);
    if PReg = nil then
      Continue;

    AEvents[EventCount].Socket := PReg.Socket;
    AEvents[EventCount].UserData := PReg.UserData;
    AEvents[EventCount].CanRead := (EpEv.events and (EPOLLIN or EPOLLRDHUP)) <> 0;
    AEvents[EventCount].CanWrite := (EpEv.events and EPOLLOUT) <> 0;
    AEvents[EventCount].HasError := (EpEv.events and EPOLLERR) <> 0;
    AEvents[EventCount].IsHangup := (EpEv.events and EPOLLHUP) <> 0;
    AEvents[EventCount].ErrorCode := 0;
    AEvents[EventCount].BytesTransferred := 0;
    Inc(EventCount);
  end;
  Result := EventCount;
end;
{$ELSE}
begin
  Result := 0;
end;
{$ENDIF}

function TLinuxEPollBackend.WakeUp: Boolean;
{$IFDEF LINUX}
var
  SignalVal: UInt64;
begin
  Result := False;
  if FWakeUpFd >= 0 then
  begin
    SignalVal := 1;
    Result := (__write(FWakeUpFd, @SignalVal, SizeOf(SignalVal)) = SizeOf(SignalVal));
  end;
end;
{$ELSE}
begin
  Result := True;
end;
{$ENDIF}

function TLinuxEPollBackend.CloseSocket(ASocket: TIOSocket): Boolean;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

  UnregisterSocket(ASocket);
{$IFDEF LINUX}
  Result := (__close(ASocket) = 0);
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.SetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean): Boolean;
{$IFDEF LINUX}
var
  Flags: Integer;
{$ENDIF}
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

{$IFDEF LINUX}
  Flags := fcntl(ASocket, F_GETFL, 0);
  if Flags < 0 then
    Exit;

  if ANonBlocking then
    Flags := Flags or O_NONBLOCK
  else
    Flags := Flags and (not O_NONBLOCK);

  Result := (fcntl(ASocket, F_SETFL, Flags) = 0);
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.SetTcpNoDelay(ASocket: TIOSocket; ANoDelay: Boolean): Boolean;
{$IFDEF LINUX}
var
  OptVal: Integer;
{$ENDIF}
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

{$IFDEF LINUX}
  if ANoDelay then
    OptVal := 1
  else
    OptVal := 0;
  Result := (setsockopt(ASocket, IPPROTO_TCP, TCP_NODELAY, @OptVal, SizeOf(OptVal)) = 0);
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.SetReusePort(ASocket: TIOSocket; AReusePort: Boolean): Boolean;
{$IFDEF LINUX}
var
  OptVal: Integer;
{$ENDIF}
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

{$IFDEF LINUX}
  if AReusePort then
    OptVal := 1
  else
    OptVal := 0;
  Result := (setsockopt(ASocket, SOL_SOCKET, SO_REUSEPORT, @OptVal, SizeOf(OptVal)) = 0);
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxEPollBackend.PollDirect(ATimeoutMs: Integer; AOnFastRead: TIOFastReadProc; AOnDisconnect: TIOCloseCallback): Integer;
{$IFDEF LINUX}
var
  NumReady: Integer;
  Idx: Integer;
  EpEv: Pepoll_event;
  PReg: PEPollRegistration;
  Conn: TIOConnection;
  BytesRead: Integer;
  Err: Integer;
  BufPtr: Pointer;
  BufSize: Integer;
  WakeVal: UInt64;
  TotalSent: Integer;
  IsBlocked: Boolean;
  DrainOk: Boolean;
begin
  Result := 0;
  if FEpollFd < 0 then
    Exit;

  NumReady := epoll_wait(FEpollFd, @FEventList[0], Length(FEventList), ATimeoutMs);
  if NumReady <= 0 then
    Exit;
  IoUpdateFastTick;

  for Idx := 0 to NumReady - 1 do
  begin
    EpEv := @FEventList[Idx];
    if (FWakeUpFd >= 0) and (EpEv.data.ptr = @FWakeUpFd) then
    begin
      __read(FWakeUpFd, @WakeVal, SizeOf(WakeVal));
      Continue;
    end;

    PReg := PEPollRegistration(EpEv.data.ptr);
    if PReg = nil then
      Continue;

    Conn := TIOConnection(PReg.UserData);
    if (Conn = nil) or (Conn.State <> csConnected) then
      Continue;

    if ((EpEv.events and (EPOLLERR or EPOLLHUP)) <> 0) and ((EpEv.events and EPOLLIN) = 0) then
    begin
      if Assigned(AOnDisconnect) then
        AOnDisconnect(Conn, drClientClose);
      Continue;
    end;

    if ((EpEv.events and EPOLLOUT) <> 0) and Conn.HasPendingSend then
    begin
      TotalSent := 0;
      IsBlocked := False;
      DrainOk := Conn.DrainSend(TotalSent, IsBlocked);
      if not DrainOk then
      begin
        if Assigned(AOnDisconnect) then
          AOnDisconnect(Conn, drServerError);
        Continue;
      end;
      if TotalSent > 0 then
        Inc(Result);
      if not Conn.HasPendingSend then
      begin
        UpdateInterests(Conn.Socket, [ioiRead]);
        if Conn.CloseAfterSend then
        begin
          if Assigned(AOnDisconnect) then
            AOnDisconnect(Conn, drClientClose);
          Continue;
        end;
      end;
    end;

    if (EpEv.events and (EPOLLIN or EPOLLRDHUP)) = 0 then
      Continue;

    while (Conn.State = csConnected) do
    begin
      BufPtr := Conn.RecvBufferPtr;
      BufSize := Conn.RecvBufferSize;
      BytesRead := IoRecv(Conn.Socket, BufPtr^, BufSize, 0);
      if BytesRead > 0 then
      begin
        AOnFastRead(Conn, BufPtr, BytesRead);
        Inc(Result);
      end
      else if BytesRead = 0 then
      begin
        if Assigned(AOnDisconnect) then
          AOnDisconnect(Conn, drClientClose);
        Break;
      end
      else
      begin
        Err := IoGetLastError;
        if (Err <> IO_EWOULDBLOCK) and (Err <> IO_EINPROGRESS) then
        begin
          if Assigned(AOnDisconnect) then
            AOnDisconnect(Conn, drClientClose);
        end;
        Break;
      end;
    end;
  end;
end;
{$ELSE}
begin
  Result := 0;
end;
{$ENDIF}

function TLinuxEPollBackend.GetBackendName: string;
begin
  Result := 'Linux epoll Backend (Edge-Triggered)';
end;

end.
