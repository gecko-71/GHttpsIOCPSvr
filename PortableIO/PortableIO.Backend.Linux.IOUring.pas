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
unit PortableIO.Backend.Linux.IOUring;

interface

uses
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
  PortableIO.Backend,
  PortableIO.Connection,
  PortableIO.Net;

const
  IOURING_MAX_SLOTS = 2048;

type
  Pio_uring_cqe = ^Tio_uring_cqe;
  Tio_uring_cqe = record
    user_data: UInt64;
    res: Int32;
    flags: UInt32;
  end;

  Pkernel_timespec = ^Tkernel_timespec;
  Tkernel_timespec = record
    tv_sec: Int64;
    tv_nsec: Int64;
  end;

{$IFDEF LINUX}
function io_uring_queue_init(entries: Cardinal; ring: Pointer; flags: Cardinal): Integer; cdecl; external 'liburing-ffi.so';
procedure io_uring_queue_exit(ring: Pointer); cdecl; external 'liburing-ffi.so';
function io_uring_get_sqe(ring: Pointer): Pointer; cdecl; external 'liburing-ffi.so';
procedure io_uring_prep_recv(sqe: Pointer; sockfd: Integer; buf: Pointer; len: SizeUInt; flags: Integer); cdecl; external 'liburing-ffi.so';
procedure io_uring_prep_send(sqe: Pointer; sockfd: Integer; buf: Pointer; len: SizeUInt; flags: Integer); cdecl; external 'liburing-ffi.so';
procedure io_uring_sqe_set_data(sqe: Pointer; data: Pointer); cdecl; external 'liburing-ffi.so';
function io_uring_submit(ring: Pointer): Integer; cdecl; external 'liburing-ffi.so';
function io_uring_peek_batch_cqe(ring: Pointer; cqes: Pointer; count: Cardinal): Cardinal; cdecl; external 'liburing-ffi.so';
procedure io_uring_cq_advance(ring: Pointer; nr: Cardinal); cdecl; external 'liburing-ffi.so';
procedure io_uring_cqe_seen(ring: Pointer; cqe: Pointer); cdecl; external 'liburing-ffi.so';
function io_uring_wait_cqe_timeout(ring: Pointer; var cqe_ptr: Pointer; ts: Pointer): Integer; cdecl; external 'liburing-ffi.so';
{$ENDIF}

type
  PIoUringSocketReg = ^TIoUringSocketReg;
  TIoUringSocketReg = record
    Socket: TIOSocket;
    UserData: Pointer;
    BufPtr: array[0..1] of Pointer;
    HalfSize: Integer;
    ActiveRecvIdx: Integer;
  end;

  PIoUringDispatchItem = ^TIoUringDispatchItem;
  TIoUringDispatchItem = record
    Conn: TIOConnection;
    RecvPtr: Pointer;
    Bytes: Integer;
  end;

  TLinuxIOUringBackend = class(TInterfacedObject, IIOBackend)
  private
{$IFDEF LINUX}
    FRing: array[0..255] of Byte;
{$ENDIF}
    FInitialized: Boolean;
    FEntries: array of TIoUringSocketReg;
    FFreeSlots: array of Integer;
    FFreeSlotCount: Integer;
    FNextSlot: Integer;
    FRegistrations: TDictionary<TIOSocket, Integer>;
{$IFDEF LINUX}
    FCQEs: array[0..127] of Pio_uring_cqe;
{$ENDIF}
    function AllocateSlot: Integer;
    procedure FreeSlot(ASlot: Integer);
    procedure PostReceive(ASocket: TIOSocket; ABuf: Pointer; ALen: Integer; APtr: Pointer);
  public
    constructor Create;
    destructor Destroy; override;

    function RegisterSocket(ASocket: TIOSocket; AInterests: TIOInterests; AUserData: Pointer): Boolean;
    function UnregisterSocket(ASocket: TIOSocket): Boolean;
    function UpdateInterests(ASocket: TIOSocket; AInterests: TIOInterests): Boolean;
    function Poll(ATimeoutMs: Integer; var AEvents: TArray<TIOBackendEvent>): Integer;
    function PollDirect(ATimeoutMs: Integer; AOnFastRead: TIOFastReadProc; AOnDisconnect: TIOCloseCallback): Integer;
    function WakeUp: Boolean;
    function CloseSocket(ASocket: TIOSocket): Boolean;
    function SetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean = True): Boolean;
    function SetTcpNoDelay(ASocket: TIOSocket; ANoDelay: Boolean = True): Boolean;
    function Send(ASocket: TIOSocket; AData: Pointer; ALength: Integer): Integer;
    function GetBackendName: string;

    property Initialized: Boolean read FInitialized;
  end;

implementation

{$IFDEF LINUX}
uses
  BaseUnix,
  Sockets;
{$ENDIF}

constructor TLinuxIOUringBackend.Create;
var
  Idx: Integer;
begin
  inherited Create;
  FInitialized := False;
  FNextSlot := 0;
  FFreeSlotCount := 0;
  FRegistrations := TDictionary<TIOSocket, Integer>.Create;

  SetLength(FEntries, IOURING_MAX_SLOTS);
  for Idx := 0 to IOURING_MAX_SLOTS - 1 do
  begin
    FEntries[Idx].Socket := INVALID_IO_SOCKET;
    FEntries[Idx].UserData := nil;
    FEntries[Idx].BufPtr[0] := nil;
    FEntries[Idx].BufPtr[1] := nil;
    FEntries[Idx].HalfSize := 0;
    FEntries[Idx].ActiveRecvIdx := 0;
  end;
  SetLength(FFreeSlots, IOURING_MAX_SLOTS);

{$IFDEF LINUX}
  if io_uring_queue_init(2048, @FRing[0], 0) = 0 then
    FInitialized := True;
{$ENDIF}
end;

destructor TLinuxIOUringBackend.Destroy;
begin
{$IFDEF LINUX}
  if FInitialized then
  begin
    io_uring_queue_exit(@FRing[0]);
    FInitialized := False;
  end;
{$ENDIF}
  if Assigned(FRegistrations) then
    FreeAndNil(FRegistrations);
  inherited Destroy;
end;

function TLinuxIOUringBackend.AllocateSlot: Integer;
begin
  if FNextSlot < IOURING_MAX_SLOTS then
  begin
    Result := FNextSlot;
    Inc(FNextSlot);
  end
  else if FFreeSlotCount > 0 then
  begin
    Dec(FFreeSlotCount);
    Result := FFreeSlots[FFreeSlotCount];
  end
  else
    Result := -1;
end;

procedure TLinuxIOUringBackend.FreeSlot(ASlot: Integer);
begin
  if (ASlot >= 0) and (ASlot < IOURING_MAX_SLOTS) and (FFreeSlotCount < IOURING_MAX_SLOTS) then
  begin
    FFreeSlots[FFreeSlotCount] := ASlot;
    Inc(FFreeSlotCount);
  end;
end;

procedure TLinuxIOUringBackend.PostReceive(ASocket: TIOSocket; ABuf: Pointer; ALen: Integer; APtr: Pointer);
{$IFDEF LINUX}
var
  Sqe: Pointer;
{$ENDIF}
begin
{$IFDEF LINUX}
  if not FInitialized then
    Exit;
  Sqe := io_uring_get_sqe(@FRing[0]);
  if Sqe = nil then
  begin
    io_uring_submit(@FRing[0]);
    Sqe := io_uring_get_sqe(@FRing[0]);
    if Sqe = nil then
      Exit;
  end;
  io_uring_prep_recv(Sqe, ASocket, ABuf, ALen, 0);
  io_uring_sqe_set_data(Sqe, APtr);
{$ENDIF}
end;

function TLinuxIOUringBackend.RegisterSocket(ASocket: TIOSocket; AInterests: TIOInterests; AUserData: Pointer): Boolean;
var
  Slot: Integer;
  Conn: TIOConnection;
  Half: Integer;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;

  if FRegistrations.ContainsKey(ASocket) then
    Exit;

  Slot := AllocateSlot;
  if Slot < 0 then
    Exit;

  FEntries[Slot].Socket := ASocket;
  FEntries[Slot].UserData := AUserData;
  FEntries[Slot].ActiveRecvIdx := 0;

  Conn := TIOConnection(AUserData);
  if Conn <> nil then
  begin
    Half := Conn.RecvBufferSize div 2;
    if Half <= 0 then
      Half := Conn.RecvBufferSize;
    FEntries[Slot].HalfSize := Half;
    FEntries[Slot].BufPtr[0] := Conn.RecvBufferPtr;
    FEntries[Slot].BufPtr[1] := Pointer(NativeUInt(Conn.RecvBufferPtr) + NativeUInt(Half));
  end
  else
  begin
    FEntries[Slot].HalfSize := 0;
    FEntries[Slot].BufPtr[0] := nil;
    FEntries[Slot].BufPtr[1] := nil;
  end;

  FRegistrations.Add(ASocket, Slot);

  if (FEntries[Slot].BufPtr[0] <> nil) and (FEntries[Slot].HalfSize > 0) then
  begin
    PostReceive(ASocket, FEntries[Slot].BufPtr[0], FEntries[Slot].HalfSize, Pointer(NativeUInt(Slot + 2)));
{$IFDEF LINUX}
    io_uring_submit(@FRing[0]);
{$ENDIF}
  end;

  Result := True;
end;

function TLinuxIOUringBackend.UnregisterSocket(ASocket: TIOSocket): Boolean;
var
  Slot: Integer;
begin
  Result := False;
  if FRegistrations.TryGetValue(ASocket, Slot) then
  begin
    FEntries[Slot].UserData := nil;
    FEntries[Slot].ActiveRecvIdx := 0;
    FEntries[Slot].HalfSize := 0;
    FEntries[Slot].BufPtr[0] := nil;
    FEntries[Slot].BufPtr[1] := nil;
    FEntries[Slot].Socket := INVALID_IO_SOCKET;
    FreeSlot(Slot);
    FRegistrations.Remove(ASocket);
    Result := True;
  end;
end;

function TLinuxIOUringBackend.UpdateInterests(ASocket: TIOSocket; AInterests: TIOInterests): Boolean;
begin
  Result := FRegistrations.ContainsKey(ASocket);
end;

function TLinuxIOUringBackend.Poll(ATimeoutMs: Integer; var AEvents: TArray<TIOBackendEvent>): Integer;
{$IFDEF LINUX}
var
  Count: Cardinal;
  Idx: Integer;
  OutCount: Integer;
  PReg: PIoUringSocketReg;
  Cqe: Pio_uring_cqe;
  SingleCqe: Pointer;
  Ts: Tkernel_timespec;
  Slot: Integer;
  NextIdx: Integer;
  NeedSubmit: Boolean;
{$ENDIF}
begin
  Result := 0;
{$IFDEF LINUX}
  if not FInitialized then
    Exit;

  Count := io_uring_peek_batch_cqe(@FRing[0], @FCQEs[0], Length(FCQEs));
  if (Count = 0) and (ATimeoutMs > 0) then
  begin
    Ts.tv_sec := ATimeoutMs div 1000;
    Ts.tv_nsec := (ATimeoutMs mod 1000) * 1000000;
    SingleCqe := nil;
    if io_uring_wait_cqe_timeout(@FRing[0], SingleCqe, @Ts) = 0 then
      Count := io_uring_peek_batch_cqe(@FRing[0], @FCQEs[0], Length(FCQEs));
  end;

  if Count = 0 then
    Exit;

  if Length(AEvents) < Integer(Count) then
    SetLength(AEvents, Count);

  OutCount := 0;
  NeedSubmit := False;
  for Idx := 0 to Integer(Count) - 1 do
  begin
    Cqe := FCQEs[Idx];
    if Cqe.user_data < 2 then
      Continue;

    Slot := Integer(Cqe.user_data) - 2;
    if (Slot < 0) or (Slot >= IOURING_MAX_SLOTS) then
      Continue;

    PReg := @FEntries[Slot];
    if PReg^.UserData = nil then
      Continue;

    AEvents[OutCount].Socket := PReg^.Socket;
    AEvents[OutCount].UserData := PReg^.UserData;
    AEvents[OutCount].CanRead := True;
    AEvents[OutCount].CanWrite := False;
    AEvents[OutCount].HasError := (Cqe.res < 0);
    AEvents[OutCount].IsHangup := (Cqe.res = 0);
    AEvents[OutCount].ErrorCode := 0;
    AEvents[OutCount].BytesTransferred := Cqe.res;

    if Cqe.res > 0 then
    begin
      NextIdx := 1 - PReg^.ActiveRecvIdx;
      PReg^.ActiveRecvIdx := NextIdx;
      PostReceive(PReg^.Socket, PReg^.BufPtr[NextIdx], PReg^.HalfSize, Pointer(NativeUInt(Cqe.user_data)));
      NeedSubmit := True;
    end;

    Inc(OutCount);
  end;

  io_uring_cq_advance(@FRing[0], Count);
  if NeedSubmit then
    io_uring_submit(@FRing[0]);
  Result := OutCount;
{$ENDIF}
end;

function TLinuxIOUringBackend.PollDirect(ATimeoutMs: Integer; AOnFastRead: TIOFastReadProc; AOnDisconnect: TIOCloseCallback): Integer;
{$IFDEF LINUX}
var
  Count: Cardinal;
  Idx: Integer;
  PReg: PIoUringSocketReg;
  Conn: TIOConnection;
  Cqe: Pio_uring_cqe;
  SingleCqe: Pointer;
  Ts: Tkernel_timespec;
  NeedSubmit: Boolean;
  Spin: Integer;
  Slot: Integer;
  NextIdx: Integer;
  RecvPtr: Pointer;
  DispatchBatch: array[0..127] of TIoUringDispatchItem;
  BatchCount: Integer;
{$ENDIF}
begin
  Result := 0;
{$IFDEF LINUX}
  if not FInitialized then
    Exit;

  Count := io_uring_peek_batch_cqe(@FRing[0], @FCQEs[0], Length(FCQEs));
  if (Count = 0) and (ATimeoutMs > 0) then
  begin
    Ts.tv_sec := ATimeoutMs div 1000;
    Ts.tv_nsec := (ATimeoutMs mod 1000) * 1000000;
    SingleCqe := nil;
    if io_uring_wait_cqe_timeout(@FRing[0], SingleCqe, @Ts) = 0 then
      Count := io_uring_peek_batch_cqe(@FRing[0], @FCQEs[0], Length(FCQEs));
  end;

  while Count > 0 do
  begin
    NeedSubmit := False;
    BatchCount := 0;
    for Idx := 0 to Integer(Count) - 1 do
    begin
      Cqe := FCQEs[Idx];
      if Cqe.user_data < 2 then
        Continue;

      Slot := Integer(Cqe.user_data) - 2;
      if (Slot < 0) or (Slot >= IOURING_MAX_SLOTS) then
        Continue;

      PReg := @FEntries[Slot];
      if PReg^.UserData = nil then
        Continue;

      Conn := TIOConnection(PReg^.UserData);
      if Cqe.res <= 0 then
      begin
        PReg^.UserData := nil;
        if Assigned(AOnDisconnect) and (Conn <> nil) then
          AOnDisconnect(Conn, drClientClose);
        Continue;
      end;

      RecvPtr := PReg^.BufPtr[PReg^.ActiveRecvIdx];
      NextIdx := 1 - PReg^.ActiveRecvIdx;
      PReg^.ActiveRecvIdx := NextIdx;
      PostReceive(PReg^.Socket, PReg^.BufPtr[NextIdx], PReg^.HalfSize, Pointer(NativeUInt(Cqe.user_data)));
      NeedSubmit := True;

      DispatchBatch[BatchCount].Conn := Conn;
      DispatchBatch[BatchCount].RecvPtr := RecvPtr;
      DispatchBatch[BatchCount].Bytes := Cqe.res;
      Inc(BatchCount);
    end;

    io_uring_cq_advance(@FRing[0], Count);
    if NeedSubmit then
      io_uring_submit(@FRing[0]);

    for Idx := 0 to BatchCount - 1 do
    begin
      if Assigned(AOnFastRead) and (DispatchBatch[Idx].Conn <> nil) then
        AOnFastRead(DispatchBatch[Idx].Conn, DispatchBatch[Idx].RecvPtr, DispatchBatch[Idx].Bytes);
      Inc(Result);
    end;

    Spin := 0;
    while Spin < 32 do
    begin
      IoPause;
      Count := io_uring_peek_batch_cqe(@FRing[0], @FCQEs[0], Length(FCQEs));
      if Count > 0 then
        Break;
      Inc(Spin);
    end;
  end;
{$ENDIF}
end;

function TLinuxIOUringBackend.WakeUp: Boolean;
begin
  Result := True;
end;

function TLinuxIOUringBackend.CloseSocket(ASocket: TIOSocket): Boolean;
begin
  UnregisterSocket(ASocket);
{$IFDEF LINUX}
  Result := (fpClose(ASocket) = 0);
{$ELSE}
  Result := True;
{$ENDIF}
end;

function TLinuxIOUringBackend.SetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean): Boolean;
{$IFDEF LINUX}
var
  Flags: Integer;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  Flags := fpFcntl(ASocket, F_GETFL, 0);
  if Flags < 0 then
    Exit;
  if ANonBlocking then
    Flags := Flags or O_NONBLOCK
  else
    Flags := Flags and (not O_NONBLOCK);
  Result := (fpFcntl(ASocket, F_SETFL, Flags) = 0);
end;
{$ELSE}
begin
  Result := True;
end;
{$ENDIF}

function TLinuxIOUringBackend.SetTcpNoDelay(ASocket: TIOSocket; ANoDelay: Boolean): Boolean;
{$IFDEF LINUX}
var
  OptVal: Integer;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  if ANoDelay then
    OptVal := 1
  else
    OptVal := 0;
  Result := (fpsetsockopt(ASocket, IPPROTO_TCP, TCP_NODELAY, @OptVal, SizeOf(OptVal)) = 0);
end;
{$ELSE}
begin
  Result := True;
end;
{$ENDIF}

function TLinuxIOUringBackend.Send(ASocket: TIOSocket; AData: Pointer; ALength: Integer): Integer;
begin
  Result := IoSend(ASocket, PByte(AData)^, ALength, 0);
end;

function TLinuxIOUringBackend.GetBackendName: string;
begin
  Result := 'Linux io_uring Backend';
end;

end.
