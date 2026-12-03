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
unit PortableIO.Connection;

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
{$ENDIF}
{$IFDEF FPC}
  SysUtils,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Generics.Collections,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net,
  PortableIO.SendQueue;

type
  TIOConnection = class;
  TIOConnectionList = TList<TIOConnection>;
  TIOFastReadProc = procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
  TIOCloseCallback = procedure(AConnection: TIOConnection; AReason: TIODisconnectReason) of object;
  TIODrainEvent = procedure(Sender: TObject; AConnection: TIOConnection) of object;
  TIOFlushCorkProc = function(AConnection: TIOConnection; const AData: Pointer; ALength: Integer): Boolean of object;

  TIOConnection = class
  private
    FSocket: TIOSocket;
    FRemoteEndpoint: TIOEndpoint;
    FLocalEndpoint: TIOEndpoint;
    FState: TIOConnectionState;
    FConnectionId: UInt64;
    FCloseAfterSend: Boolean;
    FFlushCorkHandler: TIOFlushCorkProc;
    FRecvBuffer: TBytes;
    FRecvBufferPtr: Pointer;
    FRecvBufferSize: Integer;
    FSendQueue: TIOSendQueue;
    FLastActivityTick: UInt64;
    FLastScheduledTick: UInt64;
    FKeepAliveRequestsCount: Integer;
    FUserData: Pointer;
    FOwnerService: Pointer;
    FTimerPrev: TIOConnection;
    FTimerNext: TIOConnection;
    FTimerSlot: Integer;
    FTimerExpireTick: UInt64;
    FBackendContext: Pointer;
    FHasPendingSend: Boolean;
    FIsCongested: Boolean;
    FOnDrain: TIODrainEvent;
    FCorked: Boolean;
    FCorkBuffer: TBytes;
    FCorkLength: Integer;
    function GetPendingSendBytes: Int64;
    function GetHighWatermark: Int64;
    procedure SetHighWatermark(AValue: Int64);
    function GetLowWatermark: Int64;
    procedure SetLowWatermark(AValue: Int64);
    function GetIsCongested: Boolean;
  public
    constructor Create(ASocket: TIOSocket; const ARemote: TIOEndpoint; const ALocal: TIOEndpoint; ABufferSize: Integer = DEFAULT_IO_BUFFER_SIZE);
    destructor Destroy; override;

    procedure UpdateActivity;
    procedure UpdateActivityWithTick(ATick: UInt64);
    function ShouldRescheduleTimer(ANowTick: UInt64; AIntervalMs: Cardinal = 1000): Boolean;
    function IsTimedOut(ANowTick: UInt64; ATimeoutMs: Cardinal): Boolean;
    function EnqueueSend(const AData: Pointer; ALength: Integer): Boolean;
    function EnqueueSendBytes(const ABytes: TBytes): Boolean;
    function DrainSend(var ATotalSent: Integer; var AIsBlocked: Boolean): Boolean;
    procedure NotifySendConsumed(ABytesConsumed: Integer);
    function HasPendingSend: Boolean;

    procedure Cork;
    function Uncork: Boolean;
    function WriteCorked(const AData: Pointer; ALength: Integer): Boolean;
    function FlushCork: Boolean;

    property Socket: TIOSocket read FSocket;
    property RemoteEndpoint: TIOEndpoint read FRemoteEndpoint;
    property LocalEndpoint: TIOEndpoint read FLocalEndpoint;
    property State: TIOConnectionState read FState write FState;
    property RecvBuffer: TBytes read FRecvBuffer;
    property RecvBufferPtr: Pointer read FRecvBufferPtr;
    property RecvBufferSize: Integer read FRecvBufferSize;
    property SendQueue: TIOSendQueue read FSendQueue;
    property PendingSendBytes: Int64 read GetPendingSendBytes;
    property HighWatermark: Int64 read GetHighWatermark write SetHighWatermark;
    property LowWatermark: Int64 read GetLowWatermark write SetLowWatermark;
    property IsCongested: Boolean read GetIsCongested;
    property OnDrain: TIODrainEvent read FOnDrain write FOnDrain;
    property Corked: Boolean read FCorked;
    property CorkLength: Integer read FCorkLength;
    property LastActivityTick: UInt64 read FLastActivityTick write FLastActivityTick;
    property LastScheduledTick: UInt64 read FLastScheduledTick write FLastScheduledTick;
    property KeepAliveRequestsCount: Integer read FKeepAliveRequestsCount write FKeepAliveRequestsCount;
    property UserData: Pointer read FUserData write FUserData;
    property OwnerService: Pointer read FOwnerService write FOwnerService;
    property TimerPrev: TIOConnection read FTimerPrev write FTimerPrev;
    property TimerNext: TIOConnection read FTimerNext write FTimerNext;
    property TimerSlot: Integer read FTimerSlot write FTimerSlot;
    property TimerExpireTick: UInt64 read FTimerExpireTick write FTimerExpireTick;
    property BackendContext: Pointer read FBackendContext write FBackendContext;
    property ConnectionId: UInt64 read FConnectionId;
    property CloseAfterSend: Boolean read FCloseAfterSend write FCloseAfterSend;
    property FlushCorkHandler: TIOFlushCorkProc read FFlushCorkHandler write FFlushCorkHandler;
  end;

var
  GNextConnectionId: Int64 = 0;

implementation

constructor TIOConnection.Create(ASocket: TIOSocket; const ARemote: TIOEndpoint; const ALocal: TIOEndpoint; ABufferSize: Integer);
begin
  inherited Create;
  FSocket := ASocket;
  FRemoteEndpoint := ARemote;
  FLocalEndpoint := ALocal;
  FState := csConnected;
  FConnectionId := UInt64(AtomicIncrement(GNextConnectionId));
  FCloseAfterSend := False;
  FFlushCorkHandler := nil;
  FRecvBufferSize := ABufferSize;
  if FRecvBufferSize > 0 then
  begin
    SetLength(FRecvBuffer, FRecvBufferSize);
    FRecvBufferPtr := @FRecvBuffer[0];
  end
  else
  begin
    SetLength(FRecvBuffer, 0);
    FRecvBufferPtr := nil;
  end;
  FSendQueue := TIOSendQueue.Create;
  FLastActivityTick := IoGetTickCount64;
  FLastScheduledTick := FLastActivityTick;
  FKeepAliveRequestsCount := 0;
  FUserData := nil;
  FOwnerService := nil;
  FTimerPrev := nil;
  FTimerNext := nil;
  FTimerSlot := -1;
  FTimerExpireTick := 0;
  FBackendContext := nil;
  FHasPendingSend := False;
  FIsCongested := False;
  FOnDrain := nil;
  FCorked := False;
  FCorkLength := 0;
  SetLength(FCorkBuffer, 0);
end;

destructor TIOConnection.Destroy;
begin
  if Assigned(FSendQueue) then
    FreeAndNil(FSendQueue);
  SetLength(FRecvBuffer, 0);
  SetLength(FCorkBuffer, 0);
  inherited Destroy;
end;

procedure TIOConnection.UpdateActivity;
begin
  FLastActivityTick := IoGetTickCount64;
end;

procedure TIOConnection.UpdateActivityWithTick(ATick: UInt64);
begin
  FLastActivityTick := ATick;
end;

function TIOConnection.ShouldRescheduleTimer(ANowTick: UInt64; AIntervalMs: Cardinal): Boolean;
begin
  Result := (ANowTick >= FLastScheduledTick) and ((ANowTick - FLastScheduledTick) >= AIntervalMs);
end;

function TIOConnection.IsTimedOut(ANowTick: UInt64; ATimeoutMs: Cardinal): Boolean;
begin
  Result := (ATimeoutMs > 0) and (ANowTick >= FLastActivityTick) and ((ANowTick - FLastActivityTick) > ATimeoutMs);
end;

function TIOConnection.EnqueueSend(const AData: Pointer; ALength: Integer): Boolean;
begin
  if FIsCongested then
  begin
    Result := False;
    Exit;
  end;

  Result := FSendQueue.Enqueue(AData, ALength);
  if Result then
  begin
    FHasPendingSend := True;
    if (HighWatermark > 0) and (PendingSendBytes >= HighWatermark) then
      FIsCongested := True;
  end
  else
  begin
    if (HighWatermark > 0) and (PendingSendBytes + ALength > HighWatermark) then
      FIsCongested := True;
  end;
end;

function TIOConnection.EnqueueSendBytes(const ABytes: TBytes): Boolean;
var
  Len: Integer;
begin
  Len := Length(ABytes);
  if Len = 0 then
  begin
    Result := False;
    Exit;
  end;

  if FIsCongested then
  begin
    Result := False;
    Exit;
  end;

  Result := FSendQueue.EnqueueBytes(ABytes);
  if Result then
  begin
    FHasPendingSend := True;
    if (HighWatermark > 0) and (PendingSendBytes >= HighWatermark) then
      FIsCongested := True;
  end
  else
  begin
    if (HighWatermark > 0) and (PendingSendBytes + Len > HighWatermark) then
      FIsCongested := True;
  end;
end;

function TIOConnection.DrainSend(var ATotalSent: Integer; var AIsBlocked: Boolean): Boolean;
var
  WasCongested: Boolean;
begin
  WasCongested := FIsCongested;
  Result := FSendQueue.Drain(FSocket, ATotalSent, AIsBlocked);
  FHasPendingSend := not FSendQueue.IsEmpty;
  if ATotalSent > 0 then
    UpdateActivity;

  if WasCongested and (PendingSendBytes <= LowWatermark) then
  begin
    FIsCongested := False;
    if Assigned(FOnDrain) then
      FOnDrain(Self, Self);
  end;
end;

procedure TIOConnection.NotifySendConsumed(ABytesConsumed: Integer);
var
  WasCongested: Boolean;
begin
  WasCongested := FIsCongested;
  FSendQueue.Consume(ABytesConsumed);
  FHasPendingSend := not FSendQueue.IsEmpty;
  if ABytesConsumed > 0 then
    UpdateActivity;

  if WasCongested and (PendingSendBytes <= LowWatermark) then
  begin
    FIsCongested := False;
    if Assigned(FOnDrain) then
      FOnDrain(Self, Self);
  end;
end;

function TIOConnection.HasPendingSend: Boolean;
begin
  Result := FHasPendingSend;
end;

procedure TIOConnection.Cork;
begin
  FCorked := True;
  if Length(FCorkBuffer) = 0 then
    SetLength(FCorkBuffer, 16384);
end;

function TIOConnection.WriteCorked(const AData: Pointer; ALength: Integer): Boolean;
var
  NewLen: Integer;
begin
  Result := False;
  if (AData = nil) or (ALength <= 0) then
    Exit;

  if not FCorked then
    Exit;

  NewLen := FCorkLength + ALength;
  if NewLen > Length(FCorkBuffer) then
  begin
    if not FlushCork then
      Exit;
    if ALength > Length(FCorkBuffer) then
      SetLength(FCorkBuffer, ALength * 2);
  end;

  Move(AData^, FCorkBuffer[FCorkLength], ALength);
  Inc(FCorkLength, ALength);
  Result := True;
end;

function TIOConnection.FlushCork: Boolean;
var
  TotalSent: Integer;
  Err: Integer;
  P: PByte;
  Remaining: Integer;
  PendingLen: Integer;
  WasCorked: Boolean;
begin
  Result := True;
  if FCorkLength = 0 then
    Exit;

  if Assigned(FFlushCorkHandler) then
  begin
    PendingLen := FCorkLength;
    FCorkLength := 0;
    WasCorked := FCorked;
    FCorked := False;
    try
      Result := FFlushCorkHandler(Self, @FCorkBuffer[0], PendingLen);
    finally
      FCorked := WasCorked;
    end;
    Exit;
  end;

  if not HasPendingSend then
  begin
    TotalSent := IoSend(FSocket, FCorkBuffer[0], FCorkLength, 0);
    if TotalSent = FCorkLength then
    begin
      FCorkLength := 0;
      UpdateActivity;
      Exit;
    end
    else if TotalSent > 0 then
    begin
      UpdateActivity;
      Remaining := FCorkLength - TotalSent;
      P := @FCorkBuffer[0];
      Inc(P, TotalSent);
      Result := EnqueueSend(P, Remaining);
      FCorkLength := 0;
      Exit;
    end
    else
    begin
      Err := IoGetLastError;
      if Err = IO_EWOULDBLOCK then
      begin
        Result := EnqueueSend(@FCorkBuffer[0], FCorkLength);
        FCorkLength := 0;
        Exit;
      end
      else
      begin
        FCorkLength := 0;
        Result := False;
        Exit;
      end;
    end;
  end
  else
  begin
    Result := EnqueueSend(@FCorkBuffer[0], FCorkLength);
    FCorkLength := 0;
  end;
end;

function TIOConnection.Uncork: Boolean;
begin
  Result := FlushCork;
  FCorked := False;
end;

function TIOConnection.GetPendingSendBytes: Int64;
begin
  if Assigned(FSendQueue) then
    Result := FSendQueue.PendingBytes
  else
    Result := 0;
end;

function TIOConnection.GetHighWatermark: Int64;
begin
  if Assigned(FSendQueue) then
    Result := FSendQueue.HighWatermark
  else
    Result := 0;
end;

procedure TIOConnection.SetHighWatermark(AValue: Int64);
begin
  if Assigned(FSendQueue) then
    FSendQueue.HighWatermark := AValue;
end;

function TIOConnection.GetLowWatermark: Int64;
begin
  if Assigned(FSendQueue) then
    Result := FSendQueue.LowWatermark
  else
    Result := 0;
end;

procedure TIOConnection.SetLowWatermark(AValue: Int64);
begin
  if Assigned(FSendQueue) then
    FSendQueue.LowWatermark := AValue;
end;

function TIOConnection.GetIsCongested: Boolean;
begin
  Result := FIsCongested;
end;

end.
