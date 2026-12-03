{
  MIT License

  Copyright (c) 2026 GECKO-71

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

unit WebTransport.Session;

{$I GPlatform.inc}
{$ALIGN 8}
{$MINENUMSIZE 4}

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
  System.SysUtils,
  System.SyncObjs,
{$ELSE}
  SysUtils,
  SyncObjs,
{$ENDIF}
  MsQuic.Types,
  MsQuic.ApiTable,
  MsQuic.Errors,
  Quic.Server,
  Http3.Frames,
  WebTransport.Types;

function AllocWTSendContext(ConnCtx: PConnectionContext; Size: Integer): PQuicSendContext;
procedure FreeWTSendContextOnError(SendCtx: PQuicSendContext);
procedure WTSendConnect200(Api: PQuicApiTable; ConnCtx: Pointer; Stream: HQUIC; SessionId: TWTSessionId; IncludeDraft02: Boolean = False);
procedure WTSendOnStream(Api: PQuicApiTable; ConnCtx: Pointer; Stream: HQUIC; const Data: TBytes; CloseSend: Boolean = False);
procedure WTSendDatagram(Api: PQuicApiTable; ConnCtx: Pointer; Connection: HQUIC; const Data: TBytes); overload;
procedure WTSendDatagram(Api: PQuicApiTable; ConnCtx: Pointer; Connection: HQUIC; SessionId: TWTSessionId; const Data: TBytes); overload;
procedure WTSendDatagramPtr(Api: PQuicApiTable; ConnCtx: Pointer; Connection: HQUIC; SessionId: TWTSessionId; DataPtr: PByte; DataLen: Cardinal);
procedure WTCloseSession(Api: PQuicApiTable; Session: PWTSessionContext; ErrorCode: UInt64 = WT_SESSION_GONE);

type
  TWTSessionContextHelper = record helper for TWTSessionContext
  public
    procedure SendOnStream(Stream: HQUIC; const Data: TBytes; CloseSend: Boolean = False);
    procedure SendDatagram(const Data: TBytes);
    procedure SendDatagramPtr(DataPtr: PByte; DataLen: Cardinal);
    procedure Close(ErrorCode: UInt64 = WT_SESSION_GONE);
  end;

implementation

uses
  WebTransport.Server,
  GLogger;

function AllocWTSendContext(ConnCtx: PConnectionContext; Size: Integer): PQuicSendContext;
var
  SendCtx: PQuicSendContext;
  Svr: TQuicServer;
begin
  if Size < 0 then
    raise EArgumentOutOfRangeException.Create('Send buffer size cannot be negative');

  if (ConnCtx <> nil) and (ConnCtx.Server <> nil) then
  begin
    Svr := TQuicServer(ConnCtx.Server);
    SendCtx := Svr.AllocSendCtx;
  end
  else
  begin
    New(SendCtx);
    SendCtx.Server := nil;
  end;
  SendCtx.QuicBuffer.Length := Size;

  if Size <= 1500 then
  begin
    SendCtx.DynamicBuffer := nil;
    SendCtx.QuicBuffer.Buffer := @SendCtx.Data[0];
  end
  else
  begin
    GetMem(SendCtx.DynamicBuffer, Size);
    SendCtx.QuicBuffer.Buffer := SendCtx.DynamicBuffer;
  end;

  Result := SendCtx;
end;

procedure FreeWTSendContextOnError(SendCtx: PQuicSendContext);
var
  Svr: TQuicServer;
begin
  if SendCtx = nil then
    Exit;
  if SendCtx.Server <> nil then
  begin
    Svr := TQuicServer(SendCtx.Server);
    Svr.FreeSendCtx(SendCtx);
    Exit;
  end;

  if SendCtx.DynamicBuffer <> nil then
    FreeMem(SendCtx.DynamicBuffer);
  Dispose(SendCtx);
end;

procedure WTSendConnect200(Api: PQuicApiTable; ConnCtx: Pointer; Stream: HQUIC; SessionId: TWTSessionId; IncludeDraft02: Boolean = False);
var
  SendCtx: PQuicSendContext;
  Status: QUIC_STATUS;
  Connect200Frame: TBytes;
const
  Draft02Connect200: array[0..42] of Byte = (
    $01, $29, $00, $00, $D9, $27, $15,
    Ord('s'), Ord('e'), Ord('c'), Ord('-'), Ord('w'), Ord('e'), Ord('b'), Ord('t'), Ord('r'),
    Ord('a'), Ord('n'), Ord('s'), Ord('p'), Ord('o'), Ord('r'), Ord('t'), Ord('-'), Ord('h'),
    Ord('t'), Ord('t'), Ord('p'), Ord('3'), Ord('-'), Ord('d'), Ord('r'), Ord('a'), Ord('f'),
    Ord('t'), $07, Ord('d'), Ord('r'), Ord('a'), Ord('f'), Ord('t'), Ord('0'), Ord('2')
  );
  StandardConnect200: array[0..4] of Byte = ($01, $03, $00, $00, $D9);
begin
  if (Api = nil) or (Stream = nil) or (ConnCtx = nil) then
     Exit;

  if IncludeDraft02 then
  begin
    SetLength(Connect200Frame, Length(Draft02Connect200));
    Move(Draft02Connect200[0], Connect200Frame[0], Length(Draft02Connect200));
  end
  else
  begin
    SetLength(Connect200Frame, Length(StandardConnect200));
    Move(StandardConnect200[0], Connect200Frame[0], Length(StandardConnect200));
  end;

  SendCtx := AllocWTSendContext(PConnectionContext(ConnCtx), Length(Connect200Frame));
  Move(Connect200Frame[0], SendCtx.QuicBuffer.Buffer^, Length(Connect200Frame));

  Status := Api.StreamSend(Stream, @SendCtx.QuicBuffer, 1, QUIC_SEND_FLAG_NONE, SendCtx);
  if QuicFailed(Status) then
  begin
    FreeWTSendContextOnError(SendCtx);
  end;
end;

procedure WTSendOnStream(Api: PQuicApiTable; ConnCtx: Pointer; Stream: HQUIC; const Data: TBytes; CloseSend: Boolean = False);
var
  SendCtx: PQuicSendContext;
  SendFlags: UInt32;
  Status: QUIC_STATUS;
begin
  if (Api = nil) or (Stream = nil) or (ConnCtx = nil) or
     ((Length(Data) = 0) and (not CloseSend)) then
    Exit;

  SendCtx := AllocWTSendContext(PConnectionContext(ConnCtx), Length(Data));
  if Length(Data) > 0 then
    Move(Data[0], SendCtx.QuicBuffer.Buffer^, Length(Data));

  SendFlags := QUIC_SEND_FLAG_NONE;
  if CloseSend then
    SendFlags := QUIC_SEND_FLAG_FIN;

  Status := Api.StreamSend(Stream, @SendCtx.QuicBuffer, 1, SendFlags, SendCtx);
  if QuicFailed(Status) then
  begin
    Logger.Error(Format('[WT] WTSendOnStream StreamSend failed: 0x%x (Stream=%p)', [Status, Pointer(Stream)]));
    FreeWTSendContextOnError(SendCtx);
  end;
end;

procedure WTSendDatagram(Api: PQuicApiTable; ConnCtx: Pointer; Connection: HQUIC; SessionId: TWTSessionId; const Data: TBytes);
var
  SendCtx: PQuicSendContext;
  Status: QUIC_STATUS;
  QuarterStreamId: UInt64;
  PrefixBytes: TBytes;
  PrefixLen: Integer;
  TotalSize: Integer;
begin
  if (Api = nil) or (Connection = nil) or (ConnCtx = nil) or (Length(Data) = 0) then
    Exit;

  QuarterStreamId := SessionId shr 2;
  if QuarterStreamId < 64 then
  begin
    PrefixLen := 1;
    TotalSize := 1 + Length(Data);
    SendCtx := AllocWTSendContext(PConnectionContext(ConnCtx), TotalSize);
    SendCtx.QuicBuffer.Buffer^ := Byte(QuarterStreamId);
  end
  else
  begin
    PrefixBytes := TQuicVarInt.Encode(QuarterStreamId);
    PrefixLen := Length(PrefixBytes);
    TotalSize := PrefixLen + Length(Data);
    SendCtx := AllocWTSendContext(PConnectionContext(ConnCtx), TotalSize);
    Move(PrefixBytes[0], SendCtx.QuicBuffer.Buffer^, PrefixLen);
  end;
  Move(Data[0], (PByte(SendCtx.QuicBuffer.Buffer) + PrefixLen)^, Length(Data));

  Status := Api.DatagramSend(Connection, @SendCtx.QuicBuffer, 1, QUIC_SEND_FLAG_NONE, SendCtx);
  if QuicFailed(Status) then
  begin
    Logger.Warn('[WT] WTSendDatagram failed to send datagram (SessionId: %d, Status: 0x%x)', [SessionId, Status]);
    FreeWTSendContextOnError(SendCtx);
  end;
end;

procedure WTSendDatagram(Api: PQuicApiTable; ConnCtx: Pointer; Connection: HQUIC; const Data: TBytes);
begin
  WTSendDatagram(Api, ConnCtx, Connection, 0, Data);
end;

procedure WTSendDatagramPtr(Api: PQuicApiTable; ConnCtx: Pointer; Connection: HQUIC; SessionId: TWTSessionId; DataPtr: PByte; DataLen: Cardinal);
var
  SendCtx: PQuicSendContext;
  Status: QUIC_STATUS;
  QuarterStreamId: UInt64;
  PrefixBytes: TBytes;
  PrefixLen: Integer;
  TotalSize: Integer;
begin
  if (Api = nil) or (Connection = nil) or (ConnCtx = nil) or (DataPtr = nil) or (DataLen = 0) then
    Exit;

  QuarterStreamId := SessionId shr 2;
  if QuarterStreamId < 64 then
  begin
    PrefixLen := 1;
    TotalSize := 1 + Integer(DataLen);
    SendCtx := AllocWTSendContext(PConnectionContext(ConnCtx), TotalSize);
    SendCtx.QuicBuffer.Buffer^ := Byte(QuarterStreamId);
  end
  else
  begin
    PrefixBytes := TQuicVarInt.Encode(QuarterStreamId);
    PrefixLen := Length(PrefixBytes);
    TotalSize := PrefixLen + Integer(DataLen);
    SendCtx := AllocWTSendContext(PConnectionContext(ConnCtx), TotalSize);
    Move(PrefixBytes[0], SendCtx.QuicBuffer.Buffer^, PrefixLen);
  end;
  Move(DataPtr^, (PByte(SendCtx.QuicBuffer.Buffer) + PrefixLen)^, DataLen);

  Status := Api.DatagramSend(Connection, @SendCtx.QuicBuffer, 1, QUIC_SEND_FLAG_NONE, SendCtx);
  if QuicFailed(Status) then
  begin
    Logger.Warn('[WT] WTSendDatagramPtr failed to send datagram (SessionId: %d, Status: 0x%x)', [SessionId, Status]);
    FreeWTSendContextOnError(SendCtx);
  end;
end;

procedure WTCloseSession(Api: PQuicApiTable; Session: PWTSessionContext; ErrorCode: UInt64 = WT_SESSION_GONE);
const
  QUIC_STREAM_SHUTDOWN_FLAG_ABORT = $0006;
begin
  if (Session = nil) or (Session.ConnectStream = nil) then
    Exit;
  if (Session.Server <> nil) and (Session.Server is TWebTransportServer) then
  begin
    TWebTransportServer(Session.Server).CloseSession(Session.ConnectStream, ErrorCode);
    Session.Active := False;
  end
  else if Api <> nil then
  begin
    Api.StreamShutdown(Session.ConnectStream, QUIC_STREAM_SHUTDOWN_FLAG_ABORT, ErrorCode);
    Session.Active := False;
  end;
end;

procedure TWTSessionContextHelper.SendOnStream(Stream: HQUIC; const Data: TBytes; CloseSend: Boolean);
var
  PConn: PConnectionContext;
  Svr: TQuicServer;
begin
  PConn := PConnectionContext(ConnCtx);
  if (PConn = nil) or (PConn.Server = nil) then
     Exit;
  Svr := TQuicServer(PConn.Server);
  if (Svr.MsQuic = nil) or (Svr.MsQuic.Api = nil) then
     Exit;
  WTSendOnStream(Svr.MsQuic.Api, ConnCtx, Stream, Data, CloseSend);
end;

procedure TWTSessionContextHelper.SendDatagram(const Data: TBytes);
var
  PConn: PConnectionContext;
  Svr: TQuicServer;
begin
  PConn := PConnectionContext(ConnCtx);
  if (PConn = nil) or (PConn.Server = nil) then
    Exit;
  Svr := TQuicServer(PConn.Server);
  if (Svr.MsQuic = nil) or (Svr.MsQuic.Api = nil) then
    Exit;
  WTSendDatagram(Svr.MsQuic.Api, ConnCtx, Connection, StreamId, Data);
end;

procedure TWTSessionContextHelper.SendDatagramPtr(DataPtr: PByte; DataLen: Cardinal);
var
  PConn: PConnectionContext;
  Svr: TQuicServer;
begin
  PConn := PConnectionContext(ConnCtx);
  if (PConn = nil) or (PConn.Server = nil) then
    Exit;
  Svr := TQuicServer(PConn.Server);
  if (Svr.MsQuic = nil) or (Svr.MsQuic.Api = nil) then
    Exit;
  WTSendDatagramPtr(Svr.MsQuic.Api, ConnCtx, Connection, StreamId, DataPtr, DataLen);
end;

procedure TWTSessionContextHelper.Close(ErrorCode: UInt64);
var
  PConn: PConnectionContext;
  Svr: TQuicServer;
begin
  PConn := PConnectionContext(ConnCtx);
  if (PConn = nil) or (PConn.Server = nil) then
     Exit;
  Svr := TQuicServer(PConn.Server);
  if (Svr.MsQuic = nil) or (Svr.MsQuic.Api = nil) then
     Exit;
  WTCloseSession(Svr.MsQuic.Api, @Self, ErrorCode);
end;

end.
