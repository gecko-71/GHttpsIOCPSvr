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

unit Http3.Server;

{$I GPlatform.inc}
{$ALIGN 8}
{$MINENUMSIZE 4}

{$POINTERMATH ON}

interface

uses
{$IFDEF MSWINDOWS}
  System.SysUtils,
  System.Classes,
  System.SyncObjs,
  System.Generics.Collections,
  Winapi.Windows,
{$ELSE}
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
{$ENDIF}
  Quic.Server,
  MsQuic.Types,
  MsQuic.Errors,
  Http3.Connection,
  Http3.Frames,
  Http3.Types,
  WebTransport.Types,
  WebTransport.Server,
  LsQpack.Loader,
  GLogger,
{$IFDEF MSWINDOWS}
  System.StrUtils,
{$ELSE}
  StrUtils,
{$ENDIF}
  GRequest;

type
  THttp3HttpRequestEvent = procedure(
    Sender: TObject;
    const AMethod, APath, ARemoteIP: string;
    const AHeaders: TArray<TPair<string, string>>;
    const ABody: TBytes;
    const AClientCert: TGClientCertInfo;
    out AStatusCode: Integer;
    out AContentType: string;
    out AResponseBody: TBytes;
    out AExtraHeaders: TArray<TPair<string, string>>
  ) of object;

  THttp3Server = class
  private
    FQuicServer: TQuicServer;
    FQpackLoader: TLsQpackLoader;
    FWebTransport: TWebTransportServer;
    FOnHttpRequest: THttp3HttpRequestEvent;
    FSettingMaxFieldSectionSize: UInt64;
    FSettingQpackMaxTableCapacity: UInt64;
    FSettingQpackBlockedStreams: UInt64;
    FMaxRequestBodySize: Int64;
    FEnableDemoEndpoints: Boolean;
    procedure CloseConnectionWithError(Conn: HQUIC; ErrorCode: UInt64);
    procedure ConfigureQpack(ConnCtx: PConnectionContext; H3State: THttp3ConnectionState);
    procedure OnConnectionOpened(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext; const NegotiatedAlpn: AnsiString);
    procedure OnConnectionClosed(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext);
    procedure OnPeerStreamStarted(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext; StreamFlags: UInt32);
    procedure OnStreamReceive(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext; const Buffers: PQUIC_BUFFER; BufferCount: Cardinal; Flags: QUIC_RECEIVE_FLAGS);
    procedure OnStreamClosed(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext);
    procedure OnDatagramReceived(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext; const Buffer: PByte; BufferLength: Cardinal);
    procedure SendResponse(H3State: THttp3ConnectionState; StreamState: THttp3StreamState; ConnCtx: PConnectionContext; StatusCode: Integer; const ContentType: string; const BodyData: TBytes; const ExtraHeaders: TArray<TPair<string, string>> = nil);
    procedure SendHelloWorldResponse(H3State: THttp3ConnectionState; StreamState: THttp3StreamState; ConnCtx: PConnectionContext);
  public
    constructor Create(const CertHashHex, CertStoreName, CertSubjectName: string; ServerCertStore: HCERTSTORE = nil);
    destructor Destroy; override;
    procedure Start(Port: Word = 4433);
    procedure Stop;

    procedure EnableWebTransport;
    procedure ConfigureSettings(AMaxFieldSectionSize, AQpackMaxTableCapacity, AQpackBlockedStreams: UInt64);
    property WebTransport: TWebTransportServer read FWebTransport;
    property OnHttpRequest: THttp3HttpRequestEvent read FOnHttpRequest write FOnHttpRequest;
    property SettingMaxFieldSectionSize: UInt64 read FSettingMaxFieldSectionSize write FSettingMaxFieldSectionSize;
    property SettingQpackMaxTableCapacity: UInt64 read FSettingQpackMaxTableCapacity write FSettingQpackMaxTableCapacity;
    property SettingQpackBlockedStreams: UInt64 read FSettingQpackBlockedStreams write FSettingQpackBlockedStreams;
    property MaxRequestBodySize: Int64 read FMaxRequestBodySize write FMaxRequestBodySize;
    property EnableDemoEndpoints: Boolean read FEnableDemoEndpoints write FEnableDemoEndpoints;
    property QuicServer: TQuicServer read FQuicServer;
  end;

implementation

const
  QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL = 1;
  QUIC_STREAM_START_FLAG_NONE = 0;

constructor THttp3Server.Create(const CertHashHex, CertStoreName, CertSubjectName: string; ServerCertStore: HCERTSTORE);
begin
  inherited Create;
  FQpackLoader := TLsQpackLoader.Create('ls-qpack.dll');
  FQpackLoader.Start;
  Logger.Info('[HTTP/3] ls-qpack.dll loaded successfully.');
  Logger.Info('Initializing THttp3Server...');
  FSettingMaxFieldSectionSize := 32768;
  FSettingQpackMaxTableCapacity := 4096;
  FSettingQpackBlockedStreams := 100;
  FMaxRequestBodySize := 10 * 1024 * 1024;
  FEnableDemoEndpoints := False;
  FQuicServer := TQuicServer.Create(CertHashHex, CertStoreName, ServerCertStore, CertSubjectName);
  FQuicServer.AlpnProtocol := HTTP3_ALPN_H3;
  FQuicServer.OnConnectionOpened := OnConnectionOpened;
  FQuicServer.OnConnectionClosed := OnConnectionClosed;
  FQuicServer.OnPeerStreamStarted := OnPeerStreamStarted;
  FQuicServer.OnStreamReceive := OnStreamReceive;
  FQuicServer.OnStreamClosed := OnStreamClosed;
end;

procedure THttp3Server.CloseConnectionWithError(Conn: HQUIC; ErrorCode: UInt64);
const
  QUIC_CONNECTION_SHUTDOWN_FLAG_NONE = 0;
begin
  if (Conn <> nil) and Assigned(FQuicServer) and Assigned(FQuicServer.MsQuic) and Assigned(FQuicServer.MsQuic.Api) then
  begin
    try
      FQuicServer.MsQuic.Api.ConnectionShutdown(Conn, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, ErrorCode);
    except
      on E: Exception do
        Logger.Error('[HTTP/3] Error in ConnectionShutdown: %s', [{$IFDEF FPC}string(E.Message){$ELSE}E.Message{$ENDIF}]);
    end;
  end;
end;

destructor THttp3Server.Destroy;
begin
  Stop;
  FreeAndNil(FWebTransport);
  FreeAndNil(FQuicServer);
  FreeAndNil(FQpackLoader);
  inherited Destroy;
end;

procedure THttp3Server.EnableWebTransport;
begin
  if Assigned(FWebTransport) then Exit;
  FWebTransport := TWebTransportServer.Create;
  if (FQuicServer <> nil) and (FQuicServer.MsQuic <> nil) then
    FWebTransport.Api := FQuicServer.MsQuic.Api;

  FQuicServer.OnDatagramReceived := OnDatagramReceived;
end;

procedure THttp3Server.ConfigureSettings(AMaxFieldSectionSize, AQpackMaxTableCapacity, AQpackBlockedStreams: UInt64);
begin
  FSettingMaxFieldSectionSize := AMaxFieldSectionSize;
  FSettingQpackMaxTableCapacity := AQpackMaxTableCapacity;
  FSettingQpackBlockedStreams := AQpackBlockedStreams;
end;

procedure THttp3Server.OnDatagramReceived(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext; const Buffer: PByte; BufferLength: Cardinal);
begin
  if not Assigned(FWebTransport) then
    Exit;
  if (Buffer = nil) or (BufferLength = 0) then
    Exit;
  FWebTransport.HandleDatagramPtr(Connection, Buffer, BufferLength);
end;

procedure THttp3Server.ConfigureQpack(ConnCtx: PConnectionContext; H3State: THttp3ConnectionState);
var
  Stream: HQUIC;
  SettingsFrame: TBytes;
  VarIntSettingId, VarIntSettingVal: TBytes;
  VarIntStreamType, VarIntFrameType, VarIntFrameLen: TBytes;
  Status: QUIC_STATUS;
  SendCtx: PQuicSendContext;
begin
  Status := FQuicServer.MsQuic.Api.StreamOpen(ConnCtx.Connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, @TQuicServer.StreamCallback, ConnCtx, Stream);
  if QuicFailed(Status) then
  begin
    Logger.Error('[HTTP/3] Failed to open Control Stream (Status: %x)', [Status]);
    Exit;
  end;
  H3State.ControlStream := Stream;
  VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_MAX_FIELD_SECTION_SIZE);
  VarIntSettingVal := TQuicVarInt.Encode(FSettingMaxFieldSectionSize);
  SettingsFrame := VarIntSettingId + VarIntSettingVal;
  VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_QPACK_MAX_TABLE_CAPACITY);
  VarIntSettingVal := TQuicVarInt.Encode(FSettingQpackMaxTableCapacity);
  SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;
  VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_QPACK_BLOCKED_STREAMS);
  VarIntSettingVal := TQuicVarInt.Encode(FSettingQpackBlockedStreams);
  SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

  if Assigned(FWebTransport) then
  begin
    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_ENABLE_CONNECT_PROTOCOL);
    VarIntSettingVal := TQuicVarInt.Encode(1);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_H3_DATAGRAM);
    VarIntSettingVal := TQuicVarInt.Encode(1);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_ENABLE_WEBTRANSPORT_DRAFT02);
    VarIntSettingVal := TQuicVarInt.Encode(1);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_WT_INITIAL_MAX_DATA);
    VarIntSettingVal := TQuicVarInt.Encode(16777216);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_WT_INITIAL_MAX_STREAMS_UNI);
    VarIntSettingVal := TQuicVarInt.Encode(1000);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_WT_INITIAL_MAX_STREAMS_BIDI);
    VarIntSettingVal := TQuicVarInt.Encode(1000);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;

    VarIntSettingId := TQuicVarInt.Encode(HTTP3_SETTING_WT_MAX_SESSIONS);
    VarIntSettingVal := TQuicVarInt.Encode(16);
    SettingsFrame := SettingsFrame + VarIntSettingId + VarIntSettingVal;
  end;

  VarIntFrameType := TQuicVarInt.Encode(HTTP3_FRAME_SETTINGS);
  VarIntFrameLen := TQuicVarInt.Encode(Length(SettingsFrame));
  VarIntStreamType := TQuicVarInt.Encode(HTTP3_STREAM_TYPE_CONTROL);
  SettingsFrame := VarIntStreamType + VarIntFrameType + VarIntFrameLen + SettingsFrame;
  Status := FQuicServer.MsQuic.Api.StreamStart(Stream, QUIC_STREAM_START_FLAG_NONE);
  if QuicSucceeded(Status) then
  begin
    SendCtx := FQuicServer.AllocSendCtx;
    Move(SettingsFrame[0], SendCtx.Data[0], Length(SettingsFrame));
    SendCtx.QuicBuffer.Length := Length(SettingsFrame);
    SendCtx.QuicBuffer.Buffer := @SendCtx.Data[0];

    Status := FQuicServer.MsQuic.Api.StreamSend(Stream, @SendCtx.QuicBuffer, 1, QUIC_SEND_FLAG_NONE, SendCtx);
    if QuicFailed(Status) then
      FQuicServer.FreeSendCtx(SendCtx);
  end;

  Status := FQuicServer.MsQuic.Api.StreamOpen(ConnCtx.Connection,
                                QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL,
                                @TQuicServer.StreamCallback,
                                ConnCtx, Stream);
  if QuicSucceeded(Status) then
  begin
    H3State.QpackEncoderStream := Stream;
    VarIntStreamType := TQuicVarInt.Encode(HTTP3_STREAM_TYPE_QPACK_ENCODER);
    Status := FQuicServer.MsQuic.Api.StreamStart(Stream,
                            QUIC_STREAM_START_FLAG_NONE);
    if QuicSucceeded(Status) then
    begin
      SendCtx := FQuicServer.AllocSendCtx;
      Move(VarIntStreamType[0], SendCtx.Data[0], Length(VarIntStreamType));
      SendCtx.QuicBuffer.Length := Length(VarIntStreamType);
      SendCtx.QuicBuffer.Buffer := @SendCtx.Data[0];

      if QuicFailed(FQuicServer.MsQuic.Api.StreamSend(Stream,
                                 @SendCtx.QuicBuffer,
                                 1,
                                 QUIC_SEND_FLAG_NONE, SendCtx)) then
        FQuicServer.FreeSendCtx(SendCtx);
    end;
  end;

  Status := FQuicServer.MsQuic.Api.StreamOpen(ConnCtx.Connection,
                            QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL,
                            @TQuicServer.StreamCallback,
                            ConnCtx, Stream);
  if QuicSucceeded(Status) then
  begin
    H3State.QpackDecoderStream := Stream;
    VarIntStreamType := TQuicVarInt.Encode(HTTP3_STREAM_TYPE_QPACK_DECODER);
    Status := FQuicServer.MsQuic.Api.StreamStart(Stream, QUIC_STREAM_START_FLAG_NONE);
    if QuicSucceeded(Status) then
    begin
      SendCtx := FQuicServer.AllocSendCtx;
      Move(VarIntStreamType[0], SendCtx.Data[0], Length(VarIntStreamType));
      SendCtx.QuicBuffer.Length := Length(VarIntStreamType);
      SendCtx.QuicBuffer.Buffer := @SendCtx.Data[0];

      if QuicFailed(FQuicServer.MsQuic.Api.StreamSend(Stream,
                         @SendCtx.QuicBuffer, 1,
                         QUIC_SEND_FLAG_NONE, SendCtx)) then
        FQuicServer.FreeSendCtx(SendCtx);
    end;
  end;
end;

procedure THttp3Server.OnConnectionOpened(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext; const NegotiatedAlpn: AnsiString);
var
  H3State: THttp3ConnectionState;
begin
  if (NegotiatedAlpn <> AnsiString(HTTP3_ALPN_H3)) and (NegotiatedAlpn <> AnsiString(FQuicServer.AlpnProtocol)) and (Length(NegotiatedAlpn) > 0) then
     Exit;

  if Assigned(FWebTransport) and (FQuicServer <> nil) and (FQuicServer.MsQuic <> nil) then
    FWebTransport.Api := FQuicServer.MsQuic.Api;

  H3State := THttp3ConnectionState.Create(FQuicServer.MsQuic.Api, Connection);
  ConnCtx.AppContext := H3State;
  ConfigureQpack(ConnCtx, H3State);
end;

procedure THttp3Server.OnConnectionClosed(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext);
var
  H3State: THttp3ConnectionState;
begin
  if Assigned(FWebTransport) then
    FWebTransport.HandleConnectionClosed(Connection);

  if ConnCtx.AppContext <> nil then
  begin
    H3State := THttp3ConnectionState(ConnCtx.AppContext);
    H3State.Free;
    ConnCtx.AppContext := nil;
  end;
end;

procedure THttp3Server.OnPeerStreamStarted(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext; StreamFlags: UInt32);
var
  H3State: THttp3ConnectionState;
  StreamState: THttp3StreamState;
  IsBidirectional: Boolean;
begin
  if ConnCtx.AppContext <> nil then
  begin
    H3State := THttp3ConnectionState(ConnCtx.AppContext);
    IsBidirectional := (StreamFlags and QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL) = 0;
    StreamState := THttp3StreamState.Create(Stream, IsBidirectional);
    H3State.Lock.Enter;
    try
      H3State.Streams.AddOrSetValue(Stream, StreamState);
    finally
      H3State.Lock.Leave;
    end;

    if Assigned(FWebTransport) then
      FWebTransport.HandleNewStream(Connection, Stream, IsBidirectional);
  end;
end;

procedure THttp3Server.OnStreamClosed(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext);
var
  H3State: THttp3ConnectionState;
  StreamId: UInt64;
  StreamIdSize: UInt32;
begin

  if Assigned(FWebTransport) then
    FWebTransport.HandleStreamClosed(Stream);

  if ConnCtx.AppContext <> nil then
  begin
    H3State := THttp3ConnectionState(ConnCtx.AppContext);
    if H3State.ControlStream = Stream then H3State.ControlStream := nil;
    if H3State.QpackEncoderStream = Stream then H3State.QpackEncoderStream := nil;
    if H3State.QpackDecoderStream = Stream then H3State.QpackDecoderStream := nil;

    StreamIdSize := SizeOf(StreamId);
    StreamId := 0;
    if (FQuicServer <> nil) and (FQuicServer.MsQuic <> nil) and (FQuicServer.MsQuic.Api <> nil) then
    begin
      if QuicFailed(FQuicServer.MsQuic.Api.GetParam(Stream, $08000000, StreamIdSize, @StreamId)) then
        StreamId := UInt64(Stream);
    end
    else
      StreamId := UInt64(Stream);

    H3State.Lock.Enter;
    try
      if H3State.QpackDecoder <> nil then
         H3State.QpackDecoder.CancelStream(StreamId);
      H3State.Streams.Remove(Stream);
    finally
      H3State.Lock.Leave;
    end;
  end;
end;

procedure THttp3Server.OnStreamReceive(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext; const Buffers: PQUIC_BUFFER; BufferCount: Cardinal; Flags: QUIC_RECEIVE_FLAGS);
var
  H3State: THttp3ConnectionState;
  StreamState: THttp3StreamState;
  I: Cardinal;
  DataLength: Integer;
  OldLen: Integer;
  Offset: Integer;
  FrameType: UInt64;
  FrameLength: UInt64;
  Payload: TBytes;
  TempBuf: TBytes;
  StreamId: UInt64;
  StreamIdSize: UInt32;
  HdrPairs: TArray<TPair<RawByteString, RawByteString>>;
  HdrIdx: Integer;
  ReqPath, ReqMethod, ValStr: string;
  ExtraHdrs: TArray<TPair<string, string>>;
  ReqData: THttp3RequestData;
  SOff, GOff, MOff, J: Integer;
  SettingId, SettingVal, GoAwayStreamId, MaxPushId: UInt64;
  SeenSettings: TArray<UInt64>;
  PendingConnErr, PendingStreamAbort: Boolean;
  PendingErrCode: UInt64;
  HeaderList: TArray<TPair<string, string>>;
  HasHdrError, AppHandled: Boolean;
  HName, HVal: string;
  OutStatus: Integer;
  OutContentType: string;
  OutBody: TBytes;
  OutExtra: TArray<TPair<string, string>>;
begin
  try
    if ConnCtx.AppContext = nil then
       Exit;
    H3State := THttp3ConnectionState(ConnCtx.AppContext);

    H3State.Lock.Enter;
    try
      if not H3State.Streams.TryGetValue(Stream, StreamState) then
         Exit;
      TempBuf := StreamState.Buffer;
    finally
      H3State.Lock.Leave;
    end;

    DataLength := 0;
    if (BufferCount > 0) and (Buffers <> nil) then
    begin
      for I := 0 to Integer(BufferCount) - 1 do
        Inc(DataLength, Buffers[I].Length);

      if DataLength > 0 then
      begin
        OldLen := Length(TempBuf);
        if Int64(OldLen) + Int64(DataLength) > FMaxRequestBodySize + 65536 then
        begin
          CloseConnectionWithError(ConnCtx.Connection, H3_EXCESSIVE_LOAD);
          Exit;
        end;
        SetLength(TempBuf, OldLen + DataLength);
        DataLength := OldLen;
        for I := 0 to Integer(BufferCount) - 1 do
        begin
          if (Buffers[I].Length > 0) and (Buffers[I].Buffer <> nil) then
          begin
            Move(Buffers[I].Buffer^, TempBuf[DataLength], Buffers[I].Length);
            Inc(DataLength, Buffers[I].Length);
          end;
        end;
      end;
    end;

    if Assigned(FWebTransport) then
    begin
      if (FWebTransport.Api = nil) and (FQuicServer <> nil) and (FQuicServer.MsQuic <> nil) then
        FWebTransport.Api := FQuicServer.MsQuic.Api;
      if FWebTransport.HandleStreamData(ConnCtx.Connection, Stream, TempBuf) then
      begin
        H3State.Lock.Enter;
        try
          if H3State.Streams.TryGetValue(Stream, StreamState) then
            StreamState.Buffer := nil;
        finally
          H3State.Lock.Leave;
        end;
        Exit;
      end;
    end;

    Offset := 0;
    if not StreamState.IsBidirectional and not StreamState.IsTypeIdentified then
    begin
      if not TQuicVarInt.Decode(TempBuf, Offset, FrameType) then
         Exit;
      case FrameType of
        HTTP3_STREAM_TYPE_CONTROL:
          begin
            H3State.Lock.Enter;
            try
              if H3State.ClientControlStream <> nil then
              begin
                CloseConnectionWithError(ConnCtx.Connection, H3_STREAM_CREATION_ERROR);
                Exit;
              end;
              H3State.ClientControlStream := StreamState.Stream;
            finally
              H3State.Lock.Leave;
            end;
            StreamState.StreamType := h3stControl;
            StreamState.IsTypeIdentified := True;
          end;
        HTTP3_STREAM_TYPE_PUSH:
          begin
            CloseConnectionWithError(ConnCtx.Connection, H3_STREAM_CREATION_ERROR);
            Exit;
          end;
        HTTP3_STREAM_TYPE_QPACK_ENCODER:
          begin
            H3State.Lock.Enter;
            try
              if H3State.ClientQpackEncoderStream <> nil then
              begin
                CloseConnectionWithError(ConnCtx.Connection, H3_STREAM_CREATION_ERROR);
                Exit;
              end;
              H3State.ClientQpackEncoderStream := StreamState.Stream;
            finally
              H3State.Lock.Leave;
            end;
            StreamState.StreamType := h3stQpackEncoder;
            StreamState.IsTypeIdentified := True;
          end;
        HTTP3_STREAM_TYPE_QPACK_DECODER:
          begin
            H3State.Lock.Enter;
            try
              if H3State.ClientQpackDecoderStream <> nil then
              begin
                CloseConnectionWithError(ConnCtx.Connection, H3_STREAM_CREATION_ERROR);
                Exit;
              end;
              H3State.ClientQpackDecoderStream := StreamState.Stream;
            finally
              H3State.Lock.Leave;
            end;
            StreamState.StreamType := h3stQpackDecoder;
            StreamState.IsTypeIdentified := True;
          end;
      else
        Exit;
      end;
    end;

    if (StreamState.StreamType = h3stQpackEncoder) or (StreamState.StreamType = h3stQpackDecoder) then
    begin
      if StreamState.StreamType = h3stQpackEncoder then
      begin
        SetLength(Payload, Length(TempBuf) - Offset);
        if Length(Payload) > 0 then
          Move(TempBuf[Offset], Payload[0], Length(Payload));
        H3State.Lock.Enter;
        try
          H3State.QpackDecoder.FeedEncoderStream(Payload);
        finally
          H3State.Lock.Leave;
        end;
      end;
      Offset := Length(TempBuf);
    end
    else if StreamState.StreamType = h3stControl then
    begin
      while Offset < Length(TempBuf) do
      begin
        OldLen := Offset;
        if not TQuicVarInt.Decode(TempBuf, Offset, FrameType) then
        begin
          Offset := OldLen;
          Break;
        end;
        if not TQuicVarInt.Decode(TempBuf, Offset, FrameLength) then
        begin
          Offset := OldLen;
          Break;
        end;
        if FrameLength > 65536 then
        begin
          CloseConnectionWithError(ConnCtx.Connection, H3_EXCESSIVE_LOAD);
          Exit;
        end;
        if Int64(Offset) + Int64(FrameLength) > Length(TempBuf) then
        begin
          Offset := OldLen;
          Break;
        end;

        SetLength(Payload, FrameLength);
        if FrameLength > 0 then
          Move(TempBuf[Offset], Payload[0], FrameLength);
        Inc(Offset, FrameLength);

        if not StreamState.SettingsReceived then
        begin
          if FrameType <> HTTP3_FRAME_SETTINGS then
          begin
            CloseConnectionWithError(ConnCtx.Connection, H3_FRAME_UNEXPECTED);
            Exit;
          end;
          StreamState.SettingsReceived := True;
        end
        else if FrameType = HTTP3_FRAME_SETTINGS then
        begin
          CloseConnectionWithError(ConnCtx.Connection, H3_FRAME_UNEXPECTED);
          Exit;
        end;

        case FrameType of
          HTTP3_FRAME_SETTINGS:
            begin
              SOff := 0;
              SetLength(SeenSettings, 0);
              while SOff < Length(Payload) do
              begin
                if not TQuicVarInt.Decode(Payload, SOff, SettingId) then
                begin
                  CloseConnectionWithError(ConnCtx.Connection, H3_SETTINGS_ERROR);
                  Exit;
                end;
                if not TQuicVarInt.Decode(Payload, SOff, SettingVal) then
                begin
                  CloseConnectionWithError(ConnCtx.Connection, H3_SETTINGS_ERROR);
                  Exit;
                end;

                for J := 0 to High(SeenSettings) do
                begin
                  if SeenSettings[J] = SettingId then
                  begin
                    CloseConnectionWithError(ConnCtx.Connection, H3_SETTINGS_ERROR);
                    Exit;
                  end;
                end;
                SetLength(SeenSettings, Length(SeenSettings) + 1);
                SeenSettings[High(SeenSettings)] := SettingId;

                if (SettingId = $00) or (SettingId = $02) or (SettingId = $03) or
                   (SettingId = $04) or (SettingId = $05) then
                begin
                  CloseConnectionWithError(ConnCtx.Connection, H3_SETTINGS_ERROR);
                  Exit;
                end;

                H3State.Lock.Enter;
                try
                  case SettingId of
                    HTTP3_SETTING_QPACK_MAX_TABLE_CAPACITY:
                      H3State.PeerQpackMaxTableCapacity := SettingVal;
                    HTTP3_SETTING_QPACK_BLOCKED_STREAMS:
                      H3State.PeerQpackBlockedStreams := SettingVal;
                    HTTP3_SETTING_MAX_FIELD_SECTION_SIZE:
                      H3State.PeerMaxFieldSectionSize := SettingVal;
                    HTTP3_SETTING_ENABLE_CONNECT_PROTOCOL:
                      H3State.PeerEnableConnectProtocol := (SettingVal = 1);
                    HTTP3_SETTING_H3_DATAGRAM:
                      H3State.PeerH3Datagram := (SettingVal = 1);
                  end;
                finally
                  H3State.Lock.Leave;
                end;
              end;
              H3State.ApplyPeerSettings;
            end;
          HTTP3_FRAME_GOAWAY:
            begin
              GOff := 0;
              if TQuicVarInt.Decode(Payload, GOff, GoAwayStreamId) then
              begin
                H3State.Lock.Enter;
                try
                  H3State.ClientGoAwayReceived := True;
                  H3State.ClientGoAwayStreamId := GoAwayStreamId;
                finally
                  H3State.Lock.Leave;
                end;
              end;
            end;
          HTTP3_FRAME_MAX_PUSH_ID:
            begin
              MOff := 0;
              if TQuicVarInt.Decode(Payload, MOff, MaxPushId) then
              begin
                PendingConnErr := False;
                H3State.Lock.Enter;
                try
                  if H3State.HasMaxPushId and (MaxPushId < H3State.ClientMaxPushId) then
                    PendingConnErr := True
                  else
                  begin
                    H3State.ClientMaxPushId := MaxPushId;
                    H3State.HasMaxPushId := True;
                  end;
                finally
                  H3State.Lock.Leave;
                end;
                if PendingConnErr then
                begin
                  CloseConnectionWithError(ConnCtx.Connection, H3_ID_ERROR);
                  Exit;
                end;
              end;
            end;
          HTTP3_FRAME_CANCEL_PUSH:
            begin
              CloseConnectionWithError(ConnCtx.Connection, H3_FRAME_UNEXPECTED);
              Exit;
            end;
          else
            begin
              if (FrameType = HTTP3_FRAME_DATA) or (FrameType = HTTP3_FRAME_HEADERS) or
                 (FrameType = HTTP3_FRAME_PUSH_PROMISE) or (FrameType = $02) or
                 (FrameType = $06) or (FrameType = $08) or (FrameType = $09) then
              begin
                CloseConnectionWithError(ConnCtx.Connection, H3_FRAME_UNEXPECTED);
                Exit;
              end;
            end;
        end;
      end;
    end
    else if StreamState.StreamType = h3stBidirectional then
    begin
      while Offset < Length(TempBuf) do
      begin
        OldLen := Offset;
        if not TQuicVarInt.Decode(TempBuf, Offset, FrameType) then
        begin
          Offset := OldLen;
          Break;
        end;
        if not TQuicVarInt.Decode(TempBuf, Offset, FrameLength) then
        begin
          Offset := OldLen;
          Break;
        end;
        if (FrameType = HTTP3_FRAME_HEADERS) and (FrameLength > FSettingMaxFieldSectionSize) then
        begin
          CloseConnectionWithError(ConnCtx.Connection, H3_EXCESSIVE_LOAD);
          Exit;
        end;
        if (FrameLength > UInt64(FMaxRequestBodySize)) or (FrameLength > High(Integer)) then
        begin
          CloseConnectionWithError(ConnCtx.Connection, H3_EXCESSIVE_LOAD);
          Exit;
        end;
        if Int64(Offset) + Int64(FrameLength) > Length(TempBuf) then
        begin
          Offset := OldLen;
          Break;
        end;

        SetLength(Payload, FrameLength);
        if FrameLength > 0 then
          Move(TempBuf[Offset], Payload[0], FrameLength);
        Inc(Offset, FrameLength);

        case FrameType of
          HTTP3_FRAME_HEADERS:
            begin
              StreamIdSize := SizeOf(StreamId);
              StreamId := 0;
              if QuicFailed(FQuicServer.MsQuic.Api.GetParam(StreamState.Stream, $08000000, StreamIdSize, @StreamId)) then
                StreamId := UInt64(StreamState.Stream);

              PendingConnErr := False;
              PendingStreamAbort := False;
              PendingErrCode := 0;
              H3State.Lock.Enter;
              try
                if H3State.ClientGoAwayReceived and (StreamId >= H3State.ClientGoAwayStreamId) then
                begin
                  PendingStreamAbort := True;
                  PendingErrCode := H3_REQUEST_REJECTED;
                end
                else
                begin
                  try
                    HdrPairs := H3State.QpackDecoder.DecodeHeaderBlock(StreamId, Payload);
                  except
                    on E: Exception do
                    begin
                      PendingConnErr := True;
                      PendingErrCode := QPACK_DECOMPRESSION_FAILED;
                    end;
                  end;

                  if not PendingConnErr then
                  begin
                    ReqData := StreamState.Request;
                    SetLength(HeaderList, Length(HdrPairs));
                    HasHdrError := False;
                    for HdrIdx := 0 to High(HdrPairs) do
                    begin
                      HName := string(HdrPairs[HdrIdx].Key);
                      HVal := string(HdrPairs[HdrIdx].Value);
                      if not ReqData.AddHeader(HName, HVal) then
                      begin
                        HasHdrError := True;
                        Break;
                      end;
                      HeaderList[HdrIdx] := TPair<string, string>.Create(HName, HVal);
                    end;

                    if HasHdrError or ReqData.HasInvalidHeader then
                    begin
                      PendingStreamAbort := True;
                      PendingErrCode := ReqData.ErrorCode;
                      if PendingErrCode = 0 then
                        PendingErrCode := H3_MESSAGE_ERROR;
                    end
                    else
                    begin
                      StreamState.HeaderPairs := HeaderList;
                      StreamState.Request := ReqData;
                    end;
                  end;
                end;
              finally
                H3State.Lock.Leave;
              end;

              if PendingConnErr then
              begin
                CloseConnectionWithError(ConnCtx.Connection, PendingErrCode);
                Exit;
              end;

              if PendingStreamAbort then
              begin
                FQuicServer.MsQuic.Api.StreamShutdown(StreamState.Stream, $0006, PendingErrCode);
                Exit;
              end;

              ReqPath := StreamState.Request.Path;
              ReqMethod := UpperCase(StreamState.Request.Method);
              if ReqMethod = '' then
              begin
                FQuicServer.MsQuic.Api.StreamShutdown(StreamState.Stream, $0006, H3_MESSAGE_ERROR);
                Exit;
              end;

              if (ReqMethod = 'CONNECT') then
              begin
                if (FQuicServer <> nil) and FQuicServer.mTLSRequired and
                   ((not ConnCtx.ClientCertInfo.HasCertificate) or (not ConnCtx.ClientCertInfo.IsVerified)) then
                begin
                  SendResponse(H3State, StreamState, ConnCtx, 403, 'text/plain', TEncoding.UTF8.GetBytes('403 Forbidden - mTLS Client Certificate Required'));
                  Exit;
                end;

                if Assigned(FWebTransport) and StreamState.Request.HasHeader(':protocol') then
                begin
                  H3State.Lock.Enter;
                  try
                    StreamState.Buffer := nil;
                  finally
                    H3State.Lock.Leave;
                  end;
                  FWebTransport.HandleConnectRequest(
                    FQuicServer.MsQuic.Api, H3State, StreamState, ConnCtx,
                    StreamState.Request);
                  Exit;
                end
                else
                begin
                  Logger.Warn('[H3] CONNECT rejected: missing :protocol header for path "%s"', [ReqPath]);
                  SendResponse(H3State, StreamState, ConnCtx, 400, 'text/plain', TEncoding.UTF8.GetBytes('Bad Request'));
                  Exit;
                end;
              end;

              if (ReqMethod <> 'POST') and (ReqMethod <> 'PUT') and (ReqMethod <> 'PATCH') then
              begin
                AppHandled := False;
                if Assigned(FOnHttpRequest) then
                begin
                  OutStatus := 404;
                  OutContentType := 'text/plain';
                  OutBody := nil;
                  OutExtra := nil;
                  FOnHttpRequest(Self, ReqMethod, ReqPath, ConnCtx.RemoteIP, StreamState.HeaderPairs, nil, ConnCtx.ClientCertInfo, OutStatus, OutContentType, OutBody, OutExtra);
                  if OutStatus <> 404 then
                  begin
                    SendResponse(H3State, StreamState, ConnCtx, OutStatus, OutContentType, OutBody, OutExtra);
                    AppHandled := True;
                  end;
                end;

                if not AppHandled and FEnableDemoEndpoints then
                begin
                  if StreamState.Request.HasHeader('early-data') and (Pos('/safe', ReqPath) = 0) then
                  begin
                    SendResponse(H3State, StreamState, ConnCtx, 425, 'text/plain', TEncoding.UTF8.GetBytes('425 Too Early'));
                    AppHandled := True;
                  end
                  else if StreamState.Request.TryGetHeader('if-none-match', ValStr) and ((ValStr = '"h3-static-etag"') or (ValStr = '*')) and (not StreamState.Request.HasHeader('cache-control')) then
                  begin
                    SetLength(ExtraHdrs, 1);
                    ExtraHdrs[0] := TPair<string, string>.Create('etag', '"h3-static-etag"');
                    SendResponse(H3State, StreamState, ConnCtx, 304, '', nil, ExtraHdrs);
                    AppHandled := True;
                  end
                  else if (Pos('/bhttp', ReqPath) > 0) or (StreamState.Request.TryGetHeader('accept', ValStr) and (Pos('message/bhttp', ValStr) > 0) and (Pos('text/', ValStr) = 0)) then
                  begin
                    SendResponse(H3State, StreamState, ConnCtx, 200, 'message/bhttp', TEncoding.UTF8.GetBytes(#0#1#0#2'BHTTP_BINARY_STREAM_OK'));
                    AppHandled := True;
                  end
                  else if (Pos('/sfv', ReqPath) > 0) or StreamState.Request.HasHeader('sfv-dict') or StreamState.Request.HasHeader('example-dict') then
                  begin
                    SetLength(ExtraHdrs, 1);
                    ExtraHdrs[0] := TPair<string, string>.Create('sfv-processed', '?1');
                    SendResponse(H3State, StreamState, ConnCtx, 200, 'application/json', TEncoding.UTF8.GetBytes('{"sfv_parsed":true}'), ExtraHdrs);
                    AppHandled := True;
                  end
                  else if StreamState.Request.HasHeader('cdn-cache-control') or StreamState.Request.HasHeader('surrogate-control') then
                  begin
                    SetLength(ExtraHdrs, 2);
                    ExtraHdrs[0] := TPair<string, string>.Create('cdn-cache-control', 'max-age=600');
                    ExtraHdrs[1] := TPair<string, string>.Create('surrogate-control', 'max-age=3600');
                    SendResponse(H3State, StreamState, ConnCtx, 200, 'text/plain', TEncoding.UTF8.GetBytes('CDN / Surrogate cache control handled'), ExtraHdrs);
                    AppHandled := True;
                  end
                  else if StreamState.Request.HasHeader('proxy-status') or (Pos('/proxy', ReqPath) > 0) then
                  begin
                    SetLength(ExtraHdrs, 1);
                    ExtraHdrs[0] := TPair<string, string>.Create('proxy-status', 'http3delphi; hit');
                    SendResponse(H3State, StreamState, ConnCtx, 200, 'text/plain', TEncoding.UTF8.GetBytes('Proxy status verified'), ExtraHdrs);
                    AppHandled := True;
                  end
                  else if StreamState.Request.HasHeader('capsule-protocol') or StreamState.Request.HasHeader('datagram-flow-id') or (Pos('/masque', ReqPath) > 0) then
                  begin
                    SetLength(ExtraHdrs, 1);
                    ExtraHdrs[0] := TPair<string, string>.Create('capsule-protocol', '?1');
                    SendResponse(H3State, StreamState, ConnCtx, 200, 'application/capsule', nil, ExtraHdrs);
                    AppHandled := True;
                  end;
                end;

                if not AppHandled then
                begin
                  if (ReqMethod = 'GET') and (ReqPath = '/') and FEnableDemoEndpoints then
                    SendHelloWorldResponse(H3State, StreamState, ConnCtx)
                  else
                    SendResponse(H3State, StreamState, ConnCtx, 404, 'text/plain', TEncoding.UTF8.GetBytes('404 Not Found'));
                end;
              end;
            end;
          HTTP3_FRAME_DATA:
            begin
              if StreamState.Request.Method = '' then
              begin
                CloseConnectionWithError(ConnCtx.Connection, H3_FRAME_UNEXPECTED);
                Exit;
              end;
              if Length(Payload) > 0 then
              begin
                if Int64(Length(StreamState.RequestBody)) + Int64(Length(Payload)) > FMaxRequestBodySize then
                begin
                  FQuicServer.MsQuic.Api.StreamShutdown(StreamState.Stream, $0006, H3_EXCESSIVE_LOAD);
                  Exit;
                end;
                StreamState.AppendRequestBody(Payload);
              end;
            end;
        end;
      end;

      if (Flags and QUIC_RECEIVE_FLAG_FIN <> 0) and (StreamState.StreamType = h3stBidirectional) then
      begin
        if not StreamState.ResponseSent then
        begin
          ReqMethod := UpperCase(StreamState.Request.Method);
          ReqPath := StreamState.Request.Path;
          if Assigned(FOnHttpRequest) then
          begin
            OutStatus := 404;
            OutContentType := 'text/plain';
            OutBody := nil;
            OutExtra := nil;
            FOnHttpRequest(Self, ReqMethod, ReqPath, ConnCtx.RemoteIP, StreamState.HeaderPairs, StreamState.RequestBody, ConnCtx.ClientCertInfo, OutStatus, OutContentType, OutBody, OutExtra);
            SendResponse(H3State, StreamState, ConnCtx, OutStatus, OutContentType, OutBody, OutExtra);
          end
          else
            SendResponse(H3State, StreamState, ConnCtx, 404, 'text/plain', TEncoding.UTF8.GetBytes('404 Not Found'));
        end;
      end;
    end;

    if Offset > 0 then
    begin
      if Offset < Length(TempBuf) then
      begin
        DataLength := Length(TempBuf) - Offset;
        Move(TempBuf[Offset], TempBuf[0], DataLength);
        SetLength(TempBuf, DataLength);
      end
      else
        SetLength(TempBuf, 0);
    end;

    H3State.Lock.Enter;
    try
      if H3State.Streams.TryGetValue(Stream, StreamState) then
        StreamState.Buffer := TempBuf;
    finally
      H3State.Lock.Leave;
    end;
  except
    on E: Exception do
      Logger.Error('[HTTP/3] Exception in OnStreamReceive: %s (%s)', [E.Message, E.ClassName]);
  end;
end;

procedure THttp3Server.SendResponse(H3State: THttp3ConnectionState; StreamState: THttp3StreamState; ConnCtx: PConnectionContext; StatusCode: Integer; const ContentType: string; const BodyData: TBytes; const ExtraHeaders: TArray<TPair<string, string>> = nil);
const
  PREFIX_RESERVE = 16;
var
  EncInst, HdrBytes: TBytes;
  Block, Prefix: TBytes;
  StackHdr: array[0..1023] of Byte;
  UseStack: Boolean;
  HdrLen: Integer;
  BlockStart: Integer;
  BlockLen: Integer;
  BlockPtr: PByte;
  Status: QUIC_STATUS;
  SendCtx: PQuicSendContext;
  StreamId: UInt64;
  StreamIdSize: UInt32;
  BodyLen: Integer;
  FullLen: Integer;
  CurPtr: PByte;
  HdrPair: TPair<string, string>;
  StreamHandle: HQUIC;
  StatusStr: UTF8String;

  procedure AppendHdr(const Data: TBytes);
  var
    AddLen: Integer;
    OldLen: Integer;
  begin
    AddLen := Length(Data);
    if AddLen = 0 then
      Exit;
    if UseStack then
    begin
      if PREFIX_RESERVE + HdrLen + AddLen <= SizeOf(StackHdr) then
      begin
        Move(Data[0], StackHdr[PREFIX_RESERVE + HdrLen], AddLen);
        Inc(HdrLen, AddLen);
        Exit;
      end;
      UseStack := False;
      SetLength(Block, HdrLen + AddLen);
      if HdrLen > 0 then
        Move(StackHdr[PREFIX_RESERVE], Block[0], HdrLen);
      Move(Data[0], Block[HdrLen], AddLen);
      Inc(HdrLen, AddLen);
      Exit;
    end;
    OldLen := Length(Block);
    SetLength(Block, OldLen + AddLen);
    Move(Data[0], Block[OldLen], AddLen);
    Inc(HdrLen, AddLen);
  end;

begin
  SendCtx := nil;
  StreamHandle := nil;
  StreamId := 0;
  try
    if (StreamState = nil) or StreamState.ResponseSent then
      Exit;

    StreamState.ResponseSent := True;
    StreamHandle := StreamState.Stream;

    StreamIdSize := SizeOf(StreamId);
    StreamId := 0;
    if QuicFailed(FQuicServer.MsQuic.Api.GetParam(StreamHandle, $08000000, StreamIdSize, @StreamId)) then
      StreamId := UInt64(StreamHandle);

    UseStack := True;
    HdrLen := 0;
    if StatusCode = 200 then
      StatusStr := '200'
    else
      StatusStr := UTF8Encode(IntToStr(StatusCode));

    H3State.Lock.Enter;
    try
      H3State.QpackEncoder.StartHeader(StreamId, 0);

      H3State.QpackEncoder.EncodeHeader(':status', StatusStr, EncInst, HdrBytes);
      AppendHdr(HdrBytes);

      if ContentType <> '' then
      begin
        H3State.QpackEncoder.EncodeHeader('content-type', UTF8Encode(ContentType), EncInst, HdrBytes);
        AppendHdr(HdrBytes);
      end;

{$IFDEF MSWINDOWS}
      H3State.QpackEncoder.EncodeHeader('alt-svc', 'h3=":8443"; ma=86400', EncInst, HdrBytes);
      AppendHdr(HdrBytes);
{$ENDIF}

      for HdrPair in ExtraHeaders do
      begin
        H3State.QpackEncoder.EncodeHeader(UTF8Encode(LowerCase(HdrPair.Key)), UTF8Encode(HdrPair.Value), EncInst, HdrBytes);
        AppendHdr(HdrBytes);
      end;

      Prefix := H3State.QpackEncoder.EndHeader();
    finally
      H3State.Lock.Leave;
    end;

    if UseStack and (Length(Prefix) <= PREFIX_RESERVE) then
    begin
      BlockStart := PREFIX_RESERVE - Length(Prefix);
      if Length(Prefix) > 0 then
        Move(Prefix[0], StackHdr[BlockStart], Length(Prefix));
      BlockPtr := @StackHdr[BlockStart];
      BlockLen := Length(Prefix) + HdrLen;
    end
    else
    begin
      if UseStack then
      begin
        SetLength(Block, Length(Prefix) + HdrLen);
        if Length(Prefix) > 0 then
          Move(Prefix[0], Block[0], Length(Prefix));
        if HdrLen > 0 then
          Move(StackHdr[PREFIX_RESERVE], Block[Length(Prefix)], HdrLen);
      end
      else
        Block := Prefix + Block;
      BlockLen := Length(Block);
      if BlockLen > 0 then
        BlockPtr := @Block[0]
      else
        BlockPtr := nil;
    end;

    BodyLen := Length(BodyData);
    FullLen := TQuicVarInt.EncodedLen(HTTP3_FRAME_HEADERS) +
               TQuicVarInt.EncodedLen(BlockLen) +
               BlockLen;
    if BodyLen > 0 then
      FullLen := FullLen +
                 TQuicVarInt.EncodedLen(HTTP3_FRAME_DATA) +
                 TQuicVarInt.EncodedLen(BodyLen) +
                 BodyLen;

    SendCtx := FQuicServer.AllocSendCtx;
    SendCtx.QuicBuffer.Length := FullLen;

    if FullLen <= 1500 then
    begin
      SendCtx.DynamicBuffer := nil;
      CurPtr := @SendCtx.Data[0];
      SendCtx.QuicBuffer.Buffer := CurPtr;
    end
    else
    begin
      GetMem(SendCtx.DynamicBuffer, FullLen);
      CurPtr := SendCtx.DynamicBuffer;
      SendCtx.QuicBuffer.Buffer := CurPtr;
    end;

    Inc(CurPtr, TQuicVarInt.EncodeTo(HTTP3_FRAME_HEADERS, CurPtr));
    Inc(CurPtr, TQuicVarInt.EncodeTo(BlockLen, CurPtr));
    if BlockLen > 0 then
    begin
      Move(BlockPtr^, CurPtr^, BlockLen);
      Inc(CurPtr, BlockLen);
    end;

    if BodyLen > 0 then
    begin
      Inc(CurPtr, TQuicVarInt.EncodeTo(HTTP3_FRAME_DATA, CurPtr));
      Inc(CurPtr, TQuicVarInt.EncodeTo(BodyLen, CurPtr));
      Move(BodyData[0], CurPtr^, BodyLen);
    end;

{$IFDEF MSWINDOWS}
    Status := FQuicServer.MsQuic.Api.StreamSend(StreamHandle, @SendCtx.QuicBuffer, 1, QUIC_SEND_FLAG_FIN, SendCtx);
{$ELSE}
    Status := FQuicServer.MsQuic.Api.StreamSend(StreamHandle, @SendCtx.QuicBuffer, 1, QUIC_SEND_FLAG_FIN or QUIC_SEND_FLAG_BUFFERED, SendCtx);
{$ENDIF}
    if not QuicSucceeded(Status) then
    begin
      FQuicServer.FreeSendCtx(SendCtx);
      SendCtx := nil;
    end;
  except
    on E: Exception do
    begin
      Logger.Error('[HTTP/3] Exception in SendResponse [Stream: %p, StreamId: %d, StatusCode: %d]: %s (%s)',
        [Pointer(StreamHandle), StreamId, StatusCode, E.Message, E.ClassName]);

      if SendCtx <> nil then
      begin
        try
          FQuicServer.FreeSendCtx(SendCtx);
        except
          on EFree: Exception do
            Logger.Error('[HTTP/3] Error freeing SendCtx on exception: %s', [EFree.Message]);
        end;
      end;

      if (StreamHandle <> nil) and Assigned(FQuicServer) and Assigned(FQuicServer.MsQuic) and Assigned(FQuicServer.MsQuic.Api) then
      begin
        try
          FQuicServer.MsQuic.Api.StreamShutdown(StreamHandle, $0006, $0102);
        except
          on EShut: Exception do
            Logger.Error('[HTTP/3] Error shutting down stream on exception: %s', [EShut.Message]);
        end;
      end;
    end;
  end;
end;

procedure THttp3Server.SendHelloWorldResponse(H3State: THttp3ConnectionState; StreamState: THttp3StreamState; ConnCtx: PConnectionContext);
var
  Extra: TArray<TPair<string, string>>;
  Html: string;
begin
  SetLength(Extra, 2);
  Extra[0] := TPair<string, string>.Create('etag', '"h3-static-etag"');
  Extra[1] := TPair<string, string>.Create('cache-control', 'max-age=3600, public');
  Html := Format(
    '<!DOCTYPE html>' +
    '<html>' +
    '<head>' +
      '<title>HTTPS IOCP Server</title>' +
      '<style>body { font-family: sans-serif; text-align: center; padding-top: 5em; color: #444; }</style>' +
    '</head>' +
    '<body>' +
      '<h1>HTTPS IOCP Server is Running</h1>' +
      '<p>Connection successful. The server is operational.</p>' +
      '<p>Hello World from Delphi HTTP/3</p>' +
      '<p>Server time is: %s UTC</p>' +
    '</body>' +
    '</html>',
     [FormatDateTime('yyyy-mm-dd hh:nn:ss', Now)]
  );
  SendResponse(H3State, StreamState, ConnCtx, 200, 'text/html; charset=utf-8',
     TEncoding.UTF8.GetBytes(Html), Extra);
end;

procedure THttp3Server.Start(Port: Word);
begin
  Logger.Info(Format('Initializing THttp3Server on port %d...', [Port]));
  FQuicServer.Start(Port);
  if Assigned(FWebTransport) and (FQuicServer.MsQuic <> nil) then
    FWebTransport.Api := FQuicServer.MsQuic.Api;
  Logger.Info(Format('[HTTP/3] Server is listening for HTTP/3 connections on port %d', [Port]));
end;

procedure THttp3Server.Stop;
begin
  if FQuicServer <> nil then
    FQuicServer.Stop;
end;

end.
