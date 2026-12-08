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

unit GSec.Quic;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  GSec.Types,
  GSec.OpenSsl,
  GSec.Tls;

type
  TWebTransportHashSlot = record
    Sha256Hex: string;
    NotBeforeUnix: Int64;
    NotAfterUnix: Int64;
  end;

  TH3RapidResetGuard = record
    MaxResetsInWindow: Integer;
    WindowStartUnix: Int64;
    ResetCount: Integer;
    Blocked: Boolean;
  end;

function ProbeMsQuicVariant(AUseOpenSslVariant: Boolean): TMsQuicProbeResult;
function TestMsQuicConfigAndListener(AUseOpenSslVariant: Boolean; const ACertFile, AKeyFile: string; out ADetails: string): Boolean;
function TestMsQuicLoopbackHandshake(AUseOpenSslVariant: Boolean; const ACertFile, AKeyFile: string; APort: Word; out ADetails: string): Boolean;
function ProbeQuicEndpoint(AUseOpenSslVariant: Boolean; const AHost: string; APort: Word; const AAlpn: string; out ADetails: string): Boolean; overload;
function ProbeQuicEndpoint(AUseOpenSslVariant: Boolean; const AHost: string; APort: Word; const AAlpn: string; const AMode: string; const ACaFile: string; out ADetails: string): Boolean; overload;
function ProbeQuicH3Get(AUseOpenSslVariant: Boolean; const AHost: string; APort: Word; const APath: string; const ABearerToken: string; const ACaFile: string; out AStatusCode: Integer; out ADetails: string): Boolean;
function TestMsQuicRealStreamsLoopback(AUseOpenSslVariant: Boolean; const ACertFile, AKeyFile: string; APort: Word; out ADetails: string): Boolean;
function MeasureQuicCertBudget(AKind: TGSecKeyKind; const AWorkDir: string): TQuicCertBudgetReport;
function IsWebTransportHashValid(const ASlots: array of TWebTransportHashSlot; const AClientHash: string; ANowUnix: Int64): Boolean;
function RecordH3StreamReset(var AGuard: TH3RapidResetGuard; ANowUnix: Int64): Boolean;

implementation

{$IFDEF MSWINDOWS}
uses
  Windows;
{$ELSE}
uses
  dynlibs;
{$ENDIF}

type
  {$IFDEF MSWINDOWS}
  TQuicLibHandle = HMODULE;
  {$ELSE}
  TQuicLibHandle = TLibHandle;
  {$ENDIF}

  TMsQuicOpenVersionFn = function(Version: Cardinal; out ApiTable: Pointer): Cardinal; cdecl;
  TMsQuicCloseFn = procedure(ApiTable: Pointer); cdecl;

  TQuicBuffer = record
    Length: UInt32;
    Buffer: PByte;
  end;
  PQuicBuffer = ^TQuicBuffer;

  TQuicCertFile = record
    PrivateKeyFile: PAnsiChar;
    CertificateFile: PAnsiChar;
  end;

  TQuicCredConfig = record
    Type_: UInt32;
    Flags: UInt32;
    Certificate: Pointer;
    Principal: PAnsiChar;
    Reserved: Pointer;
    AsyncHandler: Pointer;
    AllowedCipherSuites: UInt32;
    CipherPadding: UInt32;
    CaCertificateFile: PAnsiChar;
    ReservedPadding: array[0..31] of Byte;
  end;

  TQuicSettings = record
    IsSetFlags: UInt64;
    MaxBytesPerKey: UInt64;
    HandshakeIdleTimeoutMs: UInt64;
    IdleTimeoutMs: UInt64;
    MtuDiscoverySearchCompleteTimeoutUs: UInt64;
    TlsClientMaxSendBuffer: UInt32;
    TlsServerMaxSendBuffer: UInt32;
    StreamRecvWindowDefault: UInt32;
    StreamRecvBufferDefault: UInt32;
    ConnFlowControlWindow: UInt32;
    MaxWorkerQueueDelayUs: UInt32;
    MaxStatelessOperations: UInt32;
    InitialWindowPackets: UInt32;
    SendIdleTimeoutMs: UInt32;
    InitialRttMs: UInt32;
    MaxAckDelayMs: UInt32;
    DisconnectTimeoutMs: UInt32;
    KeepAliveIntervalMs: UInt32;
    CongestionControlAlgorithm: UInt16;
    PeerBidiStreamCount: UInt16;
    PeerUnidiStreamCount: UInt16;
    MaxBindingStatelessOperations: UInt16;
    StatelessOperationExpirationMs: UInt16;
    MinimumMtu: UInt16;
    MaximumMtu: UInt16;
    Flags8: Byte;
    Padding: array[0..32] of Byte;
  end;

  PQUIC_API_TABLE_FULL = ^TQUIC_API_TABLE_FULL;
  TQUIC_API_TABLE_FULL = record
    SetContext: Pointer;
    GetContext: Pointer;
    SetCallbackHandler: procedure(Handle: Pointer; Handler: Pointer; Context: Pointer); cdecl;
    SetParam: Pointer;
    GetParam: Pointer;
    RegistrationOpen: function(Config: Pointer; out Registration: Pointer): Cardinal; cdecl;
    RegistrationClose: procedure(Registration: Pointer); cdecl;
    RegistrationShutdown: procedure(Registration: Pointer; Flags: UInt32; ErrorCode: UInt64); cdecl;
    ConfigurationOpen: function(Registration: Pointer; AlpnBuffers: Pointer; AlpnBufferCount: UInt32;
      Settings: Pointer; SettingsSize: UInt32; Context: Pointer; out Configuration: Pointer): Cardinal; cdecl;
    ConfigurationClose: procedure(Configuration: Pointer); cdecl;
    ConfigurationLoadCredential: function(Configuration: Pointer; CredConfig: Pointer): Cardinal; cdecl;
    ListenerOpen: function(Registration: Pointer; Handler: Pointer; Context: Pointer; out Listener: Pointer): Cardinal; cdecl;
    ListenerClose: procedure(Listener: Pointer); cdecl;
    ListenerStart: function(Listener: Pointer; AlpnBuffers: Pointer; AlpnBufferCount: UInt32; LocalAddress: Pointer): Cardinal; cdecl;
    ListenerStop: procedure(Listener: Pointer); cdecl;
    ConnectionOpen: function(Registration: Pointer; Handler: Pointer; Context: Pointer; out Connection: Pointer): Cardinal; cdecl;
    ConnectionClose: procedure(Connection: Pointer); cdecl;
    ConnectionShutdown: procedure(Connection: Pointer; Flags: UInt32; ErrorCode: UInt64); cdecl;
    ConnectionStart: function(Connection: Pointer; Configuration: Pointer; Family: UInt16; ServerName: PAnsiChar; ServerPort: UInt16): Cardinal; cdecl;
    ConnectionSetConfiguration: function(Connection: Pointer; Configuration: Pointer): Cardinal; cdecl;
    ConnectionSendResumptionData: Pointer;
    StreamOpen: function(Connection: Pointer; Flags: UInt32; Handler: Pointer; Context: Pointer; out Stream: Pointer): Cardinal; cdecl;
    StreamClose: procedure(Stream: Pointer); cdecl;
    StreamStart: function(Stream: Pointer; Flags: UInt32): Cardinal; cdecl;
    StreamShutdown: function(Stream: Pointer; Flags: UInt32; ErrorCode: UInt64): Cardinal; cdecl;
    StreamSend: function(Stream: Pointer; Buffers: Pointer; BufferCount: UInt32; Flags: UInt32; ClientSendContext: Pointer): Cardinal; cdecl;
  end;

  TQuicListenerEvent = record
    Type_: UInt32;
    Pad: UInt32;
    Info: Pointer;
    Connection: Pointer;
  end;
  PQuicListenerEvent = ^TQuicListenerEvent;

  TQuicConnEventHead = record
    Type_: UInt32;
    Pad: UInt32;
  end;
  PQuicConnEventHead = ^TQuicConnEventHead;

  TQuicAddrIn = record
    Family: UInt16;
    PortBe: UInt16;
    Addr4: array[0..3] of Byte;
    Zero: array[0..23] of Byte;
  end;

  PQuicLoopbackCtx = ^TQuicLoopbackCtx;
  TQuicLoopbackCtx = record
    Api: PQUIC_API_TABLE_FULL;
    SvrCfg: Pointer;
    SvrConn: Pointer;
    SvrConnected: Boolean;
    CliConnected: Boolean;
    StreamOpenedOnSvr: Boolean;
    StreamReceivedBytes: Integer;
    StreamAbortedOnSvr: Boolean;
    FailedStatus: Cardinal;
    RecvBuf: TBytes;
    RecvDone: Boolean;
    ExpectedCert: PX509;
    PeerCertMatched: Boolean;
  end;

  TQuicPeerCertEv = record
    Type_: UInt32;
    Pad: UInt32;
    Certificate: Pointer;
    DeferredErrorFlags: UInt32;
    DeferredStatus: Cardinal;
    Chain: Pointer;
  end;
  PQuicPeerCertEv = ^TQuicPeerCertEv;

  TQuicConnPeerStreamEv = record
    Type_: UInt32;
    Pad: UInt32;
    Stream: Pointer;
    Flags: UInt32;
  end;
  PQuicConnPeerStreamEv = ^TQuicConnPeerStreamEv;

  TQuicStreamRecvEv = record
    Type_: UInt32;
    Pad: UInt32;
    AbsoluteOffset: UInt64;
    TotalBufferLength: UInt64;
    Buffers: Pointer;
    BufferCount: UInt32;
    ReceiveFlags: UInt32;
  end;
  PQuicStreamRecvEv = ^TQuicStreamRecvEv;

  TQUIC_REGISTRATION_CONFIG = record
    AppName: PAnsiChar;
    ExecutionProfile: Cardinal;
  end;

function DummyListenerCb(Listener: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
begin
  Result := 0;
end;

function LoopbackSvrStreamCb(Stream: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
var
  Ctx: PQuicLoopbackCtx;
  Ev: PQuicStreamRecvEv;
begin
  Result := 0;
  Ctx := PQuicLoopbackCtx(Context);
  Ev := PQuicStreamRecvEv(Event);
  if (Ctx = nil) or (Ev = nil) then
    Exit;
  if Ev^.Type_ = 1 then
    Inc(Ctx^.StreamReceivedBytes, Integer(Ev^.TotalBufferLength))
  else if Ev^.Type_ = 4 then
    Ctx^.StreamAbortedOnSvr := True
  else if Ev^.Type_ = 7 then
    Ctx^.Api^.StreamClose(Stream);
end;

function LoopbackCliStreamCb(Stream: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
var
  Ctx: PQuicLoopbackCtx;
  Ev: PQuicConnEventHead;
begin
  Result := 0;
  Ctx := PQuicLoopbackCtx(Context);
  Ev := PQuicConnEventHead(Event);
  if (Ctx = nil) or (Ev = nil) then
    Exit;
  if Ev^.Type_ = 7 then
    Ctx^.Api^.StreamClose(Stream);
end;

function ProbeCliStreamCb(Stream: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
var
  Ctx: PQuicLoopbackCtx;
  Ev: PQuicStreamRecvEv;
  Bufs: PQuicBuffer;
  I: UInt32;
  OldLen: Integer;
begin
  Result := 0;
  Ctx := PQuicLoopbackCtx(Context);
  Ev := PQuicStreamRecvEv(Event);
  if (Ctx = nil) or (Ev = nil) then
    Exit;
  if Ev^.Type_ = 1 then
  begin
    Bufs := PQuicBuffer(Ev^.Buffers);
    if (Bufs <> nil) and (Ev^.BufferCount > 0) then
    begin
      for I := 0 to Ev^.BufferCount - 1 do
      begin
        if (Bufs^.Length > 0) and (Bufs^.Buffer <> nil) then
        begin
          OldLen := Length(Ctx^.RecvBuf);
          SetLength(Ctx^.RecvBuf, OldLen + Integer(Bufs^.Length));
          Move(Bufs^.Buffer^, Ctx^.RecvBuf[OldLen], Bufs^.Length);
        end;
        Inc(Bufs);
      end;
    end;
  end
  else if (Ev^.Type_ = 4) or (Ev^.Type_ = 7) then
  begin
    Ctx^.RecvDone := True;
    if Ev^.Type_ = 7 then
      Ctx^.Api^.StreamClose(Stream);
  end;
end;

function BytesContainsAscii(const ABuf: TBytes; const ANeedle: AnsiString): Boolean;
var
  I, J, MaxI: Integer;
  Match: Boolean;
begin
  Result := False;
  if (Length(ANeedle) = 0) or (Length(ABuf) < Length(ANeedle)) then
    Exit;
  MaxI := Length(ABuf) - Length(ANeedle);
  for I := 0 to MaxI do
  begin
    Match := True;
    for J := 1 to Length(ANeedle) do
    begin
      if ABuf[I + J - 1] <> Byte(ANeedle[J]) then
      begin
        Match := False;
        Break;
      end;
    end;
    if Match then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function ContainsH3Status200(const ABuf: TBytes): Boolean;
var
  I: Integer;
begin
  Result := False;
  if Length(ABuf) < 4 then
    Exit;
  if ABuf[0] <> 1 then
    Exit;
  for I := 2 to Length(ABuf) - 1 do
  begin
    if ABuf[I] = $D9 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function BuildH3ControlSettings: TBytes;
begin
  Result := TBytes.Create(
    $00,
    $04, $0A,
    $08, $01,
    $33, $01,
    $06, $40, $80,
    $6B, $60, $01
  );
end;

function BuildH3GetStatusFrame: TBytes;
begin
  Result := TBytes.Create(
    $01, 24,
    $00, $00,
    $D1,
    $D7,
    $51, $07, Ord('/'), Ord('s'), Ord('t'), Ord('a'), Ord('t'), Ord('u'), Ord('s'),
    $50, $09, Ord('l'), Ord('o'), Ord('c'), Ord('a'), Ord('l'), Ord('h'), Ord('o'), Ord('s'), Ord('t')
  );
end;

procedure AppendByteToBytes(var ADst: TBytes; AVal: Byte);
var
  Idx: Integer;
begin
  Idx := Length(ADst);
  SetLength(ADst, Idx + 1);
  ADst[Idx] := AVal;
end;

procedure AppendRawToBytes(var ADst: TBytes; const ASrc: AnsiString);
var
  OldLen: Integer;
  AddLen: Integer;
begin
  AddLen := Length(ASrc);
  if AddLen <= 0 then
    Exit;
  OldLen := Length(ADst);
  SetLength(ADst, OldLen + AddLen);
  Move(ASrc[1], ADst[OldLen], AddLen);
end;

procedure AppendQpackInt(var ADst: TBytes; APrefixBits: Byte; APrefixMask: Byte; AValue: Int64);
var
  MaxPrefix: Int64;
  Rem: Int64;
begin
  MaxPrefix := (1 shl APrefixBits) - 1;
  if AValue < MaxPrefix then
  begin
    AppendByteToBytes(ADst, APrefixMask or Byte(AValue));
    Exit;
  end;
  AppendByteToBytes(ADst, APrefixMask or Byte(MaxPrefix));
  Rem := AValue - MaxPrefix;
  while Rem >= 128 do
  begin
    AppendByteToBytes(ADst, Byte((Rem mod 128) + 128));
    Rem := Rem div 128;
  end;
  AppendByteToBytes(ADst, Byte(Rem));
end;

procedure AppendH3VarInt(var ADst: TBytes; AValue: Int64);
begin
  if AValue < 64 then
  begin
    AppendByteToBytes(ADst, Byte(AValue));
    Exit;
  end;
  if AValue < 16384 then
  begin
    AppendByteToBytes(ADst, $40 or Byte((AValue shr 8) and $3F));
    AppendByteToBytes(ADst, Byte(AValue and $FF));
    Exit;
  end;
  AppendByteToBytes(ADst, $80 or Byte((AValue shr 24) and $3F));
  AppendByteToBytes(ADst, Byte((AValue shr 16) and $FF));
  AppendByteToBytes(ADst, Byte((AValue shr 8) and $FF));
  AppendByteToBytes(ADst, Byte(AValue and $FF));
end;

function BuildH3GetWithAuthFrame(const APath, ABearerToken: AnsiString): TBytes;
var
  Payload: TBytes;
  AuthVal: AnsiString;
begin
  SetLength(Payload, 0);
  AppendByteToBytes(Payload, $00);
  AppendByteToBytes(Payload, $00);
  AppendByteToBytes(Payload, $D1);
  AppendByteToBytes(Payload, $D7);
  AppendQpackInt(Payload, 4, $50, 1);
  AppendQpackInt(Payload, 7, $00, Length(APath));
  AppendRawToBytes(Payload, APath);
  AppendQpackInt(Payload, 4, $50, 0);
  AppendQpackInt(Payload, 7, $00, 9);
  AppendRawToBytes(Payload, 'localhost');
  if Length(ABearerToken) > 0 then
  begin
    AuthVal := AnsiString('Bearer ') + ABearerToken;
    AppendQpackInt(Payload, 3, $20, 13);
    AppendRawToBytes(Payload, 'authorization');
    AppendQpackInt(Payload, 7, $00, Length(AuthVal));
    AppendRawToBytes(Payload, AuthVal);
  end;
  Result := nil;
  AppendH3VarInt(Result, $01);
  AppendH3VarInt(Result, Length(Payload));
  if Length(Payload) > 0 then
  begin
    SetLength(Result, Length(Result) + Length(Payload));
    Move(Payload[0], Result[Length(Result) - Length(Payload)], Length(Payload));
  end;
end;

function DetectH3StatusCode(const ABuf: TBytes): Integer;
var
  I: Integer;
begin
  Result := 0;
  if Length(ABuf) < 4 then
    Exit;
  for I := 2 to Length(ABuf) - 1 do
  begin
    if ABuf[I] = $D9 then
    begin
      Result := 200;
      Exit;
    end;
    if (I + 1 < Length(ABuf)) and (ABuf[I] = $FF) and (ABuf[I + 1] = $00) then
    begin
      Result := 401;
      Exit;
    end;
  end;
  if BytesContainsAscii(ABuf, 'authenticated') or BytesContainsAscii(ABuf, '"status":"ok"') or BytesContainsAscii(ABuf, '200') then
    Result := 200
  else if BytesContainsAscii(ABuf, 'Unauthorized') or BytesContainsAscii(ABuf, '401') then
    Result := 401
  else if BytesContainsAscii(ABuf, '400') then
    Result := 400
  else if BytesContainsAscii(ABuf, '431') then
    Result := 431
  else if BytesContainsAscii(ABuf, '403') then
    Result := 403
  else if BytesContainsAscii(ABuf, '500') then
    Result := 500;
end;

function BuildH3ConnectWtFrame: TBytes;
begin
  Result := TBytes.Create(
    $01, $40, $4F,
    $00, $00,
    $CF,
    $D7,
    $51, $0D, Ord('/'), Ord('w'), Ord('e'), Ord('b'), Ord('t'), Ord('r'), Ord('a'), Ord('n'), Ord('s'), Ord('p'), Ord('o'), Ord('r'), Ord('t'),
    $50, $09, Ord('l'), Ord('o'), Ord('c'), Ord('a'), Ord('l'), Ord('h'), Ord('o'), Ord('s'), Ord('t'),
    $27, $02, Ord(':'), Ord('p'), Ord('r'), Ord('o'), Ord('t'), Ord('o'), Ord('c'), Ord('o'), Ord('l'),
    $0C, Ord('w'), Ord('e'), Ord('b'), Ord('t'), Ord('r'), Ord('a'), Ord('n'), Ord('s'), Ord('p'), Ord('o'), Ord('r'), Ord('t'),
    $26, Ord('o'), Ord('r'), Ord('i'), Ord('g'), Ord('i'), Ord('n'),
    $11, Ord('h'), Ord('t'), Ord('t'), Ord('p'), Ord('s'), Ord(':'), Ord('/'), Ord('/'), Ord('l'), Ord('o'), Ord('c'), Ord('a'), Ord('l'), Ord('h'), Ord('o'), Ord('s'), Ord('t')
  );
end;

function LoopbackSvrConnCb(Connection: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
var
  Ctx: PQuicLoopbackCtx;
  Ev: PQuicConnEventHead;
  PeerEv: PQuicConnPeerStreamEv;
begin
  Result := 0;
  Ctx := PQuicLoopbackCtx(Context);
  Ev := PQuicConnEventHead(Event);
  if (Ctx = nil) or (Ev = nil) then
    Exit;
  if Ev^.Type_ = 0 then
    Ctx^.SvrConnected := True
  else if Ev^.Type_ = 6 then
  begin
    PeerEv := PQuicConnPeerStreamEv(Event);
    Ctx^.StreamOpenedOnSvr := True;
    Ctx^.Api^.SetCallbackHandler(PeerEv^.Stream, @LoopbackSvrStreamCb, Ctx);
  end
  else if Ev^.Type_ = 3 then
  begin
    Ctx^.Api^.ConnectionClose(Connection);
    if Ctx^.SvrConn = Connection then
      Ctx^.SvrConn := nil;
  end;
end;

function LoopbackCliConnCb(Connection: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
var
  Ctx: PQuicLoopbackCtx;
  Ev: PQuicConnEventHead;
  CertEv: PQuicPeerCertEv;
begin
  Result := 0;
  Ctx := PQuicLoopbackCtx(Context);
  Ev := PQuicConnEventHead(Event);
  if (Ctx = nil) or (Ev = nil) then
    Exit;
  if Ev^.Type_ = 0 then
    Ctx^.CliConnected := True
  else if (Ev^.Type_ = 15) and (Ctx^.ExpectedCert <> nil) then
  begin
    CertEv := PQuicPeerCertEv(Event);
    if (CertEv^.Certificate <> nil) and Assigned(OsslX509Cmp) and (OsslX509Cmp(PX509(CertEv^.Certificate), Ctx^.ExpectedCert) = 0) then
      Ctx^.PeerCertMatched := True
    else
      Result := $80004005;
  end;
end;

function LoopbackListenerCb(Listener: Pointer; Context: Pointer; Event: Pointer): Cardinal; cdecl;
var
  Ctx: PQuicLoopbackCtx;
  Ev: PQuicListenerEvent;
begin
  Result := 0;
  Ctx := PQuicLoopbackCtx(Context);
  Ev := PQuicListenerEvent(Event);
  if (Ctx = nil) or (Ev = nil) then
    Exit;
  if Ev^.Type_ = 0 then
  begin
    Ctx^.SvrConn := Ev^.Connection;
    Ctx^.Api^.SetCallbackHandler(Ev^.Connection, @LoopbackSvrConnCb, Ctx);
    Result := Ctx^.Api^.ConnectionSetConfiguration(Ev^.Connection, Ctx^.SvrCfg);
  end;
end;

function LoadQuicLib(const ACandidates: array of string; out ALoadedPath: string): TQuicLibHandle;
var
  I: Integer;
  {$IFDEF MSWINDOWS}
  FullCandidate: string;
  {$ENDIF}
begin
  Result := 0;
  ALoadedPath := '';
  for I := Low(ACandidates) to High(ACandidates) do
  begin
    {$IFDEF MSWINDOWS}
    if (Pos('\', ACandidates[I]) > 0) or (Pos('/', ACandidates[I]) > 0) then
    begin
      FullCandidate := ExpandFileName(ACandidates[I]);
      if FileExists(FullCandidate) then
        Result := LoadLibraryEx(PChar(FullCandidate), 0, LOAD_WITH_ALTERED_SEARCH_PATH)
      else
        Result := 0;
    end
    else
      Result := LoadLibrary(PChar(ACandidates[I]));
    {$ELSE}
    Result := LoadLibrary(ACandidates[I]);
    {$ENDIF}
    if Result <> 0 then
    begin
      ALoadedPath := ACandidates[I];
      Exit;
    end;
  end;
end;

function GetQuicProc(ALib: TQuicLibHandle; const AName: string): Pointer;
begin
  if ALib = 0 then
  begin
    Result := nil;
    Exit;
  end;
  {$IFDEF MSWINDOWS}
  Result := GetProcAddress(ALib, PAnsiChar(AnsiString(AName)));
  {$ELSE}
  Result := GetProcedureAddress(ALib, AnsiString(AName));
  {$ENDIF}
end;

function ResolveQuicCandidates(AUseOpenSslVariant: Boolean): TArray<string>;
var
  BaseDir: string;
begin
  Result := nil;
  BaseDir := ExtractFilePath(ParamStr(0));
  {$IFDEF MSWINDOWS}
  SetLength(Result, 6);
  if AUseOpenSslVariant then
  begin
    Result[0] := BaseDir + 'msquicSSL.dll';
    Result[1] := BaseDir + '..\..\bin\msquicSSL.dll';
    Result[2] := BaseDir + '..\..\..\bin\msquicSSL.dll';
    Result[3] := BaseDir + '..\..\..\..\bin\msquicSSL.dll';
    Result[4] := BaseDir + '..\..\..\..\..\bin\msquicSSL.dll';
    Result[5] := 'msquicSSL.dll';
  end
  else
  begin
    Result[0] := BaseDir + 'msquic.dll';
    Result[1] := BaseDir + '..\..\bin\msquic.dll';
    Result[2] := BaseDir + '..\..\..\bin\msquic.dll';
    Result[3] := BaseDir + '..\..\..\..\bin\msquic.dll';
    Result[4] := BaseDir + '..\..\..\..\..\bin\msquic.dll';
    Result[5] := 'msquic.dll';
  end;
  {$ELSE}
  SetLength(Result, 3);
  Result[0] := BaseDir + 'libmsquic.so.2';
  Result[1] := BaseDir + '../../bin/libmsquic.so.2';
  Result[2] := 'libmsquic.so.2';
  {$ENDIF}
end;

function ProbeMsQuicVariant(AUseOpenSslVariant: Boolean): TMsQuicProbeResult;
var
  Candidates: TArray<string>;
  Lib: TQuicLibHandle;
  OpenFn: TMsQuicOpenVersionFn;
  CloseFn: TMsQuicCloseFn;
  ApiPtr: Pointer;
  Head: PQUIC_API_TABLE_FULL;
  RegCfg: TQUIC_REGISTRATION_CONFIG;
  RegHandle: Pointer;
  RegStatus: Cardinal;
begin
  Result.Available := False;
  Result.DllPath := '';
  Result.OpenStatus := $FFFFFFFF;
  Result.RegistrationOk := False;
  Result.ErrorMsg := '';

  if AUseOpenSslVariant then
    Result.VariantName := 'msquicSSL (OpenSSL/quictls)'
  else
    Result.VariantName := 'msquic (Schannel/OS)';

  Candidates := ResolveQuicCandidates(AUseOpenSslVariant);
  Lib := LoadQuicLib(Candidates, Result.DllPath);
  if Lib = 0 then
  begin
    Result.ErrorMsg := 'Library not found';
    Exit;
  end;

  try
    @OpenFn := GetQuicProc(Lib, 'MsQuicOpenVersion');
    @CloseFn := GetQuicProc(Lib, 'MsQuicClose');
    if (not Assigned(OpenFn)) or (not Assigned(CloseFn)) then
    begin
      Result.ErrorMsg := 'Missing MsQuicOpenVersion / MsQuicClose exports';
      Exit;
    end;

    ApiPtr := nil;
    Result.OpenStatus := OpenFn(2, ApiPtr);
    if (Result.OpenStatus <> 0) or (ApiPtr = nil) then
    begin
      Result.ErrorMsg := Format('MsQuicOpenVersion(2) failed: 0x%x', [Result.OpenStatus]);
      Exit;
    end;

    Result.Available := True;
    Head := PQUIC_API_TABLE_FULL(ApiPtr);
    if Assigned(Head^.RegistrationOpen) and Assigned(Head^.RegistrationClose) then
    begin
      RegCfg.AppName := 'GSecQuic';
      RegCfg.ExecutionProfile := 0;
      RegHandle := nil;
      RegStatus := Head^.RegistrationOpen(@RegCfg, RegHandle);
      if (RegStatus = 0) and (RegHandle <> nil) then
      begin
        Result.RegistrationOk := True;
        Head^.RegistrationClose(RegHandle);
      end
      else
        Result.ErrorMsg := Format('RegistrationOpen failed: 0x%x', [RegStatus]);
    end;

    CloseFn(ApiPtr);
  finally
    {$IFDEF MSWINDOWS}
    FreeLibrary(Lib);
    {$ENDIF}
  end;
end;

function TestMsQuicConfigAndListener(AUseOpenSslVariant: Boolean; const ACertFile, AKeyFile: string; out ADetails: string): Boolean;
var
  Candidates: TArray<string>;
  LoadedPath: string;
  Lib: TQuicLibHandle;
  OpenFn: TMsQuicOpenVersionFn;
  CloseFn: TMsQuicCloseFn;
  ApiPtr: Pointer;
  Api: PQUIC_API_TABLE_FULL;
  RegCfg: TQUIC_REGISTRATION_CONFIG;
  RegHandle, CfgHandle, LstHandle: Pointer;
  AlpnBytes: array[0..1] of Byte;
  AlpnBuf: TQuicBuffer;
  CertFileRec: TQuicCertFile;
  CredCfg: TQuicCredConfig;
  CertAnsi, KeyAnsi: AnsiString;
  Status: Cardinal;
begin
  Result := False;
  ADetails := '';
  Candidates := ResolveQuicCandidates(AUseOpenSslVariant);
  Lib := LoadQuicLib(Candidates, LoadedPath);
  if Lib = 0 then
  begin
    ADetails := 'Library not found';
    Exit;
  end;

  try
    @OpenFn := GetQuicProc(Lib, 'MsQuicOpenVersion');
    @CloseFn := GetQuicProc(Lib, 'MsQuicClose');
    if (not Assigned(OpenFn)) or (not Assigned(CloseFn)) then
    begin
      ADetails := 'Missing MsQuic exports';
      Exit;
    end;
    ApiPtr := nil;
    if (OpenFn(2, ApiPtr) <> 0) or (ApiPtr = nil) then
    begin
      ADetails := 'MsQuicOpenVersion(2) failed';
      Exit;
    end;

    Api := PQUIC_API_TABLE_FULL(ApiPtr);
    RegHandle := nil;
    CfgHandle := nil;
    LstHandle := nil;
    try
      RegCfg.AppName := 'GSecQuicProbe';
      RegCfg.ExecutionProfile := 0;
      Status := Api^.RegistrationOpen(@RegCfg, RegHandle);
      if Status <> 0 then
      begin
        ADetails := Format('RegistrationOpen=0x%x', [Status]);
        Exit;
      end;

      AlpnBytes[0] := Ord('h');
      AlpnBytes[1] := Ord('3');
      AlpnBuf.Length := 2;
      AlpnBuf.Buffer := @AlpnBytes[0];

      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, nil, 0, nil, CfgHandle);
      if Status <> 0 then
      begin
        ADetails := Format('ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;

      CertAnsi := AnsiString(ACertFile);
      KeyAnsi := AnsiString(AKeyFile);
      CertFileRec.CertificateFile := PAnsiChar(CertAnsi);
      CertFileRec.PrivateKeyFile := PAnsiChar(KeyAnsi);
      FillChar(CredCfg, SizeOf(CredCfg), 0);
      CredCfg.Type_ := 4;
      CredCfg.Flags := 0;
      CredCfg.Certificate := @CertFileRec;

      Status := Api^.ConfigurationLoadCredential(CfgHandle, @CredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('ConfigurationLoadCredential(PEM ECDSA)=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ListenerOpen(RegHandle, @DummyListenerCb, nil, LstHandle);
      if Status <> 0 then
      begin
        ADetails := Format('ListenerOpen=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ListenerStart(LstHandle, @AlpnBuf, 1, nil);
      if Status <> 0 then
      begin
        ADetails := Format('ListenerStart(h3)=0x%x', [Status]);
        Exit;
      end;

      Api^.ListenerStop(LstHandle);
      ADetails := 'ConfigurationOpen + LoadCredential(ECDSA PEM) + ListenerStart(h3) OK';
      Result := True;
    finally
      if LstHandle <> nil then
        Api^.ListenerClose(LstHandle);
      if CfgHandle <> nil then
        Api^.ConfigurationClose(CfgHandle);
      if RegHandle <> nil then
        Api^.RegistrationClose(RegHandle);
      CloseFn(ApiPtr);
    end;
  finally
    {$IFDEF MSWINDOWS}
    FreeLibrary(Lib);
    {$ENDIF}
  end;
end;

function TestMsQuicLoopbackHandshake(AUseOpenSslVariant: Boolean; const ACertFile, AKeyFile: string; APort: Word; out ADetails: string): Boolean;
var
  Candidates: TArray<string>;
  LoadedPath: string;
  Lib: TQuicLibHandle;
  OpenFn: TMsQuicOpenVersionFn;
  CloseFn: TMsQuicCloseFn;
  ApiPtr: Pointer;
  Api: PQUIC_API_TABLE_FULL;
  RegCfg: TQUIC_REGISTRATION_CONFIG;
  RegHandle, SvrCfg, CliCfg, LstHandle, CliConn: Pointer;
  AlpnBytes: array[0..1] of Byte;
  AlpnBuf: TQuicBuffer;
  CertFileRec: TQuicCertFile;
  SvrCredCfg, CliCredCfg: TQuicCredConfig;
  CertAnsi, KeyAnsi: AnsiString;
  Addr: TQuicAddrIn;
  Ctx: TQuicLoopbackCtx;
  Status: Cardinal;
  WaitMs: Integer;
begin
  Result := False;
  ADetails := '';
  Candidates := ResolveQuicCandidates(AUseOpenSslVariant);
  Lib := LoadQuicLib(Candidates, LoadedPath);
  if Lib = 0 then
  begin
    ADetails := 'Library not found';
    Exit;
  end;

  try
    @OpenFn := GetQuicProc(Lib, 'MsQuicOpenVersion');
    @CloseFn := GetQuicProc(Lib, 'MsQuicClose');
    if (not Assigned(OpenFn)) or (not Assigned(CloseFn)) then
    begin
      ADetails := 'Missing MsQuic exports';
      Exit;
    end;
    ApiPtr := nil;
    if (OpenFn(2, ApiPtr) <> 0) or (ApiPtr = nil) then
    begin
      ADetails := 'MsQuicOpenVersion(2) failed';
      Exit;
    end;

    Api := PQUIC_API_TABLE_FULL(ApiPtr);
    RegHandle := nil;
    SvrCfg := nil;
    CliCfg := nil;
    LstHandle := nil;
    CliConn := nil;
    FillChar(Ctx, SizeOf(Ctx), 0);
    Ctx.Api := Api;
    try
      RegCfg.AppName := 'GSecQuicLoopback';
      RegCfg.ExecutionProfile := 0;
      Status := Api^.RegistrationOpen(@RegCfg, RegHandle);
      if Status <> 0 then
      begin
        ADetails := Format('RegistrationOpen=0x%x', [Status]);
        Exit;
      end;

      AlpnBytes[0] := Ord('h');
      AlpnBytes[1] := Ord('3');
      AlpnBuf.Length := 2;
      AlpnBuf.Buffer := @AlpnBytes[0];

      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, nil, 0, nil, SvrCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Svr ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;
      Ctx.SvrCfg := SvrCfg;

      CertAnsi := AnsiString(ACertFile);
      KeyAnsi := AnsiString(AKeyFile);
      CertFileRec.CertificateFile := PAnsiChar(CertAnsi);
      CertFileRec.PrivateKeyFile := PAnsiChar(KeyAnsi);
      FillChar(SvrCredCfg, SizeOf(SvrCredCfg), 0);
      SvrCredCfg.Type_ := 4;
      SvrCredCfg.Flags := 0;
      SvrCredCfg.Certificate := @CertFileRec;
      Status := Api^.ConfigurationLoadCredential(SvrCfg, @SvrCredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Svr LoadCredential=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, nil, 0, nil, CliCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Cli ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;
      FillChar(CliCredCfg, SizeOf(CliCredCfg), 0);
      CliCredCfg.Type_ := 0;
      CliCredCfg.Flags := $00000001 or $00000004;
      Status := Api^.ConfigurationLoadCredential(CliCfg, @CliCredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Cli LoadCredential=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ListenerOpen(RegHandle, @LoopbackListenerCb, @Ctx, LstHandle);
      if Status <> 0 then
      begin
        ADetails := Format('ListenerOpen=0x%x', [Status]);
        Exit;
      end;

      FillChar(Addr, SizeOf(Addr), 0);
      Addr.Family := 2;
      Addr.PortBe := ((APort and $FF) shl 8) or (APort shr 8);
      Addr.Addr4[0] := 127;
      Addr.Addr4[1] := 0;
      Addr.Addr4[2] := 0;
      Addr.Addr4[3] := 1;

      Status := Api^.ListenerStart(LstHandle, @AlpnBuf, 1, @Addr);
      if Status <> 0 then
      begin
        ADetails := Format('ListenerStart(127.0.0.1:%d)=0x%x', [APort, Status]);
        Exit;
      end;

      Status := Api^.ConnectionOpen(RegHandle, @LoopbackCliConnCb, @Ctx, CliConn);
      if Status <> 0 then
      begin
        ADetails := Format('ConnectionOpen=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ConnectionStart(CliConn, CliCfg, 2, '127.0.0.1', APort);
      if (Status <> 0) and (Status <> $000703E5) and (Status <> $FFFFFFFE) then
      begin
        ADetails := Format('ConnectionStart=0x%x', [Status]);
        Exit;
      end;

      WaitMs := 0;
      while (WaitMs < 3000) and ((not Ctx.SvrConnected) or (not Ctx.CliConnected)) do
      begin
        Sleep(10);
        Inc(WaitMs, 10);
      end;

      if Ctx.SvrConnected and Ctx.CliConnected then
      begin
        Result := True;
        ADetails := Format('127.0.0.1:%d QUIC E2E handshake OK (ALPN=h3, %dms)', [APort, WaitMs]);
      end
      else
        ADetails := Format('QUIC handshake timeout (svr=%s cli=%s)', [BoolToStr(Ctx.SvrConnected, True), BoolToStr(Ctx.CliConnected, True)]);

      Api^.ListenerStop(LstHandle);
      if Ctx.SvrConn <> nil then
        Api^.ConnectionShutdown(Ctx.SvrConn, 0, 0);
      if CliConn <> nil then
        Api^.ConnectionShutdown(CliConn, 0, 0);
      Sleep(20);
    finally
      if CliConn <> nil then
        Api^.ConnectionClose(CliConn);
      if LstHandle <> nil then
        Api^.ListenerClose(LstHandle);
      if CliCfg <> nil then
        Api^.ConfigurationClose(CliCfg);
      if SvrCfg <> nil then
        Api^.ConfigurationClose(SvrCfg);
      if RegHandle <> nil then
        Api^.RegistrationClose(RegHandle);
      CloseFn(ApiPtr);
    end;
  finally
    {$IFDEF MSWINDOWS}
    FreeLibrary(Lib);
    {$ENDIF}
  end;
end;

function TestMsQuicRealStreamsLoopback(AUseOpenSslVariant: Boolean; const ACertFile, AKeyFile: string; APort: Word; out ADetails: string): Boolean;
var
  Candidates: TArray<string>;
  LoadedPath: string;
  Lib: TQuicLibHandle;
  OpenFn: TMsQuicOpenVersionFn;
  CloseFn: TMsQuicCloseFn;
  ApiPtr: Pointer;
  Api: PQUIC_API_TABLE_FULL;
  RegCfg: TQUIC_REGISTRATION_CONFIG;
  RegHandle, SvrCfg, CliCfg, LstHandle, CliConn, CliStream: Pointer;
  AlpnBytes: array[0..1] of Byte;
  AlpnBuf, SendBuf: TQuicBuffer;
  Payload: AnsiString;
  Settings: TQuicSettings;
  CertFileRec: TQuicCertFile;
  SvrCredCfg, CliCredCfg: TQuicCredConfig;
  CertAnsi, KeyAnsi: AnsiString;
  Addr: TQuicAddrIn;
  Ctx: TQuicLoopbackCtx;
  Status: Cardinal;
  WaitMs: Integer;
begin
  Result := False;
  ADetails := '';
  Candidates := ResolveQuicCandidates(AUseOpenSslVariant);
  Lib := LoadQuicLib(Candidates, LoadedPath);
  if Lib = 0 then
  begin
    ADetails := 'Library not found';
    Exit;
  end;

  try
    @OpenFn := GetQuicProc(Lib, 'MsQuicOpenVersion');
    @CloseFn := GetQuicProc(Lib, 'MsQuicClose');
    if (not Assigned(OpenFn)) or (not Assigned(CloseFn)) then
    begin
      ADetails := 'Missing MsQuic exports';
      Exit;
    end;
    ApiPtr := nil;
    if (OpenFn(2, ApiPtr) <> 0) or (ApiPtr = nil) then
    begin
      ADetails := 'MsQuicOpenVersion(2) failed';
      Exit;
    end;

    Api := PQUIC_API_TABLE_FULL(ApiPtr);
    RegHandle := nil;
    SvrCfg := nil;
    CliCfg := nil;
    LstHandle := nil;
    CliConn := nil;
    CliStream := nil;
    FillChar(Ctx, SizeOf(Ctx), 0);
    Ctx.Api := Api;
    try
      RegCfg.AppName := 'GSecQuicStreams';
      RegCfg.ExecutionProfile := 0;
      Status := Api^.RegistrationOpen(@RegCfg, RegHandle);
      if Status <> 0 then
      begin
        ADetails := Format('RegistrationOpen=0x%x', [Status]);
        Exit;
      end;

      AlpnBytes[0] := Ord('h');
      AlpnBytes[1] := Ord('3');
      AlpnBuf.Length := 2;
      AlpnBuf.Buffer := @AlpnBytes[0];

      FillChar(Settings, SizeOf(Settings), 0);
      Settings.IsSetFlags := (UInt64(1) shl 2) or (UInt64(1) shl 18) or (UInt64(1) shl 19);
      Settings.IdleTimeoutMs := 15000;
      Settings.PeerBidiStreamCount := 4;
      Settings.PeerUnidiStreamCount := 4;

      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, @Settings, SizeOf(Settings), nil, SvrCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Svr ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;
      Ctx.SvrCfg := SvrCfg;

      CertAnsi := AnsiString(ACertFile);
      KeyAnsi := AnsiString(AKeyFile);
      CertFileRec.CertificateFile := PAnsiChar(CertAnsi);
      CertFileRec.PrivateKeyFile := PAnsiChar(KeyAnsi);
      FillChar(SvrCredCfg, SizeOf(SvrCredCfg), 0);
      SvrCredCfg.Type_ := 4;
      SvrCredCfg.Certificate := @CertFileRec;
      Status := Api^.ConfigurationLoadCredential(SvrCfg, @SvrCredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Svr LoadCredential=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, @Settings, SizeOf(Settings), nil, CliCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Cli ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;
      FillChar(CliCredCfg, SizeOf(CliCredCfg), 0);
      CliCredCfg.Type_ := 0;
      CliCredCfg.Flags := $00000001 or $00000004;
      Status := Api^.ConfigurationLoadCredential(CliCfg, @CliCredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Cli LoadCredential=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ListenerOpen(RegHandle, @LoopbackListenerCb, @Ctx, LstHandle);
      if Status <> 0 then
      begin
        ADetails := Format('ListenerOpen=0x%x', [Status]);
        Exit;
      end;

      FillChar(Addr, SizeOf(Addr), 0);
      Addr.Family := 2;
      Addr.PortBe := ((APort and $FF) shl 8) or (APort shr 8);
      Addr.Addr4[0] := 127;
      Addr.Addr4[1] := 0;
      Addr.Addr4[2] := 0;
      Addr.Addr4[3] := 1;

      Status := Api^.ListenerStart(LstHandle, @AlpnBuf, 1, @Addr);
      if Status <> 0 then
      begin
        ADetails := Format('ListenerStart=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ConnectionOpen(RegHandle, @LoopbackCliConnCb, @Ctx, CliConn);
      if Status <> 0 then
      begin
        ADetails := Format('ConnectionOpen=0x%x', [Status]);
        Exit;
      end;

      Status := Api^.ConnectionStart(CliConn, CliCfg, 2, '127.0.0.1', APort);
      if (Status <> 0) and (Status <> $000703E5) and (Status <> $FFFFFFFE) then
      begin
        ADetails := Format('ConnectionStart=0x%x', [Status]);
        Exit;
      end;

      WaitMs := 0;
      while (WaitMs < 3000) and ((not Ctx.SvrConnected) or (not Ctx.CliConnected)) do
      begin
        Sleep(10);
        Inc(WaitMs, 10);
      end;
      if not (Ctx.SvrConnected and Ctx.CliConnected) then
      begin
        ADetails := 'QUIC connection timeout';
        Exit;
      end;

      Status := Api^.StreamOpen(CliConn, 0, @LoopbackCliStreamCb, @Ctx, CliStream);
      if Status <> 0 then
      begin
        ADetails := Format('StreamOpen=0x%x', [Status]);
        Exit;
      end;
      Status := Api^.StreamStart(CliStream, 0);
      if (Status <> 0) and (Status <> $000703E5) and (Status <> $FFFFFFFE) then
      begin
        ADetails := Format('StreamStart=0x%x', [Status]);
        Exit;
      end;

      Payload := 'GSEC_QUIC_STREAM';
      SendBuf.Length := Length(Payload);
      SendBuf.Buffer := PByte(PAnsiChar(Payload));
      Status := Api^.StreamSend(CliStream, @SendBuf, 1, 0, nil);
      if (Status <> 0) and (Status <> $000703E5) and (Status <> $FFFFFFFE) then
      begin
        ADetails := Format('StreamSend=0x%x', [Status]);
        Exit;
      end;

      WaitMs := 0;
      while (WaitMs < 2000) and (Ctx.StreamReceivedBytes < Length(Payload)) do
      begin
        Sleep(10);
        Inc(WaitMs, 10);
      end;

      Api^.StreamShutdown(CliStream, 2, 1);
      WaitMs := 0;
      while (WaitMs < 1000) and (not Ctx.StreamAbortedOnSvr) do
      begin
        Sleep(10);
        Inc(WaitMs, 10);
      end;

      Result := Ctx.StreamOpenedOnSvr and (Ctx.StreamReceivedBytes >= Length(Payload)) and Ctx.StreamAbortedOnSvr;
      ADetails := Format('127.0.0.1:%d real QUIC stream open+recv(%dB)+abort=%s',
        [APort, Ctx.StreamReceivedBytes, BoolToStr(Ctx.StreamAbortedOnSvr, True)]);

      Api^.ListenerStop(LstHandle);
      if Ctx.SvrConn <> nil then
        Api^.ConnectionShutdown(Ctx.SvrConn, 0, 0);
      if CliConn <> nil then
        Api^.ConnectionShutdown(CliConn, 0, 0);
      Sleep(20);
    finally
      if CliConn <> nil then
        Api^.ConnectionClose(CliConn);
      if LstHandle <> nil then
        Api^.ListenerClose(LstHandle);
      if CliCfg <> nil then
        Api^.ConfigurationClose(CliCfg);
      if SvrCfg <> nil then
        Api^.ConfigurationClose(SvrCfg);
      if RegHandle <> nil then
        Api^.RegistrationClose(RegHandle);
      CloseFn(ApiPtr);
    end;
  finally
    {$IFDEF MSWINDOWS}
    FreeLibrary(Lib);
    {$ENDIF}
  end;
end;

function MeasureQuicCertBudget(AKind: TGSecKeyKind; const AWorkDir: string): TQuicCertBudgetReport;
var
  CertRes: TGSecCertPairResult;
  CertFile, KeyFile: string;
begin
  Result.CertPemBytes := 0;
  Result.EstimatedInitialFlights := 0;
  Result.FitsSingleUdpMtu := False;
  Result.FitsRfc9000AntiAmplification := False;
  Result.Sha256Hex := '';

  case AKind of
    kkEcdsaP256: Result.AlgName := 'ECDSA-P256';
    kkRsa2048: Result.AlgName := 'RSA-2048';
    kkRsa3072: Result.AlgName := 'RSA-3072';
    kkMlDsa65: Result.AlgName := 'ML-DSA-65';
  else
    Result.AlgName := 'Other';
  end;

  CertFile := IncludeTrailingPathDelimiter(AWorkDir) + 'quic_budget_' + Result.AlgName + '.crt';
  KeyFile := IncludeTrailingPathDelimiter(AWorkDir) + 'quic_budget_' + Result.AlgName + '.key';
  CertRes := GenerateKeyAndSelfSignedCert(AKind, 'localhost', 14, CertFile, KeyFile);
  if CertRes.Success then
  begin
    Result.CertPemBytes := CertRes.CertBytes;
    Result.Sha256Hex := CertRes.Sha256Hex;
    Result.EstimatedInitialFlights := (CertRes.CertBytes + 1199) div 1200;
    Result.FitsSingleUdpMtu := CertRes.CertBytes <= 1200;
    Result.FitsRfc9000AntiAmplification := CertRes.CertBytes <= RFC9000_ANTI_AMPLIFICATION_BUDGET;
  end;
end;

function IsWebTransportHashValid(const ASlots: array of TWebTransportHashSlot; const AClientHash: string; ANowUnix: Int64): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AClientHash = '' then
    Exit;
  for I := Low(ASlots) to High(ASlots) do
  begin
    if (ASlots[I].Sha256Hex = AClientHash) and
       (ANowUnix >= ASlots[I].NotBeforeUnix) and
       (ANowUnix <= ASlots[I].NotAfterUnix) and
       ((ASlots[I].NotAfterUnix - ASlots[I].NotBeforeUnix) <= (14 * 86400)) then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function RecordH3StreamReset(var AGuard: TH3RapidResetGuard; ANowUnix: Int64): Boolean;
begin
  if (AGuard.WindowStartUnix = 0) or ((ANowUnix - AGuard.WindowStartUnix) >= 10) then
  begin
    AGuard.WindowStartUnix := ANowUnix;
    AGuard.ResetCount := 0;
    AGuard.Blocked := False;
  end;
  Inc(AGuard.ResetCount);
  if AGuard.ResetCount > AGuard.MaxResetsInWindow then
    AGuard.Blocked := True;
  Result := not AGuard.Blocked;
end;

function ProbeQuicEndpoint(AUseOpenSslVariant: Boolean; const AHost: string; APort: Word; const AAlpn: string; out ADetails: string): Boolean;
begin
  Result := ProbeQuicEndpoint(AUseOpenSslVariant, AHost, APort, AAlpn, 'quic', '', ADetails);
end;

function ProbeQuicEndpoint(AUseOpenSslVariant: Boolean; const AHost: string; APort: Word; const AAlpn: string; const AMode: string; const ACaFile: string; out ADetails: string): Boolean;
var
  Candidates: TArray<string>;
  LoadedPath: string;
  Lib: TQuicLibHandle;
  OpenFn: TMsQuicOpenVersionFn;
  CloseFn: TMsQuicCloseFn;
  ApiPtr: Pointer;
  Api: PQUIC_API_TABLE_FULL;
  RegCfg: TQUIC_REGISTRATION_CONFIG;
  RegHandle, CliCfg, CliConn: Pointer;
  CtrlStream, ReqStream, WtStream: Pointer;
  CtrlBuf, ReqBuf, WtBuf: TQuicBuffer;
  CtrlBytes, ReqBytes, WtBytes: TBytes;
  AlpnAnsi: AnsiString;
  ModeStr: string;
  AlpnBytes: TBytes;
  AlpnBuf: TQuicBuffer;
  CliCredCfg: TQuicCredConfig;
  HostAnsi: AnsiString;
  Ctx: TQuicLoopbackCtx;
  WtCtx: TQuicLoopbackCtx;
  Status: Cardinal;
  WaitMs: Integer;
  I: Integer;
  SslErr: string;
  ExpectedCert: PX509;
  PemBytes: TBytes;
  PemBio: PBIO;
begin
  Result := False;
  ADetails := '';
  ExpectedCert := nil;
  ModeStr := LowerCase(Trim(AMode));
  if ModeStr = '' then
    ModeStr := 'quic';
  if AUseOpenSslVariant then
    EnsureOpenSslLoaded(SslErr);
  if AUseOpenSslVariant and (Trim(ACaFile) <> '') then
  begin
    if (not FileExists(ACaFile)) or (not Assigned(OsslPemReadBioX509)) or (not Assigned(OsslX509Cmp)) then
    begin
      ADetails := 'Certificate pinning file or OpenSSL X509 APIs unavailable';
      Exit;
    end;
    PemBytes := ReadFileBytes(ACaFile);
    if Length(PemBytes) > 0 then
    begin
      PemBio := OsslBioNewMemBuf(@PemBytes[0], Length(PemBytes));
      if PemBio <> nil then
      begin
        ExpectedCert := OsslPemReadBioX509(PemBio, nil, nil, nil);
        OsslBioFree(PemBio);
      end;
    end;
    if ExpectedCert = nil then
    begin
      ADetails := 'Failed to parse expected QUIC certificate PEM';
      Exit;
    end;
  end;
  Candidates := ResolveQuicCandidates(AUseOpenSslVariant);
  Lib := LoadQuicLib(Candidates, LoadedPath);
  if Lib = 0 then
  begin
    ADetails := 'Library not found';
    Exit;
  end;
  try
    @OpenFn := GetQuicProc(Lib, 'MsQuicOpenVersion');
    @CloseFn := GetQuicProc(Lib, 'MsQuicClose');
    if (not Assigned(OpenFn)) or (not Assigned(CloseFn)) then
    begin
      ADetails := 'Missing MsQuic exports';
      Exit;
    end;
    ApiPtr := nil;
    if (OpenFn(2, ApiPtr) <> 0) or (ApiPtr = nil) then
    begin
      ADetails := 'MsQuicOpenVersion(2) failed';
      Exit;
    end;
    Api := PQUIC_API_TABLE_FULL(ApiPtr);
    RegHandle := nil;
    CliCfg := nil;
    CliConn := nil;
    FillChar(Ctx, SizeOf(Ctx), 0);
    Ctx.Api := Api;
    try
      RegCfg.AppName := 'GSecQuicProbe';
      RegCfg.ExecutionProfile := 0;
      Status := Api^.RegistrationOpen(@RegCfg, RegHandle);
      if Status <> 0 then
      begin
        ADetails := Format('RegistrationOpen=0x%x', [Status]);
        Exit;
      end;
      if Trim(AAlpn) = '' then
        AlpnAnsi := 'h3'
      else
        AlpnAnsi := AnsiString(Trim(AAlpn));
      SetLength(AlpnBytes, Length(AlpnAnsi));
      for I := 1 to Length(AlpnAnsi) do
        AlpnBytes[I - 1] := Byte(AlpnAnsi[I]);
      AlpnBuf.Length := Length(AlpnBytes);
      AlpnBuf.Buffer := @AlpnBytes[0];
      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, nil, 0, nil, CliCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Cli ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;
      FillChar(CliCredCfg, SizeOf(CliCredCfg), 0);
      CliCredCfg.Type_ := 0;
      if ExpectedCert <> nil then
      begin
        Ctx.ExpectedCert := ExpectedCert;
        CliCredCfg.Flags := $00000001 or $00000004 or $00000010;
      end
      else
        CliCredCfg.Flags := $00000001 or $00000004;
      Status := Api^.ConfigurationLoadCredential(CliCfg, @CliCredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('Cli LoadCredential=0x%x', [Status]);
        Exit;
      end;
      Status := Api^.ConnectionOpen(RegHandle, @LoopbackCliConnCb, @Ctx, CliConn);
      if Status <> 0 then
      begin
        ADetails := Format('ConnectionOpen=0x%x', [Status]);
        Exit;
      end;
      HostAnsi := AnsiString(AHost);
      Status := Api^.ConnectionStart(CliConn, CliCfg, 2, PAnsiChar(HostAnsi), APort);
      if (Status <> 0) and (Status <> $000703E5) and (Status <> $FFFFFFFE) then
      begin
        ADetails := Format('ConnectionStart=0x%x', [Status]);
        Exit;
      end;
      WaitMs := 0;
      while (WaitMs < 4000) and (not Ctx.CliConnected) do
      begin
        Sleep(10);
        Inc(WaitMs, 10);
      end;
      if not Ctx.CliConnected then
      begin
        ADetails := Format('%s:%d QUIC handshake timeout', [AHost, APort]);
      end
      else if (ExpectedCert <> nil) and (not Ctx.PeerCertMatched) then
      begin
        ADetails := Format('%s:%d QUIC peer certificate mismatch', [AHost, APort]);
      end
      else if ModeStr = 'quic' then
      begin
        Result := True;
        ADetails := Format('%s:%d QUIC handshake OK (ALPN=%s, %dms)', [AHost, APort, string(AlpnAnsi), WaitMs]);
      end
      else
      begin
        CtrlStream := nil;
        ReqStream := nil;
        WtStream := nil;
        CtrlBytes := BuildH3ControlSettings;
        if Api^.StreamOpen(CliConn, 1, @LoopbackCliStreamCb, @Ctx, CtrlStream) = 0 then
        begin
          Api^.StreamStart(CtrlStream, 0);
          CtrlBuf.Length := Length(CtrlBytes);
          CtrlBuf.Buffer := @CtrlBytes[0];
          Api^.StreamSend(CtrlStream, @CtrlBuf, 1, 0, nil);
        end;
        if ModeStr = 'h3' then
          ReqBytes := BuildH3GetStatusFrame
        else
          ReqBytes := BuildH3ConnectWtFrame;
        if Api^.StreamOpen(CliConn, 0, @ProbeCliStreamCb, @Ctx, ReqStream) <> 0 then
          ADetails := 'StreamOpen(ReqStream) failed'
        else
        begin
          Api^.StreamStart(ReqStream, 0);
          ReqBuf.Length := Length(ReqBytes);
          ReqBuf.Buffer := @ReqBytes[0];
          if ModeStr = 'h3' then
            Api^.StreamSend(ReqStream, @ReqBuf, 1, 4, nil)
          else
            Api^.StreamSend(ReqStream, @ReqBuf, 1, 0, nil);
          WaitMs := 0;
          while (WaitMs < 4000) and (not ContainsH3Status200(Ctx.RecvBuf)) do
          begin
            Sleep(10);
            Inc(WaitMs, 10);
          end;
          if not ContainsH3Status200(Ctx.RecvBuf) then
            ADetails := Format('%s:%d %s expected H3 200, got %d bytes', [AHost, APort, ModeStr, Length(Ctx.RecvBuf)])
          else if ModeStr = 'h3' then
          begin
            WaitMs := 0;
            while (WaitMs < 2000) and (not BytesContainsAscii(Ctx.RecvBuf, 'ok')) do
            begin
              Sleep(10);
              Inc(WaitMs, 10);
            end;
            Result := BytesContainsAscii(Ctx.RecvBuf, 'ok');
            ADetails := Format('%s:%d H3 GET /status 200 OK (%d bytes)', [AHost, APort, Length(Ctx.RecvBuf)]);
          end
          else
          begin
            FillChar(WtCtx, SizeOf(WtCtx), 0);
            WtCtx.Api := Api;
            WtBytes := TBytes.Create($40, $41, $00, Ord('w'), Ord('t'), Ord('-'), Ord('n'), Ord('a'), Ord('t'), Ord('i'), Ord('v'), Ord('e'));
            if Api^.StreamOpen(CliConn, 0, @ProbeCliStreamCb, @WtCtx, WtStream) <> 0 then
              ADetails := 'StreamOpen(WtStream) failed'
            else
            begin
              Api^.StreamStart(WtStream, 0);
              WtBuf.Length := Length(WtBytes);
              WtBuf.Buffer := @WtBytes[0];
              Api^.StreamSend(WtStream, @WtBuf, 1, 0, nil);
              WaitMs := 0;
              while (WaitMs < 4000) and (not BytesContainsAscii(WtCtx.RecvBuf, 'wt-native')) do
              begin
                Sleep(10);
                Inc(WaitMs, 10);
              end;
              Result := BytesContainsAscii(WtCtx.RecvBuf, 'wt-native');
              ADetails := Format('%s:%d WT CONNECT 200 + bidi echo=%s (%d bytes)', [AHost, APort, BoolToStr(Result, True), Length(WtCtx.RecvBuf)]);
            end;
          end;
        end;
      end;
      if CliConn <> nil then
        Api^.ConnectionShutdown(CliConn, 0, 0);
      Sleep(20);
    finally
      if CliConn <> nil then
        Api^.ConnectionClose(CliConn);
      if CliCfg <> nil then
        Api^.ConfigurationClose(CliCfg);
      if RegHandle <> nil then
        Api^.RegistrationClose(RegHandle);
      CloseFn(ApiPtr);
    end;
  finally
    if ExpectedCert <> nil then
      OsslX509Free(ExpectedCert);
    {$IFDEF MSWINDOWS}
    FreeLibrary(Lib);
    {$ENDIF}
  end;
end;

function ProbeQuicH3Get(AUseOpenSslVariant: Boolean; const AHost: string; APort: Word; const APath: string; const ABearerToken: string; const ACaFile: string; out AStatusCode: Integer; out ADetails: string): Boolean;
var
  Candidates: TArray<string>;
  LoadedPath: string;
  Lib: TQuicLibHandle;
  OpenFn: TMsQuicOpenVersionFn;
  CloseFn: TMsQuicCloseFn;
  ApiPtr: Pointer;
  Api: PQUIC_API_TABLE_FULL;
  RegCfg: TQUIC_REGISTRATION_CONFIG;
  RegHandle, CliCfg, CliConn: Pointer;
  CtrlStream, ReqStream: Pointer;
  CtrlBuf, ReqBuf: TQuicBuffer;
  CtrlBytes, ReqBytes: TBytes;
  AlpnAnsi: AnsiString;
  AlpnBytes: TBytes;
  AlpnBuf: TQuicBuffer;
  CliCredCfg: TQuicCredConfig;
  HostAnsi: AnsiString;
  Ctx: TQuicLoopbackCtx;
  Status: Cardinal;
  WaitMs: Integer;
  I: Integer;
  SslErr: string;
  ExpectedCert: PX509;
  PemBytes: TBytes;
  PemBio: PBIO;
  PathAnsi: AnsiString;
  TokAnsi: AnsiString;
begin
  Result := False;
  AStatusCode := 0;
  ADetails := '';
  ExpectedCert := nil;
  if AUseOpenSslVariant then
    EnsureOpenSslLoaded(SslErr);
  if AUseOpenSslVariant and (Trim(ACaFile) <> '') then
  begin
    if (not FileExists(ACaFile)) or (not Assigned(OsslPemReadBioX509)) or (not Assigned(OsslX509Cmp)) then
    begin
      ADetails := 'Certificate pinning file or OpenSSL X509 APIs unavailable';
      Exit;
    end;
    PemBytes := ReadFileBytes(ACaFile);
    if Length(PemBytes) > 0 then
    begin
      PemBio := OsslBioNewMemBuf(@PemBytes[0], Length(PemBytes));
      if PemBio <> nil then
      begin
        ExpectedCert := OsslPemReadBioX509(PemBio, nil, nil, nil);
        OsslBioFree(PemBio);
      end;
    end;
    if ExpectedCert = nil then
    begin
      ADetails := 'Failed to parse expected QUIC certificate PEM';
      Exit;
    end;
  end;
  Candidates := ResolveQuicCandidates(AUseOpenSslVariant);
  Lib := LoadQuicLib(Candidates, LoadedPath);
  if Lib = 0 then
  begin
    ADetails := 'Library not found';
    Exit;
  end;
  try
    @OpenFn := GetQuicProc(Lib, 'MsQuicOpenVersion');
    @CloseFn := GetQuicProc(Lib, 'MsQuicClose');
    if (not Assigned(OpenFn)) or (not Assigned(CloseFn)) then
    begin
      ADetails := 'Missing MsQuic exports';
      Exit;
    end;
    ApiPtr := nil;
    if (OpenFn(2, ApiPtr) <> 0) or (ApiPtr = nil) then
    begin
      ADetails := 'MsQuicOpenVersion(2) failed';
      Exit;
    end;
    Api := PQUIC_API_TABLE_FULL(ApiPtr);
    RegHandle := nil;
    CliCfg := nil;
    CliConn := nil;
    FillChar(Ctx, SizeOf(Ctx), 0);
    Ctx.Api := Api;
    try
      RegCfg.AppName := 'GSecH3Get';
      RegCfg.ExecutionProfile := 0;
      Status := Api^.RegistrationOpen(@RegCfg, RegHandle);
      if Status <> 0 then
      begin
        ADetails := Format('RegistrationOpen=0x%x', [Status]);
        Exit;
      end;
      AlpnAnsi := 'h3';
      SetLength(AlpnBytes, Length(AlpnAnsi));
      for I := 1 to Length(AlpnAnsi) do
        AlpnBytes[I - 1] := Byte(AlpnAnsi[I]);
      AlpnBuf.Length := Length(AlpnBytes);
      AlpnBuf.Buffer := @AlpnBytes[0];
      Status := Api^.ConfigurationOpen(RegHandle, @AlpnBuf, 1, nil, 0, nil, CliCfg);
      if Status <> 0 then
      begin
        ADetails := Format('ConfigurationOpen=0x%x', [Status]);
        Exit;
      end;
      FillChar(CliCredCfg, SizeOf(CliCredCfg), 0);
      CliCredCfg.Type_ := 0;
      if ExpectedCert <> nil then
      begin
        Ctx.ExpectedCert := ExpectedCert;
        CliCredCfg.Flags := $00000001 or $00000004 or $00000010;
      end
      else
        CliCredCfg.Flags := $00000001 or $00000004;
      Status := Api^.ConfigurationLoadCredential(CliCfg, @CliCredCfg);
      if Status <> 0 then
      begin
        ADetails := Format('ConfigurationLoadCredential=0x%x', [Status]);
        Exit;
      end;
      Status := Api^.ConnectionOpen(RegHandle, @LoopbackCliConnCb, @Ctx, CliConn);
      if Status <> 0 then
      begin
        ADetails := Format('ConnectionOpen=0x%x', [Status]);
        Exit;
      end;
      HostAnsi := AnsiString(AHost);
      Status := Api^.ConnectionStart(CliConn, CliCfg, 2, PAnsiChar(HostAnsi), APort);
      if (Status <> 0) and (Status <> $000703E5) and (Status <> $FFFFFFFE) then
      begin
        ADetails := Format('ConnectionStart=0x%x', [Status]);
        Exit;
      end;
      WaitMs := 0;
      while (WaitMs < 4000) and (not Ctx.CliConnected) do
      begin
        Sleep(10);
        Inc(WaitMs, 10);
      end;
      if not Ctx.CliConnected then
        ADetails := Format('%s:%d QUIC handshake timeout', [AHost, APort])
      else if (ExpectedCert <> nil) and (not Ctx.PeerCertMatched) then
        ADetails := Format('%s:%d QUIC peer certificate mismatch', [AHost, APort])
      else
      begin
        CtrlStream := nil;
        ReqStream := nil;
        CtrlBytes := BuildH3ControlSettings;
        if Api^.StreamOpen(CliConn, 1, @LoopbackCliStreamCb, @Ctx, CtrlStream) = 0 then
        begin
          Api^.StreamStart(CtrlStream, 0);
          CtrlBuf.Length := Length(CtrlBytes);
          CtrlBuf.Buffer := @CtrlBytes[0];
          Api^.StreamSend(CtrlStream, @CtrlBuf, 1, 0, nil);
        end;
        PathAnsi := AnsiString(Trim(APath));
        if Length(PathAnsi) = 0 then
          PathAnsi := '/status';
        TokAnsi := AnsiString(Trim(ABearerToken));
        ReqBytes := BuildH3GetWithAuthFrame(PathAnsi, TokAnsi);
        if Api^.StreamOpen(CliConn, 0, @ProbeCliStreamCb, @Ctx, ReqStream) <> 0 then
          ADetails := 'StreamOpen(ReqStream) failed'
        else
        begin
          Api^.StreamStart(ReqStream, 0);
          ReqBuf.Length := Length(ReqBytes);
          ReqBuf.Buffer := @ReqBytes[0];
          Api^.StreamSend(ReqStream, @ReqBuf, 1, 4, nil);
          WaitMs := 0;
          while (WaitMs < 4000) and (DetectH3StatusCode(Ctx.RecvBuf) = 0) do
          begin
            Sleep(10);
            Inc(WaitMs, 10);
          end;
          AStatusCode := DetectH3StatusCode(Ctx.RecvBuf);
          Result := AStatusCode > 0;
          ADetails := Format('%s:%d H3 GET %s STATUS=%d (%d bytes)', [AHost, APort, string(PathAnsi), AStatusCode, Length(Ctx.RecvBuf)]);
        end;
      end;
      if CliConn <> nil then
        Api^.ConnectionShutdown(CliConn, 0, 0);
      Sleep(20);
    finally
      if CliConn <> nil then
        Api^.ConnectionClose(CliConn);
      if CliCfg <> nil then
        Api^.ConfigurationClose(CliCfg);
      if RegHandle <> nil then
        Api^.RegistrationClose(RegHandle);
      CloseFn(ApiPtr);
    end;
  finally
    if ExpectedCert <> nil then
      OsslX509Free(ExpectedCert);
    {$IFDEF MSWINDOWS}
    FreeLibrary(Lib);
    {$ENDIF}
  end;
end;

end.
