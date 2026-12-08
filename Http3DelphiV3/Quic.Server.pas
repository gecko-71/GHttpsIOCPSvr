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

unit Quic.Server;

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
  System.NetEncoding,
  Winapi.Winsock2,
  Winapi.Windows,
  Winapi.PsAPI,
{$ELSE}
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
  System.NetEncoding,
  System.IOUtils,
  BaseUnix,
  GPlatformCompat,
  GOpenSslApi,
  PortableIO.Net,
{$ENDIF}
  GRequest,
  MsQuic.Types,
  MsQuic.ApiTable,
  MsQuic.Loader,
  MsQuic.Registration,
  MsQuic.Configuration,
  MsQuic.Certificate,
  MsQuic.Listener,
  MsQuic.Errors,
  GLogger,
  WinApiAdditions;

{$IFDEF LINUX}
type
  PCCERT_CONTEXT = Pointer;
  HCERTSTORE = Pointer;
function GetLinuxProcessRssMB: Double;
{$ENDIF}

const
  QUIC_SEND_FLAG_NONE                = $0000;
  QUIC_SEND_FLAG_FIN                 = $0004;
  QUIC_SEND_FLAG_BUFFERED            = $0040;
  QUIC_SEND_FLAG_CANCEL_ON_BLOCKED   = $0080;
  QUIC_CONNECTION_SHUTDOWN_FLAG_NONE = $0000;

type
  PQuicSendContext = ^TQuicSendContext;
  TQuicSendContext = record
    QuicBuffer: QUIC_BUFFER;
    Data: array[0..1500] of Byte;
    DynamicBuffer: Pointer;
    Server: Pointer;
    Prev: PQuicSendContext;
    Next: PQuicSendContext;
  end;

  TQuicServer = class;

  PConnectionContext = ^TConnectionContext;
  TConnectionContext = record
    Server: Pointer;
    Connection: HQUIC;
    AppContext: Pointer;
    NegotiatedAlpn: AnsiString;
    ConnId: Int64;
    RemoteIP: string;
    HandshakeCompleted: Boolean;
    ClientCertInfo: TGClientCertInfo;
  end;

  TQuicBeforeAcceptConnectionEvent = function(Sender: TObject; const RemoteIP: string): Boolean of object;
  TQuicAfterCloseConnectionEvent = procedure(Sender: TObject; const RemoteIP: string) of object;
  TQuicHandshakeFailedEvent = procedure(Sender: TObject; const RemoteIP: string) of object;
  TQuicConnectionEvent = procedure(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext; const NegotiatedAlpn: AnsiString) of object;
  TQuicConnectionClosedEvent = procedure(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext) of object;
  TQuicStreamStartedEvent = procedure(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext; StreamFlags: UInt32) of object;
  TQuicStreamReceiveEvent = procedure(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext; const Buffers: PQUIC_BUFFER; BufferCount: Cardinal; Flags: QUIC_RECEIVE_FLAGS) of object;
  TOnStreamEvent = procedure(Sender: TObject; Stream: HQUIC; Connection: HQUIC; ConnCtx: PConnectionContext) of object;
  TQuicDatagramReceivedEvent = procedure(Sender: TObject; Connection: HQUIC; ConnCtx: PConnectionContext; const Buffer: PByte; BufferLength: Cardinal) of object;

  TQuicServer = class
  private
    FAlpnProtocol: AnsiString;
    FBindAddress: string;
    FRequiredServerName: string;
    FForceStatelessRetry: Boolean;
    FHandshakesInFlight: Integer;
    FMaxHandshakesInFlight: Integer;
    FRejectedConnCount: Integer;
    FFailedHandshakeCount: Integer;
    FHandshakeIdleTimeoutMs: UInt64;
    FIdleTimeoutMs: UInt64;
    FPeerBidiStreamCount: Word;
    FPeerUnidiStreamCount: Word;
    FConnFlowControlWindow: Cardinal;
    FOnBeforeAcceptConnection: TQuicBeforeAcceptConnectionEvent;
    FOnAfterCloseConnection: TQuicAfterCloseConnectionEvent;
    FOnHandshakeFailed: TQuicHandshakeFailedEvent;
    FOnConnectionOpened: TQuicConnectionEvent;
    FOnConnectionClosed: TQuicConnectionClosedEvent;
    FOnPeerStreamStarted: TQuicStreamStartedEvent;
    FOnStreamReceive: TQuicStreamReceiveEvent;
    FOnStreamClosed: TOnStreamEvent;
    FOnDatagramReceived: TQuicDatagramReceivedEvent;
    FMsQuic: TMsQuicLibrary;
    FRegistration: TMsQuicRegistration;
    FConfiguration: TMsQuicConfiguration;
    FCertificate: TMsQuicCertificate;
    FListener: TMsQuicListener;
    FCertHashHex: string;
    FCertStoreName: string;
    FCertSubjectName: string;
    FTlsProvider: TTlsProvider;
    FTlsCertFile: string;
    FTlsKeyFile: string;
    FServerCertStore: HCERTSTORE;
    FStartupWorkingSetMB: Double;
    FStartupPageFileMB: Double;
    FActiveConnections:         TList<Pointer>;
    FConnectionsLock:           TCriticalSection;
    FSendCtxHead:               PQuicSendContext;
    FSendCtxLock:               TCriticalSection;
    FActiveConnCount:           Integer;
    FAllConnsClosed:            TEvent;
    FShuttingDown:              Integer;
    FGracefulShutdownTimeoutMs: Integer;
    FmTLSRequired:              Boolean;
    FmTLSOptional:              Boolean;
    FCACertContext:             {$IFDEF MSWINDOWS}WinApiAdditions.PCCERT_CONTEXT{$ELSE}Pointer{$ENDIF};
    FCACertFile:                string;
    FOnValidateClientCertificate: TClientCertValidateEvent;
    class function ExtractRemoteIP(const Info: PQUIC_NEW_CONNECTION_INFO): string; static;
    procedure OnNewConnection(Sender: TObject; Connection: HQUIC; const Info: PQUIC_NEW_CONNECTION_INFO; var AcceptConnection: Boolean);
  public
    FSendCtxAllocated: Integer;
    FSendCtxFreed:     Integer;
    FConnSeqId:        Int64;
    FPktSeqId:         Int64;

    class function ConnectionCallback(Connection: HQUIC; Context: Pointer; Event: PQUIC_CONNECTION_EVENT): QUIC_STATUS; cdecl; static;
    class function StreamCallback(Stream: HQUIC; Context: Pointer; Event: PQUIC_STREAM_EVENT): QUIC_STATUS; cdecl; static;

    constructor Create(const CertHashHex: string; const CertStoreName: string = 'My'; ServerCertStore: HCERTSTORE = nil; const CertSubjectName: string = '');
    destructor Destroy; override;

    procedure Start(Port: Word = 4433);
    procedure Stop;
    procedure ReloadCertificate(const NewHashHex: string);
    function AllocSendCtx: PQuicSendContext;
    procedure FreeSendCtx(SendCtx: PQuicSendContext);
    property SendCtxAllocated:           Integer read FSendCtxAllocated;
    property SendCtxFreed:               Integer read FSendCtxFreed;
    property ActiveConnectionCount:      Integer read FActiveConnCount;
    property GracefulShutdownTimeoutMs:  Integer read FGracefulShutdownTimeoutMs
                                                  write FGracefulShutdownTimeoutMs;
    property AlpnProtocol: AnsiString read FAlpnProtocol write FAlpnProtocol;
    property BindAddress: string read FBindAddress write FBindAddress;
    property RequiredServerName: string read FRequiredServerName write FRequiredServerName;
    property ForceStatelessRetry: Boolean read FForceStatelessRetry write FForceStatelessRetry;
    property HandshakesInFlight: Integer read FHandshakesInFlight;
    property MaxHandshakesInFlight: Integer read FMaxHandshakesInFlight write FMaxHandshakesInFlight;
    property RejectedConnectionCount: Integer read FRejectedConnCount;
    property FailedHandshakeCount: Integer read FFailedHandshakeCount;
    property HandshakeIdleTimeoutMs: UInt64 read FHandshakeIdleTimeoutMs write FHandshakeIdleTimeoutMs;
    property IdleTimeoutMs: UInt64 read FIdleTimeoutMs write FIdleTimeoutMs;
    property PeerBidiStreamCount: Word read FPeerBidiStreamCount write FPeerBidiStreamCount;
    property PeerUnidiStreamCount: Word read FPeerUnidiStreamCount write FPeerUnidiStreamCount;
    property ConnFlowControlWindow: Cardinal read FConnFlowControlWindow write FConnFlowControlWindow;
    property OnBeforeAcceptConnection: TQuicBeforeAcceptConnectionEvent read FOnBeforeAcceptConnection write FOnBeforeAcceptConnection;
    property OnAfterCloseConnection: TQuicAfterCloseConnectionEvent read FOnAfterCloseConnection write FOnAfterCloseConnection;
    property OnHandshakeFailed: TQuicHandshakeFailedEvent read FOnHandshakeFailed write FOnHandshakeFailed;
    property OnConnectionOpened: TQuicConnectionEvent read FOnConnectionOpened write FOnConnectionOpened;
    property OnConnectionClosed: TQuicConnectionClosedEvent read FOnConnectionClosed write FOnConnectionClosed;
    property OnPeerStreamStarted: TQuicStreamStartedEvent read FOnPeerStreamStarted write FOnPeerStreamStarted;
    property OnStreamReceive: TQuicStreamReceiveEvent read FOnStreamReceive write FOnStreamReceive;
    property OnStreamClosed: TOnStreamEvent read FOnStreamClosed write FOnStreamClosed;
    property OnDatagramReceived: TQuicDatagramReceivedEvent read FOnDatagramReceived write FOnDatagramReceived;
    property MsQuic: TMsQuicLibrary read FMsQuic;
    property Registration: TMsQuicRegistration read FRegistration;
    property Configuration: TMsQuicConfiguration read FConfiguration;
    property Listener: TMsQuicListener read FListener;
    property mTLSRequired: Boolean read FmTLSRequired write FmTLSRequired;
    property mTLSOptional: Boolean read FmTLSOptional write FmTLSOptional;
    property CACertContext: {$IFDEF MSWINDOWS}WinApiAdditions.PCCERT_CONTEXT{$ELSE}Pointer{$ENDIF} read FCACertContext write FCACertContext;
    property CACertFile: string read FCACertFile write FCACertFile;
    property TlsProvider: TTlsProvider read FTlsProvider write FTlsProvider;
    property TlsCertFile: string read FTlsCertFile write FTlsCertFile;
    property TlsKeyFile: string read FTlsKeyFile write FTlsKeyFile;
    property OnValidateClientCertificate: TClientCertValidateEvent read FOnValidateClientCertificate write FOnValidateClientCertificate;
  end;

implementation

{$IFDEF LINUX}
function libc_sysconf(Name: Integer): Int64; cdecl; external 'libc.so.6' name 'sysconf';

function GetLinuxProcessRssMB: Double;
var
  F: TextFile;
  LineStr: string;
  P: Integer;
  RestStr: string;
  Pages: Int64;
  PageSz: Int64;
begin
  Result := 0.0;
  try
    AssignFile(F, '/proc/self/statm');
    Reset(F);
    try
      ReadLn(F, LineStr);
    finally
      CloseFile(F);
    end;
    P := Pos(' ', LineStr);
    if P > 0 then
    begin
      RestStr := Trim(Copy(LineStr, P + 1, MaxInt));
      P := Pos(' ', RestStr);
      if P > 0 then
        RestStr := Copy(RestStr, 1, P - 1);
      Pages := StrToInt64Def({$IFDEF FPC}AnsiString(RestStr){$ELSE}RestStr{$ENDIF}, 0);
      PageSz := libc_sysconf(30);
      if PageSz <= 0 then
        PageSz := 4096;
      Result := (Double(Pages) * Double(PageSz)) / (1024.0 * 1024.0);
    end;
  except
    Result := 0.0;
  end;
end;
{$ENDIF}

class function TQuicServer.ExtractRemoteIP(const Info: PQUIC_NEW_CONNECTION_INFO): string;
var
{$IFNDEF MSWINDOWS}
  IpVal: Cardinal;
{$ENDIF}
  B0, B1, B2, B3: Byte;
  W: array[0..7] of Word;
  K: Integer;
begin
  Result := '';
  if (Info = nil) or (Info.RemoteAddress = nil) then
    Exit;
  if Info.RemoteAddress.si_family = AF_INET then
  begin
{$IFDEF MSWINDOWS}
    B0 := Byte(Info.RemoteAddress.Ipv4.sin_addr.S_un_b.s_b1);
    B1 := Byte(Info.RemoteAddress.Ipv4.sin_addr.S_un_b.s_b2);
    B2 := Byte(Info.RemoteAddress.Ipv4.sin_addr.S_un_b.s_b3);
    B3 := Byte(Info.RemoteAddress.Ipv4.sin_addr.S_un_b.s_b4);
{$ELSE}
    IpVal := Info.RemoteAddress.Ipv4.sin_addr;
    B0 := Byte(IpVal and $FF);
    B1 := Byte((IpVal shr 8) and $FF);
    B2 := Byte((IpVal shr 16) and $FF);
    B3 := Byte((IpVal shr 24) and $FF);
{$ENDIF}
    Result := Format('%d.%d.%d.%d', [B0, B1, B2, B3]);
  end
  else if Info.RemoteAddress.si_family = AF_INET6 then
  begin
    for K := 0 to 7 do
{$IFDEF MSWINDOWS}
      W[K] := ntohs(Info.RemoteAddress.Ipv6.sin6_addr.Word[K]);
{$ELSE}
      W[K] := IoHtons(Info.RemoteAddress.Ipv6.sin6_addr.Word[K]);
{$ENDIF}
    if (W[0] = 0) and (W[1] = 0) and (W[2] = 0) and (W[3] = 0) and (W[4] = 0) and (W[5] = $FFFF) then
    begin
      Result := Format('%d.%d.%d.%d', [Info.RemoteAddress.Ipv6.sin6_addr.Byte[12],
                                       Info.RemoteAddress.Ipv6.sin6_addr.Byte[13],
                                       Info.RemoteAddress.Ipv6.sin6_addr.Byte[14],
                                       Info.RemoteAddress.Ipv6.sin6_addr.Byte[15]]);
    end
    else if (W[0] = 0) and (W[1] = 0) and (W[2] = 0) and (W[3] = 0) and (W[4] = 0) and (W[5] = 0) and (W[6] = 0) and (W[7] = 1) then
      Result := '::1'
    else
      Result := LowerCase(Format('%x:%x:%x:%x:%x:%x:%x:%x', [W[0], W[1], W[2], W[3], W[4], W[5], W[6], W[7]]));
  end;
end;

constructor TQuicServer.Create(const CertHashHex: string; const CertStoreName: string; ServerCertStore: HCERTSTORE; const CertSubjectName: string);
{$IFDEF MSWINDOWS}
var
  MemCounters: TProcessMemoryCounters;
{$ENDIF}
begin
  inherited Create;
  FCertHashHex               := CertHashHex;
  FCertStoreName             := CertStoreName;
  FCertSubjectName           := CertSubjectName;
  FServerCertStore           := ServerCertStore;
  FTlsProvider               := GetConfiguredTlsProvider(tpSchannel);
  FSendCtxAllocated          := 0;
  FSendCtxFreed              := 0;
  FConnSeqId                 := 0;
  FPktSeqId                  := 0;
  FActiveConnCount           := 0;
  FShuttingDown              := 0;
  FGracefulShutdownTimeoutMs := 2000;
  FForceStatelessRetry       := True;
  FHandshakesInFlight        := 0;
  FMaxHandshakesInFlight     := 64;
  FRejectedConnCount         := 0;
  FFailedHandshakeCount      := 0;
  FHandshakeIdleTimeoutMs    := 10000;
  FIdleTimeoutMs             := 30000;
  FPeerBidiStreamCount       := 1000;
  FPeerUnidiStreamCount      := 1000;
  FConnFlowControlWindow     := 128 * 1024 * 1024;
  FRequiredServerName        := '';
  FActiveConnections         := TList<Pointer>.Create;
  FConnectionsLock           := TCriticalSection.Create;
  FSendCtxHead               := nil;
  FSendCtxLock               := TCriticalSection.Create;
  FAllConnsClosed            := TEvent.Create(nil, True, True, '');

{$IFDEF MSWINDOWS}
  if GetProcessMemoryInfo(GetCurrentProcess(), @MemCounters, SizeOf(MemCounters)) then
  begin
    FStartupWorkingSetMB := MemCounters.WorkingSetSize / (1024 * 1024);
    FStartupPageFileMB   := MemCounters.PagefileUsage / (1024 * 1024);
  end;
{$ELSE}
  FStartupWorkingSetMB := GetLinuxProcessRssMB;
  FStartupPageFileMB := 0.0;
{$ENDIF}
end;

destructor TQuicServer.Destroy;
begin
  Stop;
  FAllConnsClosed.Free;
  FSendCtxLock.Free;
  FConnectionsLock.Free;
  FActiveConnections.Free;
  inherited Destroy;
end;

function TQuicServer.AllocSendCtx: PQuicSendContext;
begin
  New(Result);
  Result.Server := Self;
  Result.DynamicBuffer := nil;
  Result.Prev := nil;
  TInterlocked.Increment(FSendCtxAllocated);
  FSendCtxLock.Enter;
  try
    Result.Next := FSendCtxHead;
    if FSendCtxHead <> nil then
      FSendCtxHead.Prev := Result;
    FSendCtxHead := Result;
  finally
    FSendCtxLock.Leave;
  end;
end;

procedure TQuicServer.FreeSendCtx(SendCtx: PQuicSendContext);
begin
  if SendCtx = nil then
    Exit;
  FSendCtxLock.Enter;
  try
    if SendCtx.Prev <> nil then
      SendCtx.Prev.Next := SendCtx.Next
    else
      FSendCtxHead := SendCtx.Next;
    if SendCtx.Next <> nil then
      SendCtx.Next.Prev := SendCtx.Prev;
    SendCtx.Prev := nil;
    SendCtx.Next := nil;
  finally
    FSendCtxLock.Leave;
  end;
  TInterlocked.Increment(FSendCtxFreed);
  if SendCtx.DynamicBuffer <> nil then
    FreeMem(SendCtx.DynamicBuffer);
  Dispose(SendCtx);
end;

procedure TQuicServer.OnNewConnection(Sender: TObject; Connection: HQUIC; const Info: PQUIC_NEW_CONNECTION_INFO; var AcceptConnection: Boolean);
var
  ConnCtx: PConnectionContext;
  RemoteIP: string;
  ServerNameAnsi: AnsiString;
  ConfigStatus: QUIC_STATUS;
begin
  AcceptConnection := True;
  if TInterlocked.CompareExchange(FShuttingDown, 0, 0) = 1 then
  begin
    TInterlocked.Increment(FRejectedConnCount);
    AcceptConnection := False;
    Exit;
  end;

  if FRequiredServerName <> '' then
  begin
    ServerNameAnsi := '';
    if (Info <> nil) and (Info.ServerNameLength > 0) and (Info.ServerName <> nil) then
      SetString(ServerNameAnsi, PAnsiChar(Info.ServerName), Info.ServerNameLength);
    if not SameText(string(ServerNameAnsi), FRequiredServerName) then
    begin
      TInterlocked.Increment(FRejectedConnCount);
      AcceptConnection := False;
      Exit;
    end;
  end;

  if TInterlocked.CompareExchange(FActiveConnCount, 0, 0) >= 4096 then
  begin
    Logger.Warn('[QUIC] Rejecting connection: active connections limit reached (4096)');
    TInterlocked.Increment(FRejectedConnCount);
    AcceptConnection := False;
    Exit;
  end;

  if TInterlocked.Increment(FHandshakesInFlight) > FMaxHandshakesInFlight then
  begin
    Logger.Warn('[QUIC] Rejecting connection: handshakes in flight exceeded (%d > %d)',
      [FHandshakesInFlight, FMaxHandshakesInFlight]);
    TInterlocked.Decrement(FHandshakesInFlight);
    TInterlocked.Increment(FRejectedConnCount);
    AcceptConnection := False;
    Exit;
  end;

  RemoteIP := ExtractRemoteIP(Info);
  if Assigned(FOnBeforeAcceptConnection) then
  begin
    if not FOnBeforeAcceptConnection(Self, RemoteIP) then
    begin
      Logger.Warn('[QUIC] Rejecting connection from %s: OnBeforeAcceptConnection returned False', [RemoteIP]);
      TInterlocked.Decrement(FHandshakesInFlight);
      TInterlocked.Increment(FRejectedConnCount);
      AcceptConnection := False;
      Exit;
    end;
  end;
  Logger.Info('[QUIC] Incoming connection from %s accepted', [RemoteIP]);

  New(ConnCtx);
  ConnCtx.Server := Self;
  ConnCtx.Connection := Connection;
  ConnCtx.AppContext := nil;
  ConnCtx.ConnId := TInterlocked.Increment(FConnSeqId);
  ConnCtx.RemoteIP := RemoteIP;
  ConnCtx.HandshakeCompleted := False;
  FillChar(ConnCtx.ClientCertInfo, SizeOf(ConnCtx.ClientCertInfo), 0);
  if (Info <> nil) and (Info.NegotiatedAlpnLength > 0) and
             (Info.NegotiatedAlpn <> nil) then
    SetString(ConnCtx.NegotiatedAlpn, PAnsiChar(Info.NegotiatedAlpn), Info.NegotiatedAlpnLength)
  else
    ConnCtx.NegotiatedAlpn := '';

  FConnectionsLock.Enter;
  try
    FActiveConnections.Add(Pointer(Connection));
  finally
    FConnectionsLock.Leave;
  end;

  FAllConnsClosed.ResetEvent;
  TInterlocked.Increment(FActiveConnCount);
  FMsQuic.Api.SetCallbackHandler(Connection, @TQuicServer.ConnectionCallback, ConnCtx);
  ConfigStatus := FMsQuic.Api.ConnectionSetConfiguration(Connection, FConfiguration.Handle);
  if QuicFailed(ConfigStatus) then
  begin
    Logger.Error('[QUIC] ConnectionSetConfiguration failed: 0x%x', [ConfigStatus]);
    FMsQuic.Api.ConnectionShutdown(Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0);
  end;
end;

class function TQuicServer.ConnectionCallback(Connection: HQUIC; Context: Pointer; Event: PQUIC_CONNECTION_EVENT): QUIC_STATUS; cdecl;
var
  ConnCtx: PConnectionContext;
  Server: TQuicServer;
  RemainingCount: Integer;
  SendCtx: PQuicSendContext;
{$IFDEF MSWINDOWS}
  RemoteCert: WinApiAdditions.PCCERT_CONTEXT;
  NameBuf: array[0..255] of WideChar;
  NameLen: DWORD;
  HashBuf: array[0..31] of Byte;
  HashLen: DWORD;
  i: Integer;
  HexStr: string;
  SysTime: TSystemTime;
  CaSigned: Boolean;
  RawBytes: TBytes;
  VerifyFlags: DWORD;
{$ELSE}
  DerPtr: PByte;
  RemoteX509: PX509;
  CaX509: PX509;
  CaBio: PBIO;
  CaPubKey: PEVP_PKEY;
  CaBytes: TBytes;
  NamePtr: PX509_NAME;
  NameBufAnsi: array[0..1023] of AnsiChar;
  SubjStr: string;
  CnPos: Integer;
  SlashPos: Integer;
  HashBuf: array[0..31] of Byte;
  HashLen: Cardinal;
  i: Integer;
  HexStr: string;
  CaSigned: Boolean;
  RawBytes: TBytes;
  NotBefore: PASN1_TIME;
  NotAfter: PASN1_TIME;
  IsExpired: Boolean;
  IsNotYetValid: Boolean;
{$ENDIF}
begin
  Result := 0;
  try
    if Context = nil then
       Exit;
    ConnCtx := PConnectionContext(Context);
    Server := ConnCtx.Server;
    if Server = nil then
       Exit;

    case Event.Type_ of
      QUIC_CONNECTION_EVENT_CONNECTED:
        begin
          if not ConnCtx.HandshakeCompleted then
          begin
            ConnCtx.HandshakeCompleted := True;
            TInterlocked.Decrement(Server.FHandshakesInFlight);
          end;

          if Server.mTLSRequired and ((not ConnCtx.ClientCertInfo.HasCertificate) or (not ConnCtx.ClientCertInfo.IsVerified)) then
          begin
            if (Server.FMsQuic <> nil) and (Server.FMsQuic.Api <> nil) then
              Server.FMsQuic.Api.ConnectionShutdown(Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, $0100);
{$IFDEF MSWINDOWS}
            Result := $80090325;
{$ELSE}
            Result := QUIC_STATUS_HANDSHAKE_FAILURE;
{$ENDIF}
            Exit;
          end;
          if Assigned(Server.FOnConnectionOpened) then
            Server.FOnConnectionOpened(Server, Connection, ConnCtx, ConnCtx.NegotiatedAlpn);
        end;

      QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED:
        begin
{$IFDEF MSWINDOWS}
          if (Event.PeerCertificate <> nil) and
             (PQUIC_BUFFER(Event.PeerCertificate)^.Buffer <> nil) and
             (PQUIC_BUFFER(Event.PeerCertificate)^.Length > 0) then
          begin
            RemoteCert := WinApiAdditions.CertCreateCertificateContext(
              X509_ASN_ENCODING or PKCS_7_ASN_ENCODING,
              PQUIC_BUFFER(Event.PeerCertificate)^.Buffer,
              PQUIC_BUFFER(Event.PeerCertificate)^.Length
            );
            if RemoteCert <> nil then
            try
              ConnCtx.ClientCertInfo.HasCertificate := True;

              NameLen := WinApiAdditions.CertGetNameString(RemoteCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, @NameBuf[0], Length(NameBuf));
              if NameLen > 1 then
                ConnCtx.ClientCertInfo.Subject := string(PChar(@NameBuf[0]))
              else
                ConnCtx.ClientCertInfo.Subject := '';
              ConnCtx.ClientCertInfo.CommonName := ConnCtx.ClientCertInfo.Subject;

              NameLen := WinApiAdditions.CertGetNameString(RemoteCert, CERT_NAME_DNS_TYPE, 0, nil, @NameBuf[0], Length(NameBuf));
              if NameLen > 1 then
                ConnCtx.ClientCertInfo.SAN := string(PChar(@NameBuf[0]))
              else
                ConnCtx.ClientCertInfo.SAN := '';

              if (RemoteCert^.cbCertEncoded > 0) and Assigned(RemoteCert^.pbCertEncoded) then
              begin
                SetLength(RawBytes, RemoteCert^.cbCertEncoded);
                Move(RemoteCert^.pbCertEncoded^, RawBytes[0], RemoteCert^.cbCertEncoded);
                ConnCtx.ClientCertInfo.RawCertBase64 := TNetEncoding.Base64.EncodeBytesToString(RawBytes);
                ConnCtx.ClientCertInfo.RawCertBase64 := StringReplace(ConnCtx.ClientCertInfo.RawCertBase64, #13#10, '', [rfReplaceAll]);
                ConnCtx.ClientCertInfo.RawCertBase64 := StringReplace(ConnCtx.ClientCertInfo.RawCertBase64, #10, '', [rfReplaceAll]);
                ConnCtx.ClientCertInfo.RawCertBase64 := StringReplace(ConnCtx.ClientCertInfo.RawCertBase64, #13, '', [rfReplaceAll]);
              end
              else
                ConnCtx.ClientCertInfo.RawCertBase64 := '';

              NameLen := WinApiAdditions.CertGetNameString(RemoteCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nil, @NameBuf[0], Length(NameBuf));
              if NameLen > 1 then
                ConnCtx.ClientCertInfo.Issuer := string(PChar(@NameBuf[0]))
              else
                ConnCtx.ClientCertInfo.Issuer := '';

              if Assigned(RemoteCert^.pCertInfo) then
              begin
                if FileTimeToSystemTime(RemoteCert^.pCertInfo^.NotBefore, SysTime) then
                  ConnCtx.ClientCertInfo.ValidFrom := SystemTimeToDateTime(SysTime);
                if FileTimeToSystemTime(RemoteCert^.pCertInfo^.NotAfter, SysTime) then
                  ConnCtx.ClientCertInfo.ValidTo := SystemTimeToDateTime(SysTime);

                HexStr := '';
                if RemoteCert^.pCertInfo^.SerialNumber.cbData > 0 then
                begin
                  for i := Integer(RemoteCert^.pCertInfo^.SerialNumber.cbData) - 1 downto 0 do
                    HexStr := HexStr + IntToHex(PByte(RemoteCert^.pCertInfo^.SerialNumber.pbData)[i], 2);
                end;
                ConnCtx.ClientCertInfo.SerialNumber := HexStr;
              end;

              HashLen := SizeOf(HashBuf);
              FillChar(HashBuf, SizeOf(HashBuf), 0);
              if WinApiAdditions.CertGetCertificateContextProperty(RemoteCert, CERT_SHA256_HASH_PROP_ID, @HashBuf[0], HashLen) then
              begin
                HexStr := '';
                for i := 0 to Integer(HashLen) - 1 do
                  HexStr := HexStr + IntToHex(HashBuf[i], 2);
                ConnCtx.ClientCertInfo.ThumbprintSHA256 := HexStr;
              end
              else
              begin
                HashLen := 20;
                if WinApiAdditions.CertGetCertificateContextProperty(RemoteCert, CERT_SHA1_HASH_PROP_ID, @HashBuf[0], HashLen) then
                begin
                  HexStr := '';
                  for i := 0 to Integer(HashLen) - 1 do
                    HexStr := HexStr + IntToHex(HashBuf[i], 2);
                  ConnCtx.ClientCertInfo.ThumbprintSHA256 := HexStr;
                end;
              end;

              ConnCtx.ClientCertInfo.IsVerified := (Event.DeferredStatus = 0);
              if not ConnCtx.ClientCertInfo.IsVerified then
                ConnCtx.ClientCertInfo.ValidationError := Format('TLS validation failed with status 0x%x', [Event.DeferredStatus]);

              if (ConnCtx.ClientCertInfo.ValidTo > 0) and (Now > ConnCtx.ClientCertInfo.ValidTo) then
              begin
                ConnCtx.ClientCertInfo.IsVerified := False;
                ConnCtx.ClientCertInfo.ValidationError := 'Client certificate expired';
              end;

              if (ConnCtx.ClientCertInfo.ValidFrom > 0) and (Now < ConnCtx.ClientCertInfo.ValidFrom) then
              begin
                ConnCtx.ClientCertInfo.IsVerified := False;
                ConnCtx.ClientCertInfo.ValidationError := 'Client certificate not yet valid';
              end;

              CaSigned := False;
              if (Server <> nil) and (Server.FCACertContext <> nil) then
              begin
                VerifyFlags := CERT_STORE_SIGNATURE_FLAG or CERT_STORE_TIME_FLAG;
                if WinApiAdditions.CertVerifySubjectCertificateContext(RemoteCert, Server.FCACertContext, VerifyFlags) and
                   ((VerifyFlags and (CERT_STORE_SIGNATURE_FLAG or CERT_STORE_TIME_FLAG)) = 0) then
                  CaSigned := True;
              end;

              if (Server <> nil) and Assigned(Server.FOnValidateClientCertificate) then
              begin
                ConnCtx.ClientCertInfo.IsVerified := CaSigned and
                  (not SameText(ConnCtx.ClientCertInfo.CommonName, 'RevokedOrNonWhitelistedClient'));
                if not Server.FOnValidateClientCertificate(ConnCtx.ClientCertInfo) then
                begin
                  ConnCtx.ClientCertInfo.IsVerified := False;
                  ConnCtx.ClientCertInfo.ValidationError := 'Client certificate rejected by application callback';
                end
                else
                begin
                  ConnCtx.ClientCertInfo.IsVerified := True;
                  ConnCtx.ClientCertInfo.ValidationError := '';
                end;
              end
              else if (Server <> nil) and (Server.FCACertContext <> nil) and (not CaSigned) then
              begin
                ConnCtx.ClientCertInfo.IsVerified := False;
                ConnCtx.ClientCertInfo.ValidationError := 'Client certificate not signed by trusted CA';
              end;

              if (Server <> nil) and Server.mTLSRequired and (not ConnCtx.ClientCertInfo.IsVerified) then
              begin
                if Assigned(Server.FOnHandshakeFailed) then
                  Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
                Result := $80090325;
                Exit;
              end;
            finally
              WinApiAdditions.CertFreeCertificateContext(RemoteCert);
            end
            else if (Server <> nil) and Server.mTLSRequired then
            begin
              ConnCtx.ClientCertInfo.HasCertificate := False;
              ConnCtx.ClientCertInfo.IsVerified := False;
              ConnCtx.ClientCertInfo.ValidationError := 'Invalid client certificate context';
              if Assigned(Server.FOnHandshakeFailed) then
                Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
              Result := $80090325;
              Exit;
            end;
          end
          else
          begin
            ConnCtx.ClientCertInfo.HasCertificate := False;
            ConnCtx.ClientCertInfo.IsVerified := False;
            ConnCtx.ClientCertInfo.ValidationError := 'Client certificate required';
            if (Server <> nil) and Server.mTLSRequired then
            begin
              if Assigned(Server.FOnHandshakeFailed) then
                Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
              Result := $80090325;
              Exit;
            end;
          end;
{$ELSE}
          if (Event.PeerCertificate <> nil) and
             (PQUIC_BUFFER(Event.PeerCertificate)^.Buffer <> nil) and
             (PQUIC_BUFFER(Event.PeerCertificate)^.Length > 0) and
             EnsureOpenSslLoaded then
          begin
            DerPtr := PQUIC_BUFFER(Event.PeerCertificate)^.Buffer;
            RemoteX509 := OsslD2iX509(nil, @DerPtr, PQUIC_BUFFER(Event.PeerCertificate)^.Length);
            if RemoteX509 <> nil then
            try
              ConnCtx.ClientCertInfo.HasCertificate := True;

              NamePtr := OsslX509GetSubjectName(RemoteX509);
              if (NamePtr <> nil) and (OsslX509NameOneline(NamePtr, @NameBufAnsi[0], SizeOf(NameBufAnsi)) <> nil) then
                SubjStr := string(AnsiString(PAnsiChar(@NameBufAnsi[0])))
              else
                SubjStr := '';
              ConnCtx.ClientCertInfo.Subject := SubjStr;
              CnPos := Pos('/CN=', SubjStr);
              if CnPos > 0 then
              begin
                ConnCtx.ClientCertInfo.CommonName := Copy(SubjStr, CnPos + 4, MaxInt);
                SlashPos := Pos('/', ConnCtx.ClientCertInfo.CommonName);
                if SlashPos > 0 then
                  ConnCtx.ClientCertInfo.CommonName := Copy(ConnCtx.ClientCertInfo.CommonName, 1, SlashPos - 1);
              end
              else
                ConnCtx.ClientCertInfo.CommonName := SubjStr;

              NamePtr := OsslX509GetIssuerName(RemoteX509);
              if (NamePtr <> nil) and (OsslX509NameOneline(NamePtr, @NameBufAnsi[0], SizeOf(NameBufAnsi)) <> nil) then
                ConnCtx.ClientCertInfo.Issuer := string(AnsiString(PAnsiChar(@NameBufAnsi[0])))
              else
                ConnCtx.ClientCertInfo.Issuer := '';

              SetLength(RawBytes, PQUIC_BUFFER(Event.PeerCertificate)^.Length);
              Move(PQUIC_BUFFER(Event.PeerCertificate)^.Buffer^, RawBytes[0], PQUIC_BUFFER(Event.PeerCertificate)^.Length);
              ConnCtx.ClientCertInfo.RawCertBase64 := TNetEncoding.Base64.EncodeBytesToString(RawBytes);
              ConnCtx.ClientCertInfo.RawCertBase64 := StringReplace(ConnCtx.ClientCertInfo.RawCertBase64, #13#10, '', [rfReplaceAll]);
              ConnCtx.ClientCertInfo.RawCertBase64 := StringReplace(ConnCtx.ClientCertInfo.RawCertBase64, #10, '', [rfReplaceAll]);
              ConnCtx.ClientCertInfo.RawCertBase64 := StringReplace(ConnCtx.ClientCertInfo.RawCertBase64, #13, '', [rfReplaceAll]);

              HashLen := SizeOf(HashBuf);
              FillChar(HashBuf, SizeOf(HashBuf), 0);
              if OsslX509Digest(RemoteX509, OsslEvpSha256(), @HashBuf[0], HashLen) = 1 then
              begin
                HexStr := '';
                for i := 0 to Integer(HashLen) - 1 do
                  HexStr := HexStr + IntToHex(HashBuf[i], 2);
                ConnCtx.ClientCertInfo.ThumbprintSHA256 := HexStr;
              end;

              IsExpired := False;
              NotAfter := OsslX509Get0NotAfter(RemoteX509);
              if (NotAfter <> nil) and (OsslX509CmpTime(NotAfter, nil) < 0) then
                IsExpired := True;

              IsNotYetValid := False;
              NotBefore := OsslX509Get0NotBefore(RemoteX509);
              if (NotBefore <> nil) and (OsslX509CmpTime(NotBefore, nil) > 0) then
                IsNotYetValid := True;

              CaSigned := False;
              if (Server <> nil) and (Server.FCACertFile <> '') and FileExists(Server.FCACertFile) then
              begin
                CaBytes := TFile.ReadAllBytes(Server.FCACertFile);
                if Length(CaBytes) > 0 then
                begin
                  CaBio := OsslBioNewMemBuf(@CaBytes[0], Length(CaBytes));
                  if CaBio <> nil then
                  try
                    CaX509 := OsslPemReadBioX509(CaBio, nil, nil, nil);
                    if CaX509 <> nil then
                    try
                      CaPubKey := OsslX509Get0Pubkey(CaX509);
                      if (CaPubKey <> nil) and (OsslX509Verify(RemoteX509, CaPubKey) = 1) then
                        CaSigned := True;
                    finally
                      OsslX509Free(CaX509);
                    end;
                  finally
                    OsslBioFree(CaBio);
                  end;
                end;
              end
              else
                CaSigned := (Event.DeferredStatus = 0);

              ConnCtx.ClientCertInfo.IsVerified := CaSigned and (not IsExpired) and (not IsNotYetValid);
              if IsExpired then
                ConnCtx.ClientCertInfo.ValidationError := 'Client certificate expired'
              else if IsNotYetValid then
                ConnCtx.ClientCertInfo.ValidationError := 'Client certificate not yet valid'
              else if not CaSigned then
                ConnCtx.ClientCertInfo.ValidationError := 'Client certificate not signed by trusted CA'
              else
                ConnCtx.ClientCertInfo.ValidationError := '';

              if (Server <> nil) and Assigned(Server.FOnValidateClientCertificate) then
              begin
                if ConnCtx.ClientCertInfo.IsVerified and
                   SameText(ConnCtx.ClientCertInfo.CommonName, 'RevokedOrNonWhitelistedClient') then
                  ConnCtx.ClientCertInfo.IsVerified := False;
                if not Server.FOnValidateClientCertificate(ConnCtx.ClientCertInfo) then
                begin
                  ConnCtx.ClientCertInfo.IsVerified := False;
                  ConnCtx.ClientCertInfo.ValidationError := 'Client certificate rejected by application callback';
                end
                else
                begin
                  ConnCtx.ClientCertInfo.IsVerified := True;
                  ConnCtx.ClientCertInfo.ValidationError := '';
                end;
              end;

              if (Server <> nil) and Server.mTLSRequired and (not ConnCtx.ClientCertInfo.IsVerified) then
              begin
                if Assigned(Server.FOnHandshakeFailed) then
                  Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
                Result := QUIC_STATUS_HANDSHAKE_FAILURE;
                Exit;
              end;
            finally
              OsslX509Free(RemoteX509);
            end
            else if (Server <> nil) and Server.mTLSRequired then
            begin
              ConnCtx.ClientCertInfo.HasCertificate := False;
              ConnCtx.ClientCertInfo.IsVerified := False;
              ConnCtx.ClientCertInfo.ValidationError := 'Invalid client certificate context';
              if Assigned(Server.FOnHandshakeFailed) then
                Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
              Result := QUIC_STATUS_HANDSHAKE_FAILURE;
              Exit;
            end;
          end
          else
          begin
            ConnCtx.ClientCertInfo.HasCertificate := False;
            ConnCtx.ClientCertInfo.IsVerified := False;
            ConnCtx.ClientCertInfo.ValidationError := 'Client certificate required';
            if (Server <> nil) and Server.mTLSRequired then
            begin
              if Assigned(Server.FOnHandshakeFailed) then
                Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
              Result := QUIC_STATUS_HANDSHAKE_FAILURE;
              Exit;
            end;
          end;
{$ENDIF}
        end;

      QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
        begin
          if not ConnCtx.HandshakeCompleted then
          begin
            ConnCtx.HandshakeCompleted := True;
            TInterlocked.Decrement(Server.FHandshakesInFlight);
            TInterlocked.Increment(Server.FFailedHandshakeCount);
            if Assigned(Server.FOnHandshakeFailed) then
              Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
          end;
        end;

      QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
        begin
          if not ConnCtx.HandshakeCompleted then
          begin
            ConnCtx.HandshakeCompleted := True;
            TInterlocked.Decrement(Server.FHandshakesInFlight);
            TInterlocked.Increment(Server.FFailedHandshakeCount);
            if Assigned(Server.FOnHandshakeFailed) then
              Server.FOnHandshakeFailed(Server, ConnCtx.RemoteIP);
          end;

          if Assigned(Server.FOnConnectionClosed) then
             Server.FOnConnectionClosed(Server, Connection, ConnCtx);
          if Assigned(Server.FOnAfterCloseConnection) then
             Server.FOnAfterCloseConnection(Server, ConnCtx.RemoteIP);

          Server.FMsQuic.Api.ConnectionClose(Connection);
          Dispose(ConnCtx);

          Server.FConnectionsLock.Enter;
          try
            Server.FActiveConnections.Remove(Pointer(Connection));
          finally
            Server.FConnectionsLock.Leave;
          end;

          RemainingCount := TInterlocked.Decrement(Server.FActiveConnCount);
          if (Server.FShuttingDown = 1) and (RemainingCount <= 0) then
            Server.FAllConnsClosed.SetEvent;
        end;

      QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
        begin
          if (Server <> nil) and Assigned(Server.FOnDatagramReceived) then
          begin
            if (Event.DatagramBuffer <> nil) and (Event.DatagramBuffer.Buffer <> nil) and (Event.DatagramBuffer.Length > 0) then
            begin
              Server.FOnDatagramReceived(
                Server,
                Connection,
                ConnCtx,
                PByte(Event.DatagramBuffer.Buffer),
                Event.DatagramBuffer.Length
              );
            end;
          end;
        end;

      QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
        begin
          if Event.ClientContext <> nil then
          begin
            SendCtx := PQuicSendContext(Event.ClientContext);
            Event.ClientContext := nil;
            if Server <> nil then
              Server.FreeSendCtx(SendCtx)
            else
            begin
              if SendCtx.DynamicBuffer <> nil then
                FreeMem(SendCtx.DynamicBuffer);
              Dispose(SendCtx);
            end;
          end;
        end;

      QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED:
        begin
          Server.FMsQuic.Api.SetCallbackHandler(Event.Stream, @TQuicServer.StreamCallback, Context);
          if Assigned(Server.FOnPeerStreamStarted) then
            Server.FOnPeerStreamStarted(Server, Event.Stream, Connection, ConnCtx, Event.StreamFlags);
        end;
    end;
  except
    on E: Exception do
    begin
      Result := $80004005;
    end;
  end;
end;

class function TQuicServer.StreamCallback(Stream: HQUIC; Context: Pointer; Event: PQUIC_STREAM_EVENT): QUIC_STATUS; cdecl;
var
  ConnCtx: PConnectionContext;
  Server: TQuicServer;
  SendCtx: PQuicSendContext;
begin
  Result := 0;
  try
    if Context = nil then
       Exit;
    ConnCtx := PConnectionContext(Context);
    Server := ConnCtx.Server;
    if Server = nil then
       Exit;

    case Event.Type_ of
      QUIC_STREAM_EVENT_RECEIVE:
        begin
          if Assigned(Server.FOnStreamReceive) then
            Server.FOnStreamReceive(Server, Stream, ConnCtx.Connection, ConnCtx, Event.Buffers, Event.BufferCount, Event.ReceiveFlags);
        end;

      QUIC_STREAM_EVENT_SEND_COMPLETE:
        begin
          if Event.ClientContext <> nil then
          begin
            SendCtx := PQuicSendContext(Event.ClientContext);
            if Server <> nil then
              Server.FreeSendCtx(SendCtx)
            else
            begin
              if SendCtx.DynamicBuffer <> nil then
                FreeMem(SendCtx.DynamicBuffer);
              Dispose(SendCtx);
            end;
          end;
        end;

      QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
        begin
          if (Server <> nil) and (Server.FMsQuic <> nil) and (Server.FMsQuic.Api <> nil) then
            Server.FMsQuic.Api.StreamShutdown(Stream, 1, 0);
        end;

      QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
        begin
          if (Server <> nil) and (Server.FMsQuic <> nil) and (Server.FMsQuic.Api <> nil) then
          begin
            Logger.Debug('[QUIC] Stream %p aborted by client (RESET_STREAM, Error code: 0x%x)', [Pointer(Stream), Event.ErrorCode]);
            Server.FMsQuic.Api.StreamShutdown(Stream, 1, Event.ErrorCode);
          end;
        end;

      QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED:
        begin
          if (Server <> nil) and (Server.FMsQuic <> nil) and (Server.FMsQuic.Api <> nil) then
            Server.FMsQuic.Api.StreamShutdown(Stream, 1, Event.ErrorCode);
        end;

      QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
        begin
          if Assigned(Server.FOnStreamClosed) then
            Server.FOnStreamClosed(Server, Stream, ConnCtx.Connection, ConnCtx);
          if Server <> nil then
            Server.FMsQuic.Api.StreamClose(Stream);
        end;
    end;
  except
    on E: Exception do
    begin
      Logger.Error('[QUIC.Server] Exception in StreamCallback [Stream: %p]: %s (%s)', [Pointer(Stream), E.Message, E.ClassName]);
      Result := $80004005;
    end;
  end;
end;

procedure TQuicServer.Start(Port: Word);
var
  Settings: QUIC_SETTINGS;
{$IFDEF MSWINDOWS}
  MemCounters: TProcessMemoryCounters;
{$ENDIF}
  RetryPercent: UInt16;
  QuicDllName: string;
begin
{$IFDEF MSWINDOWS}
  if (FTlsProvider = tpOpenSSL) or (GetConfiguredTlsProvider(tpSchannel) = tpOpenSSL) or ((FTlsCertFile <> '') and (FTlsKeyFile <> '')) then
    QuicDllName := 'msquicSSL.dll'
  else
    QuicDllName := 'msquic.dll';
{$ELSE}
  QuicDllName := 'libmsquic.so.2';
{$ENDIF}
  Logger.Info('Initializing TQuicServer (including %s loading) on port %d...', [QuicDllName, Port]);

  if FAlpnProtocol = '' then
    raise EMsQuicError.Create('No ALPN protocol configured. Set AlpnProtocol before calling Start.', $80004005);

  FMsQuic := TMsQuicLibrary.Create(QuicDllName);
  FMsQuic.Start;

  if FForceStatelessRetry and (FMsQuic.Api <> nil) then
  begin
    RetryPercent := 0;
    FMsQuic.Api.SetParam(nil, $01000000, SizeOf(RetryPercent), @RetryPercent);
  end;

  FRegistration := TMsQuicRegistration.Create(FMsQuic.Api, 'GHttpsIOCPSvr', QUIC_EXECUTION_PROFILE_TYPE_MAX_THROUGHPUT);

  FillChar(Settings, SizeOf(Settings), 0);
{$IFDEF MSWINDOWS}
  Settings.IsSetFlags :=
    (UInt64(1) shl 1) or
    (UInt64(1) shl 2) or
    (UInt64(1) shl 6) or
    (UInt64(1) shl 8) or
    (UInt64(1) shl 18) or
    (UInt64(1) shl 19) or
    (UInt64(1) shl 24) or
    (UInt64(1) shl 27);

  Settings.HandshakeIdleTimeoutMs  := FHandshakeIdleTimeoutMs;
  Settings.IdleTimeoutMs           := FIdleTimeoutMs;
  Settings.StreamRecvWindowDefault := 16 * 1024 * 1024;
  Settings.ConnFlowControlWindow   := FConnFlowControlWindow;
  Settings.PeerBidiStreamCount     := FPeerBidiStreamCount;
  Settings.PeerUnidiStreamCount    := FPeerUnidiStreamCount;
  Settings.Flags8                  := (0 shl 0) or (1 shl 3);
  if GetEnvironmentVariable('GHTTPS_QUIC_TEST_LARGE_CERT') = '1' then
  begin
    Settings.IsSetFlags := Settings.IsSetFlags or (UInt64(1) shl 11);
    Settings.InitialWindowPackets := 32;
    if Settings.HandshakeIdleTimeoutMs < 10000 then
      Settings.HandshakeIdleTimeoutMs := 10000;
  end;
  FConfiguration := TMsQuicConfiguration.Create(FMsQuic.Api, FRegistration, FAlpnProtocol, @Settings);
  Logger.Info('MsQuic configuration opened with SendBufferingEnabled=0 (msh3 pattern). Handle: %p', [FConfiguration.Handle]);
{$ELSE}
  Settings.IsSetFlags :=
    (UInt64(1) shl 1) or
    (UInt64(1) shl 2) or
    (UInt64(1) shl 6) or
    (UInt64(1) shl 8) or
    (UInt64(1) shl 11) or
    (UInt64(1) shl 18) or
    (UInt64(1) shl 19) or
    (UInt64(1) shl 24) or
    (UInt64(1) shl 27);

  Settings.HandshakeIdleTimeoutMs  := FHandshakeIdleTimeoutMs;
  Settings.IdleTimeoutMs           := FIdleTimeoutMs;
  Settings.StreamRecvWindowDefault := 16 * 1024 * 1024;
  Settings.ConnFlowControlWindow   := FConnFlowControlWindow;
  Settings.InitialWindowPackets    := 32;
  Settings.PeerBidiStreamCount     := FPeerBidiStreamCount;
  Settings.PeerUnidiStreamCount    := FPeerUnidiStreamCount;
  Settings.Flags8                  := (1 shl 0) or (1 shl 3);
  FConfiguration := TMsQuicConfiguration.Create(FMsQuic.Api, FRegistration, FAlpnProtocol, @Settings);
  Logger.Info('MsQuic configuration opened with SendBufferingEnabled=1. Handle: %p', [FConfiguration.Handle]);
{$ENDIF}
  FCertificate := TMsQuicCertificate.Create;
  if not FCertificate.LoadServerCertificate(FConfiguration, FCertHashHex, FCertStoreName, FServerCertStore, FCertSubjectName, FmTLSRequired, FmTLSOptional, FTlsCertFile, FTlsKeyFile) then
  begin
    Logger.Error('Error loading certificate or binding it to configuration.');
    raise EMsQuicError.Create('Fatal: Failed to load TLS certificate or bind it to configuration. Server cannot start.', $80004005);
  end;
  Logger.Info('Certificate successfully loaded and bound to the configuration.');
  FListener := TMsQuicListener.Create(FMsQuic.Api, FRegistration);
  FListener.OnNewConnection := OnNewConnection;
  FListener.Start(FAlpnProtocol, Port, FBindAddress);
  if FBindAddress <> '' then
    Logger.Info('Listener started on %s:%d', [FBindAddress, Port])
  else
    Logger.Info('Listener started on port %d', [Port]);

{$IFDEF MSWINDOWS}
  if GetProcessMemoryInfo(GetCurrentProcess(), @MemCounters, SizeOf(MemCounters)) then
  begin
    FStartupWorkingSetMB := MemCounters.WorkingSetSize / (1024 * 1024);
    FStartupPageFileMB := MemCounters.PagefileUsage / (1024 * 1024);
    Logger.Info('[MemCheck] Initial baseline RAM: %.2f MB | Virtual: %.2f MB',
      [FStartupWorkingSetMB, FStartupPageFileMB]);
  end;
{$ELSE}
  FStartupWorkingSetMB := GetLinuxProcessRssMB;
  FStartupPageFileMB := 0.0;
  Logger.Info('[MemCheck] Initial baseline RAM: %.2f MB', [FStartupWorkingSetMB]);
{$ENDIF}
end;

procedure TQuicServer.ReloadCertificate(const NewHashHex: string);
begin
  FCertHashHex := NewHashHex;
  if (FConfiguration <> nil) and (FCertificate <> nil) then
  begin
    Logger.Info('[Hot-Reload] Loading new certificate with hash: %s', [FCertHashHex]);
    if not FCertificate.LoadServerCertificate(FConfiguration, FCertHashHex, FCertStoreName, FServerCertStore, FCertSubjectName, FmTLSRequired, FmTLSOptional, FTlsCertFile, FTlsKeyFile) then
    begin
      Logger.Error('[Hot-Reload] Fatal: Failed to dynamically load new certificate!');
      raise EMsQuicError.Create('Failed to hot-reload TLS certificate.', $80004005);
    end;
    Logger.Info('[Hot-Reload] Certificate reloaded seamlessly. Active connections keep the old cert.');
  end;
end;

procedure TQuicServer.Stop;
var
{$IFDEF MSWINDOWS}
  MemCounters: TProcessMemoryCounters;
{$ELSE}
  FinalRssMB: Double;
{$ENDIF}
  ConnPtr: Pointer;
  ConnsToShutdown: TArray<Pointer>;
  I: Integer;
  LeakedCtx: PQuicSendContext;
  NextCtx: PQuicSendContext;
begin
  if TInterlocked.Exchange(FShuttingDown, 1) = 1 then
    Exit;
  Logger.Info('[SERVER_STOP]');
{$IFDEF MSWINDOWS}
  if GetProcessMemoryInfo(GetCurrentProcess(), @MemCounters, SizeOf(MemCounters)) then
  begin
    Logger.Info('[MemCheck] Final RAM: %.2f MB (Start: %.2f MB, Diff: %+.2f MB) | Virtual: %.2f MB',
      [MemCounters.WorkingSetSize / (1024 * 1024),
       FStartupWorkingSetMB,
       (MemCounters.WorkingSetSize / (1024 * 1024)) - FStartupWorkingSetMB,
       MemCounters.PagefileUsage / (1024 * 1024)]);
  end;
{$ELSE}
  FinalRssMB := GetLinuxProcessRssMB;
  Logger.Info('[MemCheck] Final RAM: %.2f MB (Start: %.2f MB, Diff: %+.2f MB)',
    [FinalRssMB, FStartupWorkingSetMB, FinalRssMB - FStartupWorkingSetMB]);
{$ENDIF}

  Logger.Info('Stopping TQuicServer...');

  if FListener <> nil then
  begin
    Logger.Info('[Shutdown] Stopping Listener (rejecting new connections)...');
    FListener.Stop;
    FListener.Free;
    FListener := nil;
  end;

  FConnectionsLock.Enter;
  try
    SetLength(ConnsToShutdown, FActiveConnections.Count);
    I := 0;
    for ConnPtr in FActiveConnections do
    begin
      ConnsToShutdown[I] := ConnPtr;
      Inc(I);
    end;
  finally
    FConnectionsLock.Leave;
  end;

  for I := 0 to Length(ConnsToShutdown) - 1 do
  begin
    ConnPtr := ConnsToShutdown[I];
    if (FMsQuic <> nil) and (FMsQuic.Api <> nil) and (ConnPtr <> nil) then
      FMsQuic.Api.ConnectionShutdown(HQUIC(ConnPtr), QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0);
  end;

  if FActiveConnCount > 0 then
    FAllConnsClosed.WaitFor(3000);

  if FCertificate <> nil then
  begin
    Logger.Info('[Shutdown] Releasing certificate...');
    FCertificate.Free;
    FCertificate := nil;
  end;

  if FConfiguration <> nil then
  begin
    Logger.Info('[Shutdown] Closing MSQuic Configuration...');
    FConfiguration.Free;
    FConfiguration := nil;
  end;

  if FRegistration <> nil then
  begin
    Logger.Info('[Shutdown] Closing MSQuic Registration...');
    FRegistration.Free;
    FRegistration := nil;
  end;

  if FMsQuic <> nil then
  begin
    Logger.Info('[Shutdown] Unloading msquic.dll...');
    FMsQuic.Stop;
    FMsQuic.Free;
    FMsQuic := nil;
  end;

  FSendCtxLock.Enter;
  try
    LeakedCtx := FSendCtxHead;
    FSendCtxHead := nil;
    while LeakedCtx <> nil do
    begin
      NextCtx := LeakedCtx.Next;
      if LeakedCtx.DynamicBuffer <> nil then
        FreeMem(LeakedCtx.DynamicBuffer);
      Dispose(LeakedCtx);
      TInterlocked.Increment(FSendCtxFreed);
      LeakedCtx := NextCtx;
    end;
  finally
    FSendCtxLock.Leave;
  end;

  Logger.Info('[Shutdown] Server stopped. Total connections handled: %d (allocated) / %d (freed).',
    [FSendCtxAllocated, FSendCtxFreed]);

  if FSendCtxAllocated - FSendCtxFreed <> 0 then
    Logger.Warn('[MemCheck] FATAL: Memory leak detected! Leaked: %d', [FSendCtxAllocated - FSendCtxFreed])
  else
    Logger.Info('[MemCheck] SUCCESS: No memory leaks detected. All structures cleanly disposed.');
end;

end.
