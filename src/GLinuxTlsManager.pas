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
unit GLinuxTlsManager;

{$I GPlatform.inc}

interface

{$IFDEF LINUX}
uses
  SysUtils,
  Classes,
  Math,
  SyncObjs,
  Generics.Collections,
  GLogger,
  GPlatformCompat,
  GOpenSslApi,
  OverlappedExPool,
  WinApiAdditions,
  GRequest,
  GResponse,
  GHttpsServerTypes,
  GSec.Types;

type
  TSchannelTlsManager = class
  private
    FTlsProvider: TTlsProvider;
    FTlsCertFile: string;
    FTlsKeyFile: string;
    FTlsKeyPassword: string;
    FAllowWeakKeyPerms: Boolean;
    FEnableGracefulSSLShutdown: Boolean;
    FSSLShutdownTimeout: Cardinal;
    FCredentialsValid: Boolean;
    FSubjectName: string;
    FCertificateStore: string;
    FEnableTLSSessionResumption: Boolean;
    FEnableTLSSessionTickets: Boolean;
    FmTLSMode: TmTLSMode;
    FOnValidateClientCertificate: TClientCertValidateEvent;
    FmTLSCAPath: string;
    FSslCtx: PSSL_CTX;
    FKeyPasswordAnsi: AnsiString;
    FStripedLocks: array[0..63] of TCriticalSection;
    FCertSha256Hash: TBytes;
    FSecurityOptions: TServerSecurityOptions;
    function AcquireLockFor(const OverlappedEx: TOverlappedEx): TCriticalSection;
    function DrainWBioIntoArray(AWBio: PBIO; OutBuf: PByte; MaxCap: Integer; out BytesRead: Integer): Boolean;
    procedure ReleaseContextUnlocked(var OverlappedEx: TOverlappedEx);
    procedure ComputeCertificateHashFromFile(const ACertFile: string);
  public
    constructor Create(const ASubjectName, ACertificateStore: string);
    destructor Destroy; override;
    procedure FreeSSLBuffer(var Buffer: Pointer; Size: Cardinal; const Context: string);
    procedure SetSSLShutdownOptions(EnableGraceful: Boolean; TimeoutMs: Cardinal = 500);
    procedure EnableGracefulSSLShutdown(Enable: Boolean);
    procedure SetSSLShutdownTimeout(TimeoutMs: Cardinal);
    procedure PerformGracefulSSLShutdown(var OverlappedEx: TOverlappedEx);
    procedure ReleaseConnectionContext(var OverlappedEx: TOverlappedEx);
    function HasPendingRxData(var OverlappedEx: TOverlappedEx): Boolean;
    function LoadServerCertificate: Boolean;
    function GetCertificateSha256Hash: TBytes;
    function InitializeSSLCredentials: Boolean;
    function ProcessSSLHandshakeStep(var OverlappedEx: TOverlappedEx; BytesReceived: Cardinal): Boolean;
    function ProcessClientCertificate(Ssl: PSSL; var OverlappedEx: TOverlappedEx): Boolean;
    function LoadCACertificate(const AFileName: string): Boolean;
    function AddTrustedCertificate(const AFileName: string): Boolean;
    function DecryptRequestChunk(var OverlappedEx: TOverlappedEx; BytesReceived: Cardinal;
                                 Request: TRequest; out HasPlaintext: Boolean;
                                 out FatalError: Boolean; out ErrorText: string): Boolean;
    function EncryptResponseChunks(var OverlappedEx: TOverlappedEx; Response: TResponse;
                                   out OutLen: Integer; out FatalError: Boolean): Boolean;
    function DecryptReceivedData(var OverlappedEx: TOverlappedEx; var EncryptedData: TBytes;
                                 var PlainData: TBytes; out BytesConsumed: Integer; out AStatus: Integer): Boolean; overload;
    function EncryptBytesToSend(var OverlappedEx: TOverlappedEx;
                                const PlainData: TBytes; var EncryptedData: TBytes): Boolean; overload;
    procedure CleanupHandles;
    function mTLSModePtr: Pointer;
    property TlsProvider: TTlsProvider read FTlsProvider write FTlsProvider;
    property TlsCertFile: string read FTlsCertFile write FTlsCertFile;
    property TlsKeyFile: string read FTlsKeyFile write FTlsKeyFile;
    property TlsKeyPassword: string read FTlsKeyPassword write FTlsKeyPassword;
    property SecurityOptions: TServerSecurityOptions read FSecurityOptions write FSecurityOptions;
    property AllowWeakKeyPerms: Boolean read FAllowWeakKeyPerms write FAllowWeakKeyPerms;
    property EnableGracefulSSLShutdownFlag: Boolean read FEnableGracefulSSLShutdown write FEnableGracefulSSLShutdown;
    property SSLShutdownTimeout: Cardinal read FSSLShutdownTimeout write FSSLShutdownTimeout;
    property CredentialsValid: Boolean read FCredentialsValid write FCredentialsValid;
    property SubjectName: string read FSubjectName write FSubjectName;
    property CertificateStore: string read FCertificateStore write FCertificateStore;
    property EnableTLSSessionResumption: Boolean read FEnableTLSSessionResumption write FEnableTLSSessionResumption;
    property EnableTLSSessionTickets: Boolean read FEnableTLSSessionTickets write FEnableTLSSessionTickets;
    property mTLSMode: TmTLSMode read FmTLSMode write FmTLSMode;
    property mTLSCAPath: string read FmTLSCAPath;
    property OnValidateClientCertificate: TClientCertValidateEvent read FOnValidateClientCertificate write FOnValidateClientCertificate;
  end;
{$ENDIF}

implementation

{$IFDEF LINUX}
function LinuxOpenSslVerifyCallback(PreverifyOk: Integer; X509Ctx: Pointer): Integer; cdecl;
begin
  Result := 1;
end;

function LinuxOpenSslPasswdCallback(Buf: PAnsiChar; Size: Integer; RwFlag: Integer; UserData: Pointer): Integer; cdecl;
var
  PwdStr: PAnsiChar;
  CopyLen: Integer;
begin
  Result := 0;
  if (Buf = nil) or (Size <= 0) or (UserData = nil) then
    Exit;
  PwdStr := PAnsiChar(UserData);
  CopyLen := StrLen(PwdStr);
  if CopyLen >= Size then
    CopyLen := Size - 1;
  if CopyLen > 0 then
    Move(PwdStr^, Buf^, CopyLen);
  Buf[CopyLen] := #0;
  Result := CopyLen;
end;

function LinuxOpenSslAlpnSelectCallback(Ssl: PSSL; OutProto: PPByte; OutLen: PByte;
  InProto: PByte; InLen: Cardinal; Arg: Pointer): Integer; cdecl;
var
  Idx: Cardinal;
  ProtoLen: Byte;
  ProtoPtr: PByte;
  Matched: Boolean;
  TargetName: AnsiString;
  J: Integer;
begin
  Result := SSL_TLSEXT_ERR_NOACK;
  if (InProto = nil) or (InLen = 0) then
    Exit;

  TargetName := 'http/1.1';
  Idx := 0;
  while Idx < InLen do
  begin
    ProtoLen := PByte(NativeUInt(InProto) + Idx)^;
    Inc(Idx);
    if Idx + ProtoLen > InLen then
      Break;
    if ProtoLen = Length(TargetName) then
    begin
      Matched := True;
      for J := 0 to ProtoLen - 1 do
      begin
        ProtoPtr := PByte(NativeUInt(InProto) + Idx + Cardinal(J));
        if ProtoPtr^ <> Byte(TargetName[J + 1]) then
        begin
          Matched := False;
          Break;
        end;
      end;
      if Matched then
      begin
        OutProto^ := PByte(NativeUInt(InProto) + Idx);
        OutLen^ := ProtoLen;
        Result := SSL_TLSEXT_ERR_OK;
        Exit;
      end;
    end;
    Inc(Idx, ProtoLen);
  end;
end;

constructor TSchannelTlsManager.Create(const ASubjectName, ACertificateStore: string);
var
  I: Integer;
begin
  inherited Create;
  FSubjectName := ASubjectName;
  FCertificateStore := ACertificateStore;
  FTlsProvider := tpOpenSSL;
  FTlsCertFile := GetConfiguredTlsCertFile;
  FTlsKeyFile := GetConfiguredTlsKeyFile;
  FTlsKeyPassword := '';
  FSecurityOptions := DefaultServerSecurityOptions(spCompat);
  FAllowWeakKeyPerms := False;
  FEnableGracefulSSLShutdown := True;
  FSSLShutdownTimeout := 200;
  FCredentialsValid := False;
  FEnableTLSSessionResumption := True;
  FEnableTLSSessionTickets := True;
  FmTLSMode := mtlsDisabled;
  FmTLSCAPath := '';
  FSslCtx := nil;
  FKeyPasswordAnsi := '';
  SetLength(FCertSha256Hash, 0);
  for I := 0 to High(FStripedLocks) do
    FStripedLocks[I] := TCriticalSection.Create;
end;

destructor TSchannelTlsManager.Destroy;
var
  I: Integer;
begin
  CleanupHandles;
  for I := 0 to High(FStripedLocks) do
    FreeAndNil(FStripedLocks[I]);
  inherited Destroy;
end;

function TSchannelTlsManager.AcquireLockFor(const OverlappedEx: TOverlappedEx): TCriticalSection;
var
  Idx: NativeUInt;
begin
  Idx := (NativeUInt(@OverlappedEx) shr 6) and 63;
  Result := FStripedLocks[Idx];
end;

procedure TSchannelTlsManager.FreeSSLBuffer(var Buffer: Pointer; Size: Cardinal; const Context: string);
begin
  if Buffer <> nil then
  begin
    FreeMem(Buffer);
    Buffer := nil;
  end;
end;

procedure TSchannelTlsManager.SetSSLShutdownOptions(EnableGraceful: Boolean; TimeoutMs: Cardinal);
begin
  FEnableGracefulSSLShutdown := EnableGraceful;
  FSSLShutdownTimeout := TimeoutMs;
end;

procedure TSchannelTlsManager.EnableGracefulSSLShutdown(Enable: Boolean);
begin
  FEnableGracefulSSLShutdown := Enable;
end;

procedure TSchannelTlsManager.SetSSLShutdownTimeout(TimeoutMs: Cardinal);
begin
  FSSLShutdownTimeout := TimeoutMs;
end;

function TSchannelTlsManager.DrainWBioIntoArray(AWBio: PBIO; OutBuf: PByte; MaxCap: Integer; out BytesRead: Integer): Boolean;
var
  PendingBytes: NativeUInt;
  ToRead: Integer;
  ReadNow: Integer;
  Offset: Integer;
begin
  Result := True;
  BytesRead := 0;
  if (AWBio = nil) or (OutBuf = nil) or (MaxCap <= 0) then
    Exit;

  Offset := 0;
  while True do
  begin
    PendingBytes := OsslBioCtrlPending(AWBio);
    if PendingBytes = 0 then
      Break;
    if Offset >= MaxCap then
    begin
      Result := False;
      Break;
    end;
    ToRead := MaxCap - Offset;
    if PendingBytes < NativeUInt(ToRead) then
      ToRead := Integer(PendingBytes);
    ReadNow := OsslBioRead(AWBio, Pointer(NativeUInt(OutBuf) + NativeUInt(Offset)), ToRead);
    if ReadNow <= 0 then
      Break;
    Inc(Offset, ReadNow);
  end;
  BytesRead := Offset;
end;

procedure TSchannelTlsManager.ReleaseContextUnlocked(var OverlappedEx: TOverlappedEx);
var
  Ssl: PSSL;
begin
  Ssl := PSSL(OverlappedEx.OpenSSLHandle);
  if (Ssl <> nil) and (not OverlappedEx.SSLContextBorrowed) and IsOpenSslLoaded and Assigned(OsslSslFree) then
    OsslSslFree(Ssl);
  OverlappedEx.OpenSSLHandle := nil;
  OverlappedEx.OpenSSLRBio := nil;
  OverlappedEx.OpenSSLWBio := nil;
  OverlappedEx.SSLContextValid := False;
  OverlappedEx.SSLContextBorrowed := False;
  OverlappedEx.SSLNeedsMoreData := False;
end;

procedure TSchannelTlsManager.PerformGracefulSSLShutdown(var OverlappedEx: TOverlappedEx);
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
  WBio: PBIO;
  OutBytesRead: Integer;
begin
  if not FEnableGracefulSSLShutdown then
    Exit;
  if (not IsOpenSslLoaded) or (OverlappedEx.OpenSSLHandle = nil) then
    Exit;
  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    WBio := PBIO(OverlappedEx.OpenSSLWBio);
    if Ssl <> nil then
    begin
      OsslSslShutdown(Ssl);
      if WBio <> nil then
      begin
        DrainWBioIntoArray(WBio, @OverlappedEx.SSLOutputBuffer[0], SizeOf(OverlappedEx.SSLOutputBuffer), OutBytesRead);
        OverlappedEx.SSLOutputSize := Cardinal(OutBytesRead);
      end;
    end;
  finally
    LockObj.Leave;
  end;
end;

procedure TSchannelTlsManager.ReleaseConnectionContext(var OverlappedEx: TOverlappedEx);
var
  LockObj: TCriticalSection;
begin
  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    ReleaseContextUnlocked(OverlappedEx);
  finally
    LockObj.Leave;
  end;
end;

function TSchannelTlsManager.HasPendingRxData(var OverlappedEx: TOverlappedEx): Boolean;
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
begin
  Result := Length(OverlappedEx.ClientReceiveBuffer) > 0;
  if Result then
    Exit;
  if (not IsOpenSslLoaded) or (OverlappedEx.OpenSSLHandle = nil) then
    Exit;
  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    if (Ssl <> nil) and Assigned(OsslSslPending) then
      Result := OsslSslPending(Ssl) > 0;
  finally
    LockObj.Leave;
  end;
end;

procedure TSchannelTlsManager.ComputeCertificateHashFromFile(const ACertFile: string);
var
  FS: TFileStream;
  RawBytes: TBytes;
  Bio: PBIO;
  Cert: PX509;
  DigestBuf: array[0..63] of Byte;
  DigestLen: Cardinal;
begin
  SetLength(FCertSha256Hash, 0);
  if (not IsOpenSslLoaded) or (not GFileExists(ACertFile)) then
    Exit;
  FS := TFileStream.Create({$IFDEF FPC}AnsiString(UTF8Encode(ACertFile)){$ELSE}ACertFile{$ENDIF}, fmOpenRead or fmShareDenyNone);
  try
    SetLength(RawBytes, FS.Size);
    if Length(RawBytes) > 0 then
      FS.ReadBuffer(RawBytes[0], Length(RawBytes));
  finally
    FS.Free;
  end;
  if Length(RawBytes) = 0 then
    Exit;
  Bio := OsslBioNewMemBuf(@RawBytes[0], Length(RawBytes));
  if Bio = nil then
    Exit;
  try
    Cert := OsslPemReadBioX509(Bio, nil, nil, nil);
    if Cert <> nil then
    begin
      try
        DigestLen := SizeOf(DigestBuf);
        if OsslX509Digest(Cert, OsslEvpSha256(), @DigestBuf[0], DigestLen) = 1 then
        begin
          SetLength(FCertSha256Hash, DigestLen);
          if DigestLen > 0 then
            Move(DigestBuf[0], FCertSha256Hash[0], DigestLen);
        end;
      finally
        OsslX509Free(Cert);
      end;
    end;
  finally
    OsslBioFree(Bio);
  end;
end;

function TSchannelTlsManager.LoadServerCertificate: Boolean;
var
  ExeDir: string;
  CandCert: string;
  CandKey: string;
begin
  Result := False;
  if (FTlsCertFile <> '') and (FTlsKeyFile <> '') then
  begin
    if FileExists(FTlsCertFile) and FileExists(FTlsKeyFile) then
    begin
      if EnsureOpenSslLoaded then
        ComputeCertificateHashFromFile(FTlsCertFile);
      Exit(True);
    end;
    Logger.Error('[TLS] Configured PEM files not found: cert="%s", key="%s"', [FTlsCertFile, FTlsKeyFile]);
    Exit(False);
  end;

  ExeDir := ExcludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0)));
  if ExeDir <> '' then
  begin
    CandCert := ExeDir + '/certs/server.crt';
    CandKey := ExeDir + '/certs/server.key';
    if FileExists(CandCert) and FileExists(CandKey) then
    begin
      FTlsCertFile := CandCert;
      FTlsKeyFile := CandKey;
      if EnsureOpenSslLoaded then
        ComputeCertificateHashFromFile(FTlsCertFile);
      Exit(True);
    end;
    CandCert := ExeDir + '/server.crt';
    CandKey := ExeDir + '/server.key';
    if FileExists(CandCert) and FileExists(CandKey) then
    begin
      FTlsCertFile := CandCert;
      FTlsKeyFile := CandKey;
      if EnsureOpenSslLoaded then
        ComputeCertificateHashFromFile(FTlsCertFile);
      Exit(True);
    end;
  end;

  if FileExists('server.crt') and FileExists('server.key') then
  begin
    FTlsCertFile := ExpandFileName('server.crt');
    FTlsKeyFile := ExpandFileName('server.key');
    if EnsureOpenSslLoaded then
      ComputeCertificateHashFromFile(FTlsCertFile);
    Exit(True);
  end;

  Logger.Error('[TLS] TLS certificate/key PEM files not specified. Pass -tlscert:<path> and -tlskey:<path>.');
end;

function TSchannelTlsManager.GetCertificateSha256Hash: TBytes;
begin
  Result := Copy(FCertSha256Hash);
end;

function TSchannelTlsManager.InitializeSSLCredentials: Boolean;
var
  Meth: PSSL_METHOD;
  SessIdCtx: AnsiString;
  CertFileAnsi: UTF8String;
  KeyFileAnsi: UTF8String;
  VerifyFlags: Integer;
  OptionsMask: UInt64;
  PermDiag: string;
  SecCfg: TGSecTlsServerConfig;
  FbUsed: Boolean;
  SecStatus, SecErr: string;
begin
  Result := False;
  CleanupHandles;

  if not EnsureOpenSslLoaded then
  begin
    Logger.Error('[OpenSSL] Cannot initialize credentials: %s', [GetOpenSslLoadError]);
    Exit;
  end;
  ClearOpenSslErrors;

  if (FTlsCertFile = '') or (FTlsKeyFile = '') then
  begin
    Logger.Error('[OpenSSL] Certificate and private key PEM files are required (-tlscert and -tlskey)');
    Exit;
  end;

  if (not FileExists(FTlsCertFile)) or (not FileExists(FTlsKeyFile)) then
  begin
    Logger.Error('[OpenSSL] Certificate or private key file does not exist ("%s", "%s")', [FTlsCertFile, FTlsKeyFile]);
    Exit;
  end;

  PermDiag := '';
  if not GCheckPrivateKeyPermissions(FTlsKeyFile, FAllowWeakKeyPerms, PermDiag) then
  begin
    Logger.Critical('[TLS-SECURITY] ' + PermDiag);
    Exit;
  end;
  if PermDiag <> '' then
    Logger.Warn('[TLS-SECURITY] ' + PermDiag);

  Meth := OsslTlsServerMethod();
  if Meth = nil then
  begin
    Logger.Error('[OpenSSL] TLS_server_method returned nil');
    Exit;
  end;

  FSslCtx := OsslSslCtxNew(Meth);
  if FSslCtx = nil then
  begin
    Logger.Error('[OpenSSL] SSL_CTX_new failed: %s', [GetLastOpenSslErrorString]);
    Exit;
  end;

  OsslSslCtxCtrl(FSslCtx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil);
  OsslSslCtxCtrl(FSslCtx, SSL_CTRL_SET_MAX_PROTO_VERSION, TLS1_3_VERSION, nil);

  OptionsMask := SSL_OP_CIPHER_SERVER_PREFERENCE or SSL_OP_NO_SSLv3 or SSL_OP_NO_TLSv1 or SSL_OP_NO_TLSv1_1;
  OsslSslCtxSetOptions(FSslCtx, OptionsMask);

  if FEnableTLSSessionResumption then
  begin
    SessIdCtx := 'GHttpsIOCPSvr';
    OsslSslCtxSetSessionIdContext(FSslCtx, @SessIdCtx[1], Cardinal(Length(SessIdCtx)));
    OsslSslCtxCtrl(FSslCtx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_SERVER, nil);
  end
  else
    OsslSslCtxCtrl(FSslCtx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, nil);

  if FEnableTLSSessionTickets then
    OsslSslCtxClearOptions(FSslCtx, SSL_OP_NO_TICKET)
  else
    OsslSslCtxSetOptions(FSslCtx, SSL_OP_NO_TICKET);

  OsslSslCtxSetAlpnSelectCb(FSslCtx, @LinuxOpenSslAlpnSelectCallback, nil);

  CertFileAnsi := UTF8String(FTlsCertFile);
  KeyFileAnsi := UTF8String(FTlsKeyFile);
  if FTlsKeyPassword <> '' then
  begin
    FKeyPasswordAnsi := AnsiString(FTlsKeyPassword);
    if Assigned(OsslSslCtxSetDefaultPasswdCb) then
      OsslSslCtxSetDefaultPasswdCb(FSslCtx, @LinuxOpenSslPasswdCallback);
    OsslSslCtxSetDefaultPasswdCbUserdata(FSslCtx, PAnsiChar(FKeyPasswordAnsi));
  end;

  if OsslSslCtxUseCertificateChainFile(FSslCtx, PAnsiChar(CertFileAnsi)) <> 1 then
  begin
    Logger.Error('[OpenSSL] SSL_CTX_use_certificate_chain_file failed: %s', [GetLastOpenSslErrorString]);
    CleanupHandles;
    Exit;
  end;

  if OsslSslCtxUsePrivateKeyFile(FSslCtx, PAnsiChar(KeyFileAnsi), SSL_FILETYPE_PEM) <> 1 then
  begin
    Logger.Error('[OpenSSL] SSL_CTX_use_PrivateKey_file failed: %s', [GetLastOpenSslErrorString]);
    CleanupHandles;
    Exit;
  end;

  if OsslSslCtxCheckPrivateKey(FSslCtx) <> 1 then
  begin
    Logger.Error('[OpenSSL] SSL_CTX_check_private_key failed: %s', [GetLastOpenSslErrorString]);
    CleanupHandles;
    Exit;
  end;

  FillChar(SecCfg, SizeOf(SecCfg), 0);
  SecCfg.Profile := FSecurityOptions.SecurityProfile;
  SecCfg.EnablePqcHybrid := FSecurityOptions.EnablePqcHybridKeyExchange;
  SecCfg.SecondaryCertFile := FSecurityOptions.SecondaryCertFile;
  SecCfg.SecondaryKeyFile := FSecurityOptions.SecondaryKeyFile;
  SecCfg.TertiaryCertFile := FSecurityOptions.TertiaryCertFile;
  SecCfg.TertiaryKeyFile := FSecurityOptions.TertiaryKeyFile;
  SecCfg.CustomGroupsList := FSecurityOptions.CustomGroupsList;
  SecCfg.CustomSigAlgsList := FSecurityOptions.CustomSigAlgsList;
  SecCfg.SigAlgPolicy := FSecurityOptions.SigAlgPolicy;
  SecCfg.EnableTicketKeyRotation := FSecurityOptions.EnableTicketKeyRotation;
  if not ApplyOpenSslSecurityProfile(FSslCtx, SecCfg, FbUsed, SecStatus, SecErr) then
  begin
    Logger.Error('[OpenSSL] Security profile init failed: %s', [SecErr]);
    CleanupHandles;
    Exit;
  end;
  if FbUsed then
    Logger.Warn('[OpenSSL] %s', [SecStatus])
  else
    Logger.Info('[OpenSSL] %s', [SecStatus]);

  if FmTLSCAPath <> '' then
    AddTrustedCertificate(FmTLSCAPath);

  if FmTLSMode = mtlsDisabled then
    OsslSslCtxSetVerify(FSslCtx, SSL_VERIFY_NONE, nil)
  else
  begin
    if FmTLSMode = mtlsRequired then
      VerifyFlags := SSL_VERIFY_PEER or SSL_VERIFY_FAIL_IF_NO_PEER_CERT
    else
      VerifyFlags := SSL_VERIFY_PEER;
    OsslSslCtxSetVerify(FSslCtx, VerifyFlags, @LinuxOpenSslVerifyCallback);
  end;

  if (FSecurityOptions.CrlFile <> '') and (not LoadOpenSslCrlFile(FSslCtx, FSecurityOptions.CrlFile, SecErr)) then
  begin
    Logger.Error('[OpenSSL] CRL load failed: %s', [SecErr]);
    CleanupHandles;
    Exit;
  end;
  if (FSecurityOptions.OcspStapleFile <> '') and (not ConfigureOpenSslOcspStapling(FSslCtx, FSecurityOptions.OcspStapleFile, SecErr)) then
  begin
    Logger.Error('[OpenSSL] OCSP stapling config failed: %s', [SecErr]);
    CleanupHandles;
    Exit;
  end;

  ComputeCertificateHashFromFile(FTlsCertFile);
  FCredentialsValid := True;
  Result := True;
end;

function TSchannelTlsManager.ProcessSSLHandshakeStep(var OverlappedEx: TOverlappedEx; BytesReceived: Cardinal): Boolean;
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
  RBio: PBIO;
  WBio: PBIO;
  InLen: Integer;
  Written: Integer;
  TotalWritten: Integer;
  Ret: Integer;
  SslErr: Integer;
  OutBytesRead: Integer;
  AlpnPtr: PByte;
  AlpnLen: Cardinal;
  NegGroupNid: Int64;
begin
  Result := False;
  OverlappedEx.SSLOutputSize := 0;
  OverlappedEx.SSLNeedsMoreData := False;
  if (not FCredentialsValid) or (FSslCtx = nil) then
  begin
    Logger.Error('[OpenSSL] Credentials are not initialized');
    Exit;
  end;

  Inc(OverlappedEx.SSLHandshakeStep);
  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    ClearOpenSslErrors;
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    RBio := PBIO(OverlappedEx.OpenSSLRBio);
    WBio := PBIO(OverlappedEx.OpenSSLWBio);

    if Ssl = nil then
    begin
      Ssl := OsslSslNew(FSslCtx);
      if Ssl = nil then
      begin
        Logger.Error('[OpenSSL] SSL_new failed: %s', [GetLastOpenSslErrorString]);
        Exit;
      end;
      RBio := OsslBioNew(OsslBioSMem());
      WBio := OsslBioNew(OsslBioSMem());
      if (RBio = nil) or (WBio = nil) then
      begin
        if RBio <> nil then
          OsslBioFree(RBio);
        if WBio <> nil then
          OsslBioFree(WBio);
        OsslSslFree(Ssl);
        Exit;
      end;
      OsslSslSetBio(Ssl, RBio, WBio);
      OsslSslSetAcceptState(Ssl);
      OverlappedEx.OpenSSLHandle := Ssl;
      OverlappedEx.OpenSSLRBio := RBio;
      OverlappedEx.OpenSSLWBio := WBio;
      OverlappedEx.SSLContextBorrowed := False;
    end;

    InLen := Length(OverlappedEx.ClientReceiveBuffer);
    if InLen > 0 then
    begin
      TotalWritten := 0;
      while TotalWritten < InLen do
      begin
        Written := OsslBioWrite(RBio, @OverlappedEx.ClientReceiveBuffer[TotalWritten], InLen - TotalWritten);
        if Written <= 0 then
        begin
          ReleaseContextUnlocked(OverlappedEx);
          Exit;
        end;
        Inc(TotalWritten, Written);
      end;
      SetLength(OverlappedEx.ClientReceiveBuffer, 0);
    end
    else if BytesReceived > 0 then
    begin
      TotalWritten := 0;
      while TotalWritten < Integer(BytesReceived) do
      begin
        Written := OsslBioWrite(RBio, @OverlappedEx.Buffer[TotalWritten], Integer(BytesReceived) - TotalWritten);
        if Written <= 0 then
        begin
          ReleaseContextUnlocked(OverlappedEx);
          Exit;
        end;
        Inc(TotalWritten, Written);
      end;
    end;

    Ret := OsslSslAccept(Ssl);
    DrainWBioIntoArray(WBio, @OverlappedEx.SSLOutputBuffer[0], SizeOf(OverlappedEx.SSLOutputBuffer), OutBytesRead);
    OverlappedEx.SSLOutputSize := Cardinal(OutBytesRead);

    if Ret = 1 then
    begin
      if Assigned(OsslSslCtrl) then
      begin
        NegGroupNid := OsslSslCtrl(Ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, nil);
        if NegGroupNid > 0 then
          Logger.Info('[OpenSSL] Handshake negotiated group NID=%d', [NegGroupNid]);
      end;
      OverlappedEx.SSLContextValid := True;
      OverlappedEx.SSLNeedsMoreData := False;
      OverlappedEx.SSLStreamHeaderSize := 29;
      OverlappedEx.SSLStreamTrailerSize := 32;
      OverlappedEx.SSLStreamMaxMessage := 16384;
      OverlappedEx.SSLStreamSizesValid := True;

      AlpnPtr := nil;
      AlpnLen := 0;
      OsslSslGet0AlpnSelected(Ssl, AlpnPtr, AlpnLen);
      FillChar(OverlappedEx.ALPNProtocol, SizeOf(OverlappedEx.ALPNProtocol), 0);
      if (AlpnPtr <> nil) and (AlpnLen > 0) then
        Move(AlpnPtr^, OverlappedEx.ALPNProtocol[0], Min(Integer(AlpnLen), SizeOf(OverlappedEx.ALPNProtocol) - 1));

      if FmTLSMode <> mtlsDisabled then
      begin
        if not ProcessClientCertificate(Ssl, OverlappedEx) then
        begin
          OverlappedEx.SSLContextValid := False;
          ReleaseContextUnlocked(OverlappedEx);
          Result := False;
          Exit;
        end;
      end;

      Result := True;
    end
    else
    begin
      SslErr := OsslSslGetError(Ssl, Ret);
      if (SslErr = SSL_ERROR_WANT_READ) or (SslErr = SSL_ERROR_WANT_WRITE) then
        OverlappedEx.SSLNeedsMoreData := True
      else
      begin
        OverlappedEx.SSLNeedsMoreData := False;
        Logger.Error('[OpenSSL] SSL_accept failed (SslErr=%d): %s', [SslErr, GetLastOpenSslErrorString]);
        if OverlappedEx.SSLOutputSize = 0 then
          ReleaseContextUnlocked(OverlappedEx);
      end;
      Result := False;
    end;
  finally
    LockObj.Leave;
  end;
end;

function ExtractCNFromOneline(const AOneline: string): string;
var
  P, NextSlash: Integer;
begin
  Result := '';
  P := Pos('/CN=', AOneline);
  if P <= 0 then
    Exit;
  Result := Copy(AOneline, P + 4, MaxInt);
  NextSlash := Pos('/', Result);
  if NextSlash > 0 then
    Result := Copy(Result, 1, NextSlash - 1);
end;

function TSchannelTlsManager.ProcessClientCertificate(Ssl: PSSL; var OverlappedEx: TOverlappedEx): Boolean;
var
  PeerX509: PX509;
  NamePtr: PX509_NAME;
  Buf: array[0..1023] of AnsiChar;
  DigestBuf: array[0..31] of Byte;
  DigestLen: Cardinal;
  HexStr: string;
  I: Integer;
  VerifyRes: NativeInt;
  NotAfter: PASN1_TIME;
  IsExpired: Boolean;
  CbAllowed: Boolean;
begin
  OverlappedEx.ClientCertInfo := Default(TGClientCertInfo);
  Result := True;
  if (Ssl = nil) or (not Assigned(OsslSslGet1PeerCertificate)) then
  begin
    if FmTLSMode = mtlsRequired then
      Result := False;
    Exit;
  end;

  PeerX509 := OsslSslGet1PeerCertificate(Ssl);
  if PeerX509 = nil then
  begin
    OverlappedEx.ClientCertInfo.ValidationError := 'No client certificate provided';
    if FmTLSMode = mtlsRequired then
      Result := False;
    Exit;
  end;

  try
    OverlappedEx.ClientCertInfo.HasCertificate := True;

    if Assigned(OsslX509GetSubjectName) and Assigned(OsslX509NameOneline) then
    begin
      NamePtr := OsslX509GetSubjectName(PeerX509);
      if NamePtr <> nil then
      begin
        FillChar(Buf, SizeOf(Buf), 0);
        if OsslX509NameOneline(NamePtr, @Buf[0], SizeOf(Buf) - 1) <> nil then
        begin
          OverlappedEx.ClientCertInfo.Subject := string(AnsiString(PAnsiChar(@Buf[0])));
          OverlappedEx.ClientCertInfo.CommonName := ExtractCNFromOneline(OverlappedEx.ClientCertInfo.Subject);
        end;
      end;
    end;

    if Assigned(OsslX509GetIssuerName) and Assigned(OsslX509NameOneline) then
    begin
      NamePtr := OsslX509GetIssuerName(PeerX509);
      if NamePtr <> nil then
      begin
        FillChar(Buf, SizeOf(Buf), 0);
        if OsslX509NameOneline(NamePtr, @Buf[0], SizeOf(Buf) - 1) <> nil then
          OverlappedEx.ClientCertInfo.Issuer := string(AnsiString(PAnsiChar(@Buf[0])));
      end;
    end;

    if Assigned(OsslX509Digest) and Assigned(OsslEvpSha256) then
    begin
      DigestLen := SizeOf(DigestBuf);
      if OsslX509Digest(PeerX509, OsslEvpSha256(), @DigestBuf[0], DigestLen) = 1 then
      begin
        HexStr := '';
        for I := 0 to Integer(DigestLen) - 1 do
          HexStr := HexStr + {$IFDEF FPC}string(IntToHex(DigestBuf[I], 2)){$ELSE}IntToHex(DigestBuf[I], 2){$ENDIF};
        OverlappedEx.ClientCertInfo.ThumbprintSHA256 := UpperCase(HexStr);
      end;
    end;

    IsExpired := False;
    if Assigned(OsslX509Get0NotAfter) and Assigned(OsslX509CmpTime) then
    begin
      NotAfter := OsslX509Get0NotAfter(PeerX509);
      if (NotAfter <> nil) and (OsslX509CmpTime(NotAfter, nil) < 0) then
        IsExpired := True;
    end;

    VerifyRes := -1;
    if Assigned(OsslSslGetVerifyResult) then
      VerifyRes := OsslSslGetVerifyResult(Ssl);

    if (VerifyRes = 0) and (not IsExpired) then
      OverlappedEx.ClientCertInfo.IsVerified := True
    else
    begin
      OverlappedEx.ClientCertInfo.IsVerified := False;
      if IsExpired then
        OverlappedEx.ClientCertInfo.ValidationError := 'Client certificate expired'
      else
        OverlappedEx.ClientCertInfo.ValidationError := Format('Client certificate verification failed (code=%d, ca=%s)', [VerifyRes, FmTLSCAPath]);
    end;

    if Assigned(FOnValidateClientCertificate) then
    begin
      CbAllowed := FOnValidateClientCertificate(OverlappedEx.ClientCertInfo);
      if not CbAllowed then
      begin
        if OverlappedEx.ClientCertInfo.IsVerified then
          OverlappedEx.ClientCertInfo.ValidationError := 'Client certificate rejected by application callback';
        OverlappedEx.ClientCertInfo.IsVerified := False;
      end
      else if (not OverlappedEx.ClientCertInfo.IsVerified) and (not IsExpired) then
      begin
        OverlappedEx.ClientCertInfo.IsVerified := True;
        OverlappedEx.ClientCertInfo.ValidationError := '';
      end;
    end;

    if (FmTLSMode = mtlsRequired) and (not OverlappedEx.ClientCertInfo.IsVerified) then
      Result := False;
  finally
    OsslX509Free(PeerX509);
  end;
end;

function TSchannelTlsManager.LoadCACertificate(const AFileName: string): Boolean;
begin
  FmTLSCAPath := AFileName;
  Result := AddTrustedCertificate(AFileName);
end;

function TSchannelTlsManager.AddTrustedCertificate(const AFileName: string): Boolean;
var
  FS: TFileStream;
  RawBytes: TBytes;
  Bio: PBIO;
  Cert: PX509;
  Store: PX509_STORE;
begin
  Result := False;
  if not GFileExists(AFileName) then
    Exit;
  if FSslCtx = nil then
    Exit(True);
  Store := OsslSslCtxGetCertStore(FSslCtx);
  if Store = nil then
    Exit;
  FS := TFileStream.Create({$IFDEF FPC}AnsiString(UTF8Encode(AFileName)){$ELSE}AFileName{$ENDIF}, fmOpenRead or fmShareDenyNone);
  try
    SetLength(RawBytes, FS.Size);
    if Length(RawBytes) > 0 then
      FS.ReadBuffer(RawBytes[0], Length(RawBytes));
  finally
    FS.Free;
  end;
  if Length(RawBytes) = 0 then
    Exit;
  Bio := OsslBioNewMemBuf(@RawBytes[0], Length(RawBytes));
  if Bio = nil then
    Exit;
  try
    Cert := OsslPemReadBioX509(Bio, nil, nil, nil);
    while Cert <> nil do
    begin
      if OsslX509StoreAddCert(Store, Cert) = 1 then
      begin
        OsslSslCtxAddClientCA(FSslCtx, Cert);
        Result := True;
      end;
      OsslX509Free(Cert);
      Cert := OsslPemReadBioX509(Bio, nil, nil, nil);
    end;
  finally
    OsslBioFree(Bio);
  end;
end;

function TSchannelTlsManager.DecryptRequestChunk(var OverlappedEx: TOverlappedEx; BytesReceived: Cardinal;
  Request: TRequest; out HasPlaintext: Boolean; out FatalError: Boolean; out ErrorText: string): Boolean;
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
  RBio: PBIO;
  TotalWritten: Integer;
  Written: Integer;
  ReadBytes: NativeUInt;
  Ret: Integer;
  SslErr: Integer;
  StackPlain: array[0..16383] of Byte;
  CurLen: Integer;
  PlainExcess: Int64;
begin
  Result := False;
  HasPlaintext := False;
  FatalError := False;
  ErrorText := '';

  if not Assigned(Request) then
  begin
    FatalError := True;
    ErrorText := 'Request object is NIL during OpenSSL decryption';
    Exit;
  end;

  CurLen := Length(OverlappedEx.ClientReceiveBuffer);
  if CurLen > 0 then
  begin
    Request.AppendDataPtr(@OverlappedEx.ClientReceiveBuffer[0], CurLen);
    if Request.IsComplete and
       (not Request.IsChunkedTransfer) and
       (Request.HeadersEndPos > 0) and
       (Request.ExpectedBodySize >= 0) then
    begin
      PlainExcess := Request.TotalBytesReceived - (Int64(Request.HeadersEndPos) + Request.ExpectedBodySize);
      if (PlainExcess > 0) and (PlainExcess < CurLen) then
        OverlappedEx.ClientReceiveBuffer := Copy(OverlappedEx.ClientReceiveBuffer, CurLen - Integer(PlainExcess), Integer(PlainExcess))
      else
        SetLength(OverlappedEx.ClientReceiveBuffer, 0);
    end
    else
      SetLength(OverlappedEx.ClientReceiveBuffer, 0);
    HasPlaintext := True;
  end;

  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    RBio := PBIO(OverlappedEx.OpenSSLRBio);
    if (Ssl = nil) or (RBio = nil) then
    begin
      FatalError := True;
      ErrorText := 'OpenSSL context is not initialized';
      Exit;
    end;

    ClearOpenSslErrors;

    if BytesReceived > 0 then
    begin
      TotalWritten := 0;
      while TotalWritten < Integer(BytesReceived) do
      begin
        Written := OsslBioWrite(RBio, @OverlappedEx.Buffer[TotalWritten], Integer(BytesReceived) - TotalWritten);
        if Written <= 0 then
        begin
          FatalError := True;
          ErrorText := 'BIO_write failed on OpenSSL RBio';
          Exit;
        end;
        Inc(TotalWritten, Written);
      end;
    end;

    while (not Request.IsComplete) and Request.CanAcceptMoreData do
    begin
      ReadBytes := 0;
      Ret := OsslSslReadEx(Ssl, @StackPlain[0], SizeOf(StackPlain), ReadBytes);
      if Ret = 1 then
      begin
        if ReadBytes > 0 then
        begin
          HasPlaintext := True;
          Request.AppendDataPtr(@StackPlain[0], Integer(ReadBytes));
          if Request.IsComplete and
             (not Request.IsChunkedTransfer) and
             (Request.HeadersEndPos > 0) and
             (Request.ExpectedBodySize >= 0) then
          begin
            PlainExcess := Request.TotalBytesReceived - (Int64(Request.HeadersEndPos) + Request.ExpectedBodySize);
            if (PlainExcess > 0) and (PlainExcess <= Int64(ReadBytes)) then
            begin
              SetLength(OverlappedEx.ClientReceiveBuffer, Integer(PlainExcess));
              Move(StackPlain[Integer(ReadBytes) - Integer(PlainExcess)], OverlappedEx.ClientReceiveBuffer[0], Integer(PlainExcess));
            end;
          end;
        end
        else
          Break;
      end
      else
      begin
        SslErr := OsslSslGetError(Ssl, Ret);
        if (SslErr = SSL_ERROR_WANT_READ) or (SslErr = SSL_ERROR_WANT_WRITE) then
          Break
        else if SslErr = SSL_ERROR_ZERO_RETURN then
          Break
        else
        begin
          FatalError := True;
          ErrorText := 'OpenSSL SSL_read_ex failed: ' + GetLastOpenSslErrorString;
          Exit;
        end;
      end;
    end;

    Result := True;
  finally
    LockObj.Leave;
  end;
end;

function TSchannelTlsManager.EncryptResponseChunks(var OverlappedEx: TOverlappedEx; Response: TResponse;
  out OutLen: Integer; out FatalError: Boolean): Boolean;
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
  WBio: PBIO;
  StackPlain: array[0..16383] of Byte;
  FreeCap: Integer;
  MaxPlain: Integer;
  BytesRead: Integer;
  WrittenBytes: NativeUInt;
  Ret: Integer;
  WBioRead: Integer;
  SafetyOverhead: Integer;
begin
  Result := False;
  OutLen := 0;
  FatalError := False;
  if (not IsOpenSslLoaded) or (not Assigned(Response)) then
  begin
    FatalError := True;
    Exit;
  end;

  SafetyOverhead := 128;
  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    WBio := PBIO(OverlappedEx.OpenSSLWBio);
    if (Ssl = nil) or (WBio = nil) then
    begin
      FatalError := True;
      Exit;
    end;

    ClearOpenSslErrors;

    while (not Response.IsComplete) do
    begin
      FreeCap := SizeOf(OverlappedEx.SSLOutputBuffer) - OutLen - Integer(OsslBioCtrlPending(WBio));
      if FreeCap <= SafetyOverhead then
        Break;

      MaxPlain := Min(16384, SizeOf(StackPlain));
      if MaxPlain > (FreeCap - SafetyOverhead) then
        MaxPlain := FreeCap - SafetyOverhead;
      if MaxPlain <= 0 then
        Break;

      BytesRead := Response.ReadNextChunk(@StackPlain[0], MaxPlain);
      if BytesRead <= 0 then
        Break;

      WrittenBytes := 0;
      Ret := OsslSslWriteEx(Ssl, @StackPlain[0], NativeUInt(BytesRead), WrittenBytes);
      if (Ret <> 1) or (WrittenBytes <> NativeUInt(BytesRead)) then
      begin
        Logger.Error('[OpenSSL] SSL_write_ex failed during response chunk: %s', [GetLastOpenSslErrorString]);
        FatalError := True;
        Exit(False);
      end;

      DrainWBioIntoArray(WBio, @OverlappedEx.SSLOutputBuffer[OutLen], SizeOf(OverlappedEx.SSLOutputBuffer) - OutLen, WBioRead);
      Inc(OutLen, WBioRead);
    end;

    if OsslBioCtrlPending(WBio) > 0 then
    begin
      DrainWBioIntoArray(WBio, @OverlappedEx.SSLOutputBuffer[OutLen], SizeOf(OverlappedEx.SSLOutputBuffer) - OutLen, WBioRead);
      Inc(OutLen, WBioRead);
    end;

    Result := True;
  finally
    LockObj.Leave;
  end;
end;

function TSchannelTlsManager.DecryptReceivedData(var OverlappedEx: TOverlappedEx; var EncryptedData: TBytes;
  var PlainData: TBytes; out BytesConsumed: Integer; out AStatus: Integer): Boolean;
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
  RBio: PBIO;
  TotalWritten: Integer;
  Written: Integer;
  ReadBytes: NativeUInt;
  Ret: Integer;
  SslErr: Integer;
  StackPlain: array[0..16383] of Byte;
  OldLen: Integer;
begin
  Result := False;
  BytesConsumed := 0;
  AStatus := 0;
  SetLength(PlainData, 0);
  if not IsOpenSslLoaded then
  begin
    AStatus := -1;
    Exit;
  end;

  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    RBio := PBIO(OverlappedEx.OpenSSLRBio);
    if (Ssl = nil) or (RBio = nil) then
    begin
      AStatus := -1;
      Exit;
    end;

    ClearOpenSslErrors;
    if Length(EncryptedData) > 0 then
    begin
      TotalWritten := 0;
      while TotalWritten < Length(EncryptedData) do
      begin
        Written := OsslBioWrite(RBio, @EncryptedData[TotalWritten], Length(EncryptedData) - TotalWritten);
        if Written <= 0 then
        begin
          AStatus := -1;
          Exit;
        end;
        Inc(TotalWritten, Written);
      end;
      BytesConsumed := TotalWritten;
      SetLength(EncryptedData, 0);
    end;

    while True do
    begin
      ReadBytes := 0;
      Ret := OsslSslReadEx(Ssl, @StackPlain[0], SizeOf(StackPlain), ReadBytes);
      if Ret = 1 then
      begin
        if ReadBytes > 0 then
        begin
          OldLen := Length(PlainData);
          SetLength(PlainData, OldLen + Integer(ReadBytes));
          Move(StackPlain[0], PlainData[OldLen], Integer(ReadBytes));
        end
        else
          Break;
      end
      else
      begin
        SslErr := OsslSslGetError(Ssl, Ret);
        if (SslErr = SSL_ERROR_WANT_READ) or (SslErr = SSL_ERROR_WANT_WRITE) then
          Break
        else if SslErr = SSL_ERROR_ZERO_RETURN then
        begin
          AStatus := 1;
          Break;
        end
        else
        begin
          AStatus := -1;
          Exit;
        end;
      end;
    end;
    Result := True;
  finally
    LockObj.Leave;
  end;
end;

function TSchannelTlsManager.EncryptBytesToSend(var OverlappedEx: TOverlappedEx;
  const PlainData: TBytes; var EncryptedData: TBytes): Boolean;
var
  LockObj: TCriticalSection;
  Ssl: PSSL;
  WBio: PBIO;
  WrittenBytes: NativeUInt;
  Ret: Integer;
  Pending: NativeUInt;
  ReadNow: Integer;
  Offset: Integer;
begin
  Result := False;
  SetLength(EncryptedData, 0);
  if Length(PlainData) = 0 then
    Exit(True);
  if not IsOpenSslLoaded then
    Exit;

  LockObj := AcquireLockFor(OverlappedEx);
  LockObj.Enter;
  try
    Ssl := PSSL(OverlappedEx.OpenSSLHandle);
    WBio := PBIO(OverlappedEx.OpenSSLWBio);
    if (Ssl = nil) or (WBio = nil) then
      Exit;

    ClearOpenSslErrors;
    WrittenBytes := 0;
    Ret := OsslSslWriteEx(Ssl, @PlainData[0], NativeUInt(Length(PlainData)), WrittenBytes);
    if (Ret <> 1) or (WrittenBytes <> NativeUInt(Length(PlainData))) then
    begin
      Logger.Error('[OpenSSL] SSL_write_ex failed (EncryptBytesToSend): %s', [GetLastOpenSslErrorString]);
      Exit;
    end;

    Pending := OsslBioCtrlPending(WBio);
    if Pending > 0 then
    begin
      SetLength(EncryptedData, Pending);
      Offset := 0;
      while Offset < Integer(Pending) do
      begin
        ReadNow := OsslBioRead(WBio, @EncryptedData[Offset], Integer(Pending) - Offset);
        if ReadNow <= 0 then
          Break;
        Inc(Offset, ReadNow);
      end;
      if Offset < Length(EncryptedData) then
        SetLength(EncryptedData, Offset);
    end;
    Result := True;
  finally
    LockObj.Leave;
  end;
end;

procedure TSchannelTlsManager.CleanupHandles;
begin
  if FSslCtx <> nil then
  begin
    if IsOpenSslLoaded and Assigned(OsslSslCtxFree) then
      OsslSslCtxFree(FSslCtx);
    FSslCtx := nil;
  end;
  FCredentialsValid := False;
  FKeyPasswordAnsi := '';
  SetLength(FCertSha256Hash, 0);
end;

function TSchannelTlsManager.mTLSModePtr: Pointer;
begin
  Result := @FmTLSMode;
end;
{$ENDIF}

end.
