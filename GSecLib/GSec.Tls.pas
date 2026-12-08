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

unit GSec.Tls;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  GSec.Types,
  GSec.OpenSsl;

function GenerateKeyAndSelfSignedCert(AKind: TGSecKeyKind; const ACommonName: string;
  ADays: Integer; const ACertOutFile, AKeyOutFile: string): TGSecCertPairResult;

function CreateConfiguredServerCtx(const AConfig: TGSecTlsServerConfig;
  out AFallbackUsed: Boolean; out AStatusMsg: string; out AError: string): PSSL_CTX;

function RotateTicketKeys48(ACtx: PSSL_CTX): Boolean;

function RunInMemoryTlsHandshake(AServerCtx: PSSL_CTX; const AClientCipherList: string;
  const AClientGroupsList: string; AMinClientVer: Integer; AMaxClientVer: Integer;
  const AClientCertFile: string; const AClientKeyFile: string;
  const AClientAlpnWire: string = ''): TGSecTlsHandshakeResult;

function TestTicketResumptionAndRotation(const ACertFile, AKeyFile: string;
  out AResumedBeforeRotate: Boolean; out AResumedAfterRotate: Boolean): Boolean;

function ProbeSchannelSupport(out ADetails: string): Boolean;
function RunSchannelLoopbackHandshake(out ADetails: string): Boolean;
function ProbeHttpsEndpoint(const AHost: string; APort: Word; const ASigAlgs: string;
  const AGroups: string; out ADetails: string): Boolean; overload;
function ProbeHttpsEndpoint(const AHost: string; APort: Word; const ASigAlgs: string;
  const AGroups: string; const ACaFile: string; out ADetails: string): Boolean; overload;
function ProbeSchannelHttpsEndpoint(const AHost: string; APort: Word; out ADetails: string): Boolean;

implementation

{$IFDEF MSWINDOWS}
uses
  Windows,
  {$IFDEF FPC}WinSock2{$ELSE}Winapi.WinSock2{$ENDIF};
{$ELSE}
uses
  Sockets, BaseUnix;
{$ENDIF}

var
  GTicketKeyCounter: Integer = 0;

function ServerAlpnSelectCb(Ssl: PSSL; out OutProto: PByte; out OutLen: Byte;
  InProto: PByte; InLen: Cardinal; Arg: Pointer): Integer; cdecl;
const
  ProtoH2: array[0..1] of Byte = (Ord('h'), Ord('2'));
  ProtoHttp11: array[0..7] of Byte = (Ord('h'), Ord('t'), Ord('t'), Ord('p'), Ord('/'), Ord('1'), Ord('.'), Ord('1'));
var
  I: Cardinal;
  P: PByte;
  L: Byte;
begin
  Result := 3;
  I := 0;
  P := InProto;
  while I < InLen do
  begin
    L := P^;
    Inc(P);
    Inc(I);
    if (I + L) > InLen then
      Break;
    if (L = 2) and (P^ = Ord('h')) and (PByte(NativeUInt(P) + 1)^ = Ord('2')) then
    begin
      OutProto := @ProtoH2[0];
      OutLen := 2;
      Result := 0;
      Exit;
    end;
    if (L = 8) and (CompareMem(P, @ProtoHttp11[0], 8)) then
    begin
      OutProto := @ProtoHttp11[0];
      OutLen := 8;
      Result := 0;
      Exit;
    end;
    Inc(P, L);
    Inc(I, L);
  end;
end;

function RotateTicketKeys48(ACtx: PSSL_CTX): Boolean;
const
  SSL_CTRL_SET_TLSEXT_TICKET_KEYS = 59;
var
  Key80: array[0..79] of Byte;
begin
  Result := False;
  if (ACtx = nil) or (not Assigned(OsslRandBytes)) or (not Assigned(OsslSslCtxCtrl)) then
    Exit;
  if OsslRandBytes(@Key80[0], 80) <> 1 then
    Exit;
  Inc(GTicketKeyCounter);
  Result := OsslSslCtxCtrl(ACtx, SSL_CTRL_SET_TLSEXT_TICKET_KEYS, 80, @Key80[0]) > 0;
  if not Result then
  begin
    if Assigned(OsslErrClearError) then
      OsslErrClearError();
    Result := OsslSslCtxCtrl(ACtx, SSL_CTRL_SET_TLSEXT_TICKET_KEYS, 48, @Key80[0]) > 0;
  end;
end;

function BytesToHexLower(const ABytes: TBytes): string;
const
  HexChars: string = '0123456789abcdef';
var
  I: Integer;
  B: Byte;
begin
  Result := '';
  for I := 0 to High(ABytes) do
  begin
    B := ABytes[I];
    Result := Result + HexChars[(B shr 4) + 1] + HexChars[(B and $0F) + 1];
  end;
end;

function SaveTextToFile(const AFileName, AText: string): Boolean;
var
  F: TextFile;
begin
//  Result := False;
  try
    AssignFile(F, AFileName);
    Rewrite(F);
    Write(F, AText);
    CloseFile(F);
    Result := True;
  except
    Result := False;
  end;
end;

function GenerateKeyPair(AKind: TGSecKeyKind; out AError: string): PEVP_PKEY;
var
  Ctx: PEVP_PKEY_CTX;
  PKey: PEVP_PKEY;
begin
  Result := nil;
  AError := '';
//  Ctx := nil;
  PKey := nil;

  case AKind of
    kkRsa2048, kkRsa3072:
      begin
        if not Assigned(OsslEvpPkeyCtxNewId) then
        begin
          AError := 'EVP_PKEY_CTX_new_id unavailable';
          Exit;
        end;
        Ctx := OsslEvpPkeyCtxNewId(EVP_PKEY_RSA, nil);
        if Ctx <> nil then
        begin
          if OsslEvpPkeyKeygenInit(Ctx) = 1 then
          begin
            if AKind = kkRsa3072 then
              OsslEvpPkeyCtxSetRsaKeygenBits(Ctx, 3072)
            else
              OsslEvpPkeyCtxSetRsaKeygenBits(Ctx, 2048);
            if OsslEvpPkeyKeygen(Ctx, PKey) = 1 then
              Result := PKey;
          end;
          OsslEvpPkeyCtxFree(Ctx);
        end;
      end;
    kkEcdsaP256, kkEcdsaP384:
      begin
        if not Assigned(OsslEvpPkeyCtxNewId) then
        begin
          AError := 'EVP_PKEY_CTX_new_id unavailable';
          Exit;
        end;
        Ctx := OsslEvpPkeyCtxNewId(EVP_PKEY_EC, nil);
        if Ctx <> nil then
        begin
          if OsslEvpPkeyKeygenInit(Ctx) = 1 then
          begin
            if AKind = kkEcdsaP384 then
              OsslEvpPkeyCtxSetEcParamgenCurveNid(Ctx, NID_secp384r1)
            else
              OsslEvpPkeyCtxSetEcParamgenCurveNid(Ctx, NID_X9_62_prime256v1);
            if OsslEvpPkeyKeygen(Ctx, PKey) = 1 then
              Result := PKey;
          end;
          OsslEvpPkeyCtxFree(Ctx);
        end;
      end;
    kkEd25519:
      begin
        if not Assigned(OsslEvpPkeyCtxNewId) then
        begin
          AError := 'EVP_PKEY_CTX_new_id unavailable';
          Exit;
        end;
        Ctx := OsslEvpPkeyCtxNewId(EVP_PKEY_ED25519, nil);
        if Ctx <> nil then
        begin
          if OsslEvpPkeyKeygenInit(Ctx) = 1 then
          begin
            if OsslEvpPkeyKeygen(Ctx, PKey) = 1 then
              Result := PKey;
          end;
          OsslEvpPkeyCtxFree(Ctx);
        end;
      end;
    kkMlDsa44, kkMlDsa65, kkMlDsa87:
      begin
        if not Assigned(OsslEvpPkeyCtxNewFromName) then
        begin
          AError := 'EVP_PKEY_CTX_new_from_name unavailable';
          Exit;
        end;
        if AKind = kkMlDsa44 then
          Ctx := OsslEvpPkeyCtxNewFromName(nil, 'ML-DSA-44', nil)
        else if AKind = kkMlDsa87 then
          Ctx := OsslEvpPkeyCtxNewFromName(nil, 'ML-DSA-87', nil)
        else
          Ctx := OsslEvpPkeyCtxNewFromName(nil, 'ML-DSA-65', nil);
        if Ctx <> nil then
        begin
          if OsslEvpPkeyKeygenInit(Ctx) = 1 then
          begin
            if OsslEvpPkeyKeygen(Ctx, PKey) = 1 then
              Result := PKey;
          end;
          OsslEvpPkeyCtxFree(Ctx);
        end;
      end;
  end;

  if Result = nil then
    AError := 'Key generation failed: ' + GetLastOpenSslErrors;
end;

function GenerateKeyAndSelfSignedCert(AKind: TGSecKeyKind; const ACommonName: string;
  ADays: Integer; const ACertOutFile, AKeyOutFile: string): TGSecCertPairResult;
var
  OsslErr: string;
  PKey: PEVP_PKEY;
  Cert: PX509;
  NamePtr: PX509_NAME;
  CnAnsi: AnsiString;
  KeyBio: PBIO;
  CertBio: PBIO;
  KeyPem: string;
  CertPem: string;
  Md: PEVP_MD;
  DigestBuf: TBytes;
  DigestLen: Cardinal;
begin
  Result.Success := False;
  Result.CertFile := ACertOutFile;
  Result.KeyFile := AKeyOutFile;
  Result.Sha256Hex := '';
  Result.CertBytes := 0;
  Result.ErrorMsg := '';

  if not EnsureOpenSslLoaded(OsslErr) then
  begin
    Result.ErrorMsg := OsslErr;
    Exit;
  end;

  PKey := GenerateKeyPair(AKind, OsslErr);
  if PKey = nil then
  begin
    Result.ErrorMsg := OsslErr;
    Exit;
  end;

  Cert := nil;
  KeyBio := nil;
  CertBio := nil;
  try
    Cert := OsslX509New();
    if Cert = nil then
    begin
      Result.ErrorMsg := 'X509_new failed';
      Exit;
    end;

    OsslX509SetVersion(Cert, 2);
    OsslAsn1IntegerSet(OsslX509GetSerialNumber(Cert), 1);
    OsslX509GmtimeAdj(OsslX509GetNotBefore(Cert), 0);
    OsslX509GmtimeAdj(OsslX509GetNotAfter(Cert), NativeInt(ADays) * 86400);
    OsslX509SetPubkey(Cert, PKey);

    NamePtr := OsslX509GetSubjectName(Cert);
    CnAnsi := AnsiString(ACommonName);
    OsslX509NameAddEntryByTxt(NamePtr, 'CN', MBSTRING_ASC, PByte(PAnsiChar(CnAnsi)), Length(CnAnsi), -1, 0);
    OsslX509SetIssuerName(Cert, NamePtr);

    if (AKind = kkEd25519) or (AKind = kkMlDsa44) or (AKind = kkMlDsa65) or (AKind = kkMlDsa87) then
      Md := nil
    else
      Md := OsslEvpSha256();

    if OsslX509Sign(Cert, PKey, Md) <= 0 then
    begin
      Result.ErrorMsg := 'X509_sign failed: ' + GetLastOpenSslErrors;
      Exit;
    end;

    KeyBio := OsslBioNew(OsslBioSMem());
    CertBio := OsslBioNew(OsslBioSMem());
    if (KeyBio = nil) or (CertBio = nil) then
    begin
      Result.ErrorMsg := 'BIO_new failed';
      Exit;
    end;

    if OsslPemWriteBioPrivateKey(KeyBio, PKey, nil, nil, 0, nil, nil) <> 1 then
    begin
      Result.ErrorMsg := 'PEM_write_bio_PrivateKey failed';
      Exit;
    end;

    if OsslPemWriteBioX509(CertBio, Cert) <> 1 then
    begin
      Result.ErrorMsg := 'PEM_write_bio_X509 failed';
      Exit;
    end;

    KeyPem := BioToString(KeyBio);
    CertPem := BioToString(CertBio);

    if (not SaveTextToFile(AKeyOutFile, KeyPem)) or (not SaveTextToFile(ACertOutFile, CertPem)) then
    begin
      Result.ErrorMsg := 'Cannot write PEM files to disk';
      Exit;
    end;

    SetLength(DigestBuf, 32);
    DigestLen := 32;
    if Assigned(OsslX509Digest) and (OsslX509Digest(Cert, OsslEvpSha256(), @DigestBuf[0], DigestLen) = 1) then
    begin
      SetLength(DigestBuf, DigestLen);
      Result.Sha256Hex := BytesToHexLower(DigestBuf);
    end;

    Result.CertBytes := Length(CertPem);
    Result.Success := True;
  finally
    if KeyBio <> nil then
      OsslBioFree(KeyBio);
    if CertBio <> nil then
      OsslBioFree(CertBio);
    if Cert <> nil then
      OsslX509Free(Cert);
    OsslEvpPkeyFree(PKey);
  end;
end;

function LoadCertPairIntoCtx(ACtx: PSSL_CTX; const ACertFile, AKeyFile: string; out AError: string): Boolean;
var
  CertAnsi: UTF8String;
  KeyAnsi: UTF8String;
begin
  Result := False;
  AError := '';
  if (ACertFile = '') or (AKeyFile = '') then
  begin
    AError := 'Empty certificate or key path';
    Exit;
  end;
  CertAnsi := UTF8String(ACertFile);
  KeyAnsi := UTF8String(AKeyFile);
  if OsslSslCtxUseCertChainFile(ACtx, PAnsiChar(CertAnsi)) <> 1 then
  begin
    AError := 'SSL_CTX_use_certificate_chain_file failed: ' + GetLastOpenSslErrors;
    Exit;
  end;
  if OsslSslCtxUsePrivateKeyFile(ACtx, PAnsiChar(KeyAnsi), SSL_FILETYPE_PEM) <> 1 then
  begin
    AError := 'SSL_CTX_use_PrivateKey_file failed: ' + GetLastOpenSslErrors;
    Exit;
  end;
  if OsslSslCtxCheckPrivateKey(ACtx) <> 1 then
  begin
    AError := 'SSL_CTX_check_private_key failed: ' + GetLastOpenSslErrors;
    Exit;
  end;
  Result := True;
end;

function CreateConfiguredServerCtx(const AConfig: TGSecTlsServerConfig;
  out AFallbackUsed: Boolean; out AStatusMsg: string; out AError: string): PSSL_CTX;
var
  OsslErr: string;
  Ctx: PSSL_CTX;
  OptionsMask: UInt64;
  CipherStr: AnsiString;
  Tls13Str: AnsiString;
  GroupsStr: AnsiString;
  FallbackGroups: AnsiString;
  SigAlgsStr: AnsiString;
  CaAnsi: UTF8String;
begin
  Result := nil;
  AFallbackUsed := False;
  AStatusMsg := '';
  AError := '';

  if not EnsureOpenSslLoaded(OsslErr) then
  begin
    AError := OsslErr;
    Exit;
  end;

  if Assigned(OsslErrClearError) then
    OsslErrClearError();

  Ctx := OsslSslCtxNew(OsslTlsServerMethod());
  if Ctx = nil then
  begin
    AError := 'SSL_CTX_new failed: ' + GetLastOpenSslErrors;
    Exit;
  end;

  if AConfig.Profile = spStrict then
  begin
    OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_3_VERSION, nil);
    OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, TLS1_3_VERSION, nil);
  end
  else
  begin
    OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil);
    OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, TLS1_3_VERSION, nil);
  end;

  OptionsMask := SSL_OP_CIPHER_SERVER_PREFERENCE or SSL_OP_NO_SSLv3 or SSL_OP_NO_TLSv1 or
    SSL_OP_NO_TLSv1_1 or SSL_OP_NO_RENEGOTIATION or SSL_OP_NO_COMPRESSION or SSL_OP_NO_ANTI_REPLAY;
  if AConfig.Profile <> spCompat then
    OptionsMask := OptionsMask or SSL_OP_PRIORITIZE_CHACHA;
  OsslSslCtxSetOptions(Ctx, OptionsMask);

  if AConfig.Profile <> spCompat then
  begin
    if AConfig.CustomCipherList <> '' then
      CipherStr := AnsiString(AConfig.CustomCipherList)
    else
      CipherStr := 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:' +
        'ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:' +
        'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!eNULL:!MD5:!DSS:!kRSA';

    if Assigned(OsslSslCtxSetCipherList) and (OsslSslCtxSetCipherList(Ctx, PAnsiChar(CipherStr)) <> 1) then
    begin
      AError := 'SSL_CTX_set_cipher_list failed: ' + GetLastOpenSslErrors;
      OsslSslCtxFree(Ctx);
      Exit;
    end;

    Tls13Str := 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256';
    if Assigned(OsslSslCtxSetCiphersuites) and (OsslSslCtxSetCiphersuites(Ctx, PAnsiChar(Tls13Str)) <> 1) then
    begin
      AError := 'SSL_CTX_set_ciphersuites failed: ' + GetLastOpenSslErrors;
      OsslSslCtxFree(Ctx);
      Exit;
    end;
  end;

  if AConfig.Profile <> spCompat then
  begin
    if AConfig.CustomGroupsList <> '' then
      GroupsStr := AnsiString(AConfig.CustomGroupsList)
    else if AConfig.EnablePqcHybrid then
      GroupsStr := 'X25519MLKEM768:X25519:prime256v1:secp384r1'
    else
      GroupsStr := 'X25519:prime256v1:secp384r1';

    if not Assigned(OsslSslCtxCtrl) then
    begin
      if AConfig.Profile = spStrict then
      begin
        AError := 'Strict profile requires SSL_CTX_ctrl';
        OsslSslCtxFree(Ctx);
        Exit;
      end;
      AFallbackUsed := True;
      AStatusMsg := 'Fallback: SSL_CTX_ctrl unavailable';
    end
    else if OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_GROUPS_LIST, 0, PAnsiChar(GroupsStr)) <> 1 then
    begin
      if Assigned(OsslErrClearError) then
        OsslErrClearError();
      if AConfig.Profile = spStrict then
      begin
        AError := 'Strict profile failed setting groups: ' + string(GroupsStr);
        OsslSslCtxFree(Ctx);
        Exit;
      end;
      FallbackGroups := 'X25519:prime256v1:secp384r1';
      if OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_GROUPS_LIST, 0, PAnsiChar(FallbackGroups)) <> 1 then
      begin
        AError := 'Fallback groups failed: ' + GetLastOpenSslErrors;
        OsslSslCtxFree(Ctx);
        Exit;
      end;
      AFallbackUsed := True;
      AStatusMsg := 'Fallback groups active: ' + string(FallbackGroups);
    end
    else
      AStatusMsg := 'Groups active: ' + string(GroupsStr);
  end
  else
    AStatusMsg := 'Compat profile active';

  case AConfig.SigAlgPolicy of
    saMlDsa44: SigAlgsStr := 'mldsa44';
    saMlDsa65: SigAlgsStr := 'mldsa65';
    saMlDsa87: SigAlgsStr := 'mldsa87';
    saRsaPss256: SigAlgsStr := 'rsa_pss_rsae_sha256';
    saEcdsaP256: SigAlgsStr := 'ecdsa_secp256r1_sha256';
    saEd25519: SigAlgsStr := 'ed25519';
  else
    SigAlgsStr := AnsiString(AConfig.CustomSigAlgsList);
  end;
  if (AConfig.Profile <> spCompat) and (Length(SigAlgsStr) > 0) then
  begin
    if (not Assigned(OsslSslCtxCtrl)) or
       (OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_SIGALGS_LIST, 0, PAnsiChar(SigAlgsStr)) <> 1) then
    begin
      if Assigned(OsslErrClearError) then
        OsslErrClearError();
      if AConfig.Profile = spStrict then
      begin
        AError := 'Strict profile failed setting sigalgs: ' + string(SigAlgsStr);
        OsslSslCtxFree(Ctx);
        Exit;
      end;
      AFallbackUsed := True;
      AStatusMsg := AStatusMsg + ' | SigAlgs fallback';
    end
    else
      AStatusMsg := AStatusMsg + ' | SigAlgs: ' + string(SigAlgsStr);
  end;

  if not LoadCertPairIntoCtx(Ctx, AConfig.PrimaryCertFile, AConfig.PrimaryKeyFile, AError) then
  begin
    OsslSslCtxFree(Ctx);
    Exit;
  end;

  if (AConfig.SecondaryCertFile <> '') and (AConfig.SecondaryKeyFile <> '') then
  begin
    if not LoadCertPairIntoCtx(Ctx, AConfig.SecondaryCertFile, AConfig.SecondaryKeyFile, AError) then
    begin
      OsslSslCtxFree(Ctx);
      Exit;
    end;
  end;

  if (AConfig.TertiaryCertFile <> '') and (AConfig.TertiaryKeyFile <> '') then
  begin
    if not LoadCertPairIntoCtx(Ctx, AConfig.TertiaryCertFile, AConfig.TertiaryKeyFile, AError) then
    begin
      OsslSslCtxFree(Ctx);
      Exit;
    end;
  end;

  if AConfig.RequireClientCert and (AConfig.ClientCaFile <> '') then
  begin
    CaAnsi := UTF8String(AConfig.ClientCaFile);
    if OsslSslCtxLoadVerifyLocations(Ctx, PAnsiChar(CaAnsi), nil) <> 1 then
    begin
      AError := 'SSL_CTX_load_verify_locations failed: ' + GetLastOpenSslErrors;
      OsslSslCtxFree(Ctx);
      Exit;
    end;
    OsslSslCtxSetVerify(Ctx, SSL_VERIFY_PEER or SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nil);
    if (AConfig.VerifyChainDepth > 0) and Assigned(OsslSslCtxSetVerifyDepth) then
      OsslSslCtxSetVerifyDepth(Ctx, AConfig.VerifyChainDepth);
  end;

  if AConfig.EnableAlpnH2 and Assigned(OsslSslCtxSetAlpnSelectCb) then
    OsslSslCtxSetAlpnSelectCb(Ctx, @ServerAlpnSelectCb, nil);

  if AConfig.EnableTicketKeyRotation then
  begin
    if Assigned(OsslSslCtxSetSessionIdContext) then
      OsslSslCtxSetSessionIdContext(Ctx, PByte(PAnsiChar(AnsiString('GSecQuic'))), 9);
  end;

  Result := Ctx;
end;

procedure PumpBio(ASrcBio: PBIO; ADstBio: PBIO);
var
  Buf: TBytes;
  Pending: csize_t;
  ReadLen: Integer;
begin
  Pending := OsslBioCtrlPending(ASrcBio);
  if Pending = 0 then
    Exit;
  SetLength(Buf, Pending);
  ReadLen := OsslBioRead(ASrcBio, @Buf[0], Integer(Pending));
  if ReadLen > 0 then
    OsslBioWrite(ADstBio, @Buf[0], ReadLen);
end;

function RunInMemoryTlsHandshake(AServerCtx: PSSL_CTX; const AClientCipherList: string;
  const AClientGroupsList: string; AMinClientVer: Integer; AMaxClientVer: Integer;
  const AClientCertFile: string; const AClientKeyFile: string;
  const AClientAlpnWire: string): TGSecTlsHandshakeResult;
var
  ClientCtx: PSSL_CTX;
  SvrSsl: PSSL;
  CliSsl: PSSL;
  SvrRBio, SvrWBio: PBIO;
  CliRBio, CliWBio: PBIO;
  CiphAnsi, GrpAnsi, AlpnAnsi: AnsiString;
  Step, CliRet, SvrRet: Integer;
  CliDone, SvrDone: Boolean;
  CipherPtr: PSSL_CIPHER;
  GroupId: Integer;
  GroupNamePtr: PAnsiChar;
  AlpnPtr: PByte;
  AlpnLen: Cardinal;
  AlpnBytes: TBytes;
  ErrStr: string;
begin
  Result.Success := False;
  Result.TlsVersion := '';
  Result.CipherName := '';
  Result.NegotiatedGroup := '';
  Result.AlpnProtocol := '';
  Result.SessionReused := False;
  Result.FallbackUsed := False;
  Result.StatusMessage := '';
  Result.ErrorMsg := '';

  if AServerCtx = nil then
  begin
    Result.ErrorMsg := 'Server SSL_CTX is nil';
    Exit;
  end;

  ClientCtx := OsslSslCtxNew(OsslTlsClientMethod());
  if ClientCtx = nil then
  begin
    Result.ErrorMsg := 'Client SSL_CTX_new failed';
    Exit;
  end;

  SvrSsl := nil;
  CliSsl := nil;
  try
    if AMinClientVer > 0 then
      OsslSslCtxCtrl(ClientCtx, SSL_CTRL_SET_MIN_PROTO_VERSION, AMinClientVer, nil);
    if AMaxClientVer > 0 then
      OsslSslCtxCtrl(ClientCtx, SSL_CTRL_SET_MAX_PROTO_VERSION, AMaxClientVer, nil);
    if (AClientCipherList <> '') and Assigned(OsslSslCtxSetCipherList) then
    begin
      CiphAnsi := AnsiString(AClientCipherList);
      OsslSslCtxSetCipherList(ClientCtx, PAnsiChar(CiphAnsi));
    end;
    if (AClientGroupsList <> '') and Assigned(OsslSslCtxCtrl) then
    begin
      GrpAnsi := AnsiString(AClientGroupsList);
      OsslSslCtxCtrl(ClientCtx, SSL_CTRL_SET_GROUPS_LIST, 0, PAnsiChar(GrpAnsi));
    end;
    if (AClientAlpnWire <> '') and Assigned(OsslSslCtxSetAlpnProtos) then
    begin
      AlpnAnsi := AnsiString(AClientAlpnWire);
      OsslSslCtxSetAlpnProtos(ClientCtx, PByte(PAnsiChar(AlpnAnsi)), Length(AlpnAnsi));
    end;
    if (AClientCertFile <> '') and (AClientKeyFile <> '') then
    begin
      if not LoadCertPairIntoCtx(ClientCtx, AClientCertFile, AClientKeyFile, ErrStr) then
      begin
        Result.ErrorMsg := ErrStr;
        Exit;
      end;
    end;

    SvrSsl := OsslSslNew(AServerCtx);
    CliSsl := OsslSslNew(ClientCtx);
    SvrRBio := OsslBioNew(OsslBioSMem());
    SvrWBio := OsslBioNew(OsslBioSMem());
    CliRBio := OsslBioNew(OsslBioSMem());
    CliWBio := OsslBioNew(OsslBioSMem());
    OsslSslSetBio(SvrSsl, SvrRBio, SvrWBio);
    OsslSslSetBio(CliSsl, CliRBio, CliWBio);

    CliDone := False;
    SvrDone := False;
    for Step := 1 to 24 do
    begin
      if not CliDone then
      begin
        CliRet := OsslSslConnect(CliSsl);
        if CliRet = 1 then
          CliDone := True
        else if OsslSslGetError(CliSsl, CliRet) = SSL_ERROR_SSL then
        begin
          Result.ErrorMsg := 'Client handshake error: ' + GetLastOpenSslErrors;
          Exit;
        end;
      end;
      PumpBio(CliWBio, SvrRBio);

      if not SvrDone then
      begin
        SvrRet := OsslSslAccept(SvrSsl);
        if SvrRet = 1 then
          SvrDone := True
        else if OsslSslGetError(SvrSsl, SvrRet) = SSL_ERROR_SSL then
        begin
          Result.ErrorMsg := 'Server handshake error: ' + GetLastOpenSslErrors;
          Exit;
        end;
      end;
      PumpBio(SvrWBio, CliRBio);

      if CliDone and SvrDone then
        Break;
    end;

    if not (CliDone and SvrDone) then
    begin
      Result.ErrorMsg := 'Handshake did not complete within 24 steps';
      Exit;
    end;

    if Assigned(OsslSslGetVersion) then
      Result.TlsVersion := string(AnsiString(OsslSslGetVersion(SvrSsl)));

    CipherPtr := OsslSslGetCurrentCipher(SvrSsl);
    if (CipherPtr <> nil) and Assigned(OsslSslCipherGetName) then
      Result.CipherName := string(AnsiString(OsslSslCipherGetName(CipherPtr)));

    if Assigned(OsslSslGet0AlpnSelected) then
    begin
      AlpnPtr := nil;
      AlpnLen := 0;
      OsslSslGet0AlpnSelected(SvrSsl, AlpnPtr, AlpnLen);
      if (AlpnPtr <> nil) and (AlpnLen > 0) then
      begin
        SetLength(AlpnBytes, AlpnLen);
        Move(AlpnPtr^, AlpnBytes[0], AlpnLen);
        Result.AlpnProtocol := TEncoding.ASCII.GetString(AlpnBytes);
      end;
    end;

    if Assigned(OsslSslCtrl) then
    begin
      GroupId := Integer(OsslSslCtrl(SvrSsl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, nil));
      if (GroupId > 0) and Assigned(OsslSslGroupToName) then
      begin
        GroupNamePtr := OsslSslGroupToName(SvrSsl, GroupId);
        if GroupNamePtr <> nil then
          Result.NegotiatedGroup := string(AnsiString(GroupNamePtr));
      end;
      if (Result.NegotiatedGroup = '') and (GroupId > 0) and Assigned(OsslObjNid2Sn) then
      begin
        GroupNamePtr := OsslObjNid2Sn(GroupId);
        if GroupNamePtr <> nil then
          Result.NegotiatedGroup := string(AnsiString(GroupNamePtr));
      end;
    end;

    Result.Success := True;
  finally
    if SvrSsl <> nil then
      OsslSslFree(SvrSsl);
    if CliSsl <> nil then
      OsslSslFree(CliSsl);
    OsslSslCtxFree(ClientCtx);
  end;
end;

var
  GCapturedSession: PSSL_SESSION = nil;

function CaptureNewSessionCb(Ssl: PSSL; Sess: PSSL_SESSION): Integer; cdecl;
begin
  if GCapturedSession <> nil then
    OsslSslSessionFree(GCapturedSession);
  GCapturedSession := Sess;
  Result := 1;
end;

function DoTicketMemHandshake(AServerCtx, AClientCtx: PSSL_CTX; ASess: PSSL_SESSION;
  out ASvrSsl, ACliSsl: PSSL; out ASvrWBio, ACliRBio: PBIO): Boolean;
var
  SvrRBio, CliWBio: PBIO;
  Step, CliRet, SvrRet: Integer;
  CliDone, SvrDone: Boolean;
begin
  Result := False;
  ASvrSsl := OsslSslNew(AServerCtx);
  ACliSsl := OsslSslNew(AClientCtx);
  SvrRBio := OsslBioNew(OsslBioSMem());
  ASvrWBio := OsslBioNew(OsslBioSMem());
  ACliRBio := OsslBioNew(OsslBioSMem());
  CliWBio := OsslBioNew(OsslBioSMem());
  OsslSslSetBio(ASvrSsl, SvrRBio, ASvrWBio);
  OsslSslSetBio(ACliSsl, ACliRBio, CliWBio);
  if ASess <> nil then
    OsslSslSetSession(ACliSsl, ASess);
  CliDone := False;
  SvrDone := False;
  for Step := 1 to 24 do
  begin
    if not CliDone then
    begin
      CliRet := OsslSslConnect(ACliSsl);
      if CliRet = 1 then
        CliDone := True;
    end;
    PumpBio(CliWBio, SvrRBio);
    if not SvrDone then
    begin
      SvrRet := OsslSslAccept(ASvrSsl);
      if SvrRet = 1 then
        SvrDone := True;
    end;
    PumpBio(ASvrWBio, ACliRBio);
    if CliDone and SvrDone then
    begin
      Result := True;
      Break;
    end;
  end;
end;

function TestTicketResumptionAndRotation(const ACertFile, AKeyFile: string;
  out AResumedBeforeRotate: Boolean; out AResumedAfterRotate: Boolean): Boolean;
var
  AServerCtx, ClientCtx: PSSL_CTX;
  SvrSsl1, CliSsl1, SvrSsl2, CliSsl2, SvrSsl3, CliSsl3: PSSL;
  SvrWBio, CliRBio: PBIO;
  Sess: PSSL_SESSION;
  DummyBuf: array[0..3] of Byte;
  ErrStr: string;
begin
  Result := False;
  AResumedBeforeRotate := False;
  AResumedAfterRotate := False;
  if not Assigned(OsslSslSetSession) then
    Exit;

  AServerCtx := OsslSslCtxNew(OsslTlsServerMethod());
  ClientCtx := OsslSslCtxNew(OsslTlsClientMethod());
  if (AServerCtx = nil) or (ClientCtx = nil) then
  begin
    if AServerCtx <> nil then
      OsslSslCtxFree(AServerCtx);
    if ClientCtx <> nil then
      OsslSslCtxFree(ClientCtx);
    Exit;
  end;

  if not LoadCertPairIntoCtx(AServerCtx, ACertFile, AKeyFile, ErrStr) then
  begin
    OsslSslCtxFree(AServerCtx);
    OsslSslCtxFree(ClientCtx);
    Exit;
  end;

  OsslSslCtxCtrl(ClientCtx, 44, 1, nil);
  OsslSslCtxCtrl(AServerCtx, 44, $0102, nil);
  OsslSslCtxSetSessionIdContext(AServerCtx, PByte(PAnsiChar(AnsiString('GSecQuic'))), 9);
  RotateTicketKeys48(AServerCtx);

  Sess := nil;
  SvrSsl1 := nil;
  CliSsl1 := nil;
  SvrSsl2 := nil;
  CliSsl2 := nil;
  SvrSsl3 := nil;
  CliSsl3 := nil;
  try
    if DoTicketMemHandshake(AServerCtx, ClientCtx, nil, SvrSsl1, CliSsl1, SvrWBio, CliRBio) then
    begin
      DummyBuf[0] := 65;
      OsslSslWrite(SvrSsl1, @DummyBuf[0], 1);
      PumpBio(SvrWBio, CliRBio);
      OsslSslRead(CliSsl1, @DummyBuf[0], SizeOf(DummyBuf));
      if Assigned(OsslSslGet1Session) then
        Sess := OsslSslGet1Session(CliSsl1);
    end;
    if Sess = nil then
      Exit;

    if DoTicketMemHandshake(AServerCtx, ClientCtx, Sess, SvrSsl2, CliSsl2, SvrWBio, CliRBio) then
      AResumedBeforeRotate := (OsslSslSessionReused(SvrSsl2) = 1) or (OsslSslSessionReused(CliSsl2) = 1);

    RotateTicketKeys48(AServerCtx);

    if DoTicketMemHandshake(AServerCtx, ClientCtx, Sess, SvrSsl3, CliSsl3, SvrWBio, CliRBio) then
      AResumedAfterRotate := (OsslSslSessionReused(SvrSsl3) = 1) or (OsslSslSessionReused(CliSsl3) = 1);

    Result := AResumedBeforeRotate and (not AResumedAfterRotate);
  finally
    if SvrSsl3 <> nil then
      OsslSslFree(SvrSsl3);
    if CliSsl3 <> nil then
      OsslSslFree(CliSsl3);
    if SvrSsl2 <> nil then
      OsslSslFree(SvrSsl2);
    if CliSsl2 <> nil then
      OsslSslFree(CliSsl2);
    if SvrSsl1 <> nil then
      OsslSslFree(SvrSsl1);
    if CliSsl1 <> nil then
      OsslSslFree(CliSsl1);
    if Sess <> nil then
      OsslSslSessionFree(Sess);
    OsslSslCtxFree(ClientCtx);
    OsslSslCtxFree(AServerCtx);
  end;
end;

{$IFDEF MSWINDOWS}
function ProbeSchannelSupport(out ADetails: string): Boolean;
type
  TTlsParameters = record
    cAlpnIds: DWORD;
    rgstrAlpnIds: Pointer;
    grbitDisabledProtocols: DWORD;
    cDisabledCrypto: DWORD;
    pDisabledCrypto: Pointer;
    dwFlags: DWORD;
  end;
  TSchCredentialsProbe = record
    dwVersion: DWORD;
    dwCredFormat: DWORD;
    cCreds: DWORD;
    paCred: Pointer;
    hRootStore: Pointer;
    cMappers: DWORD;
    aphMappers: Pointer;
    dwSessionLifespan: DWORD;
    dwFlags: DWORD;
    cTlsParameters: DWORD;
    pTlsParameters: Pointer;
  end;
  TSecHandle = record
    dwLower: NativeUInt;
    dwUpper: NativeUInt;
  end;
  TAcquireCredFn = function(pszPrincipal: PWideChar; pszPackage: PWideChar;
    fCredentialUse: DWORD; pvLogonId: Pointer; pAuthData: Pointer;
    pGetKeyFn: Pointer; pvGetKeyArgument: Pointer; phCredential: Pointer;
    ptsExpiry: Pointer): Integer; stdcall;
  TFreeCredFn = function(phCredential: Pointer): Integer; stdcall;
var
  SecLib: HMODULE;
  AcqFn: TAcquireCredFn;
  FreeFn: TFreeCredFn;
  TlsParam: TTlsParameters;
  Cred: TSchCredentialsProbe;
  CredHandle: TSecHandle;
  Expiry: Int64;
  Status: Integer;
begin
  Result := False;
  ADetails := '';
  SecLib := LoadLibrary('secur32.dll');
  if SecLib = 0 then
  begin
    ADetails := 'secur32.dll unavailable';
    Exit;
  end;
  try
    @AcqFn := GetProcAddress(SecLib, 'AcquireCredentialsHandleW');
    @FreeFn := GetProcAddress(SecLib, 'FreeCredentialsHandle');
    if not Assigned(AcqFn) then
    begin
      ADetails := 'AcquireCredentialsHandleW unavailable';
      Exit;
    end;
    FillChar(TlsParam, SizeOf(TlsParam), 0);
    TlsParam.grbitDisabledProtocols := $00000AAA;
    FillChar(Cred, SizeOf(Cred), 0);
    Cred.dwVersion := 5;
    Cred.dwFlags := $00000010 or $00000008 or $00000002;
    Cred.cTlsParameters := 1;
    Cred.pTlsParameters := @TlsParam;
    FillChar(CredHandle, SizeOf(CredHandle), 0);
    Expiry := 0;
    Status := AcqFn(nil, 'Microsoft Unified Security Protocol Provider', 2, nil, @Cred, nil, nil, @CredHandle, @Expiry);
    if Status = 0 then
    begin
      if Assigned(FreeFn) then
        FreeFn(@CredHandle);
      ADetails := 'AcquireCredentialsHandleW(SCH_CREDENTIALS v5 + TLS_PARAMETERS) = SEC_E_OK';
      Result := True;
    end
    else
    begin
      ADetails := Format('AcquireCredentialsHandleW(SCH_CREDENTIALS v5 + TLS_PARAMETERS) returned 0x%x', [Cardinal(Status)]);
      Result := Cardinal(Status) <> $80090302;
    end;
  finally
    FreeLibrary(SecLib);
  end;
end;
{$ELSE}
function ProbeSchannelSupport(out ADetails: string): Boolean;
begin
  ADetails := 'Schannel unavailable on non-Windows platform (OpenSSL active)';
  Result := True;
end;
{$ENDIF}

{$IFDEF MSWINDOWS}
function RunSchannelLoopbackHandshake(out ADetails: string): Boolean;
type
  TCertNameBlob = record
    cbData: DWORD;
    pbData: PByte;
  end;
  TSecBuffer = record
    cbBuffer: DWORD;
    BufferType: DWORD;
    pvBuffer: Pointer;
  end;
  TSecBufferDesc = record
    ulVersion: DWORD;
    cBuffers: DWORD;
    pBuffers: Pointer;
  end;
  TSecHandle = record
    dwLower: NativeUInt;
    dwUpper: NativeUInt;
  end;
  TSchCredentials = record
    dwVersion: DWORD;
    dwCredFormat: DWORD;
    cCreds: DWORD;
    paCred: Pointer;
    hRootStore: Pointer;
    cMappers: DWORD;
    aphMappers: Pointer;
    dwSessionLifespan: DWORD;
    dwFlags: DWORD;
    cTlsParameters: DWORD;
    pTlsParameters: Pointer;
  end;
  TSecPkgContextConnInfo = record
    dwProtocol: DWORD;
    aiCipher: DWORD;
    dwCipherStrength: DWORD;
    aiHash: DWORD;
    dwHashStrength: DWORD;
    aiExch: DWORD;
    dwExchStrength: DWORD;
  end;
  TCertStrToNameW = function(dwCertEncodingType: DWORD; pszX500: PWideChar; dwStrType: DWORD;
    pvReserved: Pointer; pbEncoded: PByte; var pcbEncoded: DWORD; ppszError: Pointer): BOOL; stdcall;
  TCertCreateSelfSignCert = function(hCryptProvOrNCryptKey: NativeUInt; pSubjectIssuerBlob: Pointer;
    dwFlags: DWORD; pKeyProvInfo: Pointer; pSignatureAlgorithm: Pointer; pStartTime: Pointer;
    pEndTime: Pointer; pExtensions: Pointer): Pointer; stdcall;
  TCertFreeCertCtx = function(pCertContext: Pointer): BOOL; stdcall;
  TAcqCredW = function(pszPrincipal: PWideChar; pszPackage: PWideChar; fCredentialUse: DWORD;
    pvLogonId: Pointer; pAuthData: Pointer; pGetKeyFn: Pointer; pvGetKeyArgument: Pointer;
    phCredential: Pointer; ptsExpiry: Pointer): Integer; stdcall;
  TFreeCred = function(phCredential: Pointer): Integer; stdcall;
  TInitSecCtxW = function(phCredential: Pointer; phContext: Pointer; pszTargetName: PWideChar;
    fContextReq: DWORD; Reserved1: DWORD; TargetDataRep: DWORD; pInput: Pointer; Reserved2: DWORD;
    phNewContext: Pointer; pOutput: Pointer; var pfContextAttr: DWORD; ptsExpiry: Pointer): Integer; stdcall;
  TAcceptSecCtx = function(phCredential: Pointer; phContext: Pointer; pInput: Pointer;
    fContextReq: DWORD; TargetDataRep: DWORD; phNewContext: Pointer; pOutput: Pointer;
    var pfContextAttr: DWORD; ptsExpiry: Pointer): Integer; stdcall;
  TDelSecCtx = function(phContext: Pointer): Integer; stdcall;
  TFreeCtxBuf = function(pvContextBuffer: Pointer): Integer; stdcall;
  TQueryCtxAttrW = function(phContext: Pointer; ulAttribute: DWORD; pBuffer: Pointer): Integer; stdcall;
const
  SEC_I_CONTINUE_NEEDED = $00090312;
  SEC_E_INCOMPLETE_MESSAGE = $80090318;
  ISC_REQ_ALLOCATE_MEMORY = $00000100;
  ISC_REQ_STREAM = $00008000;
  ASC_REQ_ALLOCATE_MEMORY = $00000100;
  ASC_REQ_STREAM = $00008000;
  SECBUFFER_TOKEN = 2;
  SECBUFFER_EMPTY = 0;
  SECBUFFER_EXTRA = 5;
var
  CryptLib, SecLib: HMODULE;
  StrToNameFn: TCertStrToNameW;
  CreateCertFn: TCertCreateSelfSignCert;
  FreeCertFn: TCertFreeCertCtx;
  AcqFn: TAcqCredW;
  FreeCredFn: TFreeCred;
  InitFn: TInitSecCtxW;
  AcceptFn: TAcceptSecCtx;
  DelCtxFn: TDelSecCtx;
  FreeBufFn: TFreeCtxBuf;
  QueryAttrFn: TQueryCtxAttrW;
  SubjBuf: array[0..255] of Byte;
  SubjBlob: TCertNameBlob;
  CertCtx: Pointer;
  SvrCredCfg, CliCredCfg: TSchCredentials;
  SvrCred, CliCred, SvrCtx, CliCtx: TSecHandle;
  HaveSvrCred, HaveCliCred, HaveSvrCtx, HaveCliCtx: Boolean;
  Expiry: Int64;
  SvrStatus, CliStatus: Integer;
  CliAttrs, SvrAttrs: DWORD;
  InBufs, OutBufs: array[0..1] of TSecBuffer;
  InDesc, OutDesc: TSecBufferDesc;
  CliToSvr, SvrToCli: TBytes;
  Step: Integer;
  ConnInfo: TSecPkgContextConnInfo;
  ProtoName: string;
begin
  Result := False;
  ADetails := '';
  CryptLib := LoadLibrary('crypt32.dll');
  SecLib := LoadLibrary('secur32.dll');
  if (CryptLib = 0) or (SecLib = 0) then
  begin
    ADetails := 'crypt32.dll or secur32.dll unavailable';
    Exit;
  end;

  CertCtx := nil;
  HaveSvrCred := False;
  HaveCliCred := False;
  HaveSvrCtx := False;
  HaveCliCtx := False;
  try
    @StrToNameFn := GetProcAddress(CryptLib, 'CertStrToNameW');
    @CreateCertFn := GetProcAddress(CryptLib, 'CertCreateSelfSignCertificate');
    @FreeCertFn := GetProcAddress(CryptLib, 'CertFreeCertificateContext');
    @AcqFn := GetProcAddress(SecLib, 'AcquireCredentialsHandleW');
    @FreeCredFn := GetProcAddress(SecLib, 'FreeCredentialsHandle');
    @InitFn := GetProcAddress(SecLib, 'InitializeSecurityContextW');
    @AcceptFn := GetProcAddress(SecLib, 'AcceptSecurityContext');
    @DelCtxFn := GetProcAddress(SecLib, 'DeleteSecurityContext');
    @FreeBufFn := GetProcAddress(SecLib, 'FreeContextBuffer');
    @QueryAttrFn := GetProcAddress(SecLib, 'QueryContextAttributesW');

    if (not Assigned(StrToNameFn)) or (not Assigned(CreateCertFn)) or (not Assigned(AcqFn)) or
       (not Assigned(InitFn)) or (not Assigned(AcceptFn)) then
    begin
      ADetails := 'Missing Crypt32/SSPI exports';
      Exit;
    end;

    SubjBlob.cbData := SizeOf(SubjBuf);
    SubjBlob.pbData := @SubjBuf[0];
    if not StrToNameFn(1, 'CN=localhost', 3, nil, @SubjBuf[0], SubjBlob.cbData, nil) then
    begin
      ADetails := 'CertStrToNameW failed';
      Exit;
    end;

    CertCtx := CreateCertFn(0, @SubjBlob, 0, nil, nil, nil, nil, nil);
    if CertCtx = nil then
    begin
      ADetails := Format('CertCreateSelfSignCertificate failed: %d', [GetLastError]);
      Exit;
    end;

    FillChar(SvrCredCfg, SizeOf(SvrCredCfg), 0);
    SvrCredCfg.dwVersion := 5;
    SvrCredCfg.cCreds := 1;
    SvrCredCfg.paCred := @CertCtx;
    SvrCredCfg.dwFlags := $00000010 or $00000002;
    SvrStatus := AcqFn(nil, 'Microsoft Unified Security Protocol Provider', 1, nil, @SvrCredCfg, nil, nil, @SvrCred, @Expiry);
    if SvrStatus <> 0 then
    begin
      ADetails := Format('Server AcquireCredentialsHandleW failed: 0x%x', [Cardinal(SvrStatus)]);
      Exit;
    end;
    HaveSvrCred := True;

    FillChar(CliCredCfg, SizeOf(CliCredCfg), 0);
    CliCredCfg.dwVersion := 5;
    CliCredCfg.dwFlags := $00000010 or $00000008 or $00000002;
    CliStatus := AcqFn(nil, 'Microsoft Unified Security Protocol Provider', 2, nil, @CliCredCfg, nil, nil, @CliCred, @Expiry);
    if CliStatus <> 0 then
    begin
      ADetails := Format('Client AcquireCredentialsHandleW failed: 0x%x', [Cardinal(CliStatus)]);
      Exit;
    end;
    HaveCliCred := True;

    FillChar(SvrCtx, SizeOf(SvrCtx), 0);
    FillChar(CliCtx, SizeOf(CliCtx), 0);
    SetLength(CliToSvr, 0);
    SetLength(SvrToCli, 0);
    CliStatus := SEC_I_CONTINUE_NEEDED;
    SvrStatus := SEC_I_CONTINUE_NEEDED;

    for Step := 1 to 16 do
    begin
      if (CliStatus = SEC_I_CONTINUE_NEEDED) or (Length(SvrToCli) > 0) then
      begin
        InBufs[0].BufferType := SECBUFFER_TOKEN;
        InBufs[0].cbBuffer := Length(SvrToCli);
        if Length(SvrToCli) > 0 then
          InBufs[0].pvBuffer := @SvrToCli[0]
        else
          InBufs[0].pvBuffer := nil;
        InBufs[1].BufferType := SECBUFFER_EMPTY;
        InBufs[1].cbBuffer := 0;
        InBufs[1].pvBuffer := nil;
        InDesc.ulVersion := 0;
        InDesc.cBuffers := 2;
        InDesc.pBuffers := @InBufs[0];

        OutBufs[0].BufferType := SECBUFFER_TOKEN;
        OutBufs[0].cbBuffer := 0;
        OutBufs[0].pvBuffer := nil;
        OutDesc.ulVersion := 0;
        OutDesc.cBuffers := 1;
        OutDesc.pBuffers := @OutBufs[0];

        if not HaveCliCtx then
          CliStatus := InitFn(@CliCred, nil, 'localhost', ISC_REQ_ALLOCATE_MEMORY or ISC_REQ_STREAM, 0, 0, nil, 0, @CliCtx, @OutDesc, CliAttrs, @Expiry)
        else
          CliStatus := InitFn(@CliCred, @CliCtx, 'localhost', ISC_REQ_ALLOCATE_MEMORY or ISC_REQ_STREAM, 0, 0, @InDesc, 0, @CliCtx, @OutDesc, CliAttrs, @Expiry);
        if (CliStatus = 0) or (CliStatus = SEC_I_CONTINUE_NEEDED) then
          HaveCliCtx := True;
        SetLength(SvrToCli, 0);
        if (OutBufs[0].cbBuffer > 0) and (OutBufs[0].pvBuffer <> nil) then
        begin
          SetLength(CliToSvr, OutBufs[0].cbBuffer);
          Move(OutBufs[0].pvBuffer^, CliToSvr[0], OutBufs[0].cbBuffer);
          FreeBufFn(OutBufs[0].pvBuffer);
        end;
        if (CliStatus <> 0) and (CliStatus <> SEC_I_CONTINUE_NEEDED) then
        begin
          ADetails := Format('InitializeSecurityContextW failed: 0x%x', [Cardinal(CliStatus)]);
          Exit;
        end;
      end;

      if (SvrStatus = SEC_I_CONTINUE_NEEDED) and (Length(CliToSvr) > 0) then
      begin
        InBufs[0].BufferType := SECBUFFER_TOKEN;
        InBufs[0].cbBuffer := Length(CliToSvr);
        InBufs[0].pvBuffer := @CliToSvr[0];
        InBufs[1].BufferType := SECBUFFER_EMPTY;
        InBufs[1].cbBuffer := 0;
        InBufs[1].pvBuffer := nil;
        InDesc.ulVersion := 0;
        InDesc.cBuffers := 2;
        InDesc.pBuffers := @InBufs[0];

        OutBufs[0].BufferType := SECBUFFER_TOKEN;
        OutBufs[0].cbBuffer := 0;
        OutBufs[0].pvBuffer := nil;
        OutDesc.ulVersion := 0;
        OutDesc.cBuffers := 1;
        OutDesc.pBuffers := @OutBufs[0];

        if not HaveSvrCtx then
          SvrStatus := AcceptFn(@SvrCred, nil, @InDesc, ASC_REQ_ALLOCATE_MEMORY or ASC_REQ_STREAM, 0, @SvrCtx, @OutDesc, SvrAttrs, @Expiry)
        else
          SvrStatus := AcceptFn(@SvrCred, @SvrCtx, @InDesc, ASC_REQ_ALLOCATE_MEMORY or ASC_REQ_STREAM, 0, @SvrCtx, @OutDesc, SvrAttrs, @Expiry);
        if (SvrStatus = 0) or (SvrStatus = SEC_I_CONTINUE_NEEDED) then
          HaveSvrCtx := True;
        SetLength(CliToSvr, 0);
        if (OutBufs[0].cbBuffer > 0) and (OutBufs[0].pvBuffer <> nil) then
        begin
          SetLength(SvrToCli, OutBufs[0].cbBuffer);
          Move(OutBufs[0].pvBuffer^, SvrToCli[0], OutBufs[0].cbBuffer);
          FreeBufFn(OutBufs[0].pvBuffer);
        end;
        if (SvrStatus <> 0) and (SvrStatus <> SEC_I_CONTINUE_NEEDED) then
        begin
          ADetails := Format('AcceptSecurityContext failed: 0x%x', [Cardinal(SvrStatus)]);
          Exit;
        end;
      end;

      if (CliStatus = 0) and (SvrStatus = 0) then
        Break;
    end;

    if (CliStatus = 0) and (SvrStatus = 0) then
    begin
      FillChar(ConnInfo, SizeOf(ConnInfo), 0);
      ProtoName := 'unknown';
      if Assigned(QueryAttrFn) and (QueryAttrFn(@SvrCtx, 90, @ConnInfo) = 0) then
      begin
        if (ConnInfo.dwProtocol and $00002000) <> 0 then
          ProtoName := 'TLSv1.3'
        else if (ConnInfo.dwProtocol and $00000800) <> 0 then
          ProtoName := 'TLSv1.2'
        else
          ProtoName := Format('0x%x', [ConnInfo.dwProtocol]);
      end;
      ADetails := Format('Schannel SSPI E2E handshake OK (proto=%s cipher=0x%x bits=%d)', [ProtoName, ConnInfo.aiCipher, ConnInfo.dwCipherStrength]);
      Result := True;
    end
    else
      ADetails := Format('Schannel handshake incomplete (cli=0x%x svr=0x%x)', [Cardinal(CliStatus), Cardinal(SvrStatus)]);
  finally
    if HaveCliCtx and Assigned(DelCtxFn) then
      DelCtxFn(@CliCtx);
    if HaveSvrCtx and Assigned(DelCtxFn) then
      DelCtxFn(@SvrCtx);
    if HaveCliCred and Assigned(FreeCredFn) then
      FreeCredFn(@CliCred);
    if HaveSvrCred and Assigned(FreeCredFn) then
      FreeCredFn(@SvrCred);
    if (CertCtx <> nil) and Assigned(FreeCertFn) then
      FreeCertFn(CertCtx);
    FreeLibrary(SecLib);
    FreeLibrary(CryptLib);
  end;
end;
{$ELSE}
function RunSchannelLoopbackHandshake(out ADetails: string): Boolean;
begin
  ADetails := 'Schannel unavailable on non-Windows platform (OpenSSL active)';
  Result := True;
end;
{$ENDIF}

function ExtractTlsProbeDetails(ASsl: PSSL; const ARespStr: AnsiString; out AOk: Boolean): string;
var
  VerStr: string;
  GrpStr: string;
  SigStr: string;
  CertVerifySigStr: string;
  CipherStr: string;
  GrpId: Integer;
  SigNid: Integer;
  PName: PAnsiChar;
  RespText: string;
  PeerCert: PX509;
  PKey: PEVP_PKEY;
  CipherPtr: PSSL_CIPHER;
begin
  RespText := string(ARespStr);
  AOk := (Pos('HTTP/1.1 200', RespText) > 0) or (Pos('HTTP/1.0 200', RespText) > 0);
  VerStr := string(UTF8ToString(OsslSslGetVersion(ASsl)));
  GrpStr := 'unknown';
  if Assigned(OsslSslCtrl) then
  begin
    GrpId := Integer(OsslSslCtrl(ASsl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, nil));
    if (GrpId > 0) and Assigned(OsslSslGroupToName) then
    begin
      PName := OsslSslGroupToName(ASsl, GrpId);
      if PName <> nil then
        GrpStr := string(UTF8ToString(PName));
    end
    else if (GrpId > 0) and Assigned(OsslObjNid2Sn) then
    begin
      PName := OsslObjNid2Sn(GrpId);
      if PName <> nil then
        GrpStr := string(UTF8ToString(PName));
    end;
  end;
  CertVerifySigStr := 'unknown';
  if Assigned(OsslSslGetPeerSignatureTypeNid) and Assigned(OsslObjNid2Sn) then
  begin
    SigNid := 0;
    if OsslSslGetPeerSignatureTypeNid(ASsl, @SigNid) = 1 then
    begin
      PName := OsslObjNid2Sn(SigNid);
      if PName <> nil then
        CertVerifySigStr := string(UTF8ToString(PName));
    end;
  end;
  SigStr := CertVerifySigStr;
  if ((SigStr = 'unknown') or (SigStr = 'UNDEF')) and
     Assigned(OsslSslCtrl) and Assigned(OsslObjNid2Sn) then
  begin
    SigNid := 0;
    if OsslSslCtrl(ASsl, SSL_CTRL_GET_PEER_SIGNATURE_NID, 0, @SigNid) = 1 then
    begin
      PName := OsslObjNid2Sn(SigNid);
      if PName <> nil then
        SigStr := string(UTF8ToString(PName));
    end;
  end;
  if ((SigStr = 'unknown') or (SigStr = 'UNDEF')) and
     Assigned(OsslSslGet1PeerCertificate) and Assigned(OsslX509Get0Pubkey) and
     Assigned(OsslEvpPkeyGet0TypeName) and Assigned(OsslX509Free) then
  begin
    PeerCert := OsslSslGet1PeerCertificate(ASsl);
    if PeerCert <> nil then
    begin
      try
        PKey := OsslX509Get0Pubkey(PeerCert);
        if PKey <> nil then
        begin
          PName := OsslEvpPkeyGet0TypeName(PKey);
          if PName <> nil then
            SigStr := string(UTF8ToString(PName));
        end;
      finally
        OsslX509Free(PeerCert);
      end;
    end;
  end;
  CipherStr := 'unknown';
  if Assigned(OsslSslGetCurrentCipher) and Assigned(OsslSslCipherGetName) then
  begin
    CipherPtr := OsslSslGetCurrentCipher(ASsl);
    if CipherPtr <> nil then
    begin
      PName := OsslSslCipherGetName(CipherPtr);
      if PName <> nil then
        CipherStr := string(UTF8ToString(PName));
    end;
  end;
  Result := Format('VER=%s|GROUP=%s|PEER_SIG=%s|CERT_VERIFY_SIG=%s|CIPHER=%s|HTTP200=%s',
    [VerStr, GrpStr, SigStr, CertVerifySigStr, CipherStr, BoolToStr(AOk, True)]);
end;

function ProbeHttpsEndpoint(const AHost: string; APort: Word; const ASigAlgs: string;
  const AGroups: string; out ADetails: string): Boolean;
begin
  Result := ProbeHttpsEndpoint(AHost, APort, ASigAlgs, AGroups, '', ADetails);
end;

function ProbeHttpsEndpoint(const AHost: string; APort: Word; const ASigAlgs: string;
  const AGroups: string; const ACaFile: string; out ADetails: string): Boolean;
var
  ErrMsg: string;
  Ctx: PSSL_CTX;
  Ssl: PSSL;
  RBio: PBIO;
  WBio: PBIO;
  SigStr: AnsiString;
  GrpStr: AnsiString;
  ReqStr: AnsiString;
  RespStr: AnsiString;
  Buf: array[0..4095] of Byte;
  N: Integer;
  Ret: Integer;
  Pending: Integer;
  DoneTls: Boolean;
  LoopCount: Integer;
  PemBytes: TBytes;
  PemBio: PBIO;
  ExpectedCert: PX509;
  PeerCert: PX509;
{$IFDEF MSWINDOWS}
  Wsa: TWSAData;
  Sock: TSocket;
  Addr: TSockAddrIn;
  IpAnsi: AnsiString;
  Tv: Integer;
  SockAddrVar: TSockAddr;
{$ELSE}
  Sock: cint;
  Addr: TInetSockAddr;
  IpAnsi: AnsiString;
{$ENDIF}
begin
  Result := False;
  ADetails := '';
  if not EnsureOpenSslLoaded(ErrMsg) then
  begin
    ADetails := ErrMsg;
    Exit;
  end;
  Ctx := OsslSslCtxNew(OsslTlsClientMethod());
  if Ctx = nil then
  begin
    ADetails := 'SSL_CTX_new failed';
    Exit;
  end;
  try
    ExpectedCert := nil;
    if Trim(ACaFile) <> '' then
    begin
      if (not FileExists(ACaFile)) or (not Assigned(OsslPemReadBioX509)) or (not Assigned(OsslSslGet1PeerCertificate)) or (not Assigned(OsslX509Cmp)) then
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
        ADetails := 'Failed to parse expected certificate PEM';
        Exit;
      end;
    end;
    try
    if Trim(AGroups) <> '' then
    begin
      GrpStr := UTF8Encode(Trim(AGroups));
      OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_GROUPS_LIST, 0, PAnsiChar(GrpStr));
    end;
    if Trim(ASigAlgs) <> '' then
    begin
      SigStr := UTF8Encode(Trim(ASigAlgs));
      OsslSslCtxCtrl(Ctx, SSL_CTRL_SET_SIGALGS_LIST, 0, PAnsiChar(SigStr));
    end;
    Ssl := OsslSslNew(Ctx);
    if Ssl = nil then
    begin
      ADetails := 'SSL_new failed';
      Exit;
    end;
    try
      RBio := OsslBioNew(OsslBioSMem());
      WBio := OsslBioNew(OsslBioSMem());
      OsslSslSetBio(Ssl, RBio, WBio);
{$IFDEF MSWINDOWS}
      WSAStartup($0202, Wsa);
      Sock := socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      if Sock = INVALID_SOCKET then
      begin
        ADetails := 'socket failed';
        Exit;
      end;
      try
        Tv := 5000;
        setsockopt(Sock, SOL_SOCKET, SO_RCVTIMEO, PAnsiChar(@Tv), SizeOf(Tv));
        setsockopt(Sock, SOL_SOCKET, SO_SNDTIMEO, PAnsiChar(@Tv), SizeOf(Tv));
        FillChar(Addr, SizeOf(Addr), 0);
        Addr.sin_family := AF_INET;
        Addr.sin_port := htons(APort);
        IpAnsi := AnsiString(AHost);
        Addr.sin_addr.S_addr := inet_addr(PAnsiChar(IpAnsi));
        Move(Addr, SockAddrVar, SizeOf(SockAddrVar));
        if connect(Sock, SockAddrVar, SizeOf(Addr)) <> 0 then
        begin
          ADetails := 'connect failed';
          Exit;
        end;
        DoneTls := False;
        for LoopCount := 1 to 64 do
        begin
          Ret := OsslSslConnect(Ssl);
          repeat
            N := OsslBioRead(WBio, @Buf[0], SizeOf(Buf));
            if N > 0 then
              send(Sock, Buf[0], N, 0);
          until N <= 0;
          if Ret = 1 then
          begin
            DoneTls := True;
            Break;
          end;
          N := recv(Sock, Buf[0], SizeOf(Buf), 0);
          if N <= 0 then
            Break;
          OsslBioWrite(RBio, @Buf[0], N);
        end;
        if not DoneTls then
        begin
          ADetails := 'TLS handshake failed: ' + GetLastOpenSslErrors;
          Exit;
        end;
        if ExpectedCert <> nil then
        begin
          PeerCert := OsslSslGet1PeerCertificate(Ssl);
          if PeerCert = nil then
          begin
            ADetails := 'No peer certificate returned';
            Exit;
          end;
          try
            if OsslX509Cmp(PeerCert, ExpectedCert) <> 0 then
            begin
              ADetails := 'Peer certificate mismatch against expected cert';
              Exit;
            end;
          finally
            OsslX509Free(PeerCert);
          end;
        end;
        ReqStr := 'GET /status HTTP/1.1' + #13#10 + 'Host: localhost' + #13#10 + 'Connection: close' + #13#10 + #13#10;
        OsslSslWrite(Ssl, @ReqStr[1], Length(ReqStr));
        repeat
          N := OsslBioRead(WBio, @Buf[0], SizeOf(Buf));
          if N > 0 then
            send(Sock, Buf[0], N, 0);
        until N <= 0;
        RespStr := '';
        for LoopCount := 1 to 16 do
        begin
          N := OsslSslRead(Ssl, @Buf[0], SizeOf(Buf));
          if N > 0 then
            RespStr := RespStr + Copy(PAnsiChar(@Buf[0]), 1, N);
          if (Pos('HTTP/1.1 200', string(RespStr)) > 0) or (Pos('HTTP/1.0 200', string(RespStr)) > 0) then
            Break;
          Pending := recv(Sock, Buf[0], SizeOf(Buf), 0);
          if Pending <= 0 then
            Break;
          OsslBioWrite(RBio, @Buf[0], Pending);
        end;
        ADetails := ExtractTlsProbeDetails(Ssl, RespStr, Result);
      finally
        closesocket(Sock);
      end;
{$ELSE}
      Sock := fpSocket(AF_INET, SOCK_STREAM, 0);
      if Sock < 0 then
      begin
        ADetails := 'fpSocket failed';
        Exit;
      end;
      try
        FillChar(Addr, SizeOf(Addr), 0);
        Addr.sin_family := AF_INET;
        Addr.sin_port := htons(APort);
        IpAnsi := AnsiString(AHost);
        Addr.sin_addr := StrToNetAddr(IpAnsi);
        if fpConnect(Sock, @Addr, SizeOf(Addr)) <> 0 then
        begin
          ADetails := 'fpConnect failed';
          Exit;
        end;
        DoneTls := False;
        for LoopCount := 1 to 64 do
        begin
          Ret := OsslSslConnect(Ssl);
          repeat
            N := OsslBioRead(WBio, @Buf[0], SizeOf(Buf));
            if N > 0 then
              fpSend(Sock, @Buf[0], N, 0);
          until N <= 0;
          if Ret = 1 then
          begin
            DoneTls := True;
            Break;
          end;
          N := fpRecv(Sock, @Buf[0], SizeOf(Buf), 0);
          if N <= 0 then
            Break;
          OsslBioWrite(RBio, @Buf[0], N);
        end;
        if not DoneTls then
        begin
          ADetails := 'TLS handshake failed: ' + GetLastOpenSslErrors;
          Exit;
        end;
        if ExpectedCert <> nil then
        begin
          PeerCert := OsslSslGet1PeerCertificate(Ssl);
          if PeerCert = nil then
          begin
            ADetails := 'No peer certificate returned';
            Exit;
          end;
          try
            if OsslX509Cmp(PeerCert, ExpectedCert) <> 0 then
            begin
              ADetails := 'Peer certificate mismatch against expected cert';
              Exit;
            end;
          finally
            OsslX509Free(PeerCert);
          end;
        end;
        ReqStr := 'GET /status HTTP/1.1' + #13#10 + 'Host: localhost' + #13#10 + 'Connection: close' + #13#10 + #13#10;
        OsslSslWrite(Ssl, @ReqStr[1], Length(ReqStr));
        repeat
          N := OsslBioRead(WBio, @Buf[0], SizeOf(Buf));
          if N > 0 then
            fpSend(Sock, @Buf[0], N, 0);
        until N <= 0;
        RespStr := '';
        for LoopCount := 1 to 16 do
        begin
          N := OsslSslRead(Ssl, @Buf[0], SizeOf(Buf));
          if N > 0 then
            RespStr := RespStr + Copy(PAnsiChar(@Buf[0]), 1, N);
          if (Pos('HTTP/1.1 200', string(RespStr)) > 0) or (Pos('HTTP/1.0 200', string(RespStr)) > 0) then
            Break;
          Pending := fpRecv(Sock, @Buf[0], SizeOf(Buf), 0);
          if Pending <= 0 then
            Break;
          OsslBioWrite(RBio, @Buf[0], Pending);
        end;
        ADetails := ExtractTlsProbeDetails(Ssl, RespStr, Result);
      finally
        fpClose(Sock);
      end;
{$ENDIF}
    finally
      OsslSslFree(Ssl);
    end;
    finally
      if ExpectedCert <> nil then
        OsslX509Free(ExpectedCert);
    end;
  finally
    OsslSslCtxFree(Ctx);
  end;
end;

function ProbeSchannelHttpsEndpoint(const AHost: string; APort: Word; out ADetails: string): Boolean;
{$IFDEF MSWINDOWS}
type
  TSecBuffer = record
    cbBuffer: DWORD;
    BufferType: DWORD;
    pvBuffer: Pointer;
  end;
  TSecBufferDesc = record
    ulVersion: DWORD;
    cBuffers: DWORD;
    pBuffers: Pointer;
  end;
  TSecHandle = record
    dwLower: NativeUInt;
    dwUpper: NativeUInt;
  end;
  TSchCredentials = record
    dwVersion: DWORD;
    dwCredFormat: DWORD;
    cCreds: DWORD;
    paCred: Pointer;
    hRootStore: Pointer;
    cMappers: DWORD;
    aphMappers: Pointer;
    dwSessionLifespan: DWORD;
    dwFlags: DWORD;
    cTlsParameters: DWORD;
    pTlsParameters: Pointer;
  end;
  TSecPkgContextStreamSizes = record
    cbHeader: DWORD;
    cbTrailer: DWORD;
    cbMaximumMessage: DWORD;
    cbBuffers: DWORD;
    cbBlockSize: DWORD;
  end;
  TSecPkgContextConnInfo = record
    dwProtocol: DWORD;
    aiCipher: DWORD;
    dwCipherStrength: DWORD;
    aiHash: DWORD;
    dwHashStrength: DWORD;
    aiExch: DWORD;
    dwExchStrength: DWORD;
  end;
  TAcqCredFn = function(pszPrincipal, pszPackage: PWideChar; fCredentialUse: DWORD;
    pvLogonId, pAuthData, pGetKeyFn, pvGetKeyArgument: Pointer;
    phCredential, ptsExpiry: Pointer): Integer; stdcall;
  TInitSecCtxFn = function(phCredential, phContext: Pointer; pszTargetName: PWideChar;
    fContextReq, Reserved1, TargetDataRep: DWORD; pInput: Pointer; Reserved2: DWORD;
    phNewContext, pOutput, pfContextAttr, ptsExpiry: Pointer): Integer; stdcall;
  TQueryCtxAttrFn = function(phContext: Pointer; ulAttribute: DWORD; pBuffer: Pointer): Integer; stdcall;
  TEncryptMsgFn = function(phContext: Pointer; fQOP: DWORD; pMessage: Pointer; MessageSeqNo: DWORD): Integer; stdcall;
  TDecryptMsgFn = function(phContext: Pointer; pMessage: Pointer; MessageSeqNo: DWORD; pfQOP: Pointer): Integer; stdcall;
  TFreeCredFn = function(phCredential: Pointer): Integer; stdcall;
  TDeleteCtxFn = function(phContext: Pointer): Integer; stdcall;
  TFreeCtxBufFn = function(pvContextBuffer: Pointer): Integer; stdcall;
const
  SECBUFFER_EMPTY = 0;
  SECBUFFER_DATA = 1;
  SECBUFFER_TOKEN = 2;
  SECBUFFER_EXTRA = 5;
  SECBUFFER_STREAM_TRAILER = 6;
  SECBUFFER_STREAM_HEADER = 7;
  SEC_I_CONTINUE_NEEDED = $00090312;
  SEC_E_INCOMPLETE_MESSAGE = Integer($80090318);
  ISC_REQ_SEQUENCE_DETECT = $00000008;
  ISC_REQ_REPLAY_DETECT = $00000010;
  ISC_REQ_CONFIDENTIALITY = $00000020;
  ISC_REQ_ALLOCATE_MEMORY = $00000100;
  ISC_REQ_STREAM = $00008000;
  ISC_REQ_MANUAL_CRED_VALIDATION = $00080000;
  SECURITY_NATIVE_DREP = $00000010;
var
  SecLib: HMODULE;
  AcqFn: TAcqCredFn;
  InitFn: TInitSecCtxFn;
  QueryFn: TQueryCtxAttrFn;
  EncFn: TEncryptMsgFn;
  DecFn: TDecryptMsgFn;
  FreeCredFn: TFreeCredFn;
  DelCtxFn: TDeleteCtxFn;
  FreeBufFn: TFreeCtxBufFn;
  CliCredCfg: TSchCredentials;
  CliCred: TSecHandle;
  CliCtx: TSecHandle;
  HaveCred: Boolean;
  HaveCtx: Boolean;
  Expiry: Int64;
  Status: Integer;
  OutAttr: DWORD;
  InBufs: array[0..3] of TSecBuffer;
  OutBufs: array[0..0] of TSecBuffer;
  InDesc: TSecBufferDesc;
  OutDesc: TSecBufferDesc;
  Wsa: TWSAData;
  Sock: TSocket;
  Addr: TSockAddrIn;
  SockAddrVar: TSockAddr;
  Tv: Integer;
  IpAnsi: AnsiString;
  HostWide: WideString;
  RecvBuf: TBytes;
  RecvLen: Integer;
  Chunk: array[0..8191] of Byte;
  N: Integer;
  Step: Integer;
  StreamSizes: TSecPkgContextStreamSizes;
  ConnInfo: TSecPkgContextConnInfo;
  ReqAnsi: AnsiString;
  MsgBuf: TBytes;
  RespStr: AnsiString;
  I: Integer;
  ExtraLen: Integer;
  LastDecStatus: LongInt;
  LastStep: Integer;
  LastRLen: Integer;
  DataPart: AnsiString;
begin
  Result := False;
  ADetails := '';
  SecLib := LoadLibrary('secur32.dll');
  if SecLib = 0 then
  begin
    ADetails := 'Failed to load secur32.dll';
    Exit;
  end;
  HaveCred := False;
  HaveCtx := False;
  Sock := INVALID_SOCKET;
  try
    @AcqFn := GetProcAddress(SecLib, 'AcquireCredentialsHandleW');
    @InitFn := GetProcAddress(SecLib, 'InitializeSecurityContextW');
    @QueryFn := GetProcAddress(SecLib, 'QueryContextAttributesW');
    @EncFn := GetProcAddress(SecLib, 'EncryptMessage');
    @DecFn := GetProcAddress(SecLib, 'DecryptMessage');
    @FreeCredFn := GetProcAddress(SecLib, 'FreeCredentialsHandle');
    @DelCtxFn := GetProcAddress(SecLib, 'DeleteSecurityContext');
    @FreeBufFn := GetProcAddress(SecLib, 'FreeContextBuffer');
    if not Assigned(AcqFn) or not Assigned(InitFn) or not Assigned(QueryFn) or not Assigned(EncFn) or not Assigned(DecFn) then
    begin
      ADetails := 'Missing SSPI exports';
      Exit;
    end;
    FillChar(CliCredCfg, SizeOf(CliCredCfg), 0);
    CliCredCfg.dwVersion := 5;
    CliCredCfg.dwFlags := $00000010 or $00000008 or $00000002;
    Status := AcqFn(nil, 'Microsoft Unified Security Protocol Provider', 2, nil, @CliCredCfg, nil, nil, @CliCred, @Expiry);
    if Status <> 0 then
    begin
      ADetails := Format('AcquireCredentialsHandleW=0x%x', [Cardinal(Status)]);
      Exit;
    end;
    HaveCred := True;
    WSAStartup($0202, Wsa);
    Sock := socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if Sock = INVALID_SOCKET then
    begin
      ADetails := 'socket failed';
      Exit;
    end;
    Tv := 5000;
    setsockopt(Sock, SOL_SOCKET, SO_RCVTIMEO, PAnsiChar(@Tv), SizeOf(Tv));
    setsockopt(Sock, SOL_SOCKET, SO_SNDTIMEO, PAnsiChar(@Tv), SizeOf(Tv));
    FillChar(Addr, SizeOf(Addr), 0);
    Addr.sin_family := AF_INET;
    Addr.sin_port := htons(APort);
    IpAnsi := AnsiString(AHost);
    Addr.sin_addr.S_addr := inet_addr(PAnsiChar(IpAnsi));
    Move(Addr, SockAddrVar, SizeOf(SockAddrVar));
    if connect(Sock, SockAddrVar, SizeOf(Addr)) <> 0 then
    begin
      ADetails := 'connect failed';
      Exit;
    end;
    HostWide := WideString(AHost);
    FillChar(CliCtx, SizeOf(CliCtx), 0);
    RecvLen := 0;
//    Status := SEC_I_CONTINUE_NEEDED;
    for Step := 1 to 32 do
    begin
      InBufs[0].BufferType := SECBUFFER_TOKEN;
      InBufs[0].cbBuffer := RecvLen;
      if RecvLen > 0 then
        InBufs[0].pvBuffer := @RecvBuf[0]
      else
        InBufs[0].pvBuffer := nil;
      InBufs[1].BufferType := SECBUFFER_EMPTY;
      InBufs[1].cbBuffer := 0;
      InBufs[1].pvBuffer := nil;
      InDesc.ulVersion := 0;
      InDesc.cBuffers := 2;
      InDesc.pBuffers := @InBufs[0];
      OutBufs[0].BufferType := SECBUFFER_TOKEN;
      OutBufs[0].cbBuffer := 0;
      OutBufs[0].pvBuffer := nil;
      OutDesc.ulVersion := 0;
      OutDesc.cBuffers := 1;
      OutDesc.pBuffers := @OutBufs[0];
      if HaveCtx then
        Status := InitFn(@CliCred, @CliCtx, PWideChar(HostWide),
          ISC_REQ_SEQUENCE_DETECT or ISC_REQ_REPLAY_DETECT or ISC_REQ_CONFIDENTIALITY or ISC_REQ_ALLOCATE_MEMORY or ISC_REQ_STREAM or ISC_REQ_MANUAL_CRED_VALIDATION,
          0, SECURITY_NATIVE_DREP, @InDesc, 0, @CliCtx, @OutDesc, @OutAttr, @Expiry)
      else
        Status := InitFn(@CliCred, nil, PWideChar(HostWide),
          ISC_REQ_SEQUENCE_DETECT or ISC_REQ_REPLAY_DETECT or ISC_REQ_CONFIDENTIALITY or ISC_REQ_ALLOCATE_MEMORY or ISC_REQ_STREAM or ISC_REQ_MANUAL_CRED_VALIDATION,
          0, SECURITY_NATIVE_DREP, nil, 0, @CliCtx, @OutDesc, @OutAttr, @Expiry);
      if (Status = 0) or (Status = SEC_I_CONTINUE_NEEDED) then
      begin
        HaveCtx := True;
        if (OutBufs[0].cbBuffer > 0) and (OutBufs[0].pvBuffer <> nil) then
        begin
          send(Sock, OutBufs[0].pvBuffer^, OutBufs[0].cbBuffer, 0);
          if Assigned(FreeBufFn) then
            FreeBufFn(OutBufs[0].pvBuffer);
        end;
        if (InBufs[1].BufferType = SECBUFFER_EXTRA) and (InBufs[1].cbBuffer > 0) and (Integer(InBufs[1].cbBuffer) <= RecvLen) then
        begin
          Move(RecvBuf[RecvLen - Integer(InBufs[1].cbBuffer)], RecvBuf[0], InBufs[1].cbBuffer);
          RecvLen := InBufs[1].cbBuffer;
        end
        else
          RecvLen := 0;
        if Status = 0 then
          Break;
      end
      else if Status <> SEC_E_INCOMPLETE_MESSAGE then
      begin
        ADetails := Format('InitializeSecurityContextW=0x%x', [Cardinal(Status)]);
        Exit;
      end;
      N := recv(Sock, Chunk[0], SizeOf(Chunk), 0);
      if N <= 0 then
      begin
        ADetails := 'Schannel handshake recv EOF';
        Exit;
      end;
      SetLength(RecvBuf, RecvLen + N);
      Move(Chunk[0], RecvBuf[RecvLen], N);
      Inc(RecvLen, N);
    end;
    if Status <> 0 then
    begin
      ADetails := Format('Schannel handshake incomplete: 0x%x', [Cardinal(Status)]);
      Exit;
    end;
    FillChar(StreamSizes, SizeOf(StreamSizes), 0);
    if QueryFn(@CliCtx, 4, @StreamSizes) <> 0 then
    begin
      ADetails := 'QueryContextAttributesW(STREAM_SIZES) failed';
      Exit;
    end;
    ReqAnsi := 'GET /status HTTP/1.1' + #13#10 + 'Host: localhost' + #13#10 + 'Connection: close' + #13#10 + #13#10;
    SetLength(MsgBuf, Integer(StreamSizes.cbHeader) + Length(ReqAnsi) + Integer(StreamSizes.cbTrailer));
    Move(ReqAnsi[1], MsgBuf[StreamSizes.cbHeader], Length(ReqAnsi));
    InBufs[0].BufferType := SECBUFFER_STREAM_HEADER;
    InBufs[0].cbBuffer := StreamSizes.cbHeader;
    InBufs[0].pvBuffer := @MsgBuf[0];
    InBufs[1].BufferType := SECBUFFER_DATA;
    InBufs[1].cbBuffer := Length(ReqAnsi);
    InBufs[1].pvBuffer := @MsgBuf[StreamSizes.cbHeader];
    InBufs[2].BufferType := SECBUFFER_STREAM_TRAILER;
    InBufs[2].cbBuffer := StreamSizes.cbTrailer;
    InBufs[2].pvBuffer := @MsgBuf[Integer(StreamSizes.cbHeader) + Length(ReqAnsi)];
    InBufs[3].BufferType := SECBUFFER_EMPTY;
    InBufs[3].cbBuffer := 0;
    InBufs[3].pvBuffer := nil;
    InDesc.ulVersion := 0;
    InDesc.cBuffers := 4;
    InDesc.pBuffers := @InBufs[0];
    if EncFn(@CliCtx, 0, @InDesc, 0) <> 0 then
    begin
      ADetails := 'EncryptMessage failed';
      Exit;
    end;
    send(Sock, MsgBuf[0], InBufs[0].cbBuffer + InBufs[1].cbBuffer + InBufs[2].cbBuffer, 0);
    RespStr := '';
    LastDecStatus := 0;
//    LastStep := 0;
    LastRLen := RecvLen;
    for Step := 1 to 32 do
    begin
      LastStep := Step;
      if RecvLen = 0 then
      begin
        N := recv(Sock, Chunk[0], SizeOf(Chunk), 0);
        if N <= 0 then
          Break;
        SetLength(RecvBuf, N);
        Move(Chunk[0], RecvBuf[0], N);
        RecvLen := N;
      end;
      LastRLen := RecvLen;
      InBufs[0].BufferType := SECBUFFER_DATA;
      InBufs[0].cbBuffer := RecvLen;
      InBufs[0].pvBuffer := @RecvBuf[0];
      for I := 1 to 3 do
      begin
        InBufs[I].BufferType := SECBUFFER_EMPTY;
        InBufs[I].cbBuffer := 0;
        InBufs[I].pvBuffer := nil;
      end;
      InDesc.ulVersion := 0;
      InDesc.cBuffers := 4;
      InDesc.pBuffers := @InBufs[0];
      Status := DecFn(@CliCtx, @InDesc, 0, nil);
      LastDecStatus := Status;
      if Status = SEC_E_INCOMPLETE_MESSAGE then
      begin
        N := recv(Sock, Chunk[0], SizeOf(Chunk), 0);
        if N <= 0 then
          Break;
        SetLength(RecvBuf, RecvLen + N);
        Move(Chunk[0], RecvBuf[RecvLen], N);
        Inc(RecvLen, N);
        Continue;
      end;
      if (Status <> 0) and (Status <> LongInt($00090321)) then
        Break;
      ExtraLen := 0;
      for I := 0 to 3 do
      begin
        if (InBufs[I].BufferType = SECBUFFER_DATA) and (InBufs[I].cbBuffer > 0) then
        begin
          SetString(DataPart, PAnsiChar(InBufs[I].pvBuffer), InBufs[I].cbBuffer);
          RespStr := RespStr + DataPart;
        end
        else if (InBufs[I].BufferType = SECBUFFER_EXTRA) and (InBufs[I].cbBuffer > 0) then
        begin
          ExtraLen := InBufs[I].cbBuffer;
          Move(InBufs[I].pvBuffer^, RecvBuf[0], ExtraLen);
        end;
      end;
      RecvLen := ExtraLen;
      if Status = LongInt($00090321) then
      begin
        while True do
        begin
          InBufs[0].BufferType := SECBUFFER_TOKEN;
          InBufs[0].cbBuffer := RecvLen;
          if RecvLen > 0 then
            InBufs[0].pvBuffer := @RecvBuf[0]
          else
            InBufs[0].pvBuffer := nil;
          InBufs[1].BufferType := SECBUFFER_EMPTY;
          InBufs[1].cbBuffer := 0;
          InBufs[1].pvBuffer := nil;
          InDesc.ulVersion := 0;
          InDesc.cBuffers := 2;
          InDesc.pBuffers := @InBufs[0];
          OutBufs[0].BufferType := SECBUFFER_TOKEN;
          OutBufs[0].cbBuffer := 0;
          OutBufs[0].pvBuffer := nil;
          OutDesc.ulVersion := 0;
          OutDesc.cBuffers := 1;
          OutDesc.pBuffers := @OutBufs[0];
          Status := InitFn(@CliCred, @CliCtx, PWideChar(HostWide),
            ISC_REQ_SEQUENCE_DETECT or ISC_REQ_REPLAY_DETECT or ISC_REQ_CONFIDENTIALITY or ISC_REQ_ALLOCATE_MEMORY or ISC_REQ_STREAM or ISC_REQ_MANUAL_CRED_VALIDATION,
            0, SECURITY_NATIVE_DREP, @InDesc, 0, @CliCtx, @OutDesc, @OutAttr, @Expiry);
          if (Status = 0) or (Status = SEC_I_CONTINUE_NEEDED) then
          begin
            if (OutBufs[0].cbBuffer > 0) and (OutBufs[0].pvBuffer <> nil) then
            begin
              send(Sock, OutBufs[0].pvBuffer^, OutBufs[0].cbBuffer, 0);
              if Assigned(FreeBufFn) then
                FreeBufFn(OutBufs[0].pvBuffer);
            end;
            if (InBufs[1].BufferType = SECBUFFER_EXTRA) and (InBufs[1].cbBuffer > 0) and (Integer(InBufs[1].cbBuffer) <= RecvLen) then
            begin
              Move(RecvBuf[RecvLen - Integer(InBufs[1].cbBuffer)], RecvBuf[0], InBufs[1].cbBuffer);
              RecvLen := InBufs[1].cbBuffer;
            end
            else
              RecvLen := 0;
            if Status = 0 then
              Break;
          end
          else if Status = SEC_E_INCOMPLETE_MESSAGE then
          begin
            N := recv(Sock, Chunk[0], SizeOf(Chunk), 0);
            if N <= 0 then
              Break;
            SetLength(RecvBuf, RecvLen + N);
            Move(Chunk[0], RecvBuf[RecvLen], N);
            Inc(RecvLen, N);
            Continue;
          end
          else
            Break;
        end;
        Continue;
      end;
      if (Pos('HTTP/1.1 200', string(RespStr)) > 0) or (Pos('HTTP/1.0 200', string(RespStr)) > 0) then
        Break;
    end;
    FillChar(ConnInfo, SizeOf(ConnInfo), 0);
    QueryFn(@CliCtx, 90, @ConnInfo);
    Result := (Pos('HTTP/1.1 200', string(RespStr)) > 0) or (Pos('HTTP/1.0 200', string(RespStr)) > 0);
    ADetails := Format('SCHANNEL_PROTO=0x%x|CIPHER=0x%x|BITS=%d|HTTP200=%s',
      [ConnInfo.dwProtocol, ConnInfo.aiCipher, ConnInfo.dwCipherStrength, BoolToStr(Result, True)]);
    if not Result then
    begin
      ADetails := ADetails + Format('|DEC=0x%x|LEN=%d|STEP=%d|RLEN=%d', [Cardinal(LastDecStatus), Length(RespStr), LastStep, LastRLen]);
      if LastRLen >= 5 then
        ADetails := ADetails + Format('|HDR=%02x%02x%02x%02x%02x', [RecvBuf[0], RecvBuf[1], RecvBuf[2], RecvBuf[3], RecvBuf[4]]);
    end;
  finally
    if Sock <> INVALID_SOCKET then
      closesocket(Sock);
    if HaveCtx and Assigned(DelCtxFn) then
      DelCtxFn(@CliCtx);
    if HaveCred and Assigned(FreeCredFn) then
      FreeCredFn(@CliCred);
    FreeLibrary(SecLib);
  end;
{$ELSE}
begin
  ADetails := 'Schannel unavailable on non-Windows platform';
  Result := False;
{$ENDIF}
end;

end.
