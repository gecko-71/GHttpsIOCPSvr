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

unit GSec.OpenSsl;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils;

const
  SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
  SSL_CTRL_SET_MAX_PROTO_VERSION = 124;
  SSL_CTRL_SET_GROUPS_LIST = 92;
  SSL_CTRL_SET_SIGALGS_LIST = 98;
  SSL_CTRL_GET_NEGOTIATED_GROUP = 134;
  SSL_CTRL_GET_PEER_SIGNATURE_NID = 108;
  OSSL_PARAM_OCTET_STRING = 5;
  EVP_PKEY_KEYPAIR = $87;

  TLS1_2_VERSION = $0303;
  TLS1_3_VERSION = $0304;

  SSL_OP_NO_SSLv3 = UInt64($02000000);
  SSL_OP_NO_TLSv1 = UInt64($04000000);
  SSL_OP_NO_TLSv1_1 = UInt64($10000000);
  SSL_OP_NO_TLSv1_2 = UInt64($08000000);
  SSL_OP_NO_TLSv1_3 = UInt64($20000000);
  SSL_OP_NO_TICKET = UInt64($00004000);
  SSL_OP_NO_COMPRESSION = UInt64($00020000);
  SSL_OP_CIPHER_SERVER_PREFERENCE = UInt64($00400000);
  SSL_OP_NO_ANTI_REPLAY = UInt64($01000000);
  SSL_OP_NO_RENEGOTIATION = UInt64($40000000);
  SSL_OP_PRIORITIZE_CHACHA = UInt64($00200000);

  SSL_FILETYPE_PEM = 1;
  SSL_VERIFY_NONE = 0;
  SSL_VERIFY_PEER = 1;
  SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 2;

  SSL_ERROR_NONE = 0;
  SSL_ERROR_SSL = 1;
  SSL_ERROR_WANT_READ = 2;
  SSL_ERROR_WANT_WRITE = 3;
  SSL_ERROR_ZERO_RETURN = 6;
  SSL_ERROR_SYSCALL = 5;

  EVP_PKEY_RSA = 6;
  EVP_PKEY_EC = 408;
  EVP_PKEY_ED25519 = 1087;

  NID_X9_62_prime256v1 = 415;
  NID_secp384r1 = 715;

  MBSTRING_ASC = $1001;

type
  PSSL_METHOD = Pointer;
  PSSL_CTX = Pointer;
  PSSL = Pointer;
  PSSL_CIPHER = Pointer;
  PSSL_SESSION = Pointer;
  PBIO = Pointer;
  PBIO_METHOD = Pointer;
  PEVP_PKEY = Pointer;
  PEVP_PKEY_CTX = Pointer;
  PEVP_MD = Pointer;
  PEVP_MD_CTX = Pointer;
  PEVP_CIPHER = Pointer;
  PECDSA_SIG = Pointer;
  PBIGNUM = Pointer;
  PX509 = Pointer;
  PX509_NAME = Pointer;
  PASN1_INTEGER = Pointer;
  PASN1_TIME = Pointer;
  POSSL_LIB_CTX = Pointer;
  PPByte = ^PByte;
  csize_t = NativeUInt;
  PSizeT = ^csize_t;

  TSslCtxTicketKeyEvpCb = function(Ssl: PSSL; KeyName: PByte; Iv: PByte;
    Ctx: Pointer; HmacCtx: Pointer; Enc: Integer): Integer; cdecl;
  TSslCtxAlpnSelectCb = function(Ssl: PSSL; out OutProto: PByte; out OutLen: Byte;
    InProto: PByte; InLen: Cardinal; Arg: Pointer): Integer; cdecl;
  TSslCtxNewSessionCb = function(Ssl: PSSL; Sess: PSSL_SESSION): Integer; cdecl;

  TOsslParam = record
    Key: PAnsiChar;
    DataType: Cardinal;
    Data: Pointer;
    DataSize: csize_t;
    ReturnSize: csize_t;
  end;
  POsslParam = ^TOsslParam;

var
  OsslOpenSSLVersion: function(T: Integer): PAnsiChar; cdecl = nil;
  OsslErrClearError: procedure; cdecl = nil;
  OsslErrGetError: function: Cardinal; cdecl = nil;
  OsslErrErrorStringN: procedure(E: Cardinal; Buf: PAnsiChar; Len: csize_t); cdecl = nil;

  OsslTlsServerMethod: function: PSSL_METHOD; cdecl = nil;
  OsslTlsClientMethod: function: PSSL_METHOD; cdecl = nil;
  OsslSslCtxNew: function(Meth: PSSL_METHOD): PSSL_CTX; cdecl = nil;
  OsslSslCtxFree: procedure(Ctx: PSSL_CTX); cdecl = nil;
  OsslSslCtxCtrl: function(Ctx: PSSL_CTX; Cmd: Integer; LArg: NativeInt; PArg: Pointer): NativeInt; cdecl = nil;
  OsslSslCtxSetOptions: function(Ctx: PSSL_CTX; Options: UInt64): UInt64; cdecl = nil;
  OsslSslCtxGetOptions: function(Ctx: PSSL_CTX): UInt64; cdecl = nil;
  OsslSslCtxClearOptions: function(Ctx: PSSL_CTX; Options: UInt64): UInt64; cdecl = nil;
  OsslSslCtxSetAlpnSelectCb: procedure(Ctx: PSSL_CTX; Cb: TSslCtxAlpnSelectCb; Arg: Pointer); cdecl = nil;
  OsslSslCtxSessSetNewCb: procedure(Ctx: PSSL_CTX; Cb: TSslCtxNewSessionCb); cdecl = nil;
  OsslSslCtxSetAlpnProtos: function(Ctx: PSSL_CTX; Protos: PByte; ProtosLen: Cardinal): Integer; cdecl = nil;
  OsslSslCtxSetVerifyDepth: procedure(Ctx: PSSL_CTX; Depth: Integer); cdecl = nil;
  OsslSslCtxSetSessionIdContext: function(Ctx: PSSL_CTX; SidCtx: PByte; SidCtxLen: Cardinal): Integer; cdecl = nil;
  OsslSslGet1Session: function(Ssl: PSSL): PSSL_SESSION; cdecl = nil;
  OsslSslSetSession: function(Ssl: PSSL; Session: PSSL_SESSION): Integer; cdecl = nil;
  OsslSslSessionReused: function(Ssl: PSSL): Integer; cdecl = nil;
  OsslSslSessionHasTicket: function(Sess: PSSL_SESSION): Integer; cdecl = nil;
  OsslSslSessionFree: procedure(Session: PSSL_SESSION); cdecl = nil;
  OsslSslGet0AlpnSelected: procedure(Ssl: PSSL; out Data: PByte; out Len: Cardinal); cdecl = nil;
  OsslSslCtxSetCipherList: function(Ctx: PSSL_CTX; Str: PAnsiChar): Integer; cdecl = nil;
  OsslSslCtxSetCiphersuites: function(Ctx: PSSL_CTX; Str: PAnsiChar): Integer; cdecl = nil;
  OsslSslCtxSet1GroupsList: function(Ctx: PSSL_CTX; List: PAnsiChar): Integer; cdecl = nil;
  OsslSslCtxUseCertChainFile: function(Ctx: PSSL_CTX; FileName: PAnsiChar): Integer; cdecl = nil;
  OsslSslCtxUsePrivateKeyFile: function(Ctx: PSSL_CTX; FileName: PAnsiChar; KeyType: Integer): Integer; cdecl = nil;
  OsslSslCtxCheckPrivateKey: function(Ctx: PSSL_CTX): Integer; cdecl = nil;
  OsslSslCtxSetVerify: procedure(Ctx: PSSL_CTX; Mode: Integer; Cb: Pointer); cdecl = nil;
  OsslSslCtxLoadVerifyLocations: function(Ctx: PSSL_CTX; CAfile: PAnsiChar; CApath: PAnsiChar): Integer; cdecl = nil;
  OsslSslCtxGet0Param: function(Ctx: PSSL_CTX): Pointer; cdecl = nil;
  OsslX509VerifyParamSetFlags: function(Param: Pointer; Flags: NativeUInt): Integer; cdecl = nil;
  OsslSslCtxSetTicketKeyEvpCb: function(Ctx: PSSL_CTX; Cb: TSslCtxTicketKeyEvpCb): Integer; cdecl = nil;
  OsslSslCtxGetCiphers: function(Ctx: PSSL_CTX): Pointer; cdecl = nil;

  OsslSslNew: function(Ctx: PSSL_CTX): PSSL; cdecl = nil;
  OsslSslFree: procedure(Ssl: PSSL); cdecl = nil;
  OsslSslSetBio: procedure(Ssl: PSSL; RBio: PBIO; WBio: PBIO); cdecl = nil;
  OsslSslAccept: function(Ssl: PSSL): Integer; cdecl = nil;
  OsslSslConnect: function(Ssl: PSSL): Integer; cdecl = nil;
  OsslSslRead: function(Ssl: PSSL; Buf: Pointer; Num: Integer): Integer; cdecl = nil;
  OsslSslWrite: function(Ssl: PSSL; Buf: Pointer; Num: Integer): Integer; cdecl = nil;
  OsslSslGetError: function(Ssl: PSSL; RetCode: Integer): Integer; cdecl = nil;
  OsslSslGetCurrentCipher: function(Ssl: PSSL): PSSL_CIPHER; cdecl = nil;
  OsslSslCipherGetName: function(Cipher: PSSL_CIPHER): PAnsiChar; cdecl = nil;
  OsslSslGetVersion: function(Ssl: PSSL): PAnsiChar; cdecl = nil;
  OsslSslGetNegotiatedGroup: function(Ssl: PSSL): Integer; cdecl = nil;
  OsslSslGetPeerSignatureNid: function(Ssl: PSSL; PNid: PInteger): Integer; cdecl = nil;
  OsslSslGetPeerSignatureTypeNid: function(Ssl: PSSL; PNid: PInteger): Integer; cdecl = nil;
  OsslSslGet1PeerCertificate: function(Ssl: PSSL): PX509; cdecl = nil;
  OsslSslCtrl: function(Ssl: PSSL; Cmd: Integer; LArg: NativeInt; PArg: Pointer): NativeInt; cdecl = nil;
  OsslObjNid2Sn: function(Nid: Integer): PAnsiChar; cdecl = nil;
  OsslSslGroupToName: function(Ssl: PSSL; Id: Integer): PAnsiChar; cdecl = nil;

  OsslBioNew: function(BioType: PBIO_METHOD): PBIO; cdecl = nil;
  OsslBioSMem: function: PBIO_METHOD; cdecl = nil;
  OsslBioFree: function(B: PBIO): Integer; cdecl = nil;
  OsslBioRead: function(B: PBIO; Data: Pointer; DLen: Integer): Integer; cdecl = nil;
  OsslBioWrite: function(B: PBIO; Data: Pointer; DLen: Integer): Integer; cdecl = nil;
  OsslBioNewMemBuf: function(Buf: Pointer; Len: Integer): PBIO; cdecl = nil;
  OsslBioCtrlPending: function(B: PBIO): csize_t; cdecl = nil;

  OsslEvpPkeyCtxNewId: function(Id: Integer; E: Pointer): PEVP_PKEY_CTX; cdecl = nil;
  OsslEvpPkeyCtxNewFromName: function(LibCtx: POSSL_LIB_CTX; Name: PAnsiChar; PropQ: PAnsiChar): PEVP_PKEY_CTX; cdecl = nil;
  OsslEvpPkeyCtxFree: procedure(Ctx: PEVP_PKEY_CTX); cdecl = nil;
  OsslEvpPkeyKeygenInit: function(Ctx: PEVP_PKEY_CTX): Integer; cdecl = nil;
  OsslEvpPkeyKeygen: function(Ctx: PEVP_PKEY_CTX; out PKey: PEVP_PKEY): Integer; cdecl = nil;
  OsslEvpPkeyCtxSetEcParamgenCurveNid: function(Ctx: PEVP_PKEY_CTX; Nid: Integer): Integer; cdecl = nil;
  OsslEvpPkeyCtxSetRsaKeygenBits: function(Ctx: PEVP_PKEY_CTX; Bits: Integer): Integer; cdecl = nil;
  OsslEvpPkeyFree: procedure(PKey: PEVP_PKEY); cdecl = nil;
  OsslEvpPkeyGetId: function(PKey: PEVP_PKEY): Integer; cdecl = nil;
  OsslEvpPkeyGetBits: function(PKey: PEVP_PKEY): Integer; cdecl = nil;
  OsslEvpPkeyIsA: function(PKey: PEVP_PKEY; Name: PAnsiChar): Integer; cdecl = nil;
  OsslEvpPkeyGetGroupName: function(PKey: PEVP_PKEY; GName: PAnsiChar; GNameSz: csize_t; out GNameLen: csize_t): Integer; cdecl = nil;
  OsslEvpPkeyNewRawPrivateKey: function(KeyType: Integer; E: Pointer; Priv: PByte; Len: csize_t): PEVP_PKEY; cdecl = nil;
  OsslEvpPkeyNewRawPublicKey: function(KeyType: Integer; E: Pointer; Pub: PByte; Len: csize_t): PEVP_PKEY; cdecl = nil;
  OsslEvpPkeySet1EncodedPublicKey: function(PKey: PEVP_PKEY; Pub: PByte; Len: csize_t): Integer; cdecl = nil;
  OsslEvpPkeyNewRawPublicKeyEx: function(LibCtx: POSSL_LIB_CTX; KeyType: PAnsiChar; PropQ: PAnsiChar; Pub: PByte; Len: csize_t): PEVP_PKEY; cdecl = nil;
  OsslEvpPkeyGetRawPublicKey: function(PKey: PEVP_PKEY; Pub: PByte; var Len: csize_t): Integer; cdecl = nil;
  OsslEvpPkeyGetOctetStringParam: function(PKey: PEVP_PKEY; KeyName: PAnsiChar; Buf: PByte; MaxLen: csize_t; out OutLen: csize_t): Integer; cdecl = nil;
  OsslEvpPkeyFromdataInit: function(Ctx: PEVP_PKEY_CTX): Integer; cdecl = nil;
  OsslEvpPkeyFromdata: function(Ctx: PEVP_PKEY_CTX; out PKey: PEVP_PKEY; Selection: Integer; Params: Pointer): Integer; cdecl = nil;

  OsslEvpMdCtxNew: function: PEVP_MD_CTX; cdecl = nil;
  OsslEvpMdCtxFree: procedure(Ctx: PEVP_MD_CTX); cdecl = nil;
  OsslEvpSha256: function: PEVP_MD; cdecl = nil;
  OsslEvpSha384: function: PEVP_MD; cdecl = nil;
  OsslEvpSha512: function: PEVP_MD; cdecl = nil;
  OsslEvpDigestSignInit: function(Ctx: PEVP_MD_CTX; PCtx: Pointer; Md: PEVP_MD; E: Pointer; PKey: PEVP_PKEY): Integer; cdecl = nil;
  OsslEvpDigestSign: function(Ctx: PEVP_MD_CTX; SigRet: PByte; var SigLen: csize_t; Tbs: PByte; TbsLen: csize_t): Integer; cdecl = nil;
  OsslEvpDigestVerifyInit: function(Ctx: PEVP_MD_CTX; PCtx: Pointer; Md: PEVP_MD; E: Pointer; PKey: PEVP_PKEY): Integer; cdecl = nil;
  OsslEvpDigestVerify: function(Ctx: PEVP_MD_CTX; SigRet: PByte; SigLen: csize_t; Tbs: PByte; TbsLen: csize_t): Integer; cdecl = nil;

  OsslPemReadBioPrivateKey: function(Bp: PBIO; X: Pointer; Cb: Pointer; U: Pointer): PEVP_PKEY; cdecl = nil;
  OsslPemReadBioPubKey: function(Bp: PBIO; X: Pointer; Cb: Pointer; U: Pointer): PEVP_PKEY; cdecl = nil;
  OsslPemWriteBioPrivateKey: function(Bp: PBIO; X: PEVP_PKEY; Enc: PEVP_CIPHER; KStr: PByte; KLen: Integer; Cb: Pointer; U: Pointer): Integer; cdecl = nil;
  OsslPemWriteBioPubKey: function(Bp: PBIO; X: PEVP_PKEY): Integer; cdecl = nil;
  OsslPemWriteBioX509: function(Bp: PBIO; X: PX509): Integer; cdecl = nil;

  OsslD2iEcdsaSig: function(Sig: Pointer; pp: PPByte; Len: NativeInt): PECDSA_SIG; cdecl = nil;
  OsslI2dEcdsaSig: function(Sig: PECDSA_SIG; pp: PPByte): Integer; cdecl = nil;
  OsslEcdsaSigNew: function: PECDSA_SIG; cdecl = nil;
  OsslEcdsaSigFree: procedure(Sig: PECDSA_SIG); cdecl = nil;
  OsslEcdsaSigGet0: procedure(Sig: PECDSA_SIG; out R: PBIGNUM; out S: PBIGNUM); cdecl = nil;
  OsslEcdsaSigSet0: function(Sig: PECDSA_SIG; R: PBIGNUM; S: PBIGNUM): Integer; cdecl = nil;
  OsslBnBin2Bn: function(S: PByte; Len: Integer; Ret: PBIGNUM): PBIGNUM; cdecl = nil;
  OsslBnBn2Binpad: function(A: PBIGNUM; ToBuf: PByte; ToLen: Integer): Integer; cdecl = nil;
  OsslBnNumBits: function(A: PBIGNUM): Integer; cdecl = nil;

  OsslHmac: function(EvpMd: PEVP_MD; Key: Pointer; KeyLen: Integer; D: PByte; N: csize_t; Md: PByte; var MdLen: Cardinal): PByte; cdecl = nil;
  OsslCryptoMemcmp: function(A: Pointer; B: Pointer; Len: csize_t): Integer; cdecl = nil;
  OsslRandBytes: function(Buf: PByte; Num: Integer): Integer; cdecl = nil;

  OsslX509New: function: PX509; cdecl = nil;
  OsslX509Free: procedure(X: PX509); cdecl = nil;
  OsslX509SetVersion: function(X: PX509; Version: NativeInt): Integer; cdecl = nil;
  OsslX509GetSerialNumber: function(X: PX509): PASN1_INTEGER; cdecl = nil;
  OsslAsn1IntegerSet: function(A: PASN1_INTEGER; V: NativeInt): Integer; cdecl = nil;
  OsslX509GetNotBefore: function(X: PX509): PASN1_TIME; cdecl = nil;
  OsslX509GetNotAfter: function(X: PX509): PASN1_TIME; cdecl = nil;
  OsslX509GmtimeAdj: function(S: PASN1_TIME; Adj: NativeInt): PASN1_TIME; cdecl = nil;
  OsslX509SetPubkey: function(X: PX509; PKey: PEVP_PKEY): Integer; cdecl = nil;
  OsslX509GetSubjectName: function(X: PX509): PX509_NAME; cdecl = nil;
  OsslX509NameAddEntryByTxt: function(Name: PX509_NAME; Field: PAnsiChar; NType: Integer; Bytes: PByte; Len: Integer; Loc: Integer; NSet: Integer): Integer; cdecl = nil;
  OsslX509SetIssuerName: function(X: PX509; Name: PX509_NAME): Integer; cdecl = nil;
  OsslX509Sign: function(X: PX509; PKey: PEVP_PKEY; Md: PEVP_MD): Integer; cdecl = nil;
  OsslX509Digest: function(Data: PX509; MdType: PEVP_MD; Md: PByte; var Len: Cardinal): Integer; cdecl = nil;
  OsslX509Cmp: function(A: PX509; B: PX509): Integer; cdecl = nil;
  OsslPemReadBioX509: function(Bp: PBIO; X: Pointer; Cb: Pointer; U: Pointer): PX509; cdecl = nil;
  OsslX509Get0Pubkey: function(X: PX509): PEVP_PKEY; cdecl = nil;
  OsslEvpPkeyGet0TypeName: function(PKey: PEVP_PKEY): PAnsiChar; cdecl = nil;

function EnsureOpenSslLoaded(out AError: string): Boolean;
function GetOpenSslVersionStr: string;
function GetLastOpenSslErrors: string;
function BioToBytes(ABio: PBIO): TBytes;
function BioToString(ABio: PBIO): string;
function ReadFileBytes(const AFileName: string): TBytes;

implementation

{$IFDEF MSWINDOWS}
uses
  Windows;
{$ELSE}
uses
  dl,
  dynlibs;
{$ENDIF}

type
  {$IFDEF MSWINDOWS}
  TOsslLibHandle = HMODULE;
  {$ELSE}
  TOsslLibHandle = TLibHandle;
  {$ENDIF}

var
  GLoaded: Boolean = False;
  GCryptoLib: TOsslLibHandle = 0;
  GSslLib: TOsslLibHandle = 0;

function LoadOsslLib(const ACandidates: array of string; AGlobal: Boolean = False): TOsslLibHandle;
var
  I: Integer;
  {$IFNDEF MSWINDOWS}
  Flags: Integer;
  {$ENDIF}
begin
  Result := 0;
  for I := Low(ACandidates) to High(ACandidates) do
  begin
    {$IFDEF MSWINDOWS}
    Result := LoadLibrary(PChar(ACandidates[I]));
    {$ELSE}
    if AGlobal then
      Flags := RTLD_NOW or RTLD_GLOBAL
    else
      Flags := RTLD_NOW;
    Result := TOsslLibHandle(dlopen(PAnsiChar(AnsiString(ACandidates[I])), Flags));
    {$ENDIF}
    if Result <> 0 then
      Exit;
  end;
end;

function GetOsslProc(ALib: TOsslLibHandle; const AName: string): Pointer;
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

function EnsureOpenSslLoaded(out AError: string): Boolean;
var
  BaseDir: string;
  CryptoCandidates: array of string;
  SslCandidates: array of string;
begin
  AError := '';
  if GLoaded then
  begin
    Result := True;
    Exit;
  end;

  BaseDir := ExtractFilePath(ParamStr(0));
  {$IFDEF MSWINDOWS}
  SetLength(CryptoCandidates, 7);
  CryptoCandidates[0] := BaseDir + 'libcrypto-3-x64.dll';
  CryptoCandidates[1] := BaseDir + '..\..\bin\libcrypto-3-x64.dll';
  CryptoCandidates[2] := BaseDir + '..\..\..\bin\libcrypto-3-x64.dll';
  CryptoCandidates[3] := BaseDir + '..\..\..\..\bin\libcrypto-3-x64.dll';
  CryptoCandidates[4] := BaseDir + '..\..\..\..\..\bin\libcrypto-3-x64.dll';
  CryptoCandidates[5] := 'libcrypto-3-x64.dll';
  CryptoCandidates[6] := 'libcrypto-3.dll';

  SetLength(SslCandidates, 7);
  SslCandidates[0] := BaseDir + 'libssl-3-x64.dll';
  SslCandidates[1] := BaseDir + '..\..\bin\libssl-3-x64.dll';
  SslCandidates[2] := BaseDir + '..\..\..\bin\libssl-3-x64.dll';
  SslCandidates[3] := BaseDir + '..\..\..\..\bin\libssl-3-x64.dll';
  SslCandidates[4] := BaseDir + '..\..\..\..\..\bin\libssl-3-x64.dll';
  SslCandidates[5] := 'libssl-3-x64.dll';
  SslCandidates[6] := 'libssl-3.dll';
  {$ELSE}
  SetLength(CryptoCandidates, 8);
  CryptoCandidates[0] := BaseDir + 'libcrypto.so.3';
  CryptoCandidates[1] := BaseDir + '../../bin/libcrypto.so.3';
  CryptoCandidates[2] := BaseDir + '../../../bin/libcrypto.so.3';
  CryptoCandidates[3] := BaseDir + '../../../../bin/libcrypto.so.3';
  CryptoCandidates[4] := BaseDir + '../../../../../bin/libcrypto.so.3';
  CryptoCandidates[5] := '/home/ghttps/openssl-3.5/lib/libcrypto.so.3';
  CryptoCandidates[6] := 'libcrypto.so.3';
  CryptoCandidates[7] := 'libcrypto.so';

  SetLength(SslCandidates, 8);
  SslCandidates[0] := BaseDir + 'libssl.so.3';
  SslCandidates[1] := BaseDir + '../../bin/libssl.so.3';
  SslCandidates[2] := BaseDir + '../../../bin/libssl.so.3';
  SslCandidates[3] := BaseDir + '../../../../bin/libssl.so.3';
  SslCandidates[4] := BaseDir + '../../../../../bin/libssl.so.3';
  SslCandidates[5] := '/home/ghttps/openssl-3.5/lib/libssl.so.3';
  SslCandidates[6] := 'libssl.so.3';
  SslCandidates[7] := 'libssl.so';
  {$ENDIF}

  GCryptoLib := LoadOsslLib(CryptoCandidates, True);
  if GCryptoLib = 0 then
  begin
    AError := 'Cannot load libcrypto (OpenSSL 3.x)';
    Result := False;
    Exit;
  end;

  GSslLib := LoadOsslLib(SslCandidates);
  if GSslLib = 0 then
  begin
    AError := 'Cannot load libssl (OpenSSL 3.x)';
    Result := False;
    Exit;
  end;

  @OsslOpenSSLVersion := GetOsslProc(GCryptoLib, 'OpenSSL_version');
  @OsslErrClearError := GetOsslProc(GCryptoLib, 'ERR_clear_error');
  @OsslErrGetError := GetOsslProc(GCryptoLib, 'ERR_get_error');
  @OsslErrErrorStringN := GetOsslProc(GCryptoLib, 'ERR_error_string_n');

  @OsslTlsServerMethod := GetOsslProc(GSslLib, 'TLS_server_method');
  @OsslTlsClientMethod := GetOsslProc(GSslLib, 'TLS_client_method');
  @OsslSslCtxNew := GetOsslProc(GSslLib, 'SSL_CTX_new');
  @OsslSslCtxFree := GetOsslProc(GSslLib, 'SSL_CTX_free');
  @OsslSslCtxCtrl := GetOsslProc(GSslLib, 'SSL_CTX_ctrl');
  @OsslSslCtxSetOptions := GetOsslProc(GSslLib, 'SSL_CTX_set_options');
  @OsslSslCtxGetOptions := GetOsslProc(GSslLib, 'SSL_CTX_get_options');
  @OsslSslCtxClearOptions := GetOsslProc(GSslLib, 'SSL_CTX_clear_options');
  @OsslSslCtxSetAlpnSelectCb := GetOsslProc(GSslLib, 'SSL_CTX_set_alpn_select_cb');
  @OsslSslCtxSessSetNewCb := GetOsslProc(GSslLib, 'SSL_CTX_sess_set_new_cb');
  @OsslSslCtxSetAlpnProtos := GetOsslProc(GSslLib, 'SSL_CTX_set_alpn_protos');
  @OsslSslCtxSetVerifyDepth := GetOsslProc(GSslLib, 'SSL_CTX_set_verify_depth');
  @OsslSslCtxSetSessionIdContext := GetOsslProc(GSslLib, 'SSL_CTX_set_session_id_context');
  @OsslSslGet1Session := GetOsslProc(GSslLib, 'SSL_get1_session');
  @OsslSslSetSession := GetOsslProc(GSslLib, 'SSL_set_session');
  @OsslSslSessionReused := GetOsslProc(GSslLib, 'SSL_session_reused');
  @OsslSslSessionHasTicket := GetOsslProc(GSslLib, 'SSL_SESSION_has_ticket');
  @OsslSslSessionFree := GetOsslProc(GSslLib, 'SSL_SESSION_free');
  @OsslSslGet0AlpnSelected := GetOsslProc(GSslLib, 'SSL_get0_alpn_selected');
  @OsslSslCtxSetCipherList := GetOsslProc(GSslLib, 'SSL_CTX_set_cipher_list');
  @OsslSslCtxSetCiphersuites := GetOsslProc(GSslLib, 'SSL_CTX_set_ciphersuites');
  @OsslSslCtxSet1GroupsList := GetOsslProc(GSslLib, 'SSL_CTX_set1_groups_list');
  @OsslSslCtxUseCertChainFile := GetOsslProc(GSslLib, 'SSL_CTX_use_certificate_chain_file');
  @OsslSslCtxUsePrivateKeyFile := GetOsslProc(GSslLib, 'SSL_CTX_use_PrivateKey_file');
  @OsslSslCtxCheckPrivateKey := GetOsslProc(GSslLib, 'SSL_CTX_check_private_key');
  @OsslSslCtxSetVerify := GetOsslProc(GSslLib, 'SSL_CTX_set_verify');
  @OsslSslCtxLoadVerifyLocations := GetOsslProc(GSslLib, 'SSL_CTX_load_verify_locations');
  @OsslSslCtxGet0Param := GetOsslProc(GSslLib, 'SSL_CTX_get0_param');
  @OsslX509VerifyParamSetFlags := GetOsslProc(GCryptoLib, 'X509_VERIFY_PARAM_set_flags');
  @OsslSslCtxSetTicketKeyEvpCb := GetOsslProc(GSslLib, 'SSL_CTX_set_tlsext_ticket_key_evp_cb');
  @OsslSslCtxGetCiphers := GetOsslProc(GSslLib, 'SSL_CTX_get_ciphers');

  @OsslSslNew := GetOsslProc(GSslLib, 'SSL_new');
  @OsslSslFree := GetOsslProc(GSslLib, 'SSL_free');
  @OsslSslSetBio := GetOsslProc(GSslLib, 'SSL_set_bio');
  @OsslSslAccept := GetOsslProc(GSslLib, 'SSL_accept');
  @OsslSslConnect := GetOsslProc(GSslLib, 'SSL_connect');
  @OsslSslRead := GetOsslProc(GSslLib, 'SSL_read');
  @OsslSslWrite := GetOsslProc(GSslLib, 'SSL_write');
  @OsslSslGetError := GetOsslProc(GSslLib, 'SSL_get_error');
  @OsslSslGetCurrentCipher := GetOsslProc(GSslLib, 'SSL_get_current_cipher');
  @OsslSslCipherGetName := GetOsslProc(GSslLib, 'SSL_CIPHER_get_name');
  @OsslSslGetVersion := GetOsslProc(GSslLib, 'SSL_get_version');
  @OsslSslGetNegotiatedGroup := GetOsslProc(GSslLib, 'SSL_get_negotiated_group');
  @OsslSslGetPeerSignatureNid := GetOsslProc(GSslLib, 'SSL_get_peer_signature_nid');
  @OsslSslGetPeerSignatureTypeNid := GetOsslProc(GSslLib, 'SSL_get_peer_signature_type_nid');
  @OsslSslGet1PeerCertificate := GetOsslProc(GSslLib, 'SSL_get1_peer_certificate');
  @OsslSslCtrl := GetOsslProc(GSslLib, 'SSL_ctrl');
  @OsslObjNid2Sn := GetOsslProc(GCryptoLib, 'OBJ_nid2sn');
  @OsslSslGroupToName := GetOsslProc(GSslLib, 'SSL_group_to_name');

  @OsslBioNew := GetOsslProc(GCryptoLib, 'BIO_new');
  @OsslBioSMem := GetOsslProc(GCryptoLib, 'BIO_s_mem');
  @OsslBioFree := GetOsslProc(GCryptoLib, 'BIO_free');
  @OsslBioRead := GetOsslProc(GCryptoLib, 'BIO_read');
  @OsslBioWrite := GetOsslProc(GCryptoLib, 'BIO_write');
  @OsslBioNewMemBuf := GetOsslProc(GCryptoLib, 'BIO_new_mem_buf');
  @OsslBioCtrlPending := GetOsslProc(GCryptoLib, 'BIO_ctrl_pending');

  @OsslEvpPkeyCtxNewId := GetOsslProc(GCryptoLib, 'EVP_PKEY_CTX_new_id');
  @OsslEvpPkeyCtxNewFromName := GetOsslProc(GCryptoLib, 'EVP_PKEY_CTX_new_from_name');
  @OsslEvpPkeyCtxFree := GetOsslProc(GCryptoLib, 'EVP_PKEY_CTX_free');
  @OsslEvpPkeyKeygenInit := GetOsslProc(GCryptoLib, 'EVP_PKEY_keygen_init');
  @OsslEvpPkeyKeygen := GetOsslProc(GCryptoLib, 'EVP_PKEY_keygen');
  @OsslEvpPkeyCtxSetEcParamgenCurveNid := GetOsslProc(GCryptoLib, 'EVP_PKEY_CTX_set_ec_paramgen_curve_nid');
  @OsslEvpPkeyCtxSetRsaKeygenBits := GetOsslProc(GCryptoLib, 'EVP_PKEY_CTX_set_rsa_keygen_bits');
  @OsslEvpPkeyFree := GetOsslProc(GCryptoLib, 'EVP_PKEY_free');
  @OsslEvpPkeyGetId := GetOsslProc(GCryptoLib, 'EVP_PKEY_get_id');
  @OsslEvpPkeyGetBits := GetOsslProc(GCryptoLib, 'EVP_PKEY_get_bits');
  @OsslEvpPkeyIsA := GetOsslProc(GCryptoLib, 'EVP_PKEY_is_a');
  @OsslEvpPkeyGetGroupName := GetOsslProc(GCryptoLib, 'EVP_PKEY_get_group_name');
  @OsslEvpPkeyNewRawPrivateKey := GetOsslProc(GCryptoLib, 'EVP_PKEY_new_raw_private_key');
  @OsslEvpPkeyNewRawPublicKey := GetOsslProc(GCryptoLib, 'EVP_PKEY_new_raw_public_key');
  @OsslEvpPkeySet1EncodedPublicKey := GetOsslProc(GCryptoLib, 'EVP_PKEY_set1_encoded_public_key');
  @OsslEvpPkeyNewRawPublicKeyEx := GetOsslProc(GCryptoLib, 'EVP_PKEY_new_raw_public_key_ex');
  @OsslEvpPkeyGetRawPublicKey := GetOsslProc(GCryptoLib, 'EVP_PKEY_get_raw_public_key');
  @OsslEvpPkeyGetOctetStringParam := GetOsslProc(GCryptoLib, 'EVP_PKEY_get_octet_string_param');
  @OsslEvpPkeyFromdataInit := GetOsslProc(GCryptoLib, 'EVP_PKEY_fromdata_init');
  @OsslEvpPkeyFromdata := GetOsslProc(GCryptoLib, 'EVP_PKEY_fromdata');

  @OsslEvpMdCtxNew := GetOsslProc(GCryptoLib, 'EVP_MD_CTX_new');
  @OsslEvpMdCtxFree := GetOsslProc(GCryptoLib, 'EVP_MD_CTX_free');
  @OsslEvpSha256 := GetOsslProc(GCryptoLib, 'EVP_sha256');
  @OsslEvpSha384 := GetOsslProc(GCryptoLib, 'EVP_sha384');
  @OsslEvpSha512 := GetOsslProc(GCryptoLib, 'EVP_sha512');
  @OsslEvpDigestSignInit := GetOsslProc(GCryptoLib, 'EVP_DigestSignInit');
  @OsslEvpDigestSign := GetOsslProc(GCryptoLib, 'EVP_DigestSign');
  @OsslEvpDigestVerifyInit := GetOsslProc(GCryptoLib, 'EVP_DigestVerifyInit');
  @OsslEvpDigestVerify := GetOsslProc(GCryptoLib, 'EVP_DigestVerify');

  @OsslPemReadBioPrivateKey := GetOsslProc(GCryptoLib, 'PEM_read_bio_PrivateKey');
  @OsslPemReadBioPubKey := GetOsslProc(GCryptoLib, 'PEM_read_bio_PUBKEY');
  @OsslPemWriteBioPrivateKey := GetOsslProc(GCryptoLib, 'PEM_write_bio_PrivateKey');
  @OsslPemWriteBioPubKey := GetOsslProc(GCryptoLib, 'PEM_write_bio_PUBKEY');
  @OsslPemWriteBioX509 := GetOsslProc(GCryptoLib, 'PEM_write_bio_X509');

  @OsslD2iEcdsaSig := GetOsslProc(GCryptoLib, 'd2i_ECDSA_SIG');
  @OsslI2dEcdsaSig := GetOsslProc(GCryptoLib, 'i2d_ECDSA_SIG');
  @OsslEcdsaSigNew := GetOsslProc(GCryptoLib, 'ECDSA_SIG_new');
  @OsslEcdsaSigFree := GetOsslProc(GCryptoLib, 'ECDSA_SIG_free');
  @OsslEcdsaSigGet0 := GetOsslProc(GCryptoLib, 'ECDSA_SIG_get0');
  @OsslEcdsaSigSet0 := GetOsslProc(GCryptoLib, 'ECDSA_SIG_set0');
  @OsslBnBin2Bn := GetOsslProc(GCryptoLib, 'BN_bin2bn');
  @OsslBnBn2Binpad := GetOsslProc(GCryptoLib, 'BN_bn2binpad');
  @OsslBnNumBits := GetOsslProc(GCryptoLib, 'BN_num_bits');

  @OsslHmac := GetOsslProc(GCryptoLib, 'HMAC');
  @OsslCryptoMemcmp := GetOsslProc(GCryptoLib, 'CRYPTO_memcmp');
  @OsslRandBytes := GetOsslProc(GCryptoLib, 'RAND_bytes');

  @OsslX509New := GetOsslProc(GCryptoLib, 'X509_new');
  @OsslX509Free := GetOsslProc(GCryptoLib, 'X509_free');
  @OsslX509Cmp := GetOsslProc(GCryptoLib, 'X509_cmp');
  @OsslPemReadBioX509 := GetOsslProc(GCryptoLib, 'PEM_read_bio_X509');
  @OsslX509Get0Pubkey := GetOsslProc(GCryptoLib, 'X509_get0_pubkey');
  @OsslEvpPkeyGet0TypeName := GetOsslProc(GCryptoLib, 'EVP_PKEY_get0_type_name');
  @OsslX509SetVersion := GetOsslProc(GCryptoLib, 'X509_set_version');
  @OsslX509GetSerialNumber := GetOsslProc(GCryptoLib, 'X509_get_serialNumber');
  @OsslAsn1IntegerSet := GetOsslProc(GCryptoLib, 'ASN1_INTEGER_set');
  @OsslX509GetNotBefore := GetOsslProc(GCryptoLib, 'X509_getm_notBefore');
  @OsslX509GetNotAfter := GetOsslProc(GCryptoLib, 'X509_getm_notAfter');
  @OsslX509GmtimeAdj := GetOsslProc(GCryptoLib, 'X509_gmtime_adj');
  @OsslX509SetPubkey := GetOsslProc(GCryptoLib, 'X509_set_pubkey');
  @OsslX509GetSubjectName := GetOsslProc(GCryptoLib, 'X509_get_subject_name');
  @OsslX509NameAddEntryByTxt := GetOsslProc(GCryptoLib, 'X509_NAME_add_entry_by_txt');
  @OsslX509SetIssuerName := GetOsslProc(GCryptoLib, 'X509_set_issuer_name');
  @OsslX509Sign := GetOsslProc(GCryptoLib, 'X509_sign');
  @OsslX509Digest := GetOsslProc(GCryptoLib, 'X509_digest');

  if (not Assigned(OsslTlsServerMethod)) or (not Assigned(OsslSslCtxNew)) or
     (not Assigned(OsslEvpMdCtxNew)) or (not Assigned(OsslBioNew)) then
  begin
    AError := 'Missing required OpenSSL 3.x exports';
    Result := False;
    Exit;
  end;

  GLoaded := True;
  Result := True;
end;

function GetOpenSslVersionStr: string;
var
  P: PAnsiChar;
begin
  if not Assigned(OsslOpenSSLVersion) then
  begin
    Result := 'unknown';
    Exit;
  end;
  P := OsslOpenSSLVersion(0);
  if P <> nil then
    Result := string(AnsiString(P))
  else
    Result := 'unknown';
end;

function GetLastOpenSslErrors: string;
var
  Code: Cardinal;
  Buf: array[0..255] of AnsiChar;
begin
  Result := '';
  if not Assigned(OsslErrGetError) then
    Exit;
  Code := OsslErrGetError();
  while Code <> 0 do
  begin
    FillChar(Buf, SizeOf(Buf), 0);
    if Assigned(OsslErrErrorStringN) then
      OsslErrErrorStringN(Code, @Buf[0], SizeOf(Buf));
    if Result <> '' then
      Result := Result + '; ';
    Result := Result + string(AnsiString(PAnsiChar(@Buf[0])));
    Code := OsslErrGetError();
  end;
end;

function BioToBytes(ABio: PBIO): TBytes;
var
  Pending: csize_t;
  ReadLen: Integer;
begin
  Result := nil;
  if (ABio = nil) or (not Assigned(OsslBioCtrlPending)) or (not Assigned(OsslBioRead)) then
    Exit;
  Pending := OsslBioCtrlPending(ABio);
  if Pending = 0 then
    Exit;
  SetLength(Result, Pending);
  ReadLen := OsslBioRead(ABio, @Result[0], Integer(Pending));
  if ReadLen <= 0 then
    SetLength(Result, 0)
  else if ReadLen < Integer(Pending) then
    SetLength(Result, ReadLen);
end;

function BioToString(ABio: PBIO): string;
var
  Bytes: TBytes;
begin
  Bytes := BioToBytes(ABio);
  if Length(Bytes) = 0 then
    Result := ''
  else
    Result := TEncoding.UTF8.GetString(Bytes);
end;

function ReadFileBytes(const AFileName: string): TBytes;
var
  H: THandle;
  Sz: Int64;
begin
  Result := nil;
  H := FileOpen(AFileName, fmOpenRead or fmShareDenyNone);
  if H = THandle(-1) then
    Exit;
  try
    Sz := FileSeek(H, 0, 2);
    if Sz <= 0 then
      Exit;
    FileSeek(H, 0, 0);
    SetLength(Result, Sz);
    FileRead(H, Result[0], Sz);
  finally
    FileClose(H);
  end;
end;

end.
