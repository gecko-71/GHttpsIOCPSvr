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

unit WinApiAdditions;

{$I GPlatform.inc}

interface

uses
  GLogger,
{$IFDEF MSWINDOWS}
  Winapi.Windows, Winapi.Winsock2,
{$ENDIF}
  GPlatformCompat,
  GRequest,
  GResponse,
{$IFDEF FPC}
  Classes,
  SysUtils;
{$ELSE}
  System.Classes,
  System.SysUtils;
{$ENDIF}

const
  DEFAULT_RECEIVE_CHUNK_SIZE = 8192;
  MAX_SSL_TOKEN_SIZE = 16384 + 512;

type
{$IFDEF MSWINDOWS}
  PTimeStamp = ^TTimeStamp;
  TTimeStamp = record
    LowPart: DWORD;
    HighPart: Longint;
  end;

  SECURITY_STATUS = Longint;

  PSecHandle = ^TSecHandle;
  TSecHandle = record
    dwLower: ULONG_PTR;
    dwUpper: ULONG_PTR;
  end;

  TCredHandle = TSecHandle;
  PCredHandle = ^TCredHandle;
  TCtxtHandle = TSecHandle;
  PCtxtHandle = ^TCtxtHandle;
{$ENDIF}

  TOperationType = (otAccept,
                    otRead,
                    otSSLHandshake,
                    otWriteChunk,
                    otTimeoutClose,
                    otWebSocketRead,
                    otWebSocketWrite);

  TTlsProvider = (
    tpSchannel,
    tpOpenSSL
  );

  POverlappedEx = ^TOverlappedEx;
  TOverlappedEx = record
{$IFDEF MSWINDOWS}
    Overlapped: TOverlapped;
{$ENDIF}
    OpType: TOperationType;
    Socket: {$IFDEF MSWINDOWS}TSocket{$ELSE}TGSocket{$ENDIF};
    Buffer: array[0..DEFAULT_RECEIVE_CHUNK_SIZE-1] of Byte;
    ClientReceiveBuffer: TBytes;
    BytesTransferred: {$IFDEF MSWINDOWS}DWORD{$ELSE}Cardinal{$ENDIF};
    ClientSocket: {$IFDEF MSWINDOWS}TSocket{$ELSE}TGSocket{$ENDIF};
{$IFDEF MSWINDOWS}
    SSLContext: TCtxtHandle;
{$ENDIF}
    SSLContextValid: Boolean;
    OpenSSLHandle: Pointer;
    OpenSSLRBio: Pointer;
    OpenSSLWBio: Pointer;
    SSLLockPtr: POverlappedEx;
    SSLContextBorrowed: Boolean;
{$IFDEF MSWINDOWS}
    SSLLock: _RTL_SRWLOCK;
{$ENDIF}
    SSLStreamHeaderSize: {$IFDEF MSWINDOWS}DWORD{$ELSE}Cardinal{$ENDIF};
    SSLStreamTrailerSize: {$IFDEF MSWINDOWS}DWORD{$ELSE}Cardinal{$ENDIF};
    SSLStreamMaxMessage: {$IFDEF MSWINDOWS}DWORD{$ELSE}Cardinal{$ENDIF};
    SSLStreamSizesValid: Boolean;
    SSLHandshakeStep: Integer;
    SSLNeedsMoreData: Boolean;
    SSLOutputBuffer: array[0..36863] of Byte;
    SSLOutputSize: {$IFDEF MSWINDOWS}DWORD{$ELSE}Cardinal{$ENDIF};
    Request: TRequest;
    Response: TResponse;
    CachedResponse: TResponse;
    LastActivityTime: UInt64;
    KeepAliveRequestsCount: Integer;
    KeepAliveActive: Boolean;
    IsTLS: Boolean;
    SkipIOCP: Boolean;
    AllowInlineRecv: Boolean;
    InlineRecvReady: Boolean;
    InlineSyncBytes: {$IFDEF MSWINDOWS}DWORD{$ELSE}Cardinal{$ENDIF};
    ListenerPort: Word;
    WebSocketSession: TObject;
    WebSocketState: Integer;
    InPool: LongInt;
    Magic: Cardinal;
    ALPNProtocol: array[0..31] of AnsiChar;
    ClientIP: array[0..45] of AnsiChar;
    ClientCertInfo: TGClientCertInfo;
{$IFDEF LINUX}
    ConnectionRef: Pointer;
{$ENDIF}
  end;

{$IFDEF MSWINDOWS}
  TOverlappedEntry = record
    lpCompletionKey: ULONG_PTR;
    lpOverlapped: POverlapped;
    Internal: ULONG_PTR;
    dwNumberOfBytesTransferred: DWORD;
  end;
  POverlappedEntry = ^TOverlappedEntry;
{$ENDIF}

  TOverlappedTlsCleanupProc = procedure(var OverlappedEx: TOverlappedEx);

{$IFDEF MSWINDOWS}
function GetQueuedCompletionStatusEx(
  CompletionPort: THandle;
  lpCompletionPortEntries: POverlappedEntry;
  ulCount: ULONG;
  var ulNumEntriesRemoved: ULONG;
  dwMilliseconds: DWORD;
  fAlertable: BOOL
): BOOL; stdcall; external 'kernel32.dll';
{$ENDIF}

function FastRawBytesEquals(P1, P2: PByte; Len: Integer): Boolean;
function FastRawPathEquals(const APathRaw: RawByteString; APtr: PByte; ALen: Integer): Boolean; inline;
{$IFOPT Q+}{$DEFINE HAD_Q_SWAR}{$Q-}{$ENDIF}
{$IFOPT R+}{$DEFINE HAD_R_SWAR}{$R-}{$ENDIF}
function FastFindByte(P: PByte; Size: Integer; TargetByte: Byte): Integer;
function FastFindPattern4(P: PByte; Size: Integer; Pattern: Cardinal): Integer;

var
  GOverlappedTlsCleanupProc: TOverlappedTlsCleanupProc = nil;


const
{$IFDEF MSWINDOWS}
  SO_UPDATE_ACCEPT_CONTEXT = $700B;
  ASC_REQ_SESSION_TICKET = $00000040;
  ASC_REQ_MUTUAL_AUTH = $00000002;
  FILE_SKIP_COMPLETION_PORT_ON_SUCCESS = $01;
{$ENDIF}
  OVERLAPPED_EX_MAGIC = $47485454;

  WORKER_THREAD_COUNT = 48;

  DEFAULT_REQUEST_TIMEOUT = 30;

{$IFDEF MSWINDOWS}
  SECBUFFER_VERSION = 0;
  SCHANNEL_CRED_VERSION = 4;
  SCH_CREDENTIALS_VERSION = 5;
  SECURITY_NATIVE_DREP = $00000010;

  SECPKG_CRED_INBOUND = 1;
  SECPKG_CRED_OUTBOUND = 2;
  SCH_CRED_AUTO_CRED_VALIDATION = $00000020;
  SCH_CRED_NO_DEFAULT_CREDS = $00000010;
  SCH_CRED_USE_DEFAULT_CREDS = $00000040;

  SCH_CRED_MANUAL_CRED_VALIDATION = $00000008;
  SCH_CRED_CIPHER_SUITE_PRIORITY  = $00000080;

  SECPKG_ATTR_STREAM_SIZES = 4;
  SECPKG_ATTR_CONNECTION_INFO = 90;
  SECPKG_ATTR_APPLICATION_PROTOCOL = 35;
  SECPKG_ATTR_REMOTE_CERT_CONTEXT = 83;

  CERT_NAME_ISSUER_FLAG = $00000001;

  SECBUFFER_EMPTY = 0;
  SECBUFFER_DATA = 1;
  SECBUFFER_TOKEN = 2;
  SECBUFFER_EXTRA = 5;
  SECBUFFER_STREAM_TRAILER = 6;
  SECBUFFER_STREAM_HEADER = 7;
  SECBUFFER_APPLICATION_PROTOCOLS = 18;

  SecApplicationProtocolNegotiationExt_None = 0;
  SecApplicationProtocolNegotiationExt_NPN  = 1;
  SecApplicationProtocolNegotiationExt_ALPN = 2;

  SecApplicationProtocolNegotiationStatus_None = 0;
  SecApplicationProtocolNegotiationStatus_Success = 1;
  SecApplicationProtocolNegotiationStatus_SelectedClientOnly = 2;

  MAX_PROTOCOL_ID_SIZE = 255;
  ISC_REQ_SEQUENCE_DETECT = $00000008;
  ISC_REQ_REPLAY_DETECT = $00000010;
  ISC_REQ_CONFIDENTIALITY = $00000020;
  ISC_REQ_ALLOCATE_MEMORY = $00000100;
  ISC_REQ_STREAM = $00008000;
  ASC_REQ_SEQUENCE_DETECT = $00000008;
  ASC_REQ_REPLAY_DETECT = $00000010;
  ASC_REQ_CONFIDENTIALITY = $00000020;
  ASC_REQ_ALLOCATE_MEMORY = $00000100;
  ASC_REQ_STREAM = $00008000;
  SEC_E_OK = 0;
  SEC_I_CONTINUE_NEEDED = $90312;
  SEC_I_COMPLETE_NEEDED = $90313;
  SEC_I_COMPLETE_AND_CONTINUE = $90314;
  SEC_I_CONTEXT_EXPIRED = $00090317;
  SEC_E_INCOMPLETE_MESSAGE = Longint($80090318);
  SEC_I_INCOMPLETE_CREDENTIALS = $90320;
  SEC_I_RENEGOTIATE = $00090321;
  SEC_E_INVALID_HANDLE = Longint($80090301);
  SEC_E_UNSUPPORTED_FUNCTION = Longint($80090302);
  SEC_E_TARGET_UNKNOWN = Longint($80090303);
  SEC_E_INTERNAL_ERROR = Longint($80090304);
  SEC_E_SECPKG_NOT_FOUND = Longint($80090305);
  SEC_E_INVALID_TOKEN = Longint($80090308);
  SEC_E_NO_CREDENTIALS = Longint($80090311);
  SEC_E_ALGORITHM_MISMATCH = Longint($80090326);
  SEC_E_UNKNOWN_CREDENTIALS = Longint($80090331);
  SEC_E_INSUFFICIENT_MEMORY = Longint($80090300);
  SEC_E_BUFFER_TOO_SMALL = Longint($8009032F);
  SEC_E_CONTEXT_EXPIRED = Longint($8009032D);
  SEC_E_MESSAGE_ALTERED = Longint($80090328);
  SEC_E_OUT_OF_SEQUENCE = Longint($8009032A);
  SEC_E_ENCRYPT_FAILURE = Longint($80090325);
  SEC_E_DECRYPT_FAILURE = Longint($80090327);
  SEC_E_BAD_PKGID = Longint($8009032C);
  SEC_E_NO_AUTHENTICATING_AUTHORITY = Longint($8009032B);
  SEC_E_WRONG_PRINCIPAL = Longint($80090330);
  SEC_E_MESSAGE_TOO_LARGE = Longint($8009030D);
  SEC_E_INVALID_PARAMETER = Longint($8009030F);
  SEC_E_NO_CONTEXT = Longint($80090312);
  SEC_E_PKU2U_CERT_FAILURE = Longint($80090313);
  SEC_E_MUTUAL_AUTH_FAILED = Longint($80090314);
  SEC_E_ONLY_HTTPS = Longint($80090315);
  SEC_E_DOWNGRADE_DETECTED = Longint($80090316);
  SEC_E_APPLICATION_PROTOCOL_MISMATCH = Longint($80090317);
  SEC_E_INVALID_UPN_NAME = Longint($80090319);
  SEC_E_CERT_UNKNOWN = Longint($80090320);
  SEC_E_CERT_EXPIRED = Longint($80090321);
  SEC_E_POLICY_NLTM_ONLY = Longint($80090332);
  SEC_E_LOGON_DENIED = Longint($8009030C);
  SEC_E_NO_IMPERSONATION = Longint($8009030B);
  SEC_E_UNSUPPORTED_PREAUTH = Longint($80090343);
  SEC_E_DELEGATION_POLICY = Longint($80090357);
  SEC_E_POLICY_NLTM_ONLY_2 = Longint($80090358);
  SP_PROT_TLS1_0_SERVER = $00000040;
  SP_PROT_TLS1_0_CLIENT = $00000080;
  SP_PROT_TLS1_1_SERVER = $00000100;
  SP_PROT_TLS1_1_CLIENT = $00000200;
  SP_PROT_TLS1_2_SERVER = $00000400;
  SP_PROT_TLS1_2_CLIENT = $00000800;
  SP_PROT_TLS1_3_SERVER = $00001000;
  SP_PROT_TLS1_3_CLIENT = $00002000;
  SSL_MAX_SAFE_MESSAGE_SIZE = 8192;
  SSL_MIN_MESSAGE_SIZE = 512;
  SSL_RETRY_ATTEMPTS = 5;
  SSL_ENCRYPTION_CHUNK_SIZE = 16000;
  SP_PROT_TLS1_0 = SP_PROT_TLS1_0_CLIENT;
  SP_PROT_TLS1_1 = SP_PROT_TLS1_1_CLIENT;
  SP_PROT_TLS1_2 = SP_PROT_TLS1_2_CLIENT;
  SP_PROT_TLS1_3 = SP_PROT_TLS1_3_CLIENT;

type
  PSecBuffer = ^TSecBuffer;
  TSecBuffer = record
    cbBuffer: ULONG;
    BufferType: ULONG;
    pvBuffer: Pointer;
  end;

  PSecBufferDesc = ^TSecBufferDesc;
  TSecBufferDesc = record
    ulVersion: ULONG;
    cBuffers: ULONG;
    pBuffers: PSecBuffer;
  end;

  PSecPkgInfo = ^TSecPkgInfo;
  TSecPkgInfo = record
    fCapabilities: ULONG;
    wVersion: Word;
    wRPCID: Word;
    cbMaxToken: ULONG;
    Name: LPWSTR;
    Comment: LPWSTR;
  end;

  SCHANNEL_CRED = record
    dwVersion: DWORD;
    cCreds: DWORD;
    paCred: Pointer;
    hRootStore: HCERTSTORE;
    cMappers: DWORD;
    aphMappers: Pointer;
    cSupportedAlgs: DWORD;
    palgSupportedAlgs: Pointer;
    grbitEnabledProtocols: DWORD;
    dwMinimumCipherStrength: DWORD;
    dwMaximumCipherStrength: DWORD;
    dwSessionLifespan: DWORD;
    dwFlags: DWORD;
    dwCredFormat: DWORD;
    pCipherSuitePriority: PWideChar;
  end;
  PSCHANNEL_CRED = ^SCHANNEL_CRED;

  SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT = DWORD;
  SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS = DWORD;

  SEC_APPLICATION_PROTOCOL_LIST = packed record
    ProtoNegoExt: SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT;
    ProtocolListSize: Word;
    ProtocolList: array[0..255] of Byte;
  end;
  PSEC_APPLICATION_PROTOCOL_LIST = ^SEC_APPLICATION_PROTOCOL_LIST;

  SEC_APPLICATION_PROTOCOLS = packed record
    ProtocolListsSize: Cardinal;
    ProtocolLists: array[0..0] of SEC_APPLICATION_PROTOCOL_LIST;
  end;
  PSEC_APPLICATION_PROTOCOLS = ^SEC_APPLICATION_PROTOCOLS;

  SecPkgContext_ApplicationProtocol = packed record
    ProtoNegoStatus: SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS;
    ProtoNegoExt: SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT;
    ProtocolIdSize: Byte;
    ProtocolId: array[0..254] of AnsiChar;
  end;
  PSecPkgContext_ApplicationProtocol = ^SecPkgContext_ApplicationProtocol;

  CRYPTO_SETTINGS = record
    eAlgorithmId: DWORD;
    cChainingModes: DWORD;
    rgstrChainingModes: Pointer;
    dwMinBitLength: DWORD;
    dwMaxBitLength: DWORD;
  end;
  PCRYPTO_SETTINGS = ^CRYPTO_SETTINGS;

  TLS_PARAMETERS = record
    cAlpnIds: DWORD;
    rgstrAlpnIds: Pointer;
    grbitDisabledProtocols: DWORD;
    cDisabledCrypto: DWORD;
    pDisabledCrypto: PCRYPTO_SETTINGS;
    dwFlags: DWORD;
  end;
  PTLS_PARAMETERS = ^TLS_PARAMETERS;

  SCH_CREDENTIALS = record
    dwVersion: DWORD;
    dwCredFormat: DWORD;
    cCreds: DWORD;
    paCred: Pointer;
    hRootStore: HCERTSTORE;
    cMappers: DWORD;
    aphMappers: Pointer;
    dwSessionLifespan: DWORD;
    dwFlags: DWORD;
    cTlsParameters: DWORD;
    pTlsParameters: PTLS_PARAMETERS;
  end;
  PSCH_CREDENTIALS = ^SCH_CREDENTIALS;

  SecPkgContext_StreamSizes = record
    cbHeader: ULONG;
    cbTrailer: ULONG;
    cbMaximumMessage: ULONG;
    cBuffers: ULONG;
    cbBlockSize: ULONG;
  end;

function AcquireCredentialsHandle(pszPrincipal, pszPackage: LPWSTR; fCredentialUse: ULONG;
  pvLogonId: Pointer; pAuthData: Pointer; pGetKeyFn: Pointer; pvGetKeyArgument: Pointer;
  phCredential: PCredHandle; ptsExpiry: PTimeStamp): SECURITY_STATUS; stdcall;
  external 'secur32.dll' name 'AcquireCredentialsHandleW';

function AcceptSecurityContext(phCredential: PCredHandle; phContext: PCtxtHandle;
  pInput: PSecBufferDesc; fContextReq: ULONG; TargetDataRep: ULONG;
  phNewContext: PCtxtHandle; pOutput: PSecBufferDesc; pfContextAttr: PULONG;
  ptsTimeStamp: PTimeStamp): SECURITY_STATUS; stdcall;
  external 'secur32.dll';

function QueryContextAttributes(phContext: PCtxtHandle; ulAttribute: ULONG;
  pBuffer: Pointer): SECURITY_STATUS; stdcall;
  external 'secur32.dll' name 'QueryContextAttributesW';

function EncryptMessage(phContext: PCtxtHandle; fQOP: ULONG;
  pMessage: PSecBufferDesc; MessageSeqNo: ULONG): SECURITY_STATUS; stdcall;
  external 'secur32.dll';

function DecryptMessage(phContext: PCtxtHandle; pMessage: PSecBufferDesc;
  MessageSeqNo: ULONG; pfQOP: PULONG): SECURITY_STATUS; stdcall;
  external 'secur32.dll';

function DeleteSecurityContext(phContext: PCtxtHandle): SECURITY_STATUS; stdcall;
  external 'secur32.dll';

function FreeCredentialsHandle(phCredential: PCredHandle): SECURITY_STATUS; stdcall;
  external 'secur32.dll';
{$ENDIF}

function ComapreCAS_OpType(var AOpType: TOperationType; ANewValue, AComparand: TOperationType): Boolean;

const
  DEFAULT_MAXREQUESTSPERSECOND = 55 * 5;
  DEFAULT_MAX_REQUEST_HEDER_SIZE = 16384;
  DEFAULT_MAX_REQUEST_SIZE = 10485760;
  DEFAULT_MAX_RESPONSE_SIZE = 104857600;
  DEFAULT_CHUNK_SIZE = 65536;
{$IFDEF MSWINDOWS}
  CERT_STORE_PROV_SYSTEM = 10;
  CERT_SYSTEM_STORE_CURRENT_USER = $00010000;
  CERT_SYSTEM_STORE_LOCAL_MACHINE = $00020000;
  X509_ASN_ENCODING = $00000001;
  PKCS_7_ASN_ENCODING = $00010000;
  CERT_FIND_ANY = 0;
  CERT_FIND_SUBJECT_STR = $00080007;
  SCHANNEL_SHUTDOWN = 1;
  SCHANNEL_SESSION = 3;
  SSL_SESSION_ENABLE_RECONNECTS = 1;
  SSL_SESSION_DISABLE_RECONNECTS = 2;
  CERT_STORE_PROV_MEMORY = LPCSTR(2);
  CERT_STORE_PROV_SYSTEM_A = LPCSTR(10);
  CERT_STORE_READONLY_FLAG = $00008000;
  CERT_FIND_SUBJECT_STR_W = $00070007;
  CERT_FIND_SHA1_HASH = $00010000;
  CERT_STORE_ADD_ALWAYS = 4;

type
  TSchannelSessionToken = record
    dwTokenType: DWORD;
    dwFlags: DWORD;
  end;
  PSchannelSessionToken = ^TSchannelSessionToken;

type
  PCRYPT_DATA_BLOB = ^CRYPT_DATA_BLOB;
  CRYPT_DATA_BLOB = record
    cbData: DWORD;
    pbData: PByte;
  end;

  CRYPT_ALGORITHM_IDENTIFIER = record
    pszObjId: LPSTR;
    Parameters: CRYPT_DATA_BLOB;
  end;

  PCERT_INFO = ^CERT_INFO;
  CERT_INFO = record
    dwVersion: DWORD;
    SerialNumber: CRYPT_DATA_BLOB;
    SignatureAlgorithm: CRYPT_ALGORITHM_IDENTIFIER;
    Issuer: CRYPT_DATA_BLOB;
    NotBefore: TFileTime;
    NotAfter: TFileTime;
  end;

  HCERTSTORE = Pointer;
  PCERT_CONTEXT = ^CERT_CONTEXT;
  CERT_CONTEXT = record
    dwCertEncodingType: DWORD;
    pbCertEncoded: PByte;
    cbCertEncoded: DWORD;
    pCertInfo: PCERT_INFO;
    hCertStore: HCERTSTORE;
  end;
  PCCERT_CONTEXT = PCERT_CONTEXT;
  HCRYPTPROV = ULONG_PTR;

const
  CERT_SHA1_HASH_PROP_ID   = 3;
  CERT_SHA256_HASH_PROP_ID = 107;

function ApplyControlToken(
  phContext: PCtxtHandle;
  pInput: PSecBufferDesc
): SECURITY_STATUS; stdcall; external 'secur32.dll';

function CertOpenSystemStore(hProv: HCRYPTPROV; szSubsystemProtocol: LPCWSTR): HCERTSTORE; stdcall;
  external 'crypt32.dll' name 'CertOpenSystemStoreW';

function CertCloseStore(hCertStore: HCERTSTORE; dwFlags: DWORD): BOOL; stdcall;
  external 'crypt32.dll';

function CertFindCertificateInStore(hCertStore: HCERTSTORE; dwCertEncodingType: DWORD;
  dwFindFlags: DWORD; dwFindType: DWORD; pvFindPara: Pointer;
  pPrevCertContext: PCCERT_CONTEXT): PCCERT_CONTEXT; stdcall;
  external 'crypt32.dll';

function CertFreeCertificateContext(pCertContext: PCCERT_CONTEXT): BOOL; stdcall;
  external 'crypt32.dll';

function CertOpenStore(lpszStoreProvider: LPCSTR; dwEncodingType: DWORD;
  hCryptProv: HCRYPTPROV; dwFlags: DWORD; pvPara: Pointer): HCERTSTORE; stdcall;
  external 'crypt32.dll';

function CertDuplicateCertificateContext(pCertContext: PCCERT_CONTEXT): PCCERT_CONTEXT; stdcall;
  external 'crypt32.dll';

function CertGetNameString(pCertContext: PCCERT_CONTEXT; dwType: DWORD;
  dwFlags: DWORD; pvTypePara: Pointer; pszNameString: PWideChar;
  cchNameString: DWORD): DWORD; stdcall;
  external 'crypt32.dll' name 'CertGetNameStringW';

function CertGetCertificateContextProperty(pCertContext: PCCERT_CONTEXT;
  dwPropId: DWORD; pvData: Pointer; var pcbData: DWORD): BOOL; stdcall;
  external 'crypt32.dll';

function CertAddCertificateContextToStore(hCertStore: HCERTSTORE;
  pCertContext: PCCERT_CONTEXT; dwAddDisposition: DWORD;
  ppStoreContext: Pointer): BOOL; stdcall;
  external 'crypt32.dll';

function PFXExportCertStoreEx(hStore: HCERTSTORE; pPFX: PCRYPT_DATA_BLOB;
  szPassword: LPCWSTR; pvReserved: Pointer; dwFlags: DWORD): BOOL; stdcall;
  external 'crypt32.dll';

function CertVerifyTimeValidity(pTimeToVerify: Pointer; pCertInfo: PCERT_INFO): LongInt; stdcall;
  external 'crypt32.dll';

function CryptAcquireCertificatePrivateKey(pCert: PCCERT_CONTEXT; dwFlags: DWORD;
  pvReserved: Pointer; var phCryptProv: HCRYPTPROV; var pdwKeySpec: DWORD;
  var pfCallerFreeProv: BOOL): BOOL; stdcall;
  external 'crypt32.dll';

function CryptReleaseContext(hProv: HCRYPTPROV; dwFlags: DWORD): BOOL; stdcall;
  external 'advapi32.dll';

const
  CERT_NAME_EMAIL_TYPE          = 1;
  CERT_NAME_SIMPLE_DISPLAY_TYPE = 4;
  CERT_NAME_DNS_TYPE            = 6;
  CERT_NAME_URL_TYPE            = 7;
  CRYPT_STRING_BASE64HEADER = $00000000;
  CERT_STORE_SIGNATURE_FLAG = $00000001;
  CERT_STORE_TIME_FLAG      = $00000002;

function CryptStringToBinary(pszString: LPCSTR; cchString: DWORD; dwFlags: DWORD;
  pbBinary: PByte; var pcbBinary: DWORD; pdwSkip: PDWORD; pdwFlags: PDWORD): BOOL; stdcall;
  external 'crypt32.dll' name 'CryptStringToBinaryA';

function CertCreateCertificateContext(dwCertEncodingType: DWORD;
  pbCertEncoded: PByte; cbCertEncoded: DWORD): PCCERT_CONTEXT; stdcall;
  external 'crypt32.dll';

function CertVerifySubjectCertificateContext(pSubject: PCCERT_CONTEXT;
  pIssuer: PCCERT_CONTEXT; var pdwFlags: DWORD): BOOL; stdcall;
  external 'crypt32.dll';

const
  szOID_NIST_ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
  szOID_NIST_ML_DSA_65 = '2.16.840.1.101.3.4.3.18';
  szOID_NIST_ML_DSA_87 = '2.16.840.1.101.3.4.3.19';
  MS_KEY_STORAGE_PROVIDER = 'Microsoft Software Key Storage Provider';
  NCRYPT_MACHINE_KEY_FLAG = $00000020;
  NCRYPT_SILENT_FLAG = $00000040;
  NCRYPT_OVERWRITE_KEY_FLAG = $00000080;
  CERT_X500_NAME_STR = 3;

type
  TCngCryptAlgorithmIdentifier = record
    pszObjId: PAnsiChar;
    Parameters: CRYPT_DATA_BLOB;
  end;

  TCngCryptKeyProvInfo = record
    pwszContainerName: PWideChar;
    pwszProvName: PWideChar;
    dwProvType: DWORD;
    dwFlags: DWORD;
    cProvParam: DWORD;
    rgProvParam: Pointer;
    dwKeySpec: DWORD;
  end;

  TCngCertExtension = record
    pszObjId: PAnsiChar;
    fCritical: BOOL;
    Value: CRYPT_DATA_BLOB;
  end;
  PCngCertExtension = ^TCngCertExtension;

  TCngCertExtensions = record
    cExtension: DWORD;
    rgExtension: PCngCertExtension;
  end;

function CertStrToNameW(dwCertEncodingType: DWORD; pszX500: LPCWSTR; dwStrType: DWORD;
  pvReserved: Pointer; pbEncoded: PByte; var pcbEncoded: DWORD; ppszError: Pointer): BOOL; stdcall;
  external 'crypt32.dll';

function CertCreateSelfSignCertificate(hCryptProvOrNCryptKey: ULONG_PTR; pSubjectIssuerBlob: PCRYPT_DATA_BLOB;
  dwFlags: DWORD; pKeyProvInfo: Pointer; pSignatureAlgorithm: Pointer;
  pStartTime: PSYSTEMTIME; pEndTime: PSYSTEMTIME; pExtensions: Pointer): PCCERT_CONTEXT; stdcall;
  external 'crypt32.dll';

function CertSetCertificateContextProperty(pCertContext: PCCERT_CONTEXT; dwPropId: DWORD;
  dwFlags: DWORD; pvData: Pointer): BOOL; stdcall;
  external 'crypt32.dll';

function NCryptOpenStorageProvider(var phProvider: ULONG_PTR; pszProviderName: LPCWSTR;
  dwFlags: DWORD): LongInt; stdcall;
  external 'ncrypt.dll';

function NCryptCreatePersistedKey(hProvider: ULONG_PTR; var phKey: ULONG_PTR; pszAlgId: LPCWSTR;
  pszKeyName: LPCWSTR; dwLegacyKeySpec: DWORD; dwFlags: DWORD): LongInt; stdcall;
  external 'ncrypt.dll';

function NCryptSetProperty(hObject: ULONG_PTR; pszProperty: LPCWSTR; pbInput: PByte;
  cbInput: DWORD; dwFlags: DWORD): LongInt; stdcall;
  external 'ncrypt.dll';

function NCryptFinalizeKey(hKey: ULONG_PTR; dwFlags: DWORD): LongInt; stdcall;
  external 'ncrypt.dll';

function NCryptFreeObject(hObject: ULONG_PTR): LongInt; stdcall;
  external 'ncrypt.dll';

function AcceptEx(sListenSocket, sAcceptSocket: TSocket; lpOutputBuffer: Pointer;
  dwReceiveDataLength, dwLocalAddressLength, dwRemoteAddressLength: DWORD;
  var lpdwBytesReceived: DWORD; lpOverlapped: POverlapped): BOOL; stdcall;
  external 'mswsock.dll';

function GetSSLErrorDescription(Status: SECURITY_STATUS): string;
function IsSSLErrorRecoverable(Status: SECURITY_STATUS): Boolean;

function FreeContextBuffer(pvContextBuffer: Pointer): SECURITY_STATUS; stdcall;
procedure SafeFreeSSLBuffer(var Buffer: Pointer);
{$ENDIF}
procedure AppendBytesToFile(const FileName: string; const Data: TBytes);

function GetPrimaryIPv4Address: string;
function ParseTlsProviderOption(const AValue: string; ADefault: TTlsProvider = tpSchannel): TTlsProvider;
function GetConfiguredTlsProvider(ADefault: TTlsProvider = tpSchannel): TTlsProvider;
function TlsProviderToString(AProvider: TTlsProvider): string;
function GetConfiguredTlsCertFile: string;
function GetConfiguredTlsKeyFile: string;
function ResolveOpenSslCertAndKeyFiles(const AStoreName, ASubjectName: string; var ACertFile, AKeyFile: string): Boolean;
{$IFDEF MSWINDOWS}
function PFXImportCertStore(pPFX: PCRYPT_DATA_BLOB; szPassword: LPCWSTR; dwFlags: DWORD): HCERTSTORE; stdcall;
  external 'crypt32.dll';
function SetFileCompletionNotificationModes(FileHandle: THandle; Flags: Byte): BOOL; stdcall; external 'kernel32.dll';
{$ENDIF}

implementation

uses
{$IFDEF FPC}
  SyncObjs, System.IOUtils;
{$ELSE}
  System.SyncObjs, System.IOUtils;
{$ENDIF}

var
  GAppendFileLock: TCriticalSection = nil;

{$IFDEF MSWINDOWS}
function FreeContextBuffer(pvContextBuffer: Pointer): SECURITY_STATUS; stdcall;
  external 'secur32.dll';

procedure SafeFreeSSLBuffer(var Buffer: Pointer);
begin
  if Assigned(Buffer) then
  begin
    try
      FreeContextBuffer(Buffer);
    except
      Logger.Error('FreeContextBuffer exception');
    end;
    Buffer := nil;
  end;
end;

function GetSSLErrorDescription(Status: SECURITY_STATUS): string;
begin
  case Status of
    SEC_E_OK:
      Result := 'SEC_E_OK - Operation successful';
    SEC_I_CONTINUE_NEEDED:
      Result := 'SEC_I_CONTINUE_NEEDED - Continue needed';
    SEC_I_COMPLETE_NEEDED:
      Result := 'SEC_I_COMPLETE_NEEDED - Complete needed';
    SEC_I_COMPLETE_AND_CONTINUE:
      Result := 'SEC_I_COMPLETE_AND_CONTINUE - Complete and continue';
    SEC_I_INCOMPLETE_CREDENTIALS:
      Result := 'SEC_I_INCOMPLETE_CREDENTIALS - Incomplete credentials';
    SEC_E_INSUFFICIENT_MEMORY:
      Result := 'SEC_E_INSUFFICIENT_MEMORY - Insufficient memory';
    SEC_E_INVALID_HANDLE:
      Result := 'SEC_E_INVALID_HANDLE - Invalid handle';
    SEC_E_UNSUPPORTED_FUNCTION:
      Result := 'SEC_E_UNSUPPORTED_FUNCTION - Unsupported function';
    SEC_E_TARGET_UNKNOWN:
      Result := 'SEC_E_TARGET_UNKNOWN - Target unknown';
    SEC_E_INTERNAL_ERROR:
      Result := 'SEC_E_INTERNAL_ERROR - Internal error';
    SEC_E_SECPKG_NOT_FOUND:
      Result := 'SEC_E_SECPKG_NOT_FOUND - Security package not found';
    SEC_E_INVALID_TOKEN:
      Result := 'SEC_E_INVALID_TOKEN - Invalid token';
    SEC_E_NO_CREDENTIALS:
      Result := 'SEC_E_NO_CREDENTIALS - No credentials';
    SEC_E_ALGORITHM_MISMATCH:
      Result := 'SEC_E_ALGORITHM_MISMATCH - Algorithm mismatch';
    SEC_E_UNKNOWN_CREDENTIALS:
      Result := 'SEC_E_UNKNOWN_CREDENTIALS - Unknown credentials';
    SEC_E_INCOMPLETE_MESSAGE:
      Result := 'SEC_E_INCOMPLETE_MESSAGE - Incomplete message';
    SEC_E_ENCRYPT_FAILURE:
      Result := 'SEC_E_ENCRYPT_FAILURE - Encryption failure';
    SEC_E_DECRYPT_FAILURE:
      Result := 'SEC_E_DECRYPT_FAILURE - Decryption failure';
    SEC_E_MESSAGE_ALTERED:
      Result := 'SEC_E_MESSAGE_ALTERED - Message has been altered';
    SEC_E_OUT_OF_SEQUENCE:
      Result := 'SEC_E_OUT_OF_SEQUENCE - Message out of sequence';
    SEC_E_NO_AUTHENTICATING_AUTHORITY:
      Result := 'SEC_E_NO_AUTHENTICATING_AUTHORITY - No authenticating authority';
    SEC_E_BAD_PKGID:
      Result := 'SEC_E_BAD_PKGID - Bad package ID';
    SEC_E_CONTEXT_EXPIRED:
      Result := 'SEC_E_CONTEXT_EXPIRED - Security context has expired';
    SEC_E_BUFFER_TOO_SMALL:
      Result := 'SEC_E_BUFFER_TOO_SMALL - Supplied buffer is too small';
    SEC_E_WRONG_PRINCIPAL:
      Result := 'SEC_E_WRONG_PRINCIPAL - Wrong principal';
    SEC_E_MESSAGE_TOO_LARGE:
      Result := 'SEC_E_MESSAGE_TOO_LARGE - Message too large for encryption';
    SEC_E_INVALID_PARAMETER:
      Result := 'SEC_E_INVALID_PARAMETER - Invalid parameter';
    SEC_E_NO_CONTEXT:
      Result := 'SEC_E_NO_CONTEXT - No security context available';
    SEC_E_PKU2U_CERT_FAILURE:
      Result := 'SEC_E_PKU2U_CERT_FAILURE - PKU2U certificate failure';
    SEC_E_MUTUAL_AUTH_FAILED:
      Result := 'SEC_E_MUTUAL_AUTH_FAILED - Mutual authentication failed';
    SEC_E_ONLY_HTTPS:
      Result := 'SEC_E_ONLY_HTTPS - Only HTTPS scheme allowed';
    SEC_E_DOWNGRADE_DETECTED:
      Result := 'SEC_E_DOWNGRADE_DETECTED - Security downgrade detected';
    SEC_E_APPLICATION_PROTOCOL_MISMATCH:
      Result := 'SEC_E_APPLICATION_PROTOCOL_MISMATCH - Application protocol mismatch';
    SEC_E_INVALID_UPN_NAME:
      Result := 'SEC_E_INVALID_UPN_NAME - Invalid UPN name';
    SEC_E_CERT_UNKNOWN:
      Result := 'SEC_E_CERT_UNKNOWN - Certificate unknown';
    SEC_E_CERT_EXPIRED:
      Result := 'SEC_E_CERT_EXPIRED - Certificate expired';
    SEC_E_POLICY_NLTM_ONLY:
      Result := 'SEC_E_POLICY_NLTM_ONLY - Policy requires NTLM only';
    SEC_E_LOGON_DENIED:
      Result := 'SEC_E_LOGON_DENIED - Logon denied';
    SEC_E_NO_IMPERSONATION:
      Result := 'SEC_E_NO_IMPERSONATION - No impersonation';
    else
      if (Status and $80000000) <> 0 then
         Result := Format('Unknown SSL Error: 0x%s (HRESULT: %d)', [IntToHex(Status, 8), Status])
      else
         Result := Format('Unknown SSL Status: 0x%s (%d)', [IntToHex(Status, 8), Status]);
  end;
end;

function IsSSLErrorRecoverable(Status: SECURITY_STATUS): Boolean;
begin
  case Status of
    SEC_E_BUFFER_TOO_SMALL,
    SEC_E_MESSAGE_TOO_LARGE,
    SEC_E_INCOMPLETE_MESSAGE,
    SEC_E_INVALID_PARAMETER:
      Result := True;
    SEC_E_MESSAGE_ALTERED,
    SEC_E_INVALID_HANDLE,
    SEC_E_NO_CREDENTIALS,
    SEC_E_CONTEXT_EXPIRED,
    SEC_E_INVALID_TOKEN,
    SEC_E_INTERNAL_ERROR,
    SEC_E_SECPKG_NOT_FOUND,
    SEC_E_NO_CONTEXT,
    SEC_E_CERT_EXPIRED,
    SEC_E_CERT_UNKNOWN,
    SEC_E_ALGORITHM_MISMATCH,
    SEC_E_UNKNOWN_CREDENTIALS:
      Result := False;
    else
      Result := False;
  end;
end;
{$ENDIF}

function ComapreCAS_OpType(var AOpType: TOperationType; ANewValue, AComparand: TOperationType): Boolean;
type
  TPtrIntUnion = record
    case Boolean of
      False: (Ptr: Pointer;);
      True: (Addr: NativeUInt;);
  end;
var
  U: TPtrIntUnion;
  AlignedPtr: PInteger;
  OldIntValue, NewIntValue: Integer;
  ByteOffset, ShiftAmount: Cardinal;
  Mask: Integer;
begin
  U.Ptr := @AOpType;
  ByteOffset := U.Addr and 3;
  U.Addr := U.Addr and (not NativeUInt(3));
  AlignedPtr := PInteger(U.Ptr);
  ShiftAmount := ByteOffset * 8;
  Mask := not ($FF shl ShiftAmount);
  repeat
    OldIntValue := AlignedPtr^;
    if ((OldIntValue shr ShiftAmount) and $FF) <> Integer(AComparand) then
      Exit(False);
    NewIntValue := (OldIntValue and Mask) or (Integer(ANewValue) shl ShiftAmount);
  until TInterlocked.CompareExchange(AlignedPtr^, NewIntValue, OldIntValue) = OldIntValue;
  Result := True;
end;

procedure AppendBytesToFile(const FileName: string; const Data: TBytes);
var
  FileStream: TFileStream;
begin
  if Assigned(GAppendFileLock) then
    GAppendFileLock.Enter;
  try
    if GFileExists(FileName) then
      FileStream := TFileStream.Create({$IFDEF FPC}AnsiString(UTF8Encode(FileName)){$ELSE}FileName{$ENDIF}, fmOpenReadWrite or fmShareDenyNone)
    else
      FileStream := TFileStream.Create({$IFDEF FPC}AnsiString(UTF8Encode(FileName)){$ELSE}FileName{$ENDIF}, fmCreate or fmShareDenyNone);

    try
      FileStream.Seek(0, soEnd);
      if Length(Data) > 0 then
        FileStream.WriteBuffer(Data[0], Length(Data));
    finally
      FileStream.Free;
    end;
  finally
    if Assigned(GAppendFileLock) then
      GAppendFileLock.Leave;
  end;
end;



function GetPrimaryIPv4Address: string;
{$IFDEF MSWINDOWS}
var
  WSAData: TWSAData;
  NeedCleanup: Boolean;
  Sock: TSocket;
  TargetAddr, LocalAddr: sockaddr_in;
  LocalAddrLen: Integer;
  EnvHost: string;
  HostName: array[0..255] of AnsiChar;
  HostEnt: PHostEnt;
begin
  EnvHost := Trim(GetEnvironmentVariable('SERVER_HOST'));
  if EnvHost <> '' then
    Exit(EnvHost);

  Result := '127.0.0.1';
  NeedCleanup := False;
  if WSAStartup(MAKEWORD(2, 2), WSAData) = 0 then
    NeedCleanup := True;

  Sock := socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if Sock <> INVALID_SOCKET then
  begin
    FillChar(TargetAddr, SizeOf(TargetAddr), 0);
    TargetAddr.sin_family := AF_INET;
    TargetAddr.sin_port := htons(53);
    TargetAddr.sin_addr.S_addr := inet_addr('1.1.1.1');

    if connect(Sock, TSockAddr(TargetAddr), SizeOf(TargetAddr)) = 0 then
    begin
      LocalAddrLen := SizeOf(LocalAddr);
      FillChar(LocalAddr, SizeOf(LocalAddr), 0);
      if getsockname(Sock, TSockAddr(LocalAddr), LocalAddrLen) = 0 then
      begin
        if LocalAddr.sin_addr.S_addr <> 0 then
          Result := string(inet_ntoa(LocalAddr.sin_addr));
      end;
    end;
    closesocket(Sock);
  end;

  if (Result = '127.0.0.1') or (Result = '0.0.0.0') then
  begin
    if gethostname(HostName, SizeOf(HostName)) = 0 then
    begin
      HostEnt := gethostbyname(HostName);
      if (HostEnt <> nil) and (HostEnt^.h_addr_list <> nil) and (HostEnt^.h_addr_list^ <> nil) then
        Result := string(inet_ntoa(PInAddr(HostEnt^.h_addr_list^)^));
    end;
  end;

  if NeedCleanup then
    WSACleanup;
end;
{$ELSE}
begin
  Result := GGetPrimaryIPv4Address;
end;
{$ENDIF}

function ParseTlsProviderOption(const AValue: string; ADefault: TTlsProvider): TTlsProvider;
var
  Normalized: string;
begin
  Result := ADefault;
  Normalized := LowerCase(Trim(AValue));
  if (Normalized = 'tpopenssl') or (Normalized = 'openssl') then
    Result := tpOpenSSL
  else if (Normalized = 'tpschannel') or (Normalized = 'schannel') then
    Result := tpSchannel;
end;

function GetConfiguredTlsProvider(ADefault: TTlsProvider): TTlsProvider;
var
  EnvVal: string;
  Idx: Integer;
  Arg: string;
  LowArg: string;
  SepPos: Integer;
  ValPart: string;
begin
  Result := ADefault;
  EnvVal := GetEnvironmentVariable('GHTTPS_TLS_PROVIDER');
  if Trim(EnvVal) <> '' then
    Result := ParseTlsProviderOption(EnvVal, Result);

  Idx := 1;
  while Idx <= ParamCount do
  begin
    Arg := Trim(GParamStr(Idx));
    LowArg := LowerCase(Arg);
    if (LowArg = '--tpopenssl') or (LowArg = '-tpopenssl') or
       (LowArg = '--openssl') or (LowArg = '-openssl') then
      Result := tpOpenSSL
    else if (LowArg = '--tpschannel') or (LowArg = '-tpschannel') or
            (LowArg = '--schannel') or (LowArg = '-schannel') then
      Result := tpSchannel
    else if (LowArg = '-tls') or (LowArg = '--tls') then
    begin
      if Idx + 1 <= ParamCount then
      begin
        Result := ParseTlsProviderOption(GParamStr(Idx + 1), Result);
        Inc(Idx);
      end;
    end
    else if (Copy(LowArg, 1, 5) = '-tls:') or (Copy(LowArg, 1, 5) = '-tls=') or
            (Copy(LowArg, 1, 6) = '--tls:') or (Copy(LowArg, 1, 6) = '--tls=') then
    begin
      SepPos := Pos(':', Arg);
      if SepPos = 0 then
        SepPos := Pos('=', Arg);
      if SepPos > 0 then
      begin
        ValPart := Copy(Arg, SepPos + 1, MaxInt);
        Result := ParseTlsProviderOption(ValPart, Result);
      end;
    end;
    Inc(Idx);
  end;
end;

function TlsProviderToString(AProvider: TTlsProvider): string;
begin
  if AProvider = tpOpenSSL then
    Result := 'tpOpenSSL'
  else
    Result := 'tpSchannel';
end;

function GetCliOptionByFlags(const AFlags: array of string): string;
var
  Idx: Integer;
  Arg: string;
  LowArg: string;
  FlagName: string;
  LowFlag: string;
begin
  Result := '';
  Idx := 1;
  while Idx <= ParamCount do
  begin
    Arg := Trim(GParamStr(Idx));
    LowArg := LowerCase(Arg);
    for FlagName in AFlags do
    begin
      LowFlag := LowerCase(FlagName);
      if LowArg = LowFlag then
      begin
        if Idx + 1 <= ParamCount then
        begin
          Result := Trim(GParamStr(Idx + 1));
          Inc(Idx);
        end;
      end
      else if (Copy(LowArg, 1, Length(LowFlag) + 1) = LowFlag + ':') or
              (Copy(LowArg, 1, Length(LowFlag) + 1) = LowFlag + '=') then
        Result := Trim(Copy(Arg, Length(LowFlag) + 2, MaxInt));
    end;
    Inc(Idx);
  end;
end;

function GetConfiguredTlsCertFile: string;
var
  CliVal: string;
begin
  Result := Trim(GetEnvironmentVariable('GHTTPS_TLS_CERT_FILE'));
  CliVal := GetCliOptionByFlags(['--cert', '-cert', '--tls-cert', '-tls-cert', '-tlscert', '--tlscert']);
  if CliVal <> '' then
    Result := CliVal;
end;

function GetConfiguredTlsKeyFile: string;
var
  CliVal: string;
begin
  Result := Trim(GetEnvironmentVariable('GHTTPS_TLS_KEY_FILE'));
  CliVal := GetCliOptionByFlags(['--key', '-key', '--tls-key', '-tls-key', '-tlskey', '--tlskey']);
  if CliVal <> '' then
    Result := CliVal;
end;

function IsIpv4AddressText(const AValue: string): Boolean;
var
  I: Integer;
  DotCount: Integer;
  Ch: Char;
begin
  Result := False;
  if AValue = '' then
    Exit;
  DotCount := 0;
  for I := 1 to Length(AValue) do
  begin
    Ch := AValue[I];
    if Ch = '.' then
      Inc(DotCount)
    else if (Ch < '0') or (Ch > '9') then
      Exit;
  end;
  Result := DotCount = 3;
end;

function ResolveExistingFilePath(const APathText, AExeDir: string): string;
var
  Candidate: string;
begin
  Result := '';
  if APathText = '' then
    Exit;
  if {$IFDEF MSWINDOWS}TPath.IsPathRooted(APathText){$ELSE}(APathText[1] = '/'){$ENDIF} then
  begin
    if GFileExists(APathText) then
      Result := GGetFullPath(APathText);
    Exit;
  end;
  Candidate := GPathCombine(GGetCurrentDir, APathText);
  if GFileExists(Candidate) then
    Exit(GGetFullPath(Candidate));
  if AExeDir <> '' then
  begin
    Candidate := GPathCombine(AExeDir, APathText);
    if GFileExists(Candidate) then
      Exit(GGetFullPath(Candidate));
  end;
end;

function TryCertKeyPairInDir(const ADirPath, ACertName, AKeyName: string; var ACertFile, AKeyFile: string): Boolean;
var
  CandCert: string;
  CandKey: string;
begin
  Result := False;
  if ADirPath = '' then
    Exit;
  CandCert := GPathCombine(ADirPath, ACertName);
  CandKey := GPathCombine(ADirPath, AKeyName);
  if GFileExists(CandCert) and GFileExists(CandKey) then
  begin
    ACertFile := GGetFullPath(CandCert);
    AKeyFile := GGetFullPath(CandKey);
    Result := True;
  end;
end;

function ResolveOpenSslCertAndKeyFiles(const AStoreName, ASubjectName: string; var ACertFile, AKeyFile: string): Boolean;
var
  ExeDir: string;
  CurDir: string;
  ResolvedCert: string;
  ResolvedKey: string;
  StoreDirExe: string;
  StoreDirCur: string;
  IsDefaultStore: Boolean;
  IsStandardSubject: Boolean;
  CandDirs: array[0..3] of string;
  I: Integer;
begin
  Result := False;
  ExeDir := ExcludeTrailingPathDelimiter(GExtractFilePath(GParamStr(0)));
  CurDir := ExcludeTrailingPathDelimiter(GGetCurrentDir);

  if ACertFile = '' then
    ACertFile := GetConfiguredTlsCertFile;
  if AKeyFile = '' then
    AKeyFile := GetConfiguredTlsKeyFile;

  if (ACertFile <> '') or (AKeyFile <> '') then
  begin
    if (ACertFile = '') or (AKeyFile = '') then
      Exit(False);
    ResolvedCert := ResolveExistingFilePath(ACertFile, ExeDir);
    ResolvedKey := ResolveExistingFilePath(AKeyFile, ExeDir);
    if (ResolvedCert <> '') and (ResolvedKey <> '') then
    begin
      ACertFile := ResolvedCert;
      AKeyFile := ResolvedKey;
      Exit(True);
    end;
    Exit(False);
  end;

  IsDefaultStore := (AStoreName = '') or
                    GSameTextASCII(AStoreName, 'GHttpsIOCPSvr') or
                    GSameTextASCII(AStoreName, 'My') or
                    GSameTextASCII(AStoreName, 'GMcpSvr');

  if not IsDefaultStore then
  begin
    if ExeDir <> '' then
    begin
      StoreDirExe := GPathCombine(GPathCombine(ExeDir, 'certs'), AStoreName);
      if (ASubjectName <> '') and (not GSameTextASCII(ASubjectName, 'localhost')) then
      begin
        if TryCertKeyPairInDir(StoreDirExe, ASubjectName + '.crt', ASubjectName + '.key', ACertFile, AKeyFile) then
          Exit(True);
      end;
      if TryCertKeyPairInDir(StoreDirExe, 'server.crt', 'server.key', ACertFile, AKeyFile) then
        Exit(True);
    end
    else if CurDir <> '' then
    begin
      StoreDirCur := GPathCombine(GPathCombine(CurDir, 'certs'), AStoreName);
      if (ASubjectName <> '') and (not GSameTextASCII(ASubjectName, 'localhost')) then
      begin
        if TryCertKeyPairInDir(StoreDirCur, ASubjectName + '.crt', ASubjectName + '.key', ACertFile, AKeyFile) then
          Exit(True);
      end;
      if TryCertKeyPairInDir(StoreDirCur, 'server.crt', 'server.key', ACertFile, AKeyFile) then
        Exit(True);
    end;
    Exit(False);
  end;

  IsStandardSubject := (ASubjectName = '') or
                       GSameTextASCII(ASubjectName, 'localhost') or
                       GSameTextASCII(ASubjectName, '::1') or
                       IsIpv4AddressText(ASubjectName);

  if not IsStandardSubject then
  begin
    if ExeDir <> '' then
    begin
      if TryCertKeyPairInDir(GPathCombine(ExeDir, 'certs'), ASubjectName + '.crt', ASubjectName + '.key', ACertFile, AKeyFile) then
        Exit(True);
      if TryCertKeyPairInDir(ExeDir, ASubjectName + '.crt', ASubjectName + '.key', ACertFile, AKeyFile) then
        Exit(True);
    end
    else if CurDir <> '' then
    begin
      if TryCertKeyPairInDir(GPathCombine(CurDir, 'certs'), ASubjectName + '.crt', ASubjectName + '.key', ACertFile, AKeyFile) then
        Exit(True);
      if TryCertKeyPairInDir(CurDir, ASubjectName + '.crt', ASubjectName + '.key', ACertFile, AKeyFile) then
        Exit(True);
    end;
    Exit(False);
  end;

  if GSameTextASCII(AStoreName, 'GMcpSvr') then
  begin
    if ExeDir <> '' then
    begin
      if TryCertKeyPairInDir(GPathCombine(ExeDir, 'certs'), 'mcp_server.crt', 'mcp_server.key', ACertFile, AKeyFile) then
        Exit(True);
      if TryCertKeyPairInDir(ExeDir, 'mcp_server.crt', 'mcp_server.key', ACertFile, AKeyFile) then
        Exit(True);
    end
    else if CurDir <> '' then
    begin
      if TryCertKeyPairInDir(GPathCombine(CurDir, 'certs'), 'mcp_server.crt', 'mcp_server.key', ACertFile, AKeyFile) then
        Exit(True);
      if TryCertKeyPairInDir(CurDir, 'mcp_server.crt', 'mcp_server.key', ACertFile, AKeyFile) then
        Exit(True);
    end;
  end;

  if ExeDir <> '' then
  begin
    CandDirs[0] := GPathCombine(ExeDir, 'certs');
    CandDirs[1] := ExeDir;
    CandDirs[2] := GPathCombine(ExeDir, 'cercts_server');
    CandDirs[3] := GPathCombine(ExeDir, 'server_certificates');
    for I := 0 to 3 do
    begin
      if TryCertKeyPairInDir(CandDirs[I], 'server.crt', 'server.key', ACertFile, AKeyFile) then
        Exit(True);
      if TryCertKeyPairInDir(CandDirs[I], 'localhost.crt', 'localhost.key', ACertFile, AKeyFile) then
        Exit(True);
    end;
  end
  else if CurDir <> '' then
  begin
    if TryCertKeyPairInDir(GPathCombine(CurDir, 'certs'), 'server.crt', 'server.key', ACertFile, AKeyFile) then
      Exit(True);
    if TryCertKeyPairInDir(CurDir, 'server.crt', 'server.key', ACertFile, AKeyFile) then
      Exit(True);
  end;
end;

function FastRawBytesEquals(P1, P2: PByte; Len: Integer): Boolean;
var
  Remaining: Integer;
begin
  if Len <= 0 then
    Exit(Len = 0);
  if (P1 = nil) or (P2 = nil) then
    Exit(False);
  if P1 = P2 then
    Exit(True);
  Remaining := Len;
  while Remaining >= 8 do
  begin
    if PUInt64(P1)^ <> PUInt64(P2)^ then
      Exit(False);
    Inc(P1, 8);
    Inc(P2, 8);
    Dec(Remaining, 8);
  end;
  if Remaining >= 4 then
  begin
    if PCardinal(P1)^ <> PCardinal(P2)^ then
      Exit(False);
    Inc(P1, 4);
    Inc(P2, 4);
    Dec(Remaining, 4);
  end;
  if Remaining >= 2 then
  begin
    if PWord(P1)^ <> PWord(P2)^ then
      Exit(False);
    Inc(P1, 2);
    Inc(P2, 2);
    Dec(Remaining, 2);
  end;
  if Remaining = 1 then
  begin
    if P1^ <> P2^ then
      Exit(False);
  end;
  Result := True;
end;

function FastRawPathEquals(const APathRaw: RawByteString; APtr: PByte; ALen: Integer): Boolean;
begin
  if Length(APathRaw) <> ALen then
    Exit(False);
  if ALen = 0 then
    Exit(True);
  Result := FastRawBytesEquals(PByte(PAnsiChar(APathRaw)), APtr, ALen);
end;

{$IFOPT Q+}{$DEFINE HAD_Q_SWAR}{$Q-}{$ENDIF}
{$IFOPT R+}{$DEFINE HAD_R_SWAR}{$R-}{$ENDIF}
function FastFindByte(P: PByte; Size: Integer; TargetByte: Byte): Integer;
var
  I: Integer;
  J: Integer;
  Limit8: Integer;
  Mask: UInt64;
  Word64: UInt64;
  XorVal: UInt64;
  HasMatch: UInt64;
begin
  Result := -1;
  if (P = nil) or (Size <= 0) then
    Exit;
  Mask := UInt64(TargetByte) * UInt64($0101010101010101);
  I := 0;
  Limit8 := Size - 8;
  while I <= Limit8 do
  begin
    Word64 := PUInt64(P + I)^;
    XorVal := Word64 xor Mask;
    HasMatch := (XorVal - UInt64($0101010101010101)) and (not XorVal) and UInt64($8080808080808080);
    if HasMatch <> 0 then
    begin
      for J := I to I + 7 do
      begin
        if P[J] = TargetByte then
          Exit(J);
      end;
    end;
    Inc(I, 8);
  end;
  while I < Size do
  begin
    if P[I] = TargetByte then
      Exit(I);
    Inc(I);
  end;
end;

function FastFindPattern4(P: PByte; Size: Integer; Pattern: Cardinal): Integer;
var
  I: Integer;
  J: Integer;
  Limit8: Integer;
  FirstByte: Byte;
  Mask: UInt64;
  Word64: UInt64;
  XorVal: UInt64;
  HasMatch: UInt64;
begin
  Result := -1;
  if (P = nil) or (Size < 4) then
    Exit;
  FirstByte := Byte(Pattern and $FF);
  Mask := UInt64(FirstByte) * UInt64($0101010101010101);
  I := 0;
  Limit8 := Size - 11;
  while I <= Limit8 do
  begin
    Word64 := PUInt64(P + I)^;
    XorVal := Word64 xor Mask;
    HasMatch := (XorVal - UInt64($0101010101010101)) and (not XorVal) and UInt64($8080808080808080);
    if HasMatch <> 0 then
    begin
      for J := I to I + 7 do
      begin
        if PCardinal(P + J)^ = Pattern then
          Exit(J);
      end;
    end;
    Inc(I, 8);
  end;
  while I <= Size - 4 do
  begin
    if PCardinal(P + I)^ = Pattern then
      Exit(I);
    Inc(I);
  end;
end;
{$IFDEF HAD_R_SWAR}{$R+}{$UNDEF HAD_R_SWAR}{$ENDIF}
{$IFDEF HAD_Q_SWAR}{$Q+}{$UNDEF HAD_Q_SWAR}{$ENDIF}

initialization
  GAppendFileLock := TCriticalSection.Create;

finalization
  GAppendFileLock.Free;
  GAppendFileLock := nil;

end.
