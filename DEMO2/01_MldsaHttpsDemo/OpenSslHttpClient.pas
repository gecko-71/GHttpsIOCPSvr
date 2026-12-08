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

unit OpenSslHttpClient;

interface

uses
  System.SysUtils,
  System.Types,
  System.Classes,
  System.Generics.Collections,
  System.Net.URLClient,
  System.Net.HttpClient,
  Winapi.Windows,
  Winapi.WinSock2;

type
  TOpenSslSigAlg = (osaAny, osaMlDsa44, osaMlDsa65, osaMlDsa87);
  TOpenSslGroup = (ogDefault, ogX25519MlKem768);

  TOpenSslHTTPRequest = class(THTTPRequest)
  private
    FReqHeaders: TNetHeaders;
  protected
    procedure DoPrepare; override;
  public
    function GetHeaders: TNetHeaders; override;
    function GetHeaderValue(const AName: string): string; override;
    procedure SetHeaderValue(const AName, AValue: string); override;
    procedure AddHeader(const AName, AValue: string); override;
    function RemoveHeader(const AName: string): Boolean; override;
  end;

  TOpenSslHTTPResponse = class(THTTPResponse)
  private
    FStatusCode: Integer;
    FStatusText: string;
    FVersion: THTTPProtocolVersion;
    FBodyBytes: TBytes;
  protected
    procedure DoReadData(const AStream: TStream); override;
  public
    function GetHeaders: TNetHeaders; override;
    function GetStatusCode: Integer; override;
    function GetStatusText: string; override;
    function GetVersion: THTTPProtocolVersion; override;
    procedure SetRawResponse(const AStatusLine: string; const AHeaders: TNetHeaders; const ABody: TBytes);
  end;

  TOpenSslHTTPClient = class(THTTPClient)
  private
    FSigAlg: TOpenSslSigAlg;
    FKeyGroup: TOpenSslGroup;
    FLastTlsVersion: string;
    FLastGroup: string;
    FLastPeerSigAlg: string;
  protected
    procedure DoGetClientCertificates(const ARequest: THTTPRequest; const ACertificateList: TList<TCertificate>); override;
    function DoClientCertificateAccepted(const ARequest: THTTPRequest; const AnIndex: Integer): Boolean; override;
    function DoGetSSLCertificateFromServer(const ARequest: THTTPRequest): TCertificate; override;
    procedure DoServerCertificateAccepted(const ARequest: THTTPRequest); override;
    function DoExecuteRequest(const ARequest: THTTPRequest; var AResponse: THTTPResponse;
      const AContentStream: TStream): THTTPClient.TExecutionResult; override;
    function DoSetCredential(AnAuthTargetType: TAuthTargetType; const ARequest: THTTPRequest;
      const ACredential: TCredentialsStorage.TCredential): Boolean; override;
    function DoProcessStatus(const ARequest: IHTTPRequest; const AResponse: IHTTPResponse): Boolean; override;
    function DoGetResponseInstance(const AContext: TObject; const AProc: TProc;
      const AsyncCallback: TAsyncCallback; const AsyncCallbackEvent: TAsyncCallbackEvent;
      const ARequest: IURLRequest; const AContentStream: TStream): IAsyncResult; override;
    function DoGetHTTPRequestInstance(const AClient: THTTPClient; const ARequestMethod: string;
      const AURI: TURI): IHTTPRequest; override;
    class function CreateInstance: TURLClient; override;
  public
    constructor Create;
    property SigAlg: TOpenSslSigAlg read FSigAlg write FSigAlg;
    property KeyGroup: TOpenSslGroup read FKeyGroup write FKeyGroup;
    property LastTlsVersion: string read FLastTlsVersion;
    property LastGroup: string read FLastGroup;
    property LastPeerSigAlg: string read FLastPeerSigAlg;
  end;

implementation

const
  SSL_CTRL_SET_GROUPS_LIST = 92;
  SSL_CTRL_SET_SIGALGS_LIST = 98;
  SSL_CTRL_GET_NEGOTIATED_GROUP = 134;
  SIGALG_NAMES: array[TOpenSslSigAlg] of string = ('', 'mldsa44', 'mldsa65', 'mldsa87');
  GROUP_NAMES: array[TOpenSslGroup] of string = ('', 'X25519MLKEM768:X25519:prime256v1');

type
  TOpenSslApi = record
    Lib: HMODULE;
    CryptoLib: HMODULE;
    TlsClientMethod: function: Pointer; cdecl;
    SslCtxNew: function(Meth: Pointer): Pointer; cdecl;
    SslCtxFree: procedure(Ctx: Pointer); cdecl;
    SslCtxCtrl: function(Ctx: Pointer; Cmd: Integer; Larg: NativeInt; Parg: Pointer): NativeInt; cdecl;
    SslNew: function(Ctx: Pointer): Pointer; cdecl;
    SslFree: procedure(Ssl: Pointer); cdecl;
    SslSetFd: function(Ssl: Pointer; Fd: Integer): Integer; cdecl;
    SslConnect: function(Ssl: Pointer): Integer; cdecl;
    SslWrite: function(Ssl: Pointer; Buf: Pointer; Num: Integer): Integer; cdecl;
    SslRead: function(Ssl: Pointer; Buf: Pointer; Num: Integer): Integer; cdecl;
    SslShutdown: function(Ssl: Pointer): Integer; cdecl;
    SslGetVersion: function(Ssl: Pointer): PAnsiChar; cdecl;
    SslCtrl: function(Ssl: Pointer; Cmd: Integer; Larg: NativeInt; Parg: Pointer): NativeInt; cdecl;
    SslGroupToName: function(Ssl: Pointer; Id: Integer): PAnsiChar; cdecl;
    SslGet1PeerCert: function(Ssl: Pointer): Pointer; cdecl;
    X509Free: procedure(X: Pointer); cdecl;
    X509Get0Pubkey: function(X: Pointer): Pointer; cdecl;
    EvpPkeyGet0TypeName: function(PKey: Pointer): PAnsiChar; cdecl;
  end;

function LoadOpenSslApi(out AApi: TOpenSslApi): Boolean;
var
  ExeDir: string;
begin
  FillChar(AApi, SizeOf(AApi), 0);
  ExeDir := ExtractFilePath(ParamStr(0));
  AApi.CryptoLib := LoadLibrary(PChar(ExeDir + 'libcrypto-3-x64.dll'));
  if AApi.CryptoLib = 0 then
    AApi.CryptoLib := LoadLibrary('libcrypto-3-x64.dll');
  AApi.Lib := LoadLibrary(PChar(ExeDir + 'libssl-3-x64.dll'));
  if AApi.Lib = 0 then
    AApi.Lib := LoadLibrary('libssl-3-x64.dll');
  if (AApi.Lib = 0) or (AApi.CryptoLib = 0) then
  begin
    if AApi.Lib <> 0 then
      FreeLibrary(AApi.Lib);
    if AApi.CryptoLib <> 0 then
      FreeLibrary(AApi.CryptoLib);
    AApi.Lib := 0;
    AApi.CryptoLib := 0;
    Exit(False);
  end;
  @AApi.TlsClientMethod := GetProcAddress(AApi.Lib, 'TLS_client_method');
  @AApi.SslCtxNew := GetProcAddress(AApi.Lib, 'SSL_CTX_new');
  @AApi.SslCtxFree := GetProcAddress(AApi.Lib, 'SSL_CTX_free');
  @AApi.SslCtxCtrl := GetProcAddress(AApi.Lib, 'SSL_CTX_ctrl');
  @AApi.SslNew := GetProcAddress(AApi.Lib, 'SSL_new');
  @AApi.SslFree := GetProcAddress(AApi.Lib, 'SSL_free');
  @AApi.SslSetFd := GetProcAddress(AApi.Lib, 'SSL_set_fd');
  @AApi.SslConnect := GetProcAddress(AApi.Lib, 'SSL_connect');
  @AApi.SslWrite := GetProcAddress(AApi.Lib, 'SSL_write');
  @AApi.SslRead := GetProcAddress(AApi.Lib, 'SSL_read');
  @AApi.SslShutdown := GetProcAddress(AApi.Lib, 'SSL_shutdown');
  @AApi.SslGetVersion := GetProcAddress(AApi.Lib, 'SSL_get_version');
  @AApi.SslCtrl := GetProcAddress(AApi.Lib, 'SSL_ctrl');
  @AApi.SslGroupToName := GetProcAddress(AApi.Lib, 'SSL_group_to_name');
  @AApi.SslGet1PeerCert := GetProcAddress(AApi.Lib, 'SSL_get1_peer_certificate');
  @AApi.X509Free := GetProcAddress(AApi.CryptoLib, 'X509_free');
  @AApi.X509Get0Pubkey := GetProcAddress(AApi.CryptoLib, 'X509_get0_pubkey');
  @AApi.EvpPkeyGet0TypeName := GetProcAddress(AApi.CryptoLib, 'EVP_PKEY_get0_type_name');
  Result := Assigned(AApi.TlsClientMethod) and Assigned(AApi.SslCtxNew) and
    Assigned(AApi.SslNew) and Assigned(AApi.SslSetFd) and
    Assigned(AApi.SslConnect) and Assigned(AApi.SslWrite) and Assigned(AApi.SslRead);
  if not Result then
  begin
    FreeLibrary(AApi.Lib);
    FreeLibrary(AApi.CryptoLib);
    AApi.Lib := 0;
    AApi.CryptoLib := 0;
  end;
end;

function ConnectTcpSocket(const AHost: string; APort: Word): TSocket;
var
  Addr: TSockAddrIn;
  HostAnsi: AnsiString;
begin
  Result := Winapi.WinSock2.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if Result = INVALID_SOCKET then
    Exit;
  FillChar(Addr, SizeOf(Addr), 0);
  Addr.sin_family := AF_INET;
  Addr.sin_port := htons(APort);
  HostAnsi := AnsiString(AHost);
  Addr.sin_addr.S_addr := inet_addr(PAnsiChar(HostAnsi));
  if Winapi.WinSock2.connect(Result, TSockAddr(Addr), SizeOf(Addr)) <> 0 then
  begin
    closesocket(Result);
    Result := INVALID_SOCKET;
  end;
end;

function BuildRawHttpPayload(const ARequest: IHTTPRequest): TBytes;
var
  ReqPath: string;
  ReqText: string;
  Hdr: TNameValuePair;
  HeadBytes: TBytes;
  SrcBytes: TBytes;
  SrcPos: Int64;
begin
  ReqPath := ARequest.URL.Path;
  if ReqPath = '' then
    ReqPath := '/';
  if ARequest.URL.Query <> '' then
    ReqPath := ReqPath + '?' + ARequest.URL.Query;
  ReqText := ARequest.MethodString + ' ' + ReqPath + ' HTTP/1.1' + #13#10 +
    'Host: ' + ARequest.URL.Host + #13#10 +
    'Connection: close' + #13#10;
  for Hdr in ARequest.GetHeaders do
    ReqText := ReqText + Hdr.Name + ': ' + Hdr.Value + #13#10;
  SetLength(SrcBytes, 0);
  if (ARequest.SourceStream <> nil) and (ARequest.SourceStream.Size > ARequest.SourceStream.Position) then
  begin
    SetLength(SrcBytes, ARequest.SourceStream.Size - ARequest.SourceStream.Position);
    SrcPos := ARequest.SourceStream.Position;
    ARequest.SourceStream.ReadBuffer(SrcBytes[0], Length(SrcBytes));
    ARequest.SourceStream.Position := SrcPos;
    ReqText := ReqText + 'Content-Length: ' + IntToStr(Length(SrcBytes)) + #13#10;
  end;
  ReqText := ReqText + #13#10;
  HeadBytes := TEncoding.UTF8.GetBytes(ReqText);
  SetLength(Result, Length(HeadBytes) + Length(SrcBytes));
  if Length(HeadBytes) > 0 then
    Move(HeadBytes[0], Result[0], Length(HeadBytes));
  if Length(SrcBytes) > 0 then
    Move(SrcBytes[0], Result[Length(HeadBytes)], Length(SrcBytes));
end;

function ParseRawHttpResponse(const ARawBytes: TBytes; out AStatusLine: string;
  out AHeaders: TNetHeaders; out ABody: TBytes): Boolean;
var
  RawStr: string;
  SepPos: Integer;
  Lines: TArray<string>;
  I: Integer;
  ColonPos: Integer;
  Idx: Integer;
  BodyLen: Integer;
begin
  Result := False;
  RawStr := TEncoding.UTF8.GetString(ARawBytes);
  SepPos := Pos(#13#10#13#10, RawStr);
  if SepPos <= 0 then
    Exit;
  Lines := Copy(RawStr, 1, SepPos - 1).Split([#13#10]);
  if Length(Lines) = 0 then
    Exit;
  AStatusLine := Lines[0];
  SetLength(AHeaders, 0);
  for I := 1 to High(Lines) do
  begin
    ColonPos := Pos(':', Lines[I]);
    if ColonPos > 0 then
    begin
      Idx := Length(AHeaders);
      SetLength(AHeaders, Idx + 1);
      AHeaders[Idx].Name := Trim(Copy(Lines[I], 1, ColonPos - 1));
      AHeaders[Idx].Value := Trim(Copy(Lines[I], ColonPos + 1, MaxInt));
    end;
  end;
  BodyLen := Length(ARawBytes) - (SepPos + 3);
  if BodyLen > 0 then
  begin
    SetLength(ABody, BodyLen);
    Move(ARawBytes[SepPos + 3], ABody[0], BodyLen);
  end
  else
    SetLength(ABody, 0);
  Result := True;
end;

function ExchangeOverOpenSsl(const AApi: TOpenSslApi; ASock: TSocket;
  const ASigAlgs, AGroups: string; const AReqBytes: TBytes; out ARawResp: TBytes;
  out ATlsVer, AGroup, APeerSigAlg: string): Boolean;
var
  Ctx: Pointer;
  Ssl: Pointer;
  RawStream: TMemoryStream;
  Buf: array[0..4095] of Byte;
  N: Integer;
  SigAnsi: AnsiString;
  GrpAnsi: AnsiString;
  GrpId: Integer;
  PName: PAnsiChar;
  PeerCert: Pointer;
  PKey: Pointer;
begin
  Result := False;
  SetLength(ARawResp, 0);
  ATlsVer := 'unknown';
  AGroup := 'unknown';
  APeerSigAlg := 'unknown';
  Ctx := AApi.SslCtxNew(AApi.TlsClientMethod);
  if Ctx = nil then
    Exit;
  Ssl := nil;
  RawStream := TMemoryStream.Create;
  try
    if Assigned(AApi.SslCtxCtrl) then
    begin
      if ASigAlgs <> '' then
      begin
        SigAnsi := AnsiString(ASigAlgs);
        if AApi.SslCtxCtrl(Ctx, SSL_CTRL_SET_SIGALGS_LIST, 0, PAnsiChar(SigAnsi)) <> 1 then
          Exit;
      end;
      if AGroups <> '' then
      begin
        GrpAnsi := AnsiString(AGroups);
        if AApi.SslCtxCtrl(Ctx, SSL_CTRL_SET_GROUPS_LIST, 0, PAnsiChar(GrpAnsi)) <> 1 then
          Exit;
      end;
    end;
    Ssl := AApi.SslNew(Ctx);
    if Ssl = nil then
      Exit;
    AApi.SslSetFd(Ssl, Integer(ASock));
    if AApi.SslConnect(Ssl) <> 1 then
      Exit;
    if (Length(AReqBytes) > 0) and (AApi.SslWrite(Ssl, @AReqBytes[0], Length(AReqBytes)) <= 0) then
      Exit;
    while True do
    begin
      N := AApi.SslRead(Ssl, @Buf[0], SizeOf(Buf));
      if N <= 0 then
        Break;
      RawStream.WriteBuffer(Buf[0], N);
    end;
    if Assigned(AApi.SslGetVersion) then
      ATlsVer := string(UTF8ToString(AApi.SslGetVersion(Ssl)));
    if Assigned(AApi.SslCtrl) and Assigned(AApi.SslGroupToName) then
    begin
      GrpId := Integer(AApi.SslCtrl(Ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, nil));
      if GrpId > 0 then
      begin
        PName := AApi.SslGroupToName(Ssl, GrpId);
        if PName <> nil then
          AGroup := string(UTF8ToString(PName));
      end;
    end;
    if Assigned(AApi.SslGet1PeerCert) and Assigned(AApi.X509Get0Pubkey) and
       Assigned(AApi.EvpPkeyGet0TypeName) and Assigned(AApi.X509Free) then
    begin
      PeerCert := AApi.SslGet1PeerCert(Ssl);
      if PeerCert <> nil then
      begin
        try
          PKey := AApi.X509Get0Pubkey(PeerCert);
          if PKey <> nil then
          begin
            PName := AApi.EvpPkeyGet0TypeName(PKey);
            if PName <> nil then
              APeerSigAlg := string(UTF8ToString(PName));
          end;
        finally
          AApi.X509Free(PeerCert);
        end;
      end;
    end;
    if Assigned(AApi.SslShutdown) then
      AApi.SslShutdown(Ssl);
    SetLength(ARawResp, RawStream.Size);
    if RawStream.Size > 0 then
    begin
      RawStream.Position := 0;
      RawStream.ReadBuffer(ARawResp[0], RawStream.Size);
    end;
    Result := Length(ARawResp) > 0;
  finally
    RawStream.Free;
    if (Ssl <> nil) and Assigned(AApi.SslFree) then
      AApi.SslFree(Ssl);
    if Assigned(AApi.SslCtxFree) then
      AApi.SslCtxFree(Ctx);
  end;
end;

procedure TOpenSslHTTPRequest.DoPrepare;
begin
end;

function TOpenSslHTTPRequest.GetHeaders: TNetHeaders;
begin
  Result := FReqHeaders;
end;

function TOpenSslHTTPRequest.GetHeaderValue(const AName: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(FReqHeaders) do
  begin
    if SameText(FReqHeaders[I].Name, AName) then
      Exit(FReqHeaders[I].Value);
  end;
end;

procedure TOpenSslHTTPRequest.SetHeaderValue(const AName, AValue: string);
var
  I: Integer;
begin
  for I := 0 to High(FReqHeaders) do
  begin
    if SameText(FReqHeaders[I].Name, AName) then
    begin
      FReqHeaders[I].Value := AValue;
      Exit;
    end;
  end;
  AddHeader(AName, AValue);
end;

procedure TOpenSslHTTPRequest.AddHeader(const AName, AValue: string);
var
  Len: Integer;
begin
  Len := Length(FReqHeaders);
  SetLength(FReqHeaders, Len + 1);
  FReqHeaders[Len].Name := AName;
  FReqHeaders[Len].Value := AValue;
end;

function TOpenSslHTTPRequest.RemoveHeader(const AName: string): Boolean;
var
  I: Integer;
  J: Integer;
begin
  Result := False;
  for I := 0 to High(FReqHeaders) do
  begin
    if SameText(FReqHeaders[I].Name, AName) then
    begin
      for J := I to High(FReqHeaders) - 1 do
        FReqHeaders[J] := FReqHeaders[J + 1];
      SetLength(FReqHeaders, Length(FReqHeaders) - 1);
      Exit(True);
    end;
  end;
end;

procedure TOpenSslHTTPResponse.DoReadData(const AStream: TStream);
begin
  if (AStream <> nil) and (Length(FBodyBytes) > 0) then
    AStream.WriteBuffer(FBodyBytes[0], Length(FBodyBytes));
end;

function TOpenSslHTTPResponse.GetHeaders: TNetHeaders;
begin
  Result := FHeaders;
end;

function TOpenSslHTTPResponse.GetStatusCode: Integer;
begin
  Result := FStatusCode;
end;

function TOpenSslHTTPResponse.GetStatusText: string;
begin
  Result := FStatusText;
end;

function TOpenSslHTTPResponse.GetVersion: THTTPProtocolVersion;
begin
  Result := FVersion;
end;

procedure TOpenSslHTTPResponse.SetRawResponse(const AStatusLine: string; const AHeaders: TNetHeaders; const ABody: TBytes);
var
  P1: Integer;
  P2: Integer;
  Rest: string;
begin
  FVersion := THTTPProtocolVersion.HTTP_1_1;
  if Pos('HTTP/1.0', AStatusLine) = 1 then
    FVersion := THTTPProtocolVersion.HTTP_1_0;
  FStatusCode := 0;
  FStatusText := '';
  P1 := Pos(' ', AStatusLine);
  if P1 > 0 then
  begin
    Rest := Trim(Copy(AStatusLine, P1 + 1, MaxInt));
    P2 := Pos(' ', Rest);
    if P2 > 0 then
    begin
      FStatusCode := StrToIntDef(Copy(Rest, 1, P2 - 1), 0);
      FStatusText := Trim(Copy(Rest, P2 + 1, MaxInt));
    end
    else
      FStatusCode := StrToIntDef(Rest, 0);
  end;
  FHeaders := AHeaders;
  FBodyBytes := ABody;
end;

constructor TOpenSslHTTPClient.Create;
begin
  inherited Initializer;
  FSigAlg := osaAny;
  FKeyGroup := ogDefault;
end;

class function TOpenSslHTTPClient.CreateInstance: TURLClient;
begin
  Result := TOpenSslHTTPClient.Create;
end;

procedure TOpenSslHTTPClient.DoGetClientCertificates(const ARequest: THTTPRequest; const ACertificateList: TList<TCertificate>);
begin
end;

function TOpenSslHTTPClient.DoClientCertificateAccepted(const ARequest: THTTPRequest; const AnIndex: Integer): Boolean;
begin
  Result := True;
end;

function TOpenSslHTTPClient.DoGetSSLCertificateFromServer(const ARequest: THTTPRequest): TCertificate;
begin
  Result := Default(TCertificate);
end;

procedure TOpenSslHTTPClient.DoServerCertificateAccepted(const ARequest: THTTPRequest);
begin
end;

function TOpenSslHTTPClient.DoSetCredential(AnAuthTargetType: TAuthTargetType; const ARequest: THTTPRequest;
  const ACredential: TCredentialsStorage.TCredential): Boolean;
begin
  Result := False;
end;

function TOpenSslHTTPClient.DoProcessStatus(const ARequest: IHTTPRequest; const AResponse: IHTTPResponse): Boolean;
begin
  Result := False;
end;

function TOpenSslHTTPClient.DoGetResponseInstance(const AContext: TObject; const AProc: TProc;
  const AsyncCallback: TAsyncCallback; const AsyncCallbackEvent: TAsyncCallbackEvent;
  const ARequest: IURLRequest; const AContentStream: TStream): IAsyncResult;
begin
  Result := TOpenSslHTTPResponse.Create(AContext, AProc, AsyncCallback, AsyncCallbackEvent,
    ARequest as TOpenSslHTTPRequest, AContentStream);
end;

function TOpenSslHTTPClient.DoGetHTTPRequestInstance(const AClient: THTTPClient; const ARequestMethod: string;
  const AURI: TURI): IHTTPRequest;
begin
  Result := TOpenSslHTTPRequest.Create(AClient, ARequestMethod, AURI);
end;

function TOpenSslHTTPClient.DoExecuteRequest(const ARequest: THTTPRequest; var AResponse: THTTPResponse;
  const AContentStream: TStream): THTTPClient.TExecutionResult;
var
  Api: TOpenSslApi;
  Wsa: TWSAData;
  Sock: TSocket;
  ReqIntf: IHTTPRequest;
  ReqBytes: TBytes;
  RawResp: TBytes;
  StatusLine: string;
  ParsedHeaders: TNetHeaders;
  BodyBytes: TBytes;
begin
  Result := THTTPClient.TExecutionResult.UnknownError;
  if not LoadOpenSslApi(Api) then
    Exit;
  try
    if WSAStartup(MAKEWORD(2, 2), Wsa) <> 0 then
      Exit;
    Sock := INVALID_SOCKET;
    try
      ReqIntf := ARequest as IHTTPRequest;
      Sock := ConnectTcpSocket(ReqIntf.URL.Host, Word(ReqIntf.URL.Port));
      if Sock = INVALID_SOCKET then
        Exit;
      ReqBytes := BuildRawHttpPayload(ReqIntf);
      if not ExchangeOverOpenSsl(Api, Sock, SIGALG_NAMES[FSigAlg], GROUP_NAMES[FKeyGroup],
        ReqBytes, RawResp, FLastTlsVersion, FLastGroup, FLastPeerSigAlg) then
        Exit;
      if not ParseRawHttpResponse(RawResp, StatusLine, ParsedHeaders, BodyBytes) then
        Exit;
      if AResponse is TOpenSslHTTPResponse then
        TOpenSslHTTPResponse(AResponse).SetRawResponse(StatusLine, ParsedHeaders, BodyBytes);
      Result := THTTPClient.TExecutionResult.Success;
    finally
      if Sock <> INVALID_SOCKET then
        closesocket(Sock);
      WSACleanup;
    end;
  finally
    if Api.Lib <> 0 then
      FreeLibrary(Api.Lib);
    if Api.CryptoLib <> 0 then
      FreeLibrary(Api.CryptoLib);
  end;
end;

initialization
  TURLSchemes.UnRegisterURLClientScheme('HTTP');
  TURLSchemes.UnRegisterURLClientScheme('HTTPS');
  TURLSchemes.RegisterURLClientScheme(TOpenSslHTTPClient, 'HTTP');
  TURLSchemes.RegisterURLClientScheme(TOpenSslHTTPClient, 'HTTPS');

finalization
  TURLSchemes.UnRegisterURLClientScheme('HTTP');
  TURLSchemes.UnRegisterURLClientScheme('HTTPS');

end.
