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

unit GSec.Jwt;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  Classes,
  Generics.Collections,
  GSec.Types,
  GSec.OpenSsl;

type
  TGSecJwtEngine = class
  private
    FKeys: TDictionary<string, TGSecJwtKeyEntry>;
    FJtiCache: TDictionary<string, Int64>;
    FMaxJtiEntries: Integer;
    procedure PruneExpiredJti(ANowUnix: Int64);
  public
    constructor Create;
    destructor Destroy; override;
    procedure AddKey(const AEntry: TGSecJwtKeyEntry);
    procedure ClearKeys;
    function SignToken(const AKid: string; const APayloadJson: string; out AError: string): string;
    function VerifyToken(const AToken: string; const AOptions: TGSecJwtVerifyOptions; ANowUnix: Int64): TGSecJwtVerifyResult;
  end;

function Base64UrlEncode(const AData: TBytes): string;
function Base64UrlDecodeStrict(const AInput: string; out AData: TBytes): Boolean;
function JwtAlgToStr(AAlg: TGSecJwtAlg): string;
function StrToJwtAlg(const AStr: string): TGSecJwtAlg;
function EcdsaDerToRaw64(const ADer: TBytes; out ARaw64: TBytes): Boolean;
function EcdsaRaw64ToDer(const ARaw64: TBytes; out ADer: TBytes): Boolean;
function ImportMlDsaPublicKeyFromAkpJwk(const AJwkJson: string; out AAlg: TGSecJwtAlg;
  out APublicKeyPem: string; out AError: string): Boolean;
function ImportMlDsaPrivateKeyFromAkpJwk(const AJwkJson: string; out AAlg: TGSecJwtAlg;
  out APrivateKeyPem: string; out APublicKeyPem: string; out AError: string): Boolean;
function ExportMlDsaToAkpJwk(AAlg: TGSecJwtAlg; const APrivateKeyPem, APublicKeyPem, AKid: string;
  AIncludePrivateSeed: Boolean; out AJwkJson: string; out AError: string): Boolean;
function VerifyJwsCompactWithPem(const AJwsToken: string; const APublicKeyPem: string;
  AExpectedAlg: TGSecJwtAlg; out APayloadBytes: TBytes; out AError: string): Boolean;

implementation

uses
  {$IFDEF FPC}
  fpjson,
  jsonparser;
  {$ELSE}
  JSON;
  {$ENDIF}

type
  {$IFDEF FPC}
  TJsonNode = TJSONData;
  {$ELSE}
  TJsonNode = TJSONValue;
  {$ENDIF}

function JsonFind(AObj: TJSONObject; const AName: string): TJsonNode;
begin
  {$IFDEF FPC}
  Result := AObj.Find(UTF8String(AName));
  {$ELSE}
  Result := AObj.GetValue(AName);
  {$ENDIF}
end;

function JsonTryGetStr(AObj: TJSONObject; const AName: string; out AVal: string): Boolean;
var
  Node: TJsonNode;
begin
  AVal := '';
  Result := False;
  Node := JsonFind(AObj, AName);
  if Node = nil then
    Exit;
  {$IFDEF FPC}
  if Node.JSONType = jtString then
  begin
    AVal := string(Node.AsString);
    Result := True;
  end;
  {$ELSE}
  if Node is TJSONString then
  begin
    AVal := TJSONString(Node).Value;
    Result := True;
  end;
  {$ENDIF}
end;

function JsonTryGetInt64(AObj: TJSONObject; const AName: string; out AVal: Int64): Boolean;
var
  Node: TJsonNode;
begin
  AVal := 0;
  Result := False;
  Node := JsonFind(AObj, AName);
  if Node = nil then
    Exit;
  {$IFDEF FPC}
  if Node.JSONType = jtNumber then
  begin
    AVal := Node.AsInt64;
    Result := True;
  end;
  {$ELSE}
  Result := AObj.TryGetValue<Int64>(AName, AVal);
  {$ENDIF}
end;

function JsonMatchesAudience(AObj: TJSONObject; const AExpectedAud: string): Boolean;
var
  Node: TJsonNode;
  Arr: TJSONArray;
  I: Integer;
begin
  Result := False;
  Node := JsonFind(AObj, 'aud');
  if Node = nil then
    Exit;
  {$IFDEF FPC}
  if Node.JSONType = jtString then
    Result := string(Node.AsString) = AExpectedAud
  else if Node.JSONType = jtArray then
  begin
    Arr := TJSONArray(Node);
    for I := 0 to Arr.Count - 1 do
    begin
      if (Arr.Items[I].JSONType = jtString) and (string(Arr.Items[I].AsString) = AExpectedAud) then
      begin
        Result := True;
        Exit;
      end;
    end;
  end;
  {$ELSE}
  if Node is TJSONString then
    Result := TJSONString(Node).Value = AExpectedAud
  else if Node is TJSONArray then
  begin
    Arr := TJSONArray(Node);
    for I := 0 to Arr.Count - 1 do
    begin
      if (Arr.Items[I] is TJSONString) and (TJSONString(Arr.Items[I]).Value = AExpectedAud) then
      begin
        Result := True;
        Exit;
      end;
    end;
  end;
  {$ENDIF}
end;

function JwtAlgToStr(AAlg: TGSecJwtAlg): string;
begin
  case AAlg of
    jaHS256: Result := 'HS256';
    jaHS384: Result := 'HS384';
    jaHS512: Result := 'HS512';
    jaES256: Result := 'ES256';
    jaEdDSA: Result := 'EdDSA';
    jaRS256: Result := 'RS256';
    jaMLDSA44: Result := 'ML-DSA-44';
    jaMLDSA65: Result := 'ML-DSA-65';
    jaMLDSA87: Result := 'ML-DSA-87';
  else
    Result := 'none';
  end;
end;

function StrToJwtAlg(const AStr: string): TGSecJwtAlg;
begin
  if AStr = 'HS256' then
    Result := jaHS256
  else if AStr = 'HS384' then
    Result := jaHS384
  else if AStr = 'HS512' then
    Result := jaHS512
  else if AStr = 'ES256' then
    Result := jaES256
  else if AStr = 'EdDSA' then
    Result := jaEdDSA
  else if AStr = 'RS256' then
    Result := jaRS256
  else if AStr = 'ML-DSA-44' then
    Result := jaMLDSA44
  else if AStr = 'ML-DSA-65' then
    Result := jaMLDSA65
  else if AStr = 'ML-DSA-87' then
    Result := jaMLDSA87
  else
    Result := jaNone;
end;

function Base64UrlEncode(const AData: TBytes): string;
const
  Alphabet: string = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
var
  I, Len, Triplet: Integer;
begin
  Result := '';
  Len := Length(AData);
  I := 0;
  while I < Len do
  begin
    Triplet := Integer(AData[I]) shl 16;
    if (I + 1) < Len then
      Triplet := Triplet or (Integer(AData[I + 1]) shl 8);
    if (I + 2) < Len then
      Triplet := Triplet or Integer(AData[I + 2]);

    Result := Result + Alphabet[((Triplet shr 18) and $3F) + 1];
    Result := Result + Alphabet[((Triplet shr 12) and $3F) + 1];
    if (I + 1) < Len then
      Result := Result + Alphabet[((Triplet shr 6) and $3F) + 1];
    if (I + 2) < Len then
      Result := Result + Alphabet[(Triplet and $3F) + 1];
    Inc(I, 3);
  end;
end;

function B64Val(C: Char): Integer;
begin
  if (C >= 'A') and (C <= 'Z') then
    Result := Ord(C) - Ord('A')
  else if (C >= 'a') and (C <= 'z') then
    Result := Ord(C) - Ord('a') + 26
  else if (C >= '0') and (C <= '9') then
    Result := Ord(C) - Ord('0') + 52
  else if C = '-' then
    Result := 62
  else if C = '_' then
    Result := 63
  else
    Result := -1;
end;

function Base64UrlDecodeStrict(const AInput: string; out AData: TBytes): Boolean;
var
  Len, I, OutIdx, Rem: Integer;
  V0, V1, V2, V3: Integer;
begin
  SetLength(AData, 0);
  Result := False;
  Len := Length(AInput);
  if Len = 0 then
  begin
    Result := True;
    Exit;
  end;
  Rem := Len mod 4;
  if Rem = 1 then
    Exit;

  SetLength(AData, (Len div 4) * 3 + 3);
  I := 1;
  OutIdx := 0;
  while I <= Len do
  begin
    V0 := B64Val(AInput[I]);
    V1 := B64Val(AInput[I + 1]);
    if (V0 < 0) or (V1 < 0) then
      Exit;

    if (I + 2) <= Len then
    begin
      V2 := B64Val(AInput[I + 2]);
      if V2 < 0 then
        Exit;
    end
    else
      V2 := -1;

    if (I + 3) <= Len then
    begin
      V3 := B64Val(AInput[I + 3]);
      if V3 < 0 then
        Exit;
    end
    else
      V3 := -1;

    if (V2 < 0) and ((V1 and $0F) <> 0) then
      Exit;
    if (V2 >= 0) and (V3 < 0) and ((V2 and $03) <> 0) then
      Exit;

    AData[OutIdx] := Byte((V0 shl 2) or (V1 shr 4));
    Inc(OutIdx);
    if V2 >= 0 then
    begin
      AData[OutIdx] := Byte(((V1 and $0F) shl 4) or (V2 shr 2));
      Inc(OutIdx);
    end;
    if V3 >= 0 then
    begin
      AData[OutIdx] := Byte(((V2 and $03) shl 6) or V3);
      Inc(OutIdx);
    end;
    Inc(I, 4);
  end;
  SetLength(AData, OutIdx);
  Result := True;
end;

function EcdsaDerToRaw64(const ADer: TBytes; out ARaw64: TBytes): Boolean;
var
  P: PByte;
  Sig: PECDSA_SIG;
  R, S: PBIGNUM;
begin
  Result := False;
  SetLength(ARaw64, 0);
  if (Length(ADer) = 0) or (not Assigned(OsslD2iEcdsaSig)) then
    Exit;
  P := @ADer[0];
  Sig := OsslD2iEcdsaSig(nil, @P, Length(ADer));
  if Sig = nil then
    Exit;
  try
    OsslEcdsaSigGet0(Sig, R, S);
    if (R = nil) or (S = nil) then
      Exit;
    if (OsslBnNumBits(R) > 256) or (OsslBnNumBits(S) > 256) then
      Exit;
    SetLength(ARaw64, 64);
    if OsslBnBn2Binpad(R, @ARaw64[0], 32) <> 32 then
      Exit;
    if OsslBnBn2Binpad(S, @ARaw64[32], 32) <> 32 then
      Exit;
    Result := True;
  finally
    OsslEcdsaSigFree(Sig);
  end;
end;

function EcdsaRaw64ToDer(const ARaw64: TBytes; out ADer: TBytes): Boolean;
var
  Sig: PECDSA_SIG;
  R, S: PBIGNUM;
  DerLen: Integer;
  P: PByte;
begin
  Result := False;
  SetLength(ADer, 0);
  if (Length(ARaw64) <> 64) or (not Assigned(OsslEcdsaSigNew)) then
    Exit;
  Sig := OsslEcdsaSigNew();
  if Sig = nil then
    Exit;
  R := OsslBnBin2Bn(@ARaw64[0], 32, nil);
  S := OsslBnBin2Bn(@ARaw64[32], 32, nil);
  if (R = nil) or (S = nil) or (OsslEcdsaSigSet0(Sig, R, S) <> 1) then
  begin
    OsslEcdsaSigFree(Sig);
    Exit;
  end;
  try
    DerLen := OsslI2dEcdsaSig(Sig, nil);
    if DerLen <= 0 then
      Exit;
    SetLength(ADer, DerLen);
    P := @ADer[0];
    if OsslI2dEcdsaSig(Sig, @P) <> DerLen then
      Exit;
    Result := True;
  finally
    OsslEcdsaSigFree(Sig);
  end;
end;

function LoadEvpPrivateKey(const APem: string): PEVP_PKEY;
var
  Utf8: TBytes;
  Bio: PBIO;
begin
  Result := nil;
  if APem = '' then
    Exit;
  Utf8 := TEncoding.UTF8.GetBytes(APem);
  Bio := OsslBioNewMemBuf(@Utf8[0], Length(Utf8));
  if Bio = nil then
    Exit;
  try
    Result := OsslPemReadBioPrivateKey(Bio, nil, nil, nil);
  finally
    OsslBioFree(Bio);
  end;
end;

function LoadEvpPublicKey(const APem: string): PEVP_PKEY;
var
  Utf8: TBytes;
  Bio: PBIO;
begin
  Result := nil;
  if APem = '' then
    Exit;
  Utf8 := TEncoding.UTF8.GetBytes(APem);
  Bio := OsslBioNewMemBuf(@Utf8[0], Length(Utf8));
  if Bio = nil then
    Exit;
  try
    Result := OsslPemReadBioPubKey(Bio, nil, nil, nil);
  finally
    OsslBioFree(Bio);
  end;
end;

function ValidateKeyMatchesAlg(PKey: PEVP_PKEY; AAlg: TGSecJwtAlg): Boolean;
var
  GroupBuf: array[0..63] of AnsiChar;
  GroupLen: csize_t;
  GroupStr: string;
begin
  Result := False;
  if PKey = nil then
    Exit;
  case AAlg of
    jaES256:
      begin
        if OsslEvpPkeyGetId(PKey) <> EVP_PKEY_EC then
          Exit;
        if Assigned(OsslEvpPkeyGetGroupName) then
        begin
          FillChar(GroupBuf, SizeOf(GroupBuf), 0);
          GroupLen := 0;
          if OsslEvpPkeyGetGroupName(PKey, @GroupBuf[0], SizeOf(GroupBuf), GroupLen) <> 1 then
            Exit;
          GroupStr := string(AnsiString(PAnsiChar(@GroupBuf[0])));
          if (GroupStr <> 'prime256v1') and (GroupStr <> 'P-256') then
            Exit;
        end;
        Result := True;
      end;
    jaEdDSA:
      Result := OsslEvpPkeyGetId(PKey) = EVP_PKEY_ED25519;
    jaRS256:
      Result := (OsslEvpPkeyGetId(PKey) = EVP_PKEY_RSA) and (OsslEvpPkeyGetBits(PKey) >= 2048);
    jaMLDSA44:
      Result := Assigned(OsslEvpPkeyIsA) and (OsslEvpPkeyIsA(PKey, 'ML-DSA-44') = 1);
    jaMLDSA65:
      Result := Assigned(OsslEvpPkeyIsA) and (OsslEvpPkeyIsA(PKey, 'ML-DSA-65') = 1);
    jaMLDSA87:
      Result := Assigned(OsslEvpPkeyIsA) and (OsslEvpPkeyIsA(PKey, 'ML-DSA-87') = 1);
  end;
end;

function HasDuplicateJsonKeys(const AJsonText: string): Boolean;
var
  I, Depth: Integer;
  InStr, Escaped: Boolean;
  CurrentKey: string;
  KeyStack: TList<TStringList>;
  TopKeys: TStringList;
begin
  Result := False;
  Depth := 0;
  InStr := False;
  Escaped := False;
  CurrentKey := '';
  KeyStack := TList<TStringList>.Create;
  try
    I := 1;
    while I <= Length(AJsonText) do
    begin
      if InStr then
      begin
        if Escaped then
          Escaped := False
        else if AJsonText[I] = '\' then
          Escaped := True
        else if AJsonText[I] = '"' then
        begin
          InStr := False;
          if (Depth > 0) and (I < Length(AJsonText)) then
          begin
            Inc(I);
            while (I <= Length(AJsonText)) and CharInSet(AJsonText[I], [' ', #9, #10, #13]) do
              Inc(I);
            if (I <= Length(AJsonText)) and (AJsonText[I] = ':') then
            begin
              TopKeys := KeyStack[KeyStack.Count - 1];
              if TopKeys.IndexOf(CurrentKey) >= 0 then
              begin
                Result := True;
                Exit;
              end;
              TopKeys.Add(CurrentKey);
            end;
            Continue;
          end;
        end
        else
          CurrentKey := CurrentKey + AJsonText[I];
      end
      else
      begin
        if AJsonText[I] = '"' then
        begin
          InStr := True;
          CurrentKey := '';
        end
        else if AJsonText[I] = '{' then
        begin
          Inc(Depth);
          TopKeys := TStringList.Create;
          TopKeys.CaseSensitive := True;
          KeyStack.Add(TopKeys);
        end
        else if AJsonText[I] = '}' then
        begin
          if Depth > 0 then
          begin
            Dec(Depth);
            KeyStack[KeyStack.Count - 1].Free;
            KeyStack.Delete(KeyStack.Count - 1);
          end;
        end;
      end;
      Inc(I);
    end;
  finally
    for I := 0 to KeyStack.Count - 1 do
      KeyStack[I].Free;
    KeyStack.Free;
  end;
end;

constructor TGSecJwtEngine.Create;
begin
  inherited Create;
  FKeys := TDictionary<string, TGSecJwtKeyEntry>.Create;
  FJtiCache := TDictionary<string, Int64>.Create;
  FMaxJtiEntries := 10000;
end;

destructor TGSecJwtEngine.Destroy;
begin
  FKeys.Free;
  FJtiCache.Free;
  inherited Destroy;
end;

procedure TGSecJwtEngine.AddKey(const AEntry: TGSecJwtKeyEntry);
begin
  FKeys.AddOrSetValue(AEntry.Kid, AEntry);
end;

procedure TGSecJwtEngine.ClearKeys;
begin
  FKeys.Clear;
  FJtiCache.Clear;
end;

procedure TGSecJwtEngine.PruneExpiredJti(ANowUnix: Int64);
var
  ToRemove: TList<string>;
  Pair: TPair<string, Int64>;
  K: string;
begin
  ToRemove := TList<string>.Create;
  try
    for Pair in FJtiCache do
    begin
      if Pair.Value <= ANowUnix then
        ToRemove.Add(Pair.Key);
    end;
    for K in ToRemove do
      FJtiCache.Remove(K);
  finally
    ToRemove.Free;
  end;
end;

function TGSecJwtEngine.SignToken(const AKid: string; const APayloadJson: string; out AError: string): string;
var
  OsslErr: string;
  Entry: TGSecJwtKeyEntry;
  HeaderJson: string;
  SigningInput: string;
  SigningBytes: TBytes;
  SigBytes: TBytes;
  Raw64: TBytes;
  Md: PEVP_MD;
  MdLen: Cardinal;
  PKey: PEVP_PKEY;
  MdCtx: PEVP_MD_CTX;
  SigLen: csize_t;
begin
  Result := '';
  AError := '';
  if not EnsureOpenSslLoaded(OsslErr) then
  begin
    AError := OsslErr;
    Exit;
  end;

  if not FKeys.TryGetValue(AKid, Entry) then
  begin
    AError := 'Unknown kid: ' + AKid;
    Exit;
  end;

  HeaderJson := Format('{"alg":"%s","typ":"JWT","kid":"%s"}', [JwtAlgToStr(Entry.Alg), Entry.Kid]);
  SigningInput := Base64UrlEncode(TEncoding.UTF8.GetBytes(HeaderJson)) + '.' +
    Base64UrlEncode(TEncoding.UTF8.GetBytes(APayloadJson));
  SigningBytes := TEncoding.UTF8.GetBytes(SigningInput);

  case Entry.Alg of
    jaHS256, jaHS384, jaHS512:
      begin
        if Entry.Alg = jaHS256 then
          Md := OsslEvpSha256()
        else if Entry.Alg = jaHS384 then
          Md := OsslEvpSha384()
        else
          Md := OsslEvpSha512();
        if Length(Entry.HmacSecret) < 32 then
        begin
          AError := 'HMAC secret too short';
          Exit;
        end;
        SetLength(SigBytes, 64);
        MdLen := 64;
        if OsslHmac(Md, @Entry.HmacSecret[0], Length(Entry.HmacSecret), @SigningBytes[0],
          Length(SigningBytes), @SigBytes[0], MdLen) = nil then
        begin
          AError := 'HMAC failed';
          Exit;
        end;
        SetLength(SigBytes, MdLen);
      end;
    jaES256, jaEdDSA, jaRS256, jaMLDSA44, jaMLDSA65, jaMLDSA87:
      begin
        PKey := LoadEvpPrivateKey(Entry.PrivateKeyPem);
        if PKey = nil then
        begin
          AError := 'Cannot load private key';
          Exit;
        end;
        MdCtx := nil;
        try
          if not ValidateKeyMatchesAlg(PKey, Entry.Alg) then
          begin
            AError := 'Private key does not match algorithm';
            Exit;
          end;
          MdCtx := OsslEvpMdCtxNew();
          if (Entry.Alg = jaES256) or (Entry.Alg = jaRS256) then
            Md := OsslEvpSha256()
          else
            Md := nil;
          if OsslEvpDigestSignInit(MdCtx, nil, Md, nil, PKey) <> 1 then
          begin
            AError := 'EVP_DigestSignInit failed: ' + GetLastOpenSslErrors;
            Exit;
          end;
          SigLen := 0;
          if OsslEvpDigestSign(MdCtx, nil, SigLen, @SigningBytes[0], Length(SigningBytes)) <> 1 then
          begin
            AError := 'EVP_DigestSign size query failed: ' + GetLastOpenSslErrors;
            Exit;
          end;
          SetLength(SigBytes, SigLen);
          if OsslEvpDigestSign(MdCtx, @SigBytes[0], SigLen, @SigningBytes[0], Length(SigningBytes)) <> 1 then
          begin
            AError := 'EVP_DigestSign failed: ' + GetLastOpenSslErrors;
            Exit;
          end;
          SetLength(SigBytes, SigLen);
          if Entry.Alg = jaES256 then
          begin
            if not EcdsaDerToRaw64(SigBytes, Raw64) then
            begin
              AError := 'DER to R||S conversion failed';
              Exit;
            end;
            SigBytes := Raw64;
          end;
        finally
          if MdCtx <> nil then
            OsslEvpMdCtxFree(MdCtx);
          OsslEvpPkeyFree(PKey);
        end;
      end;
  else
    AError := 'Unsupported signing algorithm';
    Exit;
  end;

  Result := SigningInput + '.' + Base64UrlEncode(SigBytes);
end;

function TGSecJwtEngine.VerifyToken(const AToken: string; const AOptions: TGSecJwtVerifyOptions;
  ANowUnix: Int64): TGSecJwtVerifyResult;
var
  OsslErr: string;
  Dot1, Dot2, I: Integer;
  HeaderB64, PayloadB64, SigB64: string;
  HeaderBytes, PayloadBytes, SigBytes, VerifySigBytes: TBytes;
  HeaderStr, PayloadStr: string;
  HeaderObj, PayloadObj: TJSONObject;
  AlgStr, KidStr, IssStr, SubStr, JtiStr: string;
  Alg: TGSecJwtAlg;
  Allowed: Boolean;
  Entry: TGSecJwtKeyEntry;
  SigningBytes: TBytes;
  Md: PEVP_MD;
  ExpectedHmac: TBytes;
  MdLen: Cardinal;
  PKey: PEVP_PKEY;
  MdCtx: PEVP_MD_CTX;
  ExpVal, NbfVal: Int64;
  CritVal: TJsonNode;
begin
  Result.Valid := False;
  Result.Alg := jaNone;
  Result.Kid := '';
  Result.Subject := '';
  Result.Jti := '';
  Result.ErrorMsg := '';

  if not EnsureOpenSslLoaded(OsslErr) then
  begin
    Result.ErrorMsg := OsslErr;
    Exit;
  end;

  if (AOptions.MaxTokenBytes > 0) and (Length(AToken) > AOptions.MaxTokenBytes) then
  begin
    Result.ErrorMsg := 'Token exceeds MaxTokenBytes';
    Exit;
  end;

  Dot1 := Pos('.', AToken);
  if Dot1 <= 1 then
  begin
    Result.ErrorMsg := 'Invalid JWT format';
    Exit;
  end;
  Dot2 := 0;
  for I := Dot1 + 1 to Length(AToken) do
  begin
    if AToken[I] = '.' then
    begin
      if Dot2 > 0 then
      begin
        Result.ErrorMsg := 'Too many JWT segments';
        Exit;
      end;
      Dot2 := I;
    end;
  end;
  if Dot2 <= Dot1 + 1 then
  begin
    Result.ErrorMsg := 'Missing JWT signature segment';
    Exit;
  end;

  HeaderB64 := Copy(AToken, 1, Dot1 - 1);
  PayloadB64 := Copy(AToken, Dot1 + 1, Dot2 - Dot1 - 1);
  SigB64 := Copy(AToken, Dot2 + 1, Length(AToken) - Dot2);

  if (not Base64UrlDecodeStrict(HeaderB64, HeaderBytes)) or
     (not Base64UrlDecodeStrict(PayloadB64, PayloadBytes)) or
     (not Base64UrlDecodeStrict(SigB64, SigBytes)) then
  begin
    Result.ErrorMsg := 'Strict base64url decode failed';
    Exit;
  end;

  HeaderStr := TEncoding.UTF8.GetString(HeaderBytes);
  PayloadStr := TEncoding.UTF8.GetString(PayloadBytes);
  if HasDuplicateJsonKeys(HeaderStr) or HasDuplicateJsonKeys(PayloadStr) then
  begin
    Result.ErrorMsg := 'Duplicate JSON keys rejected';
    Exit;
  end;

  HeaderObj := nil;
  PayloadObj := nil;
  try
    {$IFDEF FPC}
    HeaderObj := GetJSON(HeaderStr) as TJSONObject;
    PayloadObj := GetJSON(PayloadStr) as TJSONObject;
    {$ELSE}
    HeaderObj := TJSONObject.ParseJSONValue(HeaderStr, False, True) as TJSONObject;
    PayloadObj := TJSONObject.ParseJSONValue(PayloadStr, False, True) as TJSONObject;
    {$ENDIF}
  except
    HeaderObj.Free;
    PayloadObj.Free;
    Result.ErrorMsg := 'Invalid JSON in JWT';
    Exit;
  end;
  try
    if (HeaderObj = nil) or (PayloadObj = nil) then
    begin
      Result.ErrorMsg := 'Invalid JSON in JWT';
      Exit;
    end;

    if (JsonFind(HeaderObj, 'jwk') <> nil) or (JsonFind(HeaderObj, 'jku') <> nil) or
       (JsonFind(HeaderObj, 'x5u') <> nil) or (JsonFind(HeaderObj, 'x5c') <> nil) then
    begin
      Result.ErrorMsg := 'Embedded key headers (jwk/jku/x5u/x5c) rejected';
      Exit;
    end;

    CritVal := JsonFind(HeaderObj, 'crit');
    if CritVal <> nil then
    begin
      Result.ErrorMsg := 'Unsupported critical header (crit)';
      Exit;
    end;

    if not JsonTryGetStr(HeaderObj, 'alg', AlgStr) then
    begin
      Result.ErrorMsg := 'Missing alg header';
      Exit;
    end;
    Alg := StrToJwtAlg(AlgStr);
    if Alg = jaNone then
    begin
      Result.ErrorMsg := 'Algorithm "none" or unknown rejected';
      Exit;
    end;

    if ((Alg = jaMLDSA44) or (Alg = jaMLDSA65) or (Alg = jaMLDSA87)) and (not AOptions.EnableRfc9964) then
    begin
      Result.ErrorMsg := 'RFC 9964 (ML-DSA) disabled by configuration';
      Exit;
    end;

    Allowed := False;
    for I := 0 to High(AOptions.AllowedAlgorithms) do
    begin
      if AOptions.AllowedAlgorithms[I] = Alg then
      begin
        Allowed := True;
        Break;
      end;
    end;
    if not Allowed then
    begin
      Result.ErrorMsg := 'Algorithm not in AllowedAlgorithms: ' + AlgStr;
      Exit;
    end;

    if not JsonTryGetStr(HeaderObj, 'kid', KidStr) then
    begin
      Result.ErrorMsg := 'Missing kid header';
      Exit;
    end;
    if not FKeys.TryGetValue(KidStr, Entry) then
    begin
      Result.ErrorMsg := 'Unknown kid: ' + KidStr;
      Exit;
    end;
    if Entry.Alg <> Alg then
    begin
      Result.ErrorMsg := 'Algorithm confusion: token alg does not match kid alg';
      Exit;
    end;

    SigningBytes := TEncoding.UTF8.GetBytes(HeaderB64 + '.' + PayloadB64);

    case Alg of
      jaHS256, jaHS384, jaHS512:
        begin
          if Alg = jaHS256 then
            Md := OsslEvpSha256()
          else if Alg = jaHS384 then
            Md := OsslEvpSha384()
          else
            Md := OsslEvpSha512();
          if Length(Entry.HmacSecret) < 32 then
          begin
            Result.ErrorMsg := 'HMAC secret too short';
            Exit;
          end;
          SetLength(ExpectedHmac, 64);
          MdLen := 64;
          if OsslHmac(Md, @Entry.HmacSecret[0], Length(Entry.HmacSecret), @SigningBytes[0],
            Length(SigningBytes), @ExpectedHmac[0], MdLen) = nil then
          begin
            Result.ErrorMsg := 'HMAC verify failed';
            Exit;
          end;
          if Length(SigBytes) <> Integer(MdLen) then
          begin
            Result.ErrorMsg := 'Invalid HMAC signature length';
            Exit;
          end;
          if OsslCryptoMemcmp(@ExpectedHmac[0], @SigBytes[0], MdLen) <> 0 then
          begin
            Result.ErrorMsg := 'Invalid HMAC signature';
            Exit;
          end;
        end;
      jaES256, jaEdDSA, jaRS256, jaMLDSA44, jaMLDSA65, jaMLDSA87:
        begin
          if Alg = jaES256 then
          begin
            if Length(SigBytes) <> 64 then
            begin
              Result.ErrorMsg := 'ES256 signature must be exactly 64 bytes (R||S)';
              Exit;
            end;
            if not EcdsaRaw64ToDer(SigBytes, VerifySigBytes) then
            begin
              Result.ErrorMsg := 'R||S to DER conversion failed';
              Exit;
            end;
          end
          else
            VerifySigBytes := SigBytes;

          PKey := LoadEvpPublicKey(Entry.PublicKeyPem);
          if PKey = nil then
          begin
            Result.ErrorMsg := 'Cannot load public key';
            Exit;
          end;
          MdCtx := nil;
          try
            if not ValidateKeyMatchesAlg(PKey, Alg) then
            begin
              Result.ErrorMsg := 'Public key type/curve does not match alg';
              Exit;
            end;
            MdCtx := OsslEvpMdCtxNew();
            if (Alg = jaES256) or (Alg = jaRS256) then
              Md := OsslEvpSha256()
            else
              Md := nil;
            if OsslEvpDigestVerifyInit(MdCtx, nil, Md, nil, PKey) <> 1 then
            begin
              Result.ErrorMsg := 'EVP_DigestVerifyInit failed';
              Exit;
            end;
            if OsslEvpDigestVerify(MdCtx, @VerifySigBytes[0], Length(VerifySigBytes),
              @SigningBytes[0], Length(SigningBytes)) <> 1 then
            begin
              Result.ErrorMsg := 'Signature verification failed';
              Exit;
            end;
          finally
            if MdCtx <> nil then
              OsslEvpMdCtxFree(MdCtx);
            OsslEvpPkeyFree(PKey);
          end;
        end;
    end;

    if JsonTryGetInt64(PayloadObj, 'exp', ExpVal) then
    begin
      if ANowUnix > (ExpVal + AOptions.ClockSkewSeconds) then
      begin
        Result.ErrorMsg := 'Token expired';
        Exit;
      end;
    end;
    if JsonTryGetInt64(PayloadObj, 'nbf', NbfVal) then
    begin
      if (ANowUnix + AOptions.ClockSkewSeconds) < NbfVal then
      begin
        Result.ErrorMsg := 'Token not yet valid (nbf)';
        Exit;
      end;
    end;

    if AOptions.ExpectedIssuer <> '' then
    begin
      if (not JsonTryGetStr(PayloadObj, 'iss', IssStr)) or (IssStr <> AOptions.ExpectedIssuer) then
      begin
        Result.ErrorMsg := 'Issuer mismatch';
        Exit;
      end;
    end;

    if AOptions.ExpectedAudience <> '' then
    begin
      if not JsonMatchesAudience(PayloadObj, AOptions.ExpectedAudience) then
      begin
        Result.ErrorMsg := 'Audience mismatch';
        Exit;
      end;
    end;

    JsonTryGetStr(PayloadObj, 'sub', SubStr);
    JsonTryGetStr(PayloadObj, 'jti', JtiStr);

    if AOptions.CheckJtiReplay then
    begin
      if JtiStr = '' then
      begin
        Result.ErrorMsg := 'Missing jti when replay check enabled';
        Exit;
      end;
      PruneExpiredJti(ANowUnix);
      if FJtiCache.ContainsKey(JtiStr) then
      begin
        Result.ErrorMsg := 'Replay detected (duplicate jti)';
        Exit;
      end;
      if FJtiCache.Count >= FMaxJtiEntries then
      begin
        Result.ErrorMsg := 'JTI cache capacity exceeded';
        Exit;
      end;
      FJtiCache.Add(JtiStr, ANowUnix + AOptions.JtiTtlSeconds);
    end;

    Result.Alg := Alg;
    Result.Kid := KidStr;
    Result.Subject := SubStr;
    Result.Jti := JtiStr;
    Result.Valid := True;
  finally
    HeaderObj.Free;
    PayloadObj.Free;
  end;
end;

function ExpectedMlDsaPubBytes(AAlg: TGSecJwtAlg): Integer;
begin
  case AAlg of
    jaMLDSA44: Result := 1312;
    jaMLDSA65: Result := 1952;
    jaMLDSA87: Result := 2592;
  else
    Result := 0;
  end;
end;

function ParseAkpJwkObject(const AJwkJson: string; out AJwkObj: TJSONObject;
  out AAlg: TGSecJwtAlg; out APubBytes: TBytes; out AError: string): Boolean;
var
  KtyStr, AlgStr, PubStr: string;
  ExpectedPubLen: Integer;
begin
  Result := False;
  AJwkObj := nil;
  AAlg := jaNone;
  SetLength(APubBytes, 0);
  AError := '';

  if HasDuplicateJsonKeys(AJwkJson) then
  begin
    AError := 'Duplicate JSON keys in JWK';
    Exit;
  end;

  try
    {$IFDEF FPC}
    AJwkObj := GetJSON(AJwkJson) as TJSONObject;
    {$ELSE}
    AJwkObj := TJSONObject.ParseJSONValue(AJwkJson, False, True) as TJSONObject;
    {$ENDIF}
  except
    AJwkObj := nil;
  end;
  if AJwkObj = nil then
  begin
    AError := 'Invalid JWK JSON';
    Exit;
  end;

  if (not JsonTryGetStr(AJwkObj, 'kty', KtyStr)) or (KtyStr <> 'AKP') then
  begin
    AError := 'JWK kty must be AKP';
    AJwkObj.Free;
    AJwkObj := nil;
    Exit;
  end;

  if not JsonTryGetStr(AJwkObj, 'alg', AlgStr) then
  begin
    AError := 'Missing JWK alg';
    AJwkObj.Free;
    AJwkObj := nil;
    Exit;
  end;

  AAlg := StrToJwtAlg(AlgStr);
  ExpectedPubLen := ExpectedMlDsaPubBytes(AAlg);
  if ExpectedPubLen = 0 then
  begin
    AError := 'Unsupported AKP alg: ' + AlgStr;
    AJwkObj.Free;
    AJwkObj := nil;
    Exit;
  end;

  if (not JsonTryGetStr(AJwkObj, 'pub', PubStr)) or (not Base64UrlDecodeStrict(PubStr, APubBytes)) then
  begin
    AError := 'Invalid or missing AKP pub';
    AJwkObj.Free;
    AJwkObj := nil;
    Exit;
  end;

  if Length(APubBytes) <> ExpectedPubLen then
  begin
    AError := Format('Invalid ML-DSA pub length: %d (expected %d)', [Length(APubBytes), ExpectedPubLen]);
    AJwkObj.Free;
    AJwkObj := nil;
    Exit;
  end;

  Result := True;
end;

function ImportMlDsaPublicKeyFromAkpJwk(const AJwkJson: string; out AAlg: TGSecJwtAlg;
  out APublicKeyPem: string; out AError: string): Boolean;
var
  JwkObj: TJSONObject;
  PubBytes: TBytes;
  AlgAnsi: AnsiString;
  PKey: PEVP_PKEY;
  PubBio: PBIO;
begin
  Result := False;
  APublicKeyPem := '';
  if not Assigned(OsslEvpPkeyNewRawPublicKeyEx) then
  begin
    AError := 'EVP_PKEY_new_raw_public_key_ex unavailable';
    Exit;
  end;

  if not ParseAkpJwkObject(AJwkJson, JwkObj, AAlg, PubBytes, AError) then
    Exit;
  JwkObj.Free;

  AlgAnsi := AnsiString(JwtAlgToStr(AAlg));
  PKey := OsslEvpPkeyNewRawPublicKeyEx(nil, PAnsiChar(AlgAnsi), nil, @PubBytes[0], Length(PubBytes));
  if PKey = nil then
  begin
    AError := 'EVP_PKEY_new_raw_public_key_ex failed: ' + GetLastOpenSslErrors;
    Exit;
  end;

  PubBio := OsslBioNew(OsslBioSMem());
  try
    if (PubBio = nil) or (OsslPemWriteBioPubKey(PubBio, PKey) <> 1) then
    begin
      AError := 'PEM_write_bio_PUBKEY failed';
      Exit;
    end;
    APublicKeyPem := BioToString(PubBio);
    Result := APublicKeyPem <> '';
  finally
    if PubBio <> nil then
      OsslBioFree(PubBio);
    OsslEvpPkeyFree(PKey);
  end;
end;

function ImportMlDsaPrivateKeyFromAkpJwk(const AJwkJson: string; out AAlg: TGSecJwtAlg;
  out APrivateKeyPem: string; out APublicKeyPem: string; out AError: string): Boolean;
var
  JwkObj: TJSONObject;
  PubBytes, SeedBytes: TBytes;
  PrivStr: string;
  AlgAnsi: AnsiString;
  Ctx: PEVP_PKEY_CTX;
  PKey: PEVP_PKEY;
  Params: array[0..1] of TOsslParam;
  PrivBio, PubBio: PBIO;
begin
  Result := False;
  APrivateKeyPem := '';
  APublicKeyPem := '';
  if (not Assigned(OsslEvpPkeyCtxNewFromName)) or (not Assigned(OsslEvpPkeyFromdataInit)) or
     (not Assigned(OsslEvpPkeyFromdata)) then
  begin
    AError := 'EVP_PKEY_fromdata unavailable';
    Exit;
  end;

  if not ParseAkpJwkObject(AJwkJson, JwkObj, AAlg, PubBytes, AError) then
    Exit;
  try
    if (not JsonTryGetStr(JwkObj, 'priv', PrivStr)) or (not Base64UrlDecodeStrict(PrivStr, SeedBytes)) then
    begin
      AError := 'Invalid or missing AKP priv seed';
      Exit;
    end;
    if Length(SeedBytes) <> 32 then
    begin
      AError := Format('RFC 9964 requires 32-byte priv seed, got %d', [Length(SeedBytes)]);
      Exit;
    end;
  finally
    JwkObj.Free;
  end;

  AlgAnsi := AnsiString(JwtAlgToStr(AAlg));
  Ctx := OsslEvpPkeyCtxNewFromName(nil, PAnsiChar(AlgAnsi), nil);
  if Ctx = nil then
  begin
    AError := 'EVP_PKEY_CTX_new_from_name failed';
    Exit;
  end;

  PKey := nil;
  PrivBio := nil;
  PubBio := nil;
  try
    if OsslEvpPkeyFromdataInit(Ctx) <> 1 then
    begin
      AError := 'EVP_PKEY_fromdata_init failed: ' + GetLastOpenSslErrors;
      Exit;
    end;
    FillChar(Params, SizeOf(Params), 0);
    Params[0].Key := PAnsiChar('seed');
    Params[0].DataType := OSSL_PARAM_OCTET_STRING;
    Params[0].Data := @SeedBytes[0];
    Params[0].DataSize := 32;
    Params[1].Key := nil;

    if (OsslEvpPkeyFromdata(Ctx, PKey, EVP_PKEY_KEYPAIR, @Params[0]) <> 1) or (PKey = nil) then
    begin
      AError := 'EVP_PKEY_fromdata(seed) failed: ' + GetLastOpenSslErrors;
      Exit;
    end;

    PrivBio := OsslBioNew(OsslBioSMem());
    PubBio := OsslBioNew(OsslBioSMem());
    if (PrivBio = nil) or (PubBio = nil) or
       (OsslPemWriteBioPrivateKey(PrivBio, PKey, nil, nil, 0, nil, nil) <> 1) or
       (OsslPemWriteBioPubKey(PubBio, PKey) <> 1) then
    begin
      AError := 'PEM export from AKP failed';
      Exit;
    end;
    APrivateKeyPem := BioToString(PrivBio);
    APublicKeyPem := BioToString(PubBio);
    Result := (APrivateKeyPem <> '') and (APublicKeyPem <> '');
  finally
    if PrivBio <> nil then
      OsslBioFree(PrivBio);
    if PubBio <> nil then
      OsslBioFree(PubBio);
    if PKey <> nil then
      OsslEvpPkeyFree(PKey);
    OsslEvpPkeyCtxFree(Ctx);
  end;
end;

function ExportMlDsaToAkpJwk(AAlg: TGSecJwtAlg; const APrivateKeyPem, APublicKeyPem, AKid: string;
  AIncludePrivateSeed: Boolean; out AJwkJson: string; out AError: string): Boolean;
var
  PKey: PEVP_PKEY;
  PubBuf, SeedBuf: TBytes;
  PubLen, SeedLen: csize_t;
  PubB64, PrivB64, AlgStr: string;
begin
  Result := False;
  AJwkJson := '';
  AError := '';
  if (not Assigned(OsslEvpPkeyGetRawPublicKey)) or (not Assigned(OsslEvpPkeyGetOctetStringParam)) then
  begin
    AError := 'OpenSSL 3.5 raw/seed export unavailable';
    Exit;
  end;
  if ExpectedMlDsaPubBytes(AAlg) = 0 then
  begin
    AError := 'Algorithm is not ML-DSA';
    Exit;
  end;

  if AIncludePrivateSeed then
    PKey := LoadEvpPrivateKey(APrivateKeyPem)
  else
  begin
    if APublicKeyPem <> '' then
      PKey := LoadEvpPublicKey(APublicKeyPem)
    else
      PKey := LoadEvpPrivateKey(APrivateKeyPem);
  end;

  if PKey = nil then
  begin
    AError := 'Cannot load ML-DSA key';
    Exit;
  end;

  try
    if not ValidateKeyMatchesAlg(PKey, AAlg) then
    begin
      AError := 'Key does not match ML-DSA algorithm';
      Exit;
    end;

    SetLength(PubBuf, 4096);
    PubLen := Length(PubBuf);
    if OsslEvpPkeyGetRawPublicKey(PKey, @PubBuf[0], PubLen) <> 1 then
    begin
      AError := 'EVP_PKEY_get_raw_public_key failed';
      Exit;
    end;
    SetLength(PubBuf, PubLen);
    PubB64 := Base64UrlEncode(PubBuf);

    AlgStr := JwtAlgToStr(AAlg);
    if AIncludePrivateSeed then
    begin
      SetLength(SeedBuf, 64);
      SeedLen := 0;
      if (OsslEvpPkeyGetOctetStringParam(PKey, PAnsiChar('seed'), @SeedBuf[0], Length(SeedBuf), SeedLen) <> 1) or
         (SeedLen <> 32) then
      begin
        AError := 'EVP_PKEY_get_octet_string_param(seed) failed';
        Exit;
      end;
      SetLength(SeedBuf, 32);
      PrivB64 := Base64UrlEncode(SeedBuf);
      AJwkJson := Format('{"kid":"%s","kty":"AKP","alg":"%s","pub":"%s","priv":"%s"}',
        [AKid, AlgStr, PubB64, PrivB64]);
    end
    else
      AJwkJson := Format('{"kid":"%s","kty":"AKP","alg":"%s","pub":"%s"}',
        [AKid, AlgStr, PubB64]);

    Result := True;
  finally
    OsslEvpPkeyFree(PKey);
  end;
end;

function VerifyJwsCompactWithPem(const AJwsToken: string; const APublicKeyPem: string;
  AExpectedAlg: TGSecJwtAlg; out APayloadBytes: TBytes; out AError: string): Boolean;
var
  Dot1, Dot2, I: Integer;
  HeaderB64, PayloadB64, SigB64, SigningInput: string;
  HeaderBytes, SigBytes, SigningBytes: TBytes;
  PKey: PEVP_PKEY;
  MdCtx: PEVP_MD_CTX;
  Md: PEVP_MD;
begin
  Result := False;
  SetLength(APayloadBytes, 0);
  AError := '';
  Dot1 := Pos('.', AJwsToken);
  if Dot1 <= 1 then
  begin
    AError := 'Invalid JWS format';
    Exit;
  end;
  Dot2 := 0;
  for I := Dot1 + 1 to Length(AJwsToken) do
  begin
    if AJwsToken[I] = '.' then
    begin
      if Dot2 > 0 then
      begin
        AError := 'Too many JWS segments';
        Exit;
      end;
      Dot2 := I;
    end;
  end;
  if Dot2 <= Dot1 + 1 then
  begin
    AError := 'Missing JWS signature';
    Exit;
  end;
  HeaderB64 := Copy(AJwsToken, 1, Dot1 - 1);
  PayloadB64 := Copy(AJwsToken, Dot1 + 1, Dot2 - Dot1 - 1);
  SigB64 := Copy(AJwsToken, Dot2 + 1, Length(AJwsToken) - Dot2);
  if (not Base64UrlDecodeStrict(HeaderB64, HeaderBytes)) or
     (not Base64UrlDecodeStrict(PayloadB64, APayloadBytes)) or
     (not Base64UrlDecodeStrict(SigB64, SigBytes)) then
  begin
    AError := 'Strict base64url decode failed';
    Exit;
  end;

  PKey := LoadEvpPublicKey(APublicKeyPem);
  if PKey = nil then
  begin
    AError := 'Cannot load public key';
    Exit;
  end;
  MdCtx := nil;
  try
    if not ValidateKeyMatchesAlg(PKey, AExpectedAlg) then
    begin
      AError := 'Public key does not match expected alg';
      Exit;
    end;
    SigningInput := HeaderB64 + '.' + PayloadB64;
    SigningBytes := TEncoding.ASCII.GetBytes(SigningInput);
    MdCtx := OsslEvpMdCtxNew();
    if (AExpectedAlg = jaES256) or (AExpectedAlg = jaRS256) then
      Md := OsslEvpSha256()
    else
      Md := nil;
    if OsslEvpDigestVerifyInit(MdCtx, nil, Md, nil, PKey) <> 1 then
    begin
      AError := 'EVP_DigestVerifyInit failed';
      Exit;
    end;
    if OsslEvpDigestVerify(MdCtx, @SigBytes[0], Length(SigBytes), @SigningBytes[0], Length(SigningBytes)) <> 1 then
    begin
      AError := 'JWS signature verification failed';
      Exit;
    end;
    Result := True;
  finally
    if MdCtx <> nil then
      OsslEvpMdCtxFree(MdCtx);
    OsslEvpPkeyFree(PKey);
  end;
end;

end.
