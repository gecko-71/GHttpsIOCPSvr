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

unit GJWTManager;

{$I GPlatform.inc}

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
{$ENDIF}
{$IFDEF FPC}
  SysUtils, Classes, SyncObjs, System.Threading, StrUtils,
  System.JSON, System.NetEncoding, Generics.Collections,
  DateUtils, Math,
{$ELSE}
  SysUtils, Classes, SyncObjs, System.Threading, System.StrUtils,
  System.JSON, System.NetEncoding, System.Generics.Collections,
  System.DateUtils, System.Math,
{$ENDIF}
  System.Hash, GPlatformCompat, GSec.Types, GSec.OpenSsl, GSec.Jwt;

type
  TJWTError = (
    jeNone, jeInvalidFormat, jeInvalidSignature, jeExpiredToken,
    jeInvalidIssuer, jeInvalidAudience, jeNotYetValid, jeParsingError,
    jeEncodingError, jeInvalidHeader, jeInvalidPayload, jeTokenTooLarge,
    jeRateLimited, jeInvalidAlgorithm, jeInvalidTokenType, jeWeakKey,
    jeTokenFromFuture, jeTokenRevoked
  );

  TJWTToken = class
  private
    FHeader: string;
    FPayload: string;
    FSignature: string;
    FRaw: string;
    FDecoded: TJSONObject;
    FHeaderDecoded: TJSONObject;
    FExpirationTime: TDateTime;
    FIssuedAt: TDateTime;
    FNotBefore: TDateTime;
    FIsValid: Boolean;
    FSubject: string;
    FIssuer: string;
    FAudience: string;
    FJwtId: string;
    FLastError: TJWTError;
    FErrorMessage: string;
  public
    constructor Create;
    destructor Destroy; override;
    function GetClaim(const Name: string): string;
    procedure Clear;
    procedure SecureClear;
    property Header: string read FHeader write FHeader;
    property Payload: string read FPayload write FPayload;
    property Signature: string read FSignature write FSignature;
    property Raw: string read FRaw write FRaw;
    property Decoded: TJSONObject read FDecoded write FDecoded;
    property HeaderDecoded: TJSONObject read FHeaderDecoded write FHeaderDecoded;
    property ExpirationTime: TDateTime read FExpirationTime write FExpirationTime;
    property IssuedAt: TDateTime read FIssuedAt write FIssuedAt;
    property NotBefore: TDateTime read FNotBefore write FNotBefore;
    property IsValid: Boolean read FIsValid write FIsValid;
    property Subject: string read FSubject write FSubject;
    property Issuer: string read FIssuer write FIssuer;
    property Audience: string read FAudience write FAudience;
    property JwtId: string read FJwtId write FJwtId;
    property LastError: TJWTError read FLastError write FLastError;
    property ErrorMessage: string read FErrorMessage write FErrorMessage;
  end;

  TValidationAttempt = record
    LastAttempt: TDateTime;
    Count: Integer;
  end;

  TJWTManager = class
  private
    FSecretKey: string;
    FIssuer: string;
    FAudience: string;
    FTokenExpiration: Integer;
    FClockSkewTolerance: Integer;
    FMaxTokenSize: Integer;
    FAllowedAlgorithms: TArray<string>;
    FValidationAttempts: TDictionary<string, TValidationAttempt>;
    FValidationLock: TCriticalSection;
    FMaxValidationAttempts: Integer;
    FValidationWindowMinutes: Integer;
    FEnableSecurityLogging: Boolean;
    FRevokedTokens: TDictionary<string, TDateTime>;
    FRevocationLock: TCriticalSection;
    FRevocationStorePath: string;
    FGSecJwt: TGSecJwtEngine;
    FEnableRfc9964Jwt: Boolean;
    FEnforceJtiReplay: Boolean;
    FDefaultSigningKid: string;
    FDefaultSigningAlg: TGSecJwtAlg;
    function ValidateAlgorithm(const Algorithm: string): Boolean;
    function CreateSignature(const HeaderPayload: string; const Algorithm: string = 'HS256'): string;
    function VerifySignature(const HeaderPayload, Signature: string; const Algorithm: string = 'HS256'): Boolean;
    function SecureCompare(const A, B: string): Boolean;
    function DecodeBase64Url(const Input: string): string;
    function EncodeBase64Url(const Input: TBytes): string;
    function ParseJsonSafely(const JsonStr: string): TJSONObject;
    function ValidateStandardClaims(const PayloadObj: TJSONObject; out Error: TJWTError; out ErrorMsg: string): Boolean;
    function IsValidSecretKey(const Key: string): Boolean;
    function IsRateLimited(const ClientId: string): Boolean;
    procedure UpdateValidationAttempt(const ClientId: string);
    procedure LogSecurityEvent(const Event: string; const Details: string = '');
    function GenerateSecureJti: string;
    procedure SecureZeroMemory(var Str: string);
    function ValidateTokenSize(const Token: string): Boolean;
    function ValidateHeaderSafely(const HeaderObj: TJSONObject): Boolean;
    function NowUTC: TDateTime; inline;
  public
    constructor Create(const ASecretKey, AIssuer: string; ATokenExpiration: Integer = 60; const AAudience: string = '');
    destructor Destroy; override;
    function ValidateToken(const Token: string; out JWT: TJWTToken): Boolean; overload;
    function ValidateToken(const Token: string; out JWT: TJWTToken; const ClientId: string): Boolean; overload;
    function CreateToken(const Subject: string; const CustomClaims: TJSONObject = nil; const JwtId: string = ''): string;
    function ExtractTokenFromAuthHeader(const AuthHeader: string): string;
    function RefreshToken(const Token: string; out NewToken: string): Boolean; overload;
    function RefreshToken(const Token: string; out NewToken: string; const ClientId: string): Boolean; overload;
    procedure ClearValidationHistory;
    procedure RevokeToken(const Token: string);
    procedure RevokeTokenByJti(const AJti: string; AExpiresAt: TDateTime = 0);
    function IsTokenRevoked(const Token: string): Boolean;
    function IsJtiRevoked(const AJti: string): Boolean;
    procedure PruneExpiredRevocations;
    procedure SetRevocationStorePath(const APath: string);
    procedure SaveRevocationsToFile(const APath: string);
    procedure LoadRevocationsFromFile(const APath: string);
    procedure AddAsymmetricKey(const AKid: string; AAlg: TGSecJwtAlg; const APublicKeyPem: string; const APrivateKeyPem: string = '');
    function GenerateAndAddAsymmetricKey(const AKid: string; AAlg: TGSecJwtAlg; out AError: string; ASetAsDefault: Boolean = True): Boolean;
    procedure SetAllowedJwtAlgorithms(const AAlgorithms: array of TGSecJwtAlg);
    function AddMlDsaAkpJwk(const AKid: string; const AJwkJson: string; out AError: string): Boolean;
    function ValidateAsymmetricOrRfc9964Token(const AToken: string; out AResult: TGSecJwtVerifyResult): Boolean;
    function CreateAsymmetricOrRfc9964Token(const AKid, APayloadJson: string; out AError: string): string;
    property DefaultSigningKid: string read FDefaultSigningKid write FDefaultSigningKid;
    property DefaultSigningAlg: TGSecJwtAlg read FDefaultSigningAlg write FDefaultSigningAlg;
    property RevocationStorePath: string read FRevocationStorePath write SetRevocationStorePath;
    property EnableRfc9964Jwt: Boolean read FEnableRfc9964Jwt write FEnableRfc9964Jwt;
    property EnforceJtiReplay: Boolean read FEnforceJtiReplay write FEnforceJtiReplay;

    property SecretKey: string read FSecretKey write FSecretKey;
    property Issuer: string read FIssuer write FIssuer;
    property Audience: string read FAudience write FAudience;
    property TokenExpiration: Integer read FTokenExpiration write FTokenExpiration;
    property ClockSkewTolerance: Integer read FClockSkewTolerance write FClockSkewTolerance;
    property MaxTokenSize: Integer read FMaxTokenSize write FMaxTokenSize;
    property AllowedAlgorithms: TArray<string> read FAllowedAlgorithms write FAllowedAlgorithms;
    property MaxValidationAttempts: Integer read FMaxValidationAttempts write FMaxValidationAttempts;
    property ValidationWindowMinutes: Integer read FValidationWindowMinutes write FValidationWindowMinutes;
    property EnableSecurityLogging: Boolean read FEnableSecurityLogging write FEnableSecurityLogging;
  end;

implementation

uses GLogger;

{ TJWTToken }

constructor TJWTToken.Create;
begin
  inherited Create;
  FDecoded := nil;
  FHeaderDecoded := nil;
  Clear;
end;

destructor TJWTToken.Destroy;
begin
  SecureClear;
  inherited Destroy;
end;

function TJWTToken.GetClaim(const Name: string): string;
var
  Value: TJSONValue;
begin
  Result := '';
  try
    if Assigned(FDecoded) then
    begin
      Value := FDecoded.FindValue(Name);
      if Assigned(Value) then
         Result := Value.Value;
    end;
  except
    on E: Exception do
      Result := '';
  end;
end;

procedure TJWTToken.Clear;
begin
  try
    if Assigned(FDecoded) then
      FreeAndNil(FDecoded);
    if Assigned(FHeaderDecoded) then
      FreeAndNil(FHeaderDecoded);
  except
  end;

  FHeader := '';
  FPayload := '';
  FSignature := '';
  FRaw := '';
  FExpirationTime := 0;
  FIssuedAt := 0;
  FNotBefore := 0;
  FIsValid := False;
  FSubject := '';
  FIssuer := '';
  FAudience := '';
  FJwtId := '';
  FLastError := jeNone;
  FErrorMessage := '';
end;

procedure TJWTToken.SecureClear;
begin
  if FRaw <> '' then
  begin
    FillChar(FRaw[1], Length(FRaw) * SizeOf(Char), 0);
    FRaw := '';
  end;

  if FSignature <> '' then
  begin
    FillChar(FSignature[1], Length(FSignature) * SizeOf(Char), 0);
    FSignature := '';
  end;

  Clear;
end;

{ TJWTManager }

constructor TJWTManager.Create(const ASecretKey,
                                     AIssuer: string;
                                     ATokenExpiration: Integer;
                               const AAudience: string);
begin
  inherited Create;
  try
    if not IsValidSecretKey(ASecretKey) then
      raise Exception.Create('Invalid secret key: must be at least 32 characters long and have enough entropy.');
    FSecretKey := ASecretKey;
    FIssuer := AIssuer;
    FAudience := AAudience;
    FTokenExpiration := ATokenExpiration;
    FClockSkewTolerance := 30;
    FMaxTokenSize := 8192;
    FMaxValidationAttempts := 10;
    FValidationWindowMinutes := 15;
    FEnableSecurityLogging := True;
    FAllowedAlgorithms := ['HS256'];
    FValidationAttempts := TDictionary<string, TValidationAttempt>.Create;
    FValidationLock := TCriticalSection.Create;
    FRevokedTokens := TDictionary<string, TDateTime>.Create;
    FRevocationLock := TCriticalSection.Create;
    FGSecJwt := TGSecJwtEngine.Create;
    FEnableRfc9964Jwt := False;
    FEnforceJtiReplay := False;
    FDefaultSigningKid := '';
    FDefaultSigningAlg := jaNone;
    LogSecurityEvent('JWT Manager initialized', Format('Issuer: %s', [AIssuer]));
  except
    on E: Exception do
      raise Exception.Create('Failed to initialize JWT Manager: ' + E.Message);
  end;
end;

destructor TJWTManager.Destroy;
begin
  try
    LogSecurityEvent('JWT Manager destroyed');
    SecureZeroMemory(FSecretKey);
    SetLength(FAllowedAlgorithms, 0);
    if Assigned(FValidationAttempts) then
      FValidationAttempts.Free;
    if Assigned(FValidationLock) then
      FValidationLock.Free;
    if Assigned(FRevokedTokens) then
      FRevokedTokens.Free;
    if Assigned(FRevocationLock) then
      FRevocationLock.Free;
    if Assigned(FGSecJwt) then
      FGSecJwt.Free;
  finally
    inherited Destroy;
  end;
end;

function TJWTManager.IsValidSecretKey(const Key: string): Boolean;
var
  UniqueChars: Integer;
  Seen: TList<Char>;
  I: Integer;
  C: Char;
begin
  Result := False;
  if Length(Key) < 32 then
    Exit;
  if Trim(Key) = '' then
    Exit;

  UniqueChars := 0;
  Seen := TList<Char>.Create;
  try
    for I := 1 to Length(Key) do
    begin
      C := Key[I];
      if not Seen.Contains(C) then
      begin
        Seen.Add(C);
        Inc(UniqueChars);
        if UniqueChars >= 16 then
          Break;
      end;
    end;
    Result := UniqueChars >= 16;
  finally
    Seen.Free;
  end;
end;

function TJWTManager.ValidateAlgorithm(const Algorithm: string): Boolean;
var
  AllowedAlg: string;
begin
  Result := False;
  try
    if SameText(Algorithm, 'none') then
    begin
      LogSecurityEvent('Security Alert: Blocked "none" algorithm attack attempt.', Algorithm);
      Exit;
    end;

    for AllowedAlg in FAllowedAlgorithms do
    begin
      if SameText(Algorithm, AllowedAlg) then
      begin
        Result := True;
        Exit;
      end;
    end;
  except
    on E: Exception do
    begin
      LogSecurityEvent('Algorithm validation error', E.Message);
      Result := False;
    end;
  end;
end;

function TJWTManager.SecureCompare(const A, B: string): Boolean;
var
  i, MaxLen, Diff: Integer;
  aChar, bChar: Word;
begin
  MaxLen := Max(Length(A), Length(B));
  Diff := Length(A) xor Length(B);

  for i := 1 to MaxLen do
  begin
    aChar := 0;
    bChar := 0;
    if i <= Length(A) then
      aChar := Ord(A[i]);
    if i <= Length(B) then
      bChar := Ord(B[i]);
    Diff := Diff or (aChar xor bChar);
  end;
  Result := Diff = 0;
end;

function TJWTManager.DecodeBase64Url(const Input: string): string;
var
  DecodedBytes: TBytes;
begin
  Result := '';
  try
    DecodedBytes := TNetEncoding.Base64Url.DecodeStringToBytes(Input);
    Result := TEncoding.UTF8.GetString(DecodedBytes);
  except
    on E: Exception do
    begin
      LogSecurityEvent('Base64Url decode error', E.Message);
      Result := '';
    end;
  end;
end;

function TJWTManager.EncodeBase64Url(const Input: TBytes): string;
begin
  Result := '';
  try
    Result := Trim(TNetEncoding.Base64Url.EncodeBytesToString(Input)).Replace('=', '').Replace(#13, '').Replace(#10, '');
  except
    on E: Exception do
    begin
      LogSecurityEvent('Base64Url encode error', E.Message);
      Result := '';
    end;
  end;
end;

function TJWTManager.ParseJsonSafely(const JsonStr: string): TJSONObject;
begin
  Result := nil;
  try
    if Length(JsonStr) > 4096 then
    begin
      LogSecurityEvent('JSON parsing rejected', Format('Size (%d bytes) exceeds limit (4096)', [Length(JsonStr)]));
      Exit;
    end;
    Result := TJSONObject.ParseJSONValue(JsonStr) as TJSONObject;
  except
    on E: Exception do
    begin
      LogSecurityEvent('JSON parsing error', E.Message);
      if Assigned(Result) then
        FreeAndNil(Result);
    end;
  end;
end;

function TJWTManager.CreateSignature(const HeaderPayload: string; const Algorithm: string): string;
var
  BlockSize: Integer;
  ShaVer: THashSHA2.TSHA2Version;
  DataBytes, KeyBytes, PaddedKey, o_key_pad, i_key_pad, InnerHash, OuterHash, HashedKey: TBytes;
  InnerData, OuterData: TBytes;
  KeyStream, InStream, OutStream: TBytesStream;
  I: Integer;
begin
  Result := '';
  if SameText(Algorithm, 'HS256') then
  begin
    ShaVer := THashSHA2.TSHA2Version.SHA256;
    BlockSize := 64;
  end
  else if SameText(Algorithm, 'HS384') then
  begin
    ShaVer := THashSHA2.TSHA2Version.SHA384;
    BlockSize := 128;
  end
  else if SameText(Algorithm, 'HS512') then
  begin
    ShaVer := THashSHA2.TSHA2Version.SHA512;
    BlockSize := 128;
  end
  else
    Exit;

  DataBytes := TEncoding.UTF8.GetBytes(HeaderPayload);
  KeyBytes := TEncoding.UTF8.GetBytes(FSecretKey);
  SetLength(PaddedKey, BlockSize);
  FillChar(PaddedKey[0], BlockSize, 0);

  if Length(KeyBytes) > BlockSize then
  begin
    KeyStream := TBytesStream.Create(KeyBytes);
    try
      HashedKey := THashSHA2.GetHashBytes(KeyStream, ShaVer);
    finally
      KeyStream.Free;
    end;
    if Length(HashedKey) > 0 then
      Move(HashedKey[0], PaddedKey[0], Min(Length(HashedKey), BlockSize));
  end
  else if Length(KeyBytes) > 0 then
    Move(KeyBytes[0], PaddedKey[0], Length(KeyBytes));

  SetLength(o_key_pad, BlockSize);
  SetLength(i_key_pad, BlockSize);
  for I := 0 to BlockSize - 1 do
  begin
    i_key_pad[I] := PaddedKey[I] xor $36;
    o_key_pad[I] := PaddedKey[I] xor $5C;
  end;
  InnerData := i_key_pad + DataBytes;
  InStream := TBytesStream.Create(InnerData);
  try
    InnerHash := THashSHA2.GetHashBytes(InStream, ShaVer);
  finally
    InStream.Free;
  end;

  OuterData := o_key_pad + InnerHash;
  OutStream := TBytesStream.Create(OuterData);
  try
    OuterHash := THashSHA2.GetHashBytes(OutStream, ShaVer);
  finally
    OutStream.Free;
  end;

  Result := EncodeBase64Url(OuterHash);
end;

function TJWTManager.VerifySignature(const HeaderPayload, Signature: string; const Algorithm: string): Boolean;
var
  ExpectedSignature: string;
begin
  try
    ExpectedSignature := CreateSignature(HeaderPayload, Algorithm);
    Result := (ExpectedSignature <> '') and SecureCompare(ExpectedSignature, Signature);
    if not Result then
      LogSecurityEvent('Invalid signature detected.');
  except
    on E: Exception do
    begin
      LogSecurityEvent('Signature verification error', E.Message);
      Result := False;
    end;
  end;
end;

function TJWTManager.ValidateStandardClaims(const PayloadObj: TJSONObject; out Error: TJWTError; out ErrorMsg: string): Boolean;
var
  ExpTime, IatTime, NbfTime: Int64;
  CurrentTime: TDateTime;
  ClaimValue: string;
  AudValue: TJSONValue;
  AudArr: TJSONArray;
  AudMatched: Boolean;
  I: Integer;
begin
  Result := False;
  Error := jeNone;
  ErrorMsg := '';
  CurrentTime := TTimeZone.Local.ToUniversalTime(Now);

  try
    if PayloadObj.TryGetValue<Int64>('exp', ExpTime) then
    begin
      if CurrentTime > IncSecond(UnixToDateTime(ExpTime), FClockSkewTolerance) then
      begin
        Error := jeExpiredToken;
        ErrorMsg := 'Token has expired';
        LogSecurityEvent('Expired token', Format('Exp: %s, Now: %s', [DateTimeToStr(UnixToDateTime(ExpTime)), DateTimeToStr(CurrentTime)]));
        Exit;
      end;
    end;

    if PayloadObj.TryGetValue<Int64>('iat', IatTime) then
    begin
      if UnixToDateTime(IatTime) > IncSecond(CurrentTime, FClockSkewTolerance) then
      begin
        Error := jeTokenFromFuture;
        ErrorMsg := 'Token issued in the future (iat claim)';
        LogSecurityEvent('Token from future', Format('Iat: %s, Now: %s', [DateTimeToStr(UnixToDateTime(IatTime)), DateTimeToStr(CurrentTime)]));
        Exit;
      end;
    end;

    if PayloadObj.TryGetValue<Int64>('nbf', NbfTime) then
    begin
      if CurrentTime < IncSecond(UnixToDateTime(NbfTime), -FClockSkewTolerance) then
      begin
        Error := jeNotYetValid;
        ErrorMsg := 'Token is not yet valid (nbf claim)';
        LogSecurityEvent('Token not yet valid', Format('Nbf: %s, Now: %s', [DateTimeToStr(UnixToDateTime(NbfTime)), DateTimeToStr(CurrentTime)]));
        Exit;
      end;
    end;

    if FIssuer <> '' then
    begin
      if (not PayloadObj.TryGetValue<string>('iss', ClaimValue)) or (ClaimValue <> FIssuer) then
      begin
        Error := jeInvalidIssuer;
        ErrorMsg := 'Invalid issuer';
        LogSecurityEvent('Invalid issuer', Format('Expected: %s, Got: %s', [FIssuer, ClaimValue]));
        Exit;
      end;
    end;

    if FAudience <> '' then
    begin
      AudMatched := False;
      AudValue := PayloadObj.GetValue('aud');
      if AudValue is TJSONString then
        AudMatched := (TJSONString(AudValue).Value = FAudience)
      else if AudValue is TJSONArray then
      begin
        AudArr := TJSONArray(AudValue);
        for I := 0 to AudArr.Count - 1 do
        begin
          if (AudArr.Items[I] is TJSONString) and (TJSONString(AudArr.Items[I]).Value = FAudience) then
          begin
            AudMatched := True;
            Break;
          end;
        end;
      end;
      if not AudMatched then
      begin
        Error := jeInvalidAudience;
        ErrorMsg := 'Invalid audience';
        LogSecurityEvent('Invalid audience', Format('Expected: %s', [FAudience]));
        Exit;
      end;
    end;

    Result := True;
  except
    on E: Exception do
    begin
      Error := jeParsingError;
      ErrorMsg := 'Error validating claims: ' + E.Message;
      LogSecurityEvent('Claims validation error', E.Message);
      Result := False;
    end;
  end;
end;

function TJWTManager.ValidateTokenSize(const Token: string): Boolean;
begin
  Result := Length(Token) <= FMaxTokenSize;
  if not Result then
    LogSecurityEvent('Token size validation failed', Format('Size: %d, Max: %d', [Length(Token), FMaxTokenSize]));
end;

function TJWTManager.ValidateHeaderSafely(const HeaderObj: TJSONObject): Boolean;
var
  Algorithm, TokenType: string;
begin
  Result := False;
  try
    if not HeaderObj.TryGetValue<string>('alg', Algorithm) then
    begin
      LogSecurityEvent('Header validation failed', 'Missing "alg" claim');
      Exit;
    end;

    if (HeaderObj.GetValue('jwk') <> nil) or (HeaderObj.GetValue('jku') <> nil) or
       (HeaderObj.GetValue('x5u') <> nil) or (HeaderObj.GetValue('x5c') <> nil) or
       (HeaderObj.GetValue('crit') <> nil) then
    begin
      LogSecurityEvent('Header validation failed', 'Rejected jwk/jku/x5u/x5c/crit header');
      Exit;
    end;

    if not ValidateAlgorithm(Algorithm) then
    begin
      LogSecurityEvent('Header validation failed', 'Algorithm not allowed: ' + Algorithm);
      Exit;
    end;

    if HeaderObj.TryGetValue<string>('typ', TokenType) then
    begin
      if not SameText(TokenType, 'JWT') then
      begin
        LogSecurityEvent('Header validation failed', 'Invalid "typ" claim: ' + TokenType);
        Exit;
      end;
    end;
    Result := True;
  except
    on E: Exception do
    begin
      LogSecurityEvent('Header validation error', E.Message);
      Result := False;
    end;
  end;
end;

function TJWTManager.IsRateLimited(const ClientId: string): Boolean;
var
  Attempt: TValidationAttempt;
  CurrentTime: TDateTime;
begin
  Result := False;
  if (ClientId = '') or (FMaxValidationAttempts <= 0) then Exit;

  FValidationLock.Enter;
  try
    CurrentTime := Now;
    if FValidationAttempts.TryGetValue(ClientId, Attempt) then
    begin
      if MinutesBetween(CurrentTime, Attempt.LastAttempt) >= FValidationWindowMinutes then
      begin
        Attempt.Count := 0;
        Attempt.LastAttempt := CurrentTime;
        FValidationAttempts.AddOrSetValue(ClientId, Attempt);
      end
      else if Attempt.Count >= FMaxValidationAttempts then
      begin
        Result := True;
        LogSecurityEvent('Rate limit exceeded', Format('Client: %s, Attempts: %d', [ClientId, Attempt.Count]));
      end;
    end;
  finally
    FValidationLock.Leave;
  end;
end;

procedure TJWTManager.UpdateValidationAttempt(const ClientId: string);
var
  Attempt: TValidationAttempt;
  CurrentTime: TDateTime;
begin
  if (ClientId = '') or (FMaxValidationAttempts <= 0) then Exit;

  FValidationLock.Enter;
  try
    CurrentTime := Now;
    if FValidationAttempts.TryGetValue(ClientId, Attempt) then
    begin
      if MinutesBetween(CurrentTime, Attempt.LastAttempt) >= FValidationWindowMinutes then
        Attempt.Count := 1
      else
        Inc(Attempt.Count);
    end
    else
      Attempt.Count := 1;

    Attempt.LastAttempt := CurrentTime;
    FValidationAttempts.AddOrSetValue(ClientId, Attempt);
  finally
    FValidationLock.Leave;
  end;
end;

procedure TJWTManager.LogSecurityEvent(const Event: string; const Details: string);
begin
  if FEnableSecurityLogging then
  begin
    if Details <> '' then
      Logger.Warn(Format('[SECURITY-JWT] %s: %s', [Event, Details]))
    else
      Logger.Warn(Format('[SECURITY-JWT] %s', [Event]));
  end;
end;

function TJWTManager.GenerateSecureJti: string;
begin
  Result := THashSHA2.GetHashString(
    GUIDToString(TGuid.NewGuid) +
    IntToStr(DateTimeToUnix(Now)) +
    IntToStr(Random(MaxInt)), THashSHA2.TSHA2Version.SHA256);
end;

procedure TJWTManager.SecureZeroMemory(var Str: string);
begin
  if Str <> '' then
  begin
    FillChar(Str[1], Length(Str) * SizeOf(Char), 0);
    Str := '';
  end;
end;

function TJWTManager.ExtractTokenFromAuthHeader(const AuthHeader: string): string;
begin
  Result := '';
  try
    if StartsText('Bearer ', AuthHeader) then
      Result := Trim(Copy(AuthHeader, 8, MaxInt));
  except
    on E: Exception do
    begin
      LogSecurityEvent('Auth header extraction error', E.Message);
      Result := '';
    end;
  end;
end;

function TJWTManager.ValidateToken(const Token: string; out JWT: TJWTToken): Boolean;
begin
  Result := ValidateToken(Token, JWT, '');
end;

function TJWTManager.ValidateToken(const Token: string; out JWT: TJWTToken; const ClientId: string): Boolean;
var
  TokenParts: TArray<string>;
  HeaderObj, PayloadObj: TJSONObject;
  Error: TJWTError;
  ErrorMsg: string;
  ExpTime, IatTime, NbfTime: Int64;
  SubValue, IssValue, AudValue, JtiValue, AlgValue: string;
  DecHeaderStr, DecPayloadStr: string;
  SecRes: TGSecJwtVerifyResult;
begin
  Result := False;
  JWT := TJWTToken.Create;
  JWT.Raw := Token;
  HeaderObj := nil;
  PayloadObj := nil;
  try
    try
      if IsRateLimited(ClientId) then
      begin
        JWT.LastError := jeRateLimited;
        JWT.ErrorMessage := 'Too many validation attempts.';
        Exit;
      end;
      UpdateValidationAttempt(ClientId);

      if not ValidateTokenSize(Token) then
      begin
        JWT.LastError := jeTokenTooLarge;
        JWT.ErrorMessage := Format('Token size (%d) exceeds maximum (%d bytes).', [Length(Token), FMaxTokenSize]);
        Exit;
      end;

      TokenParts := Token.Split(['.']);
      if Length(TokenParts) <> 3 then
      begin
        JWT.LastError := jeInvalidFormat;
        JWT.ErrorMessage := 'Token must have exactly 3 parts separated by dots.';
        LogSecurityEvent('Invalid token format', Format('Parts found: %d', [Length(TokenParts)]));
        Exit;
      end;
      JWT.Header := TokenParts[0];
      JWT.Payload := TokenParts[1];
      JWT.Signature := TokenParts[2];


      DecHeaderStr := DecodeBase64Url(JWT.Header);
      HeaderObj := ParseJsonSafely(DecHeaderStr);
      if not Assigned(HeaderObj) then
      begin
        JWT.LastError := jeInvalidHeader;
        JWT.ErrorMessage := 'Cannot decode or parse token header JSON: ' + DecHeaderStr;
        Logger.Info('[LOG-JWT-FAIL] ' + JWT.ErrorMessage);
        Exit;
      end;

      if not ValidateHeaderSafely(HeaderObj) then
      begin
        JWT.LastError := jeInvalidHeader;
        JWT.ErrorMessage := 'Invalid header content (e.g., algorithm not allowed).';
        Logger.Info('[LOG-JWT-FAIL] ' + JWT.ErrorMessage);
        raise Exception.Create(JWT.ErrorMessage);
      end;

      AlgValue := '';
      HeaderObj.TryGetValue<string>('alg', AlgValue);
      if StrToJwtAlg(AlgValue) in [jaES256, jaEdDSA, jaRS256, jaMLDSA44, jaMLDSA65, jaMLDSA87] then
      begin
        if not ValidateAsymmetricOrRfc9964Token(Token, SecRes) then
        begin
          JWT.LastError := jeInvalidSignature;
          JWT.ErrorMessage := SecRes.ErrorMsg;
          Logger.Info('[LOG-JWT-FAIL] ' + JWT.ErrorMessage);
          FreeAndNil(HeaderObj);
          Exit;
        end;
        JWT.Subject := SecRes.Subject;
        JWT.Issuer := FIssuer;
        JWT.Audience := FAudience;
        JWT.JwtId := SecRes.Jti;
        JWT.Decoded := ParseJsonSafely(DecodeBase64Url(JWT.Payload));
        JWT.IsValid := True;
        Result := True;
        FreeAndNil(HeaderObj);
        Exit;
      end;
      if not VerifySignature(JWT.Header + '.' + JWT.Payload, JWT.Signature, AlgValue) then
      begin
        JWT.LastError := jeInvalidSignature;
        JWT.ErrorMessage := 'Invalid token signature.';
        Logger.Info('[LOG-JWT-FAIL] ' + JWT.ErrorMessage);
        raise Exception.Create(JWT.ErrorMessage);
      end;

      DecPayloadStr := DecodeBase64Url(JWT.Payload);
      PayloadObj := ParseJsonSafely(DecPayloadStr);
      if not Assigned(PayloadObj) then
      begin
        JWT.LastError := jeInvalidPayload;
        JWT.ErrorMessage := 'Cannot decode or parse token payload JSON: ' + DecPayloadStr;
        Logger.Info('[LOG-JWT-FAIL] ' + JWT.ErrorMessage);
        raise Exception.Create(JWT.ErrorMessage);
      end;

      if not ValidateStandardClaims(PayloadObj, Error, ErrorMsg) then
      begin
        JWT.LastError := Error;
        JWT.ErrorMessage := ErrorMsg;
        raise Exception.Create(JWT.ErrorMessage);
      end;

      if PayloadObj.TryGetValue<Int64>('exp', ExpTime) then
         JWT.ExpirationTime := UnixToDateTime(ExpTime);
      if PayloadObj.TryGetValue<Int64>('iat', IatTime) then
         JWT.IssuedAt := UnixToDateTime(IatTime);
      if PayloadObj.TryGetValue<Int64>('nbf', NbfTime) then
         JWT.NotBefore := UnixToDateTime(NbfTime);
      if PayloadObj.TryGetValue<string>('sub', SubValue) then
         JWT.Subject := SubValue;
      if PayloadObj.TryGetValue<string>('iss', IssValue) then
         JWT.Issuer := IssValue;
      if PayloadObj.TryGetValue<string>('aud', AudValue) then
         JWT.Audience := AudValue;
      if PayloadObj.TryGetValue<string>('jti', JtiValue) then
         JWT.JwtId := JtiValue;

      if IsTokenRevoked(Token) or ((JtiValue <> '') and IsJtiRevoked(JtiValue)) then
      begin
        JWT.LastError := jeTokenRevoked;
        JWT.ErrorMessage := 'Token has been revoked';
        raise Exception.Create(JWT.ErrorMessage);
      end;

      JWT.HeaderDecoded := HeaderObj;
      JWT.Decoded := PayloadObj;
      JWT.IsValid := True;
      Result := True;
    except
      on E: Exception do
      begin
        if JWT.LastError = jeNone then
        begin
          JWT.LastError := jeParsingError;
          JWT.ErrorMessage := 'Unexpected error during token validation: ' + E.Message;
        end;
        LogSecurityEvent('Token validation failed', JWT.ErrorMessage);
        Logger.Info('[LOG-JWT-FAIL] ' + JWT.ErrorMessage);
        Result := False;

        if Assigned(HeaderObj) then HeaderObj.Free;
        if Assigned(PayloadObj) then PayloadObj.Free;
      end;
    end;
  finally
    if not Result then
    begin
      FreeAndNil(JWT);
    end;
  end;
end;

function TJWTManager.CreateToken(const Subject: string; const CustomClaims: TJSONObject; const JwtId: string): string;
var
  Header, Payload: TJSONObject;
  HeaderBase64, PayloadBase64, Signature: string;
  CurrentTime: TDateTime;
  GeneratedJti: string;
  HeaderBytes, PayloadBytes: TBytes;
  Pair: TJSONPair;
  SignErr: string;
begin
  Result := '';
  Header := nil;
  Payload := nil;
  try
    CurrentTime := TTimeZone.Local.ToUniversalTime(Now);

    Header := TJSONObject.Create;
    Header.AddPair('alg', 'HS256');
    Header.AddPair('typ', 'JWT');

    Payload := TJSONObject.Create;
    Payload.AddPair('sub', Subject);

    if FIssuer <> '' then
       Payload.AddPair('iss', FIssuer);
    if FAudience <> '' then
       Payload.AddPair('aud', FAudience);

    Payload.AddPair('iat', TJSONNumber.Create(DateTimeToUnix(CurrentTime)));
    Payload.AddPair('exp', TJSONNumber.Create(DateTimeToUnix(IncMinute(CurrentTime, FTokenExpiration))));

    GeneratedJti := IfThen(JwtId <> '', JwtId, GenerateSecureJti);
    Payload.AddPair('jti', GeneratedJti);
    if Assigned(CustomClaims) then
    begin
      for Pair in CustomClaims do
      begin
        if not (SameText(Pair.JsonString.Value, 'sub') or
                SameText(Pair.JsonString.Value, 'iss') or
                SameText(Pair.JsonString.Value, 'aud') or
                SameText(Pair.JsonString.Value, 'iat') or
                SameText(Pair.JsonString.Value, 'exp') or
                SameText(Pair.JsonString.Value, 'nbf') or
                SameText(Pair.JsonString.Value, 'jti')) then
          Payload.AddPair(Pair.JsonString.Value, Pair.JsonValue.Clone as TJSONValue);
      end;
    end;

    if FDefaultSigningKid <> '' then
    begin
      Result := CreateAsymmetricOrRfc9964Token(FDefaultSigningKid, Payload.ToJSON, SignErr);
      if Result = '' then
        LogSecurityEvent('Asymmetric token creation failed', SignErr);
      Exit;
    end;

    HeaderBytes := TEncoding.UTF8.GetBytes(Header.ToString);
    PayloadBytes := TEncoding.UTF8.GetBytes(Payload.ToString);
    HeaderBase64 := EncodeBase64Url(HeaderBytes);
    PayloadBase64 := EncodeBase64Url(PayloadBytes);
    if (HeaderBase64 = '') or (PayloadBase64 = '') then
    begin
      LogSecurityEvent('Token creation failed', 'Base64Url encoding of header or payload failed.');
      Exit;
    end;
    Signature := CreateSignature(HeaderBase64 + '.' + PayloadBase64);
    if Signature = '' then
    begin
      LogSecurityEvent('Token creation failed', 'Signature creation failed.');
      Exit;
    end;
    Result := HeaderBase64 + '.' + PayloadBase64 + '.' + Signature;
    LogSecurityEvent('Token created successfully', Format('Subject: %s, JTI: %s', [Subject, GeneratedJti]));
  finally
    if Assigned(Header) then
      Header.Free;
    if Assigned(Payload) then
       Payload.Free;
  end;
end;

function TJWTManager.RefreshToken(const Token: string; out NewToken: string): Boolean;
begin
  Result := RefreshToken(Token, NewToken, '');
end;

function TJWTManager.RefreshToken(const Token: string; out NewToken: string; const ClientId: string): Boolean;
var
  JWT: TJWTToken;
  CustomClaims: TJSONObject;
  Pair: TJSONPair;
  FailReason: string;
begin
  Result := False;
  NewToken := '';
  JWT := nil;
  CustomClaims := nil;
  try
    if not ValidateToken(Token, JWT, ClientId) then
    begin
      if Assigned(JWT) then
        FailReason := JWT.ErrorMessage
      else
        FailReason := 'Token validation failed';
      LogSecurityEvent('Token refresh failed', 'The provided token is invalid. Reason: ' + FailReason);
      Exit;
    end;
    CustomClaims := TJSONObject.Create;
    if Assigned(JWT.Decoded) then
    begin
      for Pair in JWT.Decoded do
      begin
        if not (SameText(Pair.JsonString.Value, 'sub') or
                SameText(Pair.JsonString.Value, 'iss') or
                SameText(Pair.JsonString.Value, 'aud') or
                SameText(Pair.JsonString.Value, 'iat') or
                SameText(Pair.JsonString.Value, 'exp') or
                SameText(Pair.JsonString.Value, 'nbf') or
                SameText(Pair.JsonString.Value, 'jti')) then
          CustomClaims.AddPair(Pair.JsonString.Value, Pair.JsonValue.Clone as TJSONValue);
      end;
    end;

    Sleep(1);
    NewToken := CreateToken(JWT.Subject, CustomClaims);
    Result := NewToken <> '';
    if Result then
      LogSecurityEvent('Token refreshed successfully', Format('Subject: %s', [JWT.Subject]))
    else
      LogSecurityEvent('Token refresh failed', 'Could not create new token.');
  finally
    if Assigned(JWT) then
      JWT.Free;
    if Assigned(CustomClaims) then
      CustomClaims.Free;
  end;
end;

procedure TJWTManager.ClearValidationHistory;
begin
  FValidationLock.Enter;
  try
    FValidationAttempts.Clear;
    LogSecurityEvent('Validation history cleared.');
  finally
    FValidationLock.Leave;
  end;
end;

procedure TJWTManager.RevokeToken(const Token: string);
var
  Parts: TArray<string>;
  PayStr: string;
  PayObj: TJSONObject;
  ExpUnix: Int64;
  ExpDate: TDateTime;
  JtiVal: string;
  SigKey: string;
begin
  if Token = '' then Exit;
  ExpDate := IncHour(NowUTC, 24);
  JtiVal := '';
  Parts := Token.Split(['.']);
  if Length(Parts) = 3 then
  begin
    SigKey := Parts[2];
    PayStr := DecodeBase64Url(Parts[1]);
    PayObj := ParseJsonSafely(PayStr);
    if Assigned(PayObj) then
    begin
      try
        if PayObj.TryGetValue<Int64>('exp', ExpUnix) then
          ExpDate := UnixToDateTime(ExpUnix);
        if PayObj.TryGetValue<string>('jti', JtiVal) then
        begin
          if JtiVal <> '' then
            RevokeTokenByJti(JtiVal, ExpDate);
        end;
      finally
        PayObj.Free;
      end;
    end;
  end
  else
    SigKey := Token;

  FRevocationLock.Enter;
  try
    FRevokedTokens.AddOrSetValue(SigKey, ExpDate);
  finally
    FRevocationLock.Leave;
  end;
  LogSecurityEvent('JWT token revoked', SigKey);
  if FRevocationStorePath <> '' then
    SaveRevocationsToFile(FRevocationStorePath);
end;

function TJWTManager.NowUTC: TDateTime;
begin
  Result := TTimeZone.Local.ToUniversalTime(Now);
end;

procedure TJWTManager.RevokeTokenByJti(const AJti: string; AExpiresAt: TDateTime);
begin
  if AJti = '' then Exit;
  if AExpiresAt = 0 then
    AExpiresAt := IncHour(NowUTC, 24);

  FRevocationLock.Enter;
  try
    FRevokedTokens.AddOrSetValue('jti:' + AJti, AExpiresAt);
  finally
    FRevocationLock.Leave;
  end;
  LogSecurityEvent('JWT JTI revoked', AJti);
  if FRevocationStorePath <> '' then
    SaveRevocationsToFile(FRevocationStorePath);
end;

function TJWTManager.IsTokenRevoked(const Token: string): Boolean;
var
  Parts: TArray<string>;
  SigKey: string;
  ExpDate: TDateTime;
begin
  Result := False;
  if Token = '' then Exit;
  Parts := Token.Split(['.']);
  if Length(Parts) = 3 then
    SigKey := Parts[2]
  else
    SigKey := Token;

  FRevocationLock.Enter;
  try
    if FRevokedTokens.TryGetValue(SigKey, ExpDate) then
    begin
      if (ExpDate = 0) or (ExpDate > NowUTC) then
        Result := True;
    end;
  finally
    FRevocationLock.Leave;
  end;
end;

function TJWTManager.IsJtiRevoked(const AJti: string): Boolean;
var
  ExpDate: TDateTime;
begin
  Result := False;
  if AJti = '' then Exit;

  FRevocationLock.Enter;
  try
    if FRevokedTokens.TryGetValue('jti:' + AJti, ExpDate) then
    begin
      if (ExpDate = 0) or (ExpDate > NowUTC) then
        Result := True;
    end;
  finally
    FRevocationLock.Leave;
  end;
end;

procedure TJWTManager.PruneExpiredRevocations;
var
  KeysToRemove: TList<string>;
  Pair: TPair<string, TDateTime>;
  K: string;
begin
  KeysToRemove := TList<string>.Create;
  try
    FRevocationLock.Enter;
    try
      for Pair in FRevokedTokens do
      begin
        if (Pair.Value > 0) and (Pair.Value < NowUTC) then
          KeysToRemove.Add(Pair.Key);
      end;
      for K in KeysToRemove do
        FRevokedTokens.Remove(K);
    finally
      FRevocationLock.Leave;
    end;
  finally
    KeysToRemove.Free;
  end;
end;

{$IFDEF MSWINDOWS}
type
  PSECURITY_DESCRIPTOR = Pointer;

const
  SE_FILE_OBJECT = 1;
  DACL_SECURITY_INFORMATION = $00000004;
  PROTECTED_DACL_SECURITY_INFORMATION = $80000000;

function ConvertStringSecurityDescriptorToSecurityDescriptorW(
  StringSecurityDescriptor: LPCWSTR;
  StringSDRevision: DWORD;
  var SecurityDescriptor: PSECURITY_DESCRIPTOR;
  SecurityDescriptorSize: PULONG): BOOL; stdcall; external 'advapi32.dll';

function SetNamedSecurityInfoW(
  pObjectName: LPCWSTR;
  ObjectType: DWORD;
  SecurityInfo: DWORD;
  psidOwner, psidGroup: Pointer;
  pDacl, pSacl: Pointer): DWORD; stdcall; external 'advapi32.dll';

function GetSecurityDescriptorDacl(
  pSecurityDescriptor: Pointer;
  var lpbDaclPresent: BOOL;
  var pDacl: Pointer;
  var lpbDaclDefaulted: BOOL): BOOL; stdcall; external 'advapi32.dll';

function LocalFree(hMem: THandle): THandle; stdcall; external 'kernel32.dll';

procedure RestrictRevocationFileAcl(const APath: string);
var
  pSD: PSECURITY_DESCRIPTOR;
  pDacl: Pointer;
  bPresent, bDefaulted: BOOL;
begin
  pSD := nil;
  pDacl := nil;
  bPresent := False;
  bDefaulted := False;
  if ConvertStringSecurityDescriptorToSecurityDescriptorW(
    'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)', 1, pSD, nil) then
  begin
    try
      if GetSecurityDescriptorDacl(pSD, bPresent, pDacl, bDefaulted) then
      begin
        SetNamedSecurityInfoW(
          PWideChar(APath),
          SE_FILE_OBJECT,
          DACL_SECURITY_INFORMATION or PROTECTED_DACL_SECURITY_INFORMATION,
          nil, nil, pDacl, nil
        );
      end;
    finally
      LocalFree(THandle(pSD));
    end;
  end;
end;
{$ENDIF}

procedure TJWTManager.SaveRevocationsToFile(const APath: string);
var
  Root: TJSONObject;
  K: string;
  ExpVal: TDateTime;
  TargetDir: string;
  EncNoBom: TUTF8Encoding;
begin
  if APath = '' then Exit;
  Root := TJSONObject.Create;
  try
    FRevocationLock.Enter;
    try
      for K in FRevokedTokens.Keys do
      begin
        if FRevokedTokens.TryGetValue(K, ExpVal) then
        begin
          if (ExpVal = 0) or (ExpVal > NowUTC) then
            Root.AddPair(K, DateToISO8601(ExpVal));
        end;
      end;
    finally
      FRevocationLock.Leave;
    end;

    try
      TargetDir := ExtractFilePath(APath);
      if (TargetDir <> '') and not DirectoryExists(TargetDir) then
        ForceDirectories(TargetDir);

{$IFDEF MSWINDOWS}
      with TStringList.Create do
      try
        Text := Root.Format(2);
        EncNoBom := TUTF8Encoding.Create(False);
        try
          SaveToFile(APath, EncNoBom);
        finally
          EncNoBom.Free;
        end;
      finally
        Free;
      end;

      RestrictRevocationFileAcl(APath);
{$ELSE}
      GCreatePrivateFile(APath, TEncoding.UTF8.GetBytes(Root.Format(2)));
{$ENDIF}
    except
      on E: Exception do
        Logger.Error(Format('[JWT] Error saving revocations: %s', [E.Message]));
    end;
  finally
    Root.Free;
  end;
end;

procedure TJWTManager.LoadRevocationsFromFile(const APath: string);
var
  Root: TJSONObject;
  Content: string;
  I: Integer;
  Pair: TJSONPair;
  ExpDate: TDateTime;
begin
  if not FileExists(APath) then Exit;
  with TStringList.Create do
  try
    LoadFromFile(APath, TEncoding.UTF8);
    Content := Text;
  finally
    Free;
  end;

  Root := TJSONObject.ParseJSONValue(Content) as TJSONObject;
  if Root = nil then Exit;
  try
    FRevocationLock.Enter;
    try
      for I := 0 to Root.Count - 1 do
      begin
        Pair := Root.Pairs[I];
        try
          ExpDate := ISO8601ToDate(Pair.JsonValue.Value);
        except
          ExpDate := IncHour(NowUTC, 24);
        end;
        if (ExpDate = 0) or (ExpDate > NowUTC) then
          FRevokedTokens.AddOrSetValue(Pair.JsonString.Value, ExpDate);
      end;
    finally
      FRevocationLock.Leave;
    end;
  finally
    Root.Free;
  end;
end;

procedure TJWTManager.SetRevocationStorePath(const APath: string);
begin
  FRevocationStorePath := APath;
  if (FRevocationStorePath <> '') and FileExists(FRevocationStorePath) then
    LoadRevocationsFromFile(FRevocationStorePath);
end;

procedure TJWTManager.AddAsymmetricKey(const AKid: string; AAlg: TGSecJwtAlg;
  const APublicKeyPem: string; const APrivateKeyPem: string);
var
  Entry: TGSecJwtKeyEntry;
  ErrMsg: string;
begin
  GSec.OpenSsl.EnsureOpenSslLoaded(ErrMsg);
  FillChar(Entry, SizeOf(Entry), 0);
  Entry.Kid := AKid;
  Entry.Alg := AAlg;
  Entry.PublicKeyPem := APublicKeyPem;
  Entry.PrivateKeyPem := APrivateKeyPem;
  FGSecJwt.AddKey(Entry);
end;

procedure TJWTManager.SetAllowedJwtAlgorithms(const AAlgorithms: array of TGSecJwtAlg);
var
  I: Integer;
  Count: Integer;
  AlgStr: string;
begin
  SetLength(FAllowedAlgorithms, Length(AAlgorithms));
  Count := 0;
  for I := 0 to High(AAlgorithms) do
  begin
    AlgStr := JwtAlgToStr(AAlgorithms[I]);
    if AlgStr <> '' then
    begin
      FAllowedAlgorithms[Count] := AlgStr;
      Inc(Count);
      if AAlgorithms[I] in [jaMLDSA44, jaMLDSA65, jaMLDSA87] then
      begin
        if FMaxTokenSize < 16384 then
          FMaxTokenSize := 16384;
      end;
    end;
  end;
  SetLength(FAllowedAlgorithms, Count);
end;

function TJWTManager.GenerateAndAddAsymmetricKey(const AKid: string; AAlg: TGSecJwtAlg; out AError: string; ASetAsDefault: Boolean): Boolean;
var
  Ctx: PEVP_PKEY_CTX;
  PKey: PEVP_PKEY;
  PrivBio: PBIO;
  PubBio: PBIO;
  PrivPem: string;
  PubPem: string;
  AlgStr: string;
  I: Integer;
  ExistsAlg: Boolean;
  NewLen: Integer;
begin
  Result := False;
  AError := '';
  if not GSec.OpenSsl.EnsureOpenSslLoaded(AError) then
    Exit;

  Ctx := nil;
  PKey := nil;
  case AAlg of
    jaES256:
    begin
      Ctx := OsslEvpPkeyCtxNewId(EVP_PKEY_EC, nil);
      if (Ctx <> nil) and (OsslEvpPkeyKeygenInit(Ctx) = 1) then
      begin
        OsslEvpPkeyCtxSetEcParamgenCurveNid(Ctx, NID_X9_62_prime256v1);
        OsslEvpPkeyKeygen(Ctx, PKey);
      end;
    end;
    jaEdDSA:
    begin
      Ctx := OsslEvpPkeyCtxNewId(EVP_PKEY_ED25519, nil);
      if (Ctx <> nil) and (OsslEvpPkeyKeygenInit(Ctx) = 1) then
        OsslEvpPkeyKeygen(Ctx, PKey);
    end;
    jaRS256:
    begin
      Ctx := OsslEvpPkeyCtxNewId(EVP_PKEY_RSA, nil);
      if (Ctx <> nil) and (OsslEvpPkeyKeygenInit(Ctx) = 1) then
      begin
        OsslEvpPkeyCtxSetRsaKeygenBits(Ctx, 2048);
        OsslEvpPkeyKeygen(Ctx, PKey);
      end;
    end;
    jaMLDSA44, jaMLDSA65, jaMLDSA87:
    begin
      if Assigned(OsslEvpPkeyCtxNewFromName) then
      begin
        if AAlg = jaMLDSA44 then
          Ctx := OsslEvpPkeyCtxNewFromName(nil, 'ML-DSA-44', nil)
        else if AAlg = jaMLDSA87 then
          Ctx := OsslEvpPkeyCtxNewFromName(nil, 'ML-DSA-87', nil)
        else
          Ctx := OsslEvpPkeyCtxNewFromName(nil, 'ML-DSA-65', nil);
        if (Ctx <> nil) and (OsslEvpPkeyKeygenInit(Ctx) = 1) then
          OsslEvpPkeyKeygen(Ctx, PKey);
      end;
    end;
  else
    AError := 'Unsupported asymmetric JWT algorithm';
    Exit;
  end;

  if Ctx <> nil then
    OsslEvpPkeyCtxFree(Ctx);

  if PKey = nil then
  begin
    AError := 'Asymmetric JWT key generation failed: ' + GetLastOpenSslErrors;
    Exit;
  end;

  PrivBio := OsslBioNew(OsslBioSMem());
  PubBio := OsslBioNew(OsslBioSMem());
  try
    if (PrivBio <> nil) and (PubBio <> nil) and
       (OsslPemWriteBioPrivateKey(PrivBio, PKey, nil, nil, 0, nil, nil) = 1) and
       (OsslPemWriteBioPubKey(PubBio, PKey) = 1) then
    begin
      PrivPem := BioToString(PrivBio);
      PubPem := BioToString(PubBio);
    end
    else
    begin
      PrivPem := '';
      PubPem := '';
      AError := 'Failed to export generated JWT key pair to PEM: ' + GetLastOpenSslErrors;
    end;
  finally
    if PrivBio <> nil then
      OsslBioFree(PrivBio);
    if PubBio <> nil then
      OsslBioFree(PubBio);
    OsslEvpPkeyFree(PKey);
  end;

  if (PrivPem = '') or (PubPem = '') then
    Exit;

  AddAsymmetricKey(AKid, AAlg, PubPem, PrivPem);
  AlgStr := JwtAlgToStr(AAlg);
  ExistsAlg := False;
  for I := 0 to High(FAllowedAlgorithms) do
  begin
    if SameText(FAllowedAlgorithms[I], AlgStr) then
    begin
      ExistsAlg := True;
      Break;
    end;
  end;
  if not ExistsAlg then
  begin
    NewLen := Length(FAllowedAlgorithms);
    SetLength(FAllowedAlgorithms, NewLen + 1);
    FAllowedAlgorithms[NewLen] := AlgStr;
  end;
  if AAlg in [jaMLDSA44, jaMLDSA65, jaMLDSA87] then
  begin
    FEnableRfc9964Jwt := True;
    if FMaxTokenSize < 16384 then
      FMaxTokenSize := 16384;
  end;
  if ASetAsDefault then
  begin
    FDefaultSigningKid := AKid;
    FDefaultSigningAlg := AAlg;
  end;
  Result := True;
end;

function TJWTManager.AddMlDsaAkpJwk(const AKid: string; const AJwkJson: string; out AError: string): Boolean;
var
  Alg: TGSecJwtAlg;
  PrivPem, PubPem: string;
begin
  Result := False;
  if not GSec.OpenSsl.EnsureOpenSslLoaded(AError) then
    Exit;
  if ImportMlDsaPrivateKeyFromAkpJwk(AJwkJson, Alg, PrivPem, PubPem, AError) then
  begin
    AddAsymmetricKey(AKid, Alg, PubPem, PrivPem);
    Result := True;
    Exit;
  end;
  if ImportMlDsaPublicKeyFromAkpJwk(AJwkJson, Alg, PubPem, AError) then
  begin
    AddAsymmetricKey(AKid, Alg, PubPem, '');
    Result := True;
  end;
end;

function TJWTManager.ValidateAsymmetricOrRfc9964Token(const AToken: string; out AResult: TGSecJwtVerifyResult): Boolean;
var
  Opts: TGSecJwtVerifyOptions;
  I, Count: Integer;
  AlgVal: TGSecJwtAlg;
  ErrMsg: string;
  NowUnix: Int64;
begin
  FillChar(AResult, SizeOf(AResult), 0);
  if not GSec.OpenSsl.EnsureOpenSslLoaded(ErrMsg) then
  begin
    AResult.ErrorMsg := ErrMsg;
    Result := False;
    Exit;
  end;
  Opts := DefaultJwtVerifyOptions;
  Opts.ExpectedIssuer := FIssuer;
  Opts.ExpectedAudience := FAudience;
  Opts.ClockSkewSeconds := FClockSkewTolerance;
  Opts.MaxTokenBytes := FMaxTokenSize;
  Opts.EnableRfc9964 := FEnableRfc9964Jwt;
  Opts.CheckJtiReplay := FEnforceJtiReplay;
  SetLength(Opts.AllowedAlgorithms, Length(FAllowedAlgorithms));
  Count := 0;
  for I := 0 to High(FAllowedAlgorithms) do
  begin
    AlgVal := StrToJwtAlg(FAllowedAlgorithms[I]);
    if AlgVal <> jaNone then
    begin
      Opts.AllowedAlgorithms[Count] := AlgVal;
      Inc(Count);
    end;
  end;
  SetLength(Opts.AllowedAlgorithms, Count);
  NowUnix := DateTimeToUnix(NowUTC, True);
  AResult := FGSecJwt.VerifyToken(AToken, Opts, NowUnix);
  Result := AResult.Valid;
end;

function TJWTManager.CreateAsymmetricOrRfc9964Token(const AKid, APayloadJson: string; out AError: string): string;
begin
  if not GSec.OpenSsl.EnsureOpenSslLoaded(AError) then
  begin
    Result := '';
    Exit;
  end;
  Result := FGSecJwt.SignToken(AKid, APayloadJson, AError);
end;

end.
