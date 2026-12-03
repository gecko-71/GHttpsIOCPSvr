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
program ManageUsers;

{$IFDEF FPC}
  {$I GPlatform.inc}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$APPTYPE CONSOLE}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$R *.res}
{$ENDIF}

uses
{$IFDEF FPC}
{$IFNDEF FPC_HEAPTRC}
  cmem,
{$ENDIF}
  cthreads,
  cwstring,
  BaseUnix,
  Types,
  SysUtils,
  Classes,
  StrUtils,
  Generics.Collections,
  system.ioutils,
  system.json,
  system.hash,
  GPlatformCompat in '..\src\GPlatformCompat.pas'
{$ELSE}
  Windows,
  Types,
  SysUtils,
  Classes,
  System.IOUtils,
  System.JSON,
  System.Hash,
  StrUtils,
  Generics.Collections,
  GPlatformCompat in '..\src\GPlatformCompat.pas'
{$ENDIF};

function GStartsTextASCII(const APrefix, AStr: string): Boolean;
begin
  if Length(AStr) < Length(APrefix) then
    Exit(False);
  Result := GSameTextASCII(Copy(AStr, 1, Length(APrefix)), APrefix);
end;

procedure GDeleteFile(const APath: string);
begin
{$IFDEF FPC}
  TFile.Delete(AnsiString(UTF8Encode(APath)));
{$ELSE}
  TFile.Delete(APath);
{$ENDIF}
end;

procedure GMoveFile(const ASrc, ADst: string);
begin
{$IFDEF FPC}
  TFile.Move(AnsiString(UTF8Encode(ASrc)), AnsiString(UTF8Encode(ADst)));
{$ELSE}
  TFile.Move(ASrc, ADst);
{$ENDIF}
end;

procedure GCopyFile(const ASrc, ADst: string; AOverwrite: Boolean = False);
begin
{$IFDEF FPC}
  TFile.Copy(AnsiString(UTF8Encode(ASrc)), AnsiString(UTF8Encode(ADst)), AOverwrite);
{$ELSE}
  TFile.Copy(ASrc, ADst, AOverwrite);
{$ENDIF}
end;

function GReadAllBytes(const APath: string): TBytes;
begin
{$IFDEF FPC}
  Result := TFile.ReadAllBytes(AnsiString(UTF8Encode(APath)));
{$ELSE}
  Result := TFile.ReadAllBytes(APath);
{$ENDIF}
end;

procedure GWriteAllBytes(const APath: string; const AData: TBytes);
begin
{$IFDEF FPC}
  TFile.WriteAllBytes(AnsiString(UTF8Encode(APath)), AData);
{$ELSE}
  TFile.WriteAllBytes(APath, AData);
{$ENDIF}
end;

procedure GDeleteDirectory(const APath: string; ARecursive: Boolean);
begin
{$IFDEF FPC}
  TDirectory.Delete(AnsiString(UTF8Encode(APath)), ARecursive);
{$ELSE}
  TDirectory.Delete(APath, ARecursive);
{$ENDIF}
end;

function GBytesToHexLower(const ABytes: array of Byte): string;
const
  CHexChars: string = '0123456789abcdef';
var
  I: Integer;
begin
  Result := '';
  SetLength(Result, Length(ABytes) * 2);
  for I := 0 to High(ABytes) do
  begin
    Result[I * 2 + 1] := CHexChars[(ABytes[I] shr 4) + 1];
    Result[I * 2 + 2] := CHexChars[(ABytes[I] and $0F) + 1];
  end;
end;

function GStrToIntDef(const AStr: string; ADefault: Integer): Integer;
var
  Code, ParsedVal: Integer;
begin
  Val(AStr, ParsedVal, Code);
  if Code = 0 then
    Result := ParsedVal
  else
    Result := ADefault;
end;

function GGetDirectories(const APath: string; const APattern: string = ''): TArray<string>;
var
  RawDirs: TStringDynArray;
  I: Integer;
begin
  Result := nil;
{$IFDEF FPC}
  if APattern <> '' then
    RawDirs := TDirectory.GetDirectories(AnsiString(UTF8Encode(APath)), AnsiString(UTF8Encode(APattern)))
  else
    RawDirs := TDirectory.GetDirectories(AnsiString(UTF8Encode(APath)));
  SetLength(Result, Length(RawDirs));
  for I := 0 to High(RawDirs) do
    Result[I] := UTF8ToString(RawByteString(RawDirs[I]));
{$ELSE}
  if APattern <> '' then
    RawDirs := TDirectory.GetDirectories(APath, APattern)
  else
    RawDirs := TDirectory.GetDirectories(APath);
  SetLength(Result, Length(RawDirs));
  for I := 0 to High(RawDirs) do
    Result[I] := RawDirs[I];
{$ENDIF}
end;

function GGetFiles(const APath: string): TArray<string>;
var
  RawFiles: TStringDynArray;
  I: Integer;
begin
  Result := nil;
{$IFDEF FPC}
  RawFiles := TDirectory.GetFiles(AnsiString(UTF8Encode(APath)));
  SetLength(Result, Length(RawFiles));
  for I := 0 to High(RawFiles) do
    Result[I] := UTF8ToString(RawByteString(RawFiles[I]));
{$ELSE}
  RawFiles := TDirectory.GetFiles(APath);
  SetLength(Result, Length(RawFiles));
  for I := 0 to High(RawFiles) do
    Result[I] := RawFiles[I];
{$ENDIF}
end;

procedure GWriteAllTextUtf8(const APath, AText: string);
begin
{$IFDEF FPC}
  TFile.WriteAllText(AnsiString(UTF8Encode(APath)), AnsiString(UTF8Encode(AText)), TEncoding.UTF8);
{$ELSE}
  TFile.WriteAllText(APath, AText, TEncoding.UTF8);
{$ENDIF}
end;

function GIfThenStr(ACond: Boolean; const ATrue, AFalse: string): string;
begin
  if ACond then
    Result := ATrue
  else
    Result := AFalse;
end;

function GetExeDir: string;
begin
  Result := GExtractFilePath(GParamStr(0));
{$IFDEF MSWINDOWS}
  if Result = '' then
    Result := GExtractFilePath(GetModuleName(HInstance));
{$ENDIF}
  if (Result <> '') and (Result[Length(Result)] <> '/') and (Result[Length(Result)] <> '\') then
    Result := Result + PathDelim;
end;

function GetUsersPath: string;
begin
  Result := GPathCombine(GetExeDir, 'users.json');
end;

function HasFlag(const AName: string): Boolean; forward;

function GetAppsPath: string;
begin
  Result := GPathCombine(GetExeDir, 'apps.json');
end;

{$IFDEF MSWINDOWS}
const
  BCRYPT_USE_SYSTEM_PREFERRED_RNG = $00000002;
  BCRYPT_ALG_HANDLE_HMAC_FLAG = $00000008;
  BCRYPT_SHA256_ALGORITHM = 'SHA256';
  MOVEFILE_WRITE_THROUGH = $00000008;

function DeleteAppContainerProfile(pszAppContainerName: PWideChar): HRESULT; stdcall; external 'userenv.dll' name 'DeleteAppContainerProfile';

function BCryptOpenAlgorithmProvider(
  out phAlgorithm: THandle;
  pszAlgId: LPCWSTR;
  pszImplementation: LPCWSTR;
  dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';

function BCryptCloseAlgorithmProvider(
  hAlgorithm: THandle;
  dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';

function BCryptGenRandom(
  hAlgorithm: THandle;
  pbBuffer: PByte;
  cbBuffer: ULONG;
  dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';

function BCryptDeriveKeyPBKDF2(
  hPrf: THandle;
  pbPassword: PByte;
  cbPassword: ULONG;
  pbSalt: PByte;
  cbSalt: ULONG;
  cIterations: UInt64;
  pbDerivedKey: PByte;
  cbDerivedKey: ULONG;
  dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';
{$ELSE}
function PKCS5_PBKDF2_HMAC(const pass: PAnsiChar; passlen: Integer; const salt: PByte; saltlen: Integer; iter: Integer; digest: Pointer; keylen: Integer; out_key: PByte): Integer; cdecl; external 'libcrypto.so.3';
function EVP_sha256: Pointer; cdecl; external 'libcrypto.so.3';
function RAND_bytes(buf: PByte; num: Integer): Integer; cdecl; external 'libcrypto.so.3';
{$ENDIF}

function GenerateSalt(const AUsername: string): string;
var
  SaltBytes: array[0..15] of Byte;
  I: Integer;
begin
{$IFDEF MSWINDOWS}
  if BCryptGenRandom(0, @SaltBytes[0], Length(SaltBytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) <> 0 then
  begin
    for I := 0 to High(SaltBytes) do
      SaltBytes[I] := Random(256);
  end;
{$ELSE}
  if RAND_bytes(@SaltBytes[0], Length(SaltBytes)) <> 1 then
  begin
    for I := 0 to High(SaltBytes) do
      SaltBytes[I] := Random(256);
  end;
{$ENDIF}
  Result := GBytesToHexLower(SaltBytes);
end;

function ComputeHash(const ASalt, APassword: string): string;
var
{$IFDEF MSWINDOWS}
  hAlg: THandle;
  pPass, pSalt: PByte;
{$ENDIF}
  PassBytes, SaltBytes: TBytes;
  DerivedBytes: array[0..31] of Byte;
begin
  Result := '';
  PassBytes := TEncoding.UTF8.GetBytes(APassword);
  SaltBytes := TEncoding.UTF8.GetBytes(ASalt);
  FillChar(DerivedBytes[0], Length(DerivedBytes), 0);
{$IFDEF MSWINDOWS}
  if BCryptOpenAlgorithmProvider(hAlg, BCRYPT_SHA256_ALGORITHM, nil, BCRYPT_ALG_HANDLE_HMAC_FLAG) = 0 then
  begin
    try
      pPass := nil;
      if Length(PassBytes) > 0 then
        pPass := @PassBytes[0];
      pSalt := nil;
      if Length(SaltBytes) > 0 then
        pSalt := @SaltBytes[0];
      if BCryptDeriveKeyPBKDF2(hAlg, pPass, Length(PassBytes), pSalt, Length(SaltBytes), 100000, @DerivedBytes[0], Length(DerivedBytes), 0) = 0 then
      begin
        Result := GBytesToHexLower(DerivedBytes);
      end;
    finally
      BCryptCloseAlgorithmProvider(hAlg, 0);
    end;
  end;
{$ELSE}
  if Length(PassBytes) > 0 then
  begin
    if PKCS5_PBKDF2_HMAC(PAnsiChar(@PassBytes[0]), Length(PassBytes), @SaltBytes[0], Length(SaltBytes), 100000, EVP_sha256, 32, @DerivedBytes[0]) <> 0 then
    begin
      Result := GBytesToHexLower(DerivedBytes);
    end;
  end;
{$ENDIF}
  if Result <> '' then
    Result := GFormat('PBKDF2$100000$%s', [Result]);
end;

procedure BackupFile(const AFilePath: string);
var
  Dir, BaseName, Ext, Prefix, OldF, NewF: string;
  I: Integer;
begin
  if not GFileExists(AFilePath) then
    Exit;
  Dir := GExtractFilePath(AFilePath);
  BaseName := ExtractFileName(AFilePath);
  Ext := ExtractFileExt(AFilePath);
  Prefix := ChangeFileExt(BaseName, '');

  OldF := GPathCombine(Dir, GFormat('%s_v5%s', [Prefix, Ext]));
  if GFileExists(OldF) then
    GDeleteFile(OldF);

  for I := 4 downto 1 do
  begin
    OldF := GPathCombine(Dir, GFormat('%s_v%d%s', [Prefix, I, Ext]));
    NewF := GPathCombine(Dir, GFormat('%s_v%d%s', [Prefix, I + 1, Ext]));
    if GFileExists(OldF) then
    begin
      if GFileExists(NewF) then
        GDeleteFile(NewF);
      GMoveFile(OldF, NewF);
    end;
  end;

  NewF := GPathCombine(Dir, GFormat('%s_v1%s', [Prefix, Ext]));
  GCopyFile(AFilePath, NewF);
end;

procedure GrantSandboxPermissions(const ADir: string);
{$IFDEF MSWINDOWS}
var
  Cmd: string;
  SI: TStartupInfo;
  PI: TProcessInformation;
begin
  if (ADir = '') or not GDirectoryExists(ADir) then
    Exit;
  Cmd := GFormat('icacls "%s" /grant "*S-1-5-11:(OI)(CI)F" /T /Q', [ADir]);
  FillChar(SI, SizeOf(SI), 0);
  SI.cb := SizeOf(SI);
  SI.dwFlags := STARTF_USESHOWWINDOW;
  SI.wShowWindow := SW_HIDE;
  UniqueString(Cmd);
  if CreateProcess(nil, PChar(Cmd), nil, nil, False, CREATE_NO_WINDOW, nil, nil, SI, PI) then
  begin
    WaitForSingleObject(PI.hProcess, 5000);
    CloseHandle(PI.hProcess);
    CloseHandle(PI.hThread);
  end;
end;
{$ELSE}
begin
  if (ADir = '') or not GDirectoryExists(ADir) then
    Exit;
  FpChmod(PAnsiChar(AnsiString(ADir)), &755);
end;
{$ENDIF}

function SplitComma(const AText: string): TArray<string>;
var
  Parts: TArray<string>;
  I, Count: Integer;
  S: string;
begin
  Result := nil;
  Parts := AText.Split([',']);
  Count := 0;
  SetLength(Result, Length(Parts));
  for I := 0 to High(Parts) do
  begin
    S := Trim(Parts[I]);
    if S <> '' then
    begin
      Result[Count] := S;
      Inc(Count);
    end;
  end;
  SetLength(Result, Count);
end;

function IsValidIdentifier(const AId: string): Boolean;
var
  I: Integer;
  Ch: Char;
begin
  Result := False;
  if Trim(AId) = '' then
    Exit;
  for I := 1 to Length(AId) do
  begin
    Ch := AId[I];
    if not (CharInSet(Ch, ['a'..'z', 'A'..'Z', '0'..'9', '_', '-'])) then
      Exit;
  end;
  Result := True;
end;

function IsSafeSandboxDirectory(const ASandboxDir, ABaseDir: string): Boolean;
var
  NormSandbox, NormBase, ParentOfBase: string;
  Leaf: string;
begin
  if Trim(ASandboxDir) = '' then
    Exit(False);

  if Pos('..', ASandboxDir) > 0 then
    Exit(False);

  Leaf := ExtractFileName(ExcludeTrailingPathDelimiter(Trim(ASandboxDir)));
  if not GStartsTextASCII('sandbox_', Leaf) then
    Exit(False);

  NormSandbox := LowerCase(ExcludeTrailingPathDelimiter(GGetFullPath(GPathCombine(ABaseDir, ASandboxDir))));
  NormBase := LowerCase(ExcludeTrailingPathDelimiter(GGetFullPath(ABaseDir)));
  ParentOfBase := LowerCase(ExcludeTrailingPathDelimiter(GGetFullPath(GExtractFilePath(NormBase))));

  if (NormSandbox = NormBase) or (NormSandbox = ParentOfBase) or (Length(NormSandbox) <= Length(NormBase)) then
    Exit(False);

  if GSameTextASCII(Leaf, 'web') or GSameTextASCII(Leaf, 'apps') or GSameTextASCII(Leaf, 'python') or
     GSameTextASCII(Leaf, 'trusted_clients') or GSameTextASCII(Leaf, 'certs') or GSameTextASCII(Leaf, 'bin') or
     GSameTextASCII(Leaf, 'conf') or GSameTextASCII(Leaf, 'config') or GSameTextASCII(Leaf, 'log') or GSameTextASCII(Leaf, 'logs') then
    Exit(False);

  Result := True;
end;

function ArrayToJsonArray(const AArr: TArray<string>): TJSONArray;
var
  I: Integer;
begin
  Result := TJSONArray.Create;
  for I := 0 to High(AArr) do
    Result.Add(AArr[I]);
end;

function JsonArrayToArray(AJsonArr: TJSONArray): TArray<string>;
var
  I: Integer;
begin
  if AJsonArr = nil then
    Exit(nil);
  SetLength(Result, AJsonArr.Count);
  for I := 0 to AJsonArr.Count - 1 do
    Result[I] := AJsonArr.Items[I].Value;
end;

function LoadRootObject(const AFilePath: string): TJSONObject;
var
  RawBytes: TBytes;
  Content: string;
  Val: TJSONValue;
begin
  Result := nil;
  if not GFileExists(AFilePath) then
    Exit;
  RawBytes := GReadAllBytes(AFilePath);
  if (Length(RawBytes) >= 3) and (RawBytes[0] = $EF) and (RawBytes[1] = $BB) and (RawBytes[2] = $BF) then
    RawBytes := Copy(RawBytes, 3, Length(RawBytes) - 3);
  Content := string(TEncoding.UTF8.GetString(RawBytes));
  Val := TJSONObject.ParseJSONValue(Content);
  if Val is TJSONObject then
    Result := Val as TJSONObject
  else if Assigned(Val) then
    Val.Free;
end;

procedure SaveRootObject(const AFilePath: string; ARoot: TJSONObject);
var
  RawBytes: TBytes;
  TempFile, AltPath, BaseDir, FileName: string;
begin
  BackupFile(AFilePath);
  RawBytes := TEncoding.UTF8.GetBytes(ARoot.Format(2) + sLineBreak);
  TempFile := AFilePath + '.tmp';
  GWriteAllBytes(TempFile, RawBytes);
{$IFDEF MSWINDOWS}
  if not MoveFileExW(PWideChar(WideString(TempFile)), PWideChar(WideString(AFilePath)), MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) then
  begin
    GDeleteFile(TempFile);
    GWriteAllBytes(AFilePath, RawBytes);
  end;
{$ELSE}
  if GFileExists(AFilePath) then
    GDeleteFile(AFilePath);
  GMoveFile(TempFile, AFilePath);
{$ENDIF}

  BaseDir := GExtractFilePath(AFilePath);
  FileName := ExtractFileName(AFilePath);
  AltPath := GGetFullPath(GPathCombine(BaseDir, '..\..\' + FileName));
  if GFileExists(AltPath) and not GSameTextASCII(AltPath, AFilePath) then
  begin
    BackupFile(AltPath);
    GWriteAllBytes(AltPath, RawBytes);
  end
  else
  begin
    AltPath := GGetFullPath(GPathCombine(BaseDir, 'Win64\Debug\' + FileName));
    if GFileExists(AltPath) and not GSameTextASCII(AltPath, AFilePath) then
    begin
      BackupFile(AltPath);
      GWriteAllBytes(AltPath, RawBytes);
    end;
  end;
end;

function FindObj(AObj: TJSONObject; const AName: string): TJSONObject;
var
  Val: TJSONValue;
begin
  Result := nil;
  if AObj = nil then Exit;
  Val := AObj.FindValue(AName);
  if Val is TJSONObject then
    Result := TJSONObject(Val);
end;

function FindArr(AObj: TJSONObject; const AName: string): TJSONArray;
var
  Val: TJSONValue;
begin
  Result := nil;
  if AObj = nil then Exit;
  Val := AObj.FindValue(AName);
  if Val is TJSONArray then
    Result := TJSONArray(Val);
end;

function GetStr(AObj: TJSONObject; const AName: string; const ADefault: string = ''): string;
var
  Val: TJSONValue;
begin
  Result := ADefault;
  if AObj = nil then Exit;
  Val := AObj.FindValue(AName);
  if Val <> nil then
    Result := Val.Value;
end;

function GetBool(AObj: TJSONObject; const AName: string; ADefault: Boolean = False): Boolean;
var
  Val: TJSONValue;
begin
  Result := ADefault;
  if AObj = nil then Exit;
  Val := AObj.FindValue(AName);
  if Val is TJSONTrue then
    Result := True
  else if Val is TJSONFalse then
    Result := False
  else if Val <> nil then
    Result := GSameTextASCII(Val.Value, 'true');
end;

function GetInt(AObj: TJSONObject; const AName: string; ADefault: Integer = 0): Integer;
var
  Val: TJSONValue;
begin
  Result := ADefault;
  if AObj = nil then Exit;
  Val := AObj.FindValue(AName);
  if Val is TJSONNumber then
    Result := TJSONNumber(Val).AsInt
  else if Val <> nil then
    Result := GStrToIntDef(Val.Value, ADefault);
end;

function LoadUsersArray(const AFilePath: string; out ARoot: TJSONObject): TJSONArray;
begin
  ARoot := LoadRootObject(AFilePath);
  if ARoot = nil then
    ARoot := TJSONObject.Create;
  Result := FindArr(ARoot, 'users');
  if Result = nil then
  begin
    Result := TJSONArray.Create;
    ARoot.AddPair('users', Result);
  end;
end;

function LoadAppsArray(const AFilePath: string; out ARoot: TJSONObject): TJSONArray;
begin
  ARoot := LoadRootObject(AFilePath);
  if ARoot = nil then
    ARoot := TJSONObject.Create;
  Result := FindArr(ARoot, 'apps');
  if Result = nil then
  begin
    Result := TJSONArray.Create;
    ARoot.AddPair('apps', Result);
  end;
end;

procedure ListUsers;
var
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj, GrantsObj: TJSONObject;
  I: Integer;
  UName, URole, USandbox, AppsStr, NetStr, JobStr, FullDiskStr, CertStr: string;
  AppsArr: TJSONArray;
begin
  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    if (UsersArr = nil) or (UsersArr.Count = 0) then
    begin
      Writeln('No users found in: ', GetUsersPath);
      Exit;
    end;

    Writeln(GFormat('%-12s %-8s %-16s %-5s %-8s %-9s %-16s %-20s', ['Username', 'Role', 'Cert', 'Net', 'JobOnly', 'FullDisk', 'Sandbox', 'Apps']));
    Writeln(StringOfChar('-', 100));
    for I := 0 to UsersArr.Count - 1 do
    begin
      UserObj := UsersArr.Items[I] as TJSONObject;
      UName := GetStr(UserObj, 'username');
      URole := GetStr(UserObj, 'role', 'user');
      USandbox := GetStr(UserObj, 'sandbox');
      CertStr := GetStr(UserObj, 'clientCertificate', '-');
      NetStr := 'YES';
      JobStr := 'NO';
      FullDiskStr := 'NO';
      GrantsObj := FindObj(UserObj, 'grants');
      if GrantsObj <> nil then
      begin
        if not GetBool(GrantsObj, 'network', True) then
          NetStr := 'NO';
        if GetBool(GrantsObj, 'allowJobOnly', False) then
          JobStr := 'YES';
        if GetBool(GrantsObj, 'fullDiskAccess', False) then
          FullDiskStr := 'YES';
      end;
      AppsArr := FindArr(UserObj, 'apps');
      if AppsArr <> nil then
        AppsStr := string.Join(', ', JsonArrayToArray(AppsArr))
      else
        AppsStr := '*';
      Writeln(GFormat('%-12s %-8s %-16s %-5s %-8s %-9s %-16s %-20s', [UName, URole, CertStr, NetStr, JobStr, FullDiskStr, USandbox, AppsStr]));
    end;
    Writeln;
    Writeln(GFormat('Total users: %d', [UsersArr.Count]));
    Writeln;
  finally
    Root.Free;
  end;
end;

procedure ShowUser(const AUsername: string);
var
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj, GrantsObj: TJSONObject;
  I: Integer;
  Found: Boolean;
  UName, URole, USandbox, AppsStr, SaltStr, HashStr: string;
  NetStr, JobStr, FullDiskStr, UploadStr, DownloadStr, ReadStr, WriteStr: string;
  AppsArr, ReadArr, WriteArr: TJSONArray;
begin
  if AUsername = '' then
  begin
    Writeln('[ERROR] Username required. Usage: ManageUsers show <username>');
    Exit;
  end;
  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    Found := False;
    for I := 0 to UsersArr.Count - 1 do
    begin
      UserObj := UsersArr.Items[I] as TJSONObject;
      UName := GetStr(UserObj, 'username');
      if GSameTextASCII(UName, AUsername) then
      begin
        Found := True;
        URole := GetStr(UserObj, 'role', 'user');
        USandbox := GetStr(UserObj, 'sandbox');
        SaltStr := GetStr(UserObj, 'salt');
        HashStr := GetStr(UserObj, 'passwordHash');
        NetStr := 'YES';
        JobStr := 'NO';
        FullDiskStr := 'NO';
        UploadStr := 'YES';
        DownloadStr := 'YES';
        ReadStr := '';
        WriteStr := '';
        GrantsObj := FindObj(UserObj, 'grants');
        if GrantsObj <> nil then
        begin
          if not GetBool(GrantsObj, 'network', True) then
            NetStr := 'NO';
          if GetBool(GrantsObj, 'allowJobOnly', False) then
            JobStr := 'YES';
          if GetBool(GrantsObj, 'fullDiskAccess', False) then
            FullDiskStr := 'YES';
          if not GetBool(GrantsObj, 'upload', True) then
            UploadStr := 'NO';
          if not GetBool(GrantsObj, 'download', True) then
            DownloadStr := 'NO';
          ReadArr := FindArr(GrantsObj, 'allowedDirsRead');
          if ReadArr <> nil then
            ReadStr := string.Join(', ', JsonArrayToArray(ReadArr));
          WriteArr := FindArr(GrantsObj, 'allowedDirsWrite');
          if WriteArr <> nil then
            WriteStr := string.Join(', ', JsonArrayToArray(WriteArr));
        end;
        AppsArr := FindArr(UserObj, 'apps');
        if AppsArr <> nil then
          AppsStr := string.Join(', ', JsonArrayToArray(AppsArr))
        else
          AppsStr := '*';

        Writeln('============================================================');
        Writeln(GFormat(' User Details: %s', [UName]));
        Writeln('============================================================');
        Writeln(GFormat('  Role:             %s', [URole]));
        Writeln(GFormat('  Client Certificate: %s', [GetStr(UserObj, 'clientCertificate', 'None (Password auth only)')]));
        Writeln(GFormat('  Sandbox:          %s', [USandbox]));
        Writeln(GFormat('  Network Access:   %s', [NetStr]));
        Writeln(GFormat('  Job-Only Access:  %s', [JobStr]));
        Writeln(GFormat('  Full Disk Access: %s', [FullDiskStr]));
        Writeln(GFormat('  PowerShell Outside Sandbox: %s', [GIfThenStr(GetBool(GrantsObj, 'powershellAccessEverywhere', GetBool(GrantsObj, 'powershellOutsideSandbox', False)), 'YES', 'NO')]));
        Writeln(GFormat('  Upload Access:    %s', [UploadStr]));
        Writeln(GFormat('  Download Access:  %s', [DownloadStr]));
        Writeln(GFormat('  Allowed Apps:     %s', [AppsStr]));
        Writeln(GFormat('  Allowed Read:     %s', [ReadStr]));
        Writeln(GFormat('  Allowed Write:    %s', [WriteStr]));
        Writeln(GFormat('  Salt:             %s', [SaltStr]));
        Writeln(GFormat('  Password Hash:    %s', [HashStr]));
        Writeln('============================================================');
        Writeln;
        Break;
      end;
    end;
    if not Found then
      Writeln(GFormat('[ERROR] User ''%s'' not found.', [AUsername]));
  finally
    Root.Free;
  end;
end;

procedure AddUser(const AUsername, APassword: string; const AApps: TArray<string>;
  const ASandbox, ARole: string; ANetwork, AAllowJobOnly, AFullDisk: Boolean;
  const ADirsRead, ADirsWrite: TArray<string>; AUpload: Boolean = True; ADownload: Boolean = True;
  APowerShellOutsideSandbox: Boolean = False; const AClientCert: string = '');
var
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj, GrantsObj: TJSONObject;
  ExistingIdx, I: Integer;
  Salt, PwdHash, FullSandbox: string;
  EffectiveRole, EffectiveSandbox: string;
  EffectiveApps, EffectiveDirsRead, EffectiveDirsWrite: TArray<string>;
  EffectiveJobOnly, EffectiveFullDisk, EffectivePowerShellEverywhere: Boolean;
begin
  if (AUsername = '') or (Pos(' ', AUsername) > 0) or (Pos(':', AUsername) > 0) or
     (Pos('/', AUsername) > 0) or (Pos('\', AUsername) > 0) or (Pos('"', AUsername) > 0) then
  begin
    Writeln(GFormat('[ERROR] Invalid username ''%s''. Usernames cannot contain spaces, colons, or slashes.', [AUsername]));
    Exit;
  end;

  if Length(APassword) < 4 then
  begin
    Writeln('[ERROR] Password is too short. Minimum 4 characters required.');
    Exit;
  end;

  EffectiveRole := ARole;
  if EffectiveRole = '' then
    EffectiveRole := 'user';

  EffectiveSandbox := ASandbox;
  if EffectiveSandbox = '' then
    EffectiveSandbox := 'sandbox_' + AUsername;

  if Length(AApps) > 0 then
    EffectiveApps := AApps
  else
  begin
    if GSameTextASCII(EffectiveRole, 'admin') then
      EffectiveApps := ['*']
    else
      EffectiveApps := ['far', 'edit', 'powershell', 'pytui', 'python'];
  end;

  if GSameTextASCII(EffectiveRole, 'admin') then
  begin
    EffectiveJobOnly := True;
    EffectiveFullDisk := True;
    EffectivePowerShellEverywhere := True;
    EffectiveDirsRead := ['*'];
    EffectiveDirsWrite := ['*'];
  end
  else
  begin
    EffectiveJobOnly := AAllowJobOnly;
    EffectiveFullDisk := AFullDisk;
    EffectivePowerShellEverywhere := APowerShellOutsideSandbox;
    EffectiveDirsRead := ADirsRead;
    EffectiveDirsWrite := ADirsWrite;
  end;

  FullSandbox := GPathCombine(GetExeDir, EffectiveSandbox);
  if not GDirectoryExists(FullSandbox) then
  begin
    GForceDirectories(FullSandbox);
    Writeln('[OK] Created sandbox directory: ', FullSandbox);
  end;
  GForceDirectories(GPathCombine(FullSandbox, 'AppData'));
  GForceDirectories(GPathCombine(FullSandbox, 'Documents'));
  GForceDirectories(GPathCombine(FullSandbox, 'tmp'));
  GForceDirectories(GPathCombine(FullSandbox, 'profile'));
  GForceDirectories(GPathCombine(FullSandbox, 'apps'));
  GrantSandboxPermissions(FullSandbox);

  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    Salt := GenerateSalt(AUsername);
    PwdHash := ComputeHash(Salt, APassword);

    UserObj := TJSONObject.Create;
    UserObj.AddPair('username', AUsername);
    UserObj.AddPair('role', EffectiveRole);
    UserObj.AddPair('salt', Salt);
    UserObj.AddPair('passwordHash', PwdHash);
    UserObj.AddPair('sandbox', EffectiveSandbox);
    if AClientCert <> '' then
      UserObj.AddPair('clientCertificate', AClientCert);
    UserObj.AddPair('apps', ArrayToJsonArray(EffectiveApps));

    GrantsObj := TJSONObject.Create;
    GrantsObj.AddPair('network', TJSONBool.Create(ANetwork));
    GrantsObj.AddPair('allowJobOnly', TJSONBool.Create(EffectiveJobOnly));
    GrantsObj.AddPair('fullDiskAccess', TJSONBool.Create(EffectiveFullDisk));
    GrantsObj.AddPair('powershellAccessEverywhere', TJSONBool.Create(EffectivePowerShellEverywhere));
    GrantsObj.AddPair('powershellOutsideSandbox', TJSONBool.Create(EffectivePowerShellEverywhere));
    GrantsObj.AddPair('upload', TJSONBool.Create(AUpload));
    GrantsObj.AddPair('download', TJSONBool.Create(ADownload));
    GrantsObj.AddPair('allowedDirsRead', ArrayToJsonArray(EffectiveDirsRead));
    GrantsObj.AddPair('allowedDirsWrite', ArrayToJsonArray(EffectiveDirsWrite));
    UserObj.AddPair('grants', GrantsObj);

    ExistingIdx := -1;
    for I := 0 to UsersArr.Count - 1 do
    begin
      if GSameTextASCII(GetStr(UsersArr.Items[I] as TJSONObject, 'username'), AUsername) then
      begin
        ExistingIdx := I;
        Break;
      end;
    end;

    if (ExistingIdx >= 0) and not HasFlag('force') then
    begin
      Writeln(GFormat('[ERROR] User ''%s'' already exists! Use edit command or --force.', [AUsername]));
      UserObj.Free;
      Exit;
    end;

    if ExistingIdx >= 0 then
    begin
      UsersArr.Remove(ExistingIdx).Free;
      UsersArr.AddElement(UserObj);
      Writeln(GFormat('[OK] Updated existing user ''%s'' in %s', [AUsername, GetUsersPath]));
    end
    else
    begin
      UsersArr.AddElement(UserObj);
      Writeln(GFormat('[OK] Added new user ''%s'' to %s', [AUsername, GetUsersPath]));
    end;

    SaveRootObject(GetUsersPath, Root);

    Writeln;
    Writeln(GFormat('User ''%s'' successfully configured!', [AUsername]));
    Writeln('  Role:    ', EffectiveRole);
    Writeln('  Sandbox: ', EffectiveSandbox);
    Writeln('  Apps:    ', string.Join(', ', EffectiveApps));
    Writeln('  Salt:    ', Salt);
    Writeln('  Hash:    ', PwdHash);
    Writeln;
  finally
    Root.Free;
  end;
end;

procedure ChangePassword(const AUsername, ANewPassword: string);
var
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj: TJSONObject;
  I: Integer;
  Found: Boolean;
  Salt, PwdHash: string;
begin
  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    Found := False;
    for I := 0 to UsersArr.Count - 1 do
    begin
      UserObj := UsersArr.Items[I] as TJSONObject;
      if GSameTextASCII(GetStr(UserObj, 'username'), AUsername) then
      begin
        Salt := GenerateSalt(AUsername);
        PwdHash := ComputeHash(Salt, ANewPassword);
        UserObj.RemovePair('salt').Free;
        UserObj.AddPair('salt', Salt);
        UserObj.RemovePair('passwordHash').Free;
        UserObj.AddPair('passwordHash', PwdHash);
        Found := True;
        Break;
      end;
    end;

    if Found then
    begin
      SaveRootObject(GetUsersPath, Root);
      Writeln;
      Writeln(GFormat('Password for ''%s'' successfully updated!', [AUsername]));
      Writeln;
    end
    else
    begin
      Writeln;
      Writeln(GFormat('[ERROR] User ''%s'' not found.', [AUsername]));
      Writeln;
      ExitCode := 1;
    end;
  finally
    Root.Free;
  end;
end;

procedure DeleteUser(const AUsername: string);
var
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj: TJSONObject;
  I: Integer;
  Found: Boolean;
  SandboxDir, FullSandbox, CanonicalSandbox, CanonicalExeDir, ParentSandbox: string;
{$IFDEF MSWINDOWS}
  Leaf, SafeLeaf, PathHash: string;
  Ch: Char;
{$ENDIF}
begin
  SandboxDir := '';
  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    Found := False;
    for I := 0 to UsersArr.Count - 1 do
    begin
      UserObj := UsersArr.Items[I] as TJSONObject;
      if GSameTextASCII(GetStr(UserObj, 'username'), AUsername) then
      begin
        SandboxDir := GetStr(UserObj, 'sandbox');
        if (SandboxDir <> '') and not IsSafeSandboxDirectory(SandboxDir, GetExeDir) then
        begin
          Writeln(GFormat('[ERROR] Refusing to delete protected or non-sandbox directory: %s', [SandboxDir]));
          ExitCode := 1;
          Exit;
        end;
        UsersArr.Remove(I).Free;
        Found := True;
        Break;
      end;
    end;

    if Found then
    begin
      SaveRootObject(GetUsersPath, Root);
      Writeln;
      Writeln(GFormat('User ''%s'' deleted from configuration.', [AUsername]));
      if SandboxDir <> '' then
      begin
{$IFDEF MSWINDOWS}
        Leaf := ExtractFileName(ExcludeTrailingPathDelimiter(SandboxDir));
        SafeLeaf := '';
        for Ch in Leaf do
          if CharInSet(Ch, ['a'..'z', 'A'..'Z', '0'..'9', '_', '-']) then
            SafeLeaf := SafeLeaf + Ch;
        FullSandbox := GPathCombine(GetExeDir, SandboxDir);
        PathHash := Copy(THashSHA2.GetHashString(GGetFullPath(FullSandbox)), 1, 12);
        DeleteAppContainerProfile(PWideChar(WideString('GTermBox.' + SafeLeaf + '.' + PathHash)));
        DeleteAppContainerProfile(PWideChar(WideString('GTermBox.' + SafeLeaf)));
{$ELSE}
        FullSandbox := GPathCombine(GetExeDir, SandboxDir);
{$ENDIF}
        if GDirectoryExists(FullSandbox) then
        begin
          CanonicalSandbox := GGetFullPath(FullSandbox);
          CanonicalExeDir := GGetFullPath(GetExeDir);
          if (CanonicalSandbox <> CanonicalExeDir) and (Length(CanonicalSandbox) > Length(CanonicalExeDir)) then
          begin
            try
              GDeleteDirectory(FullSandbox, True);
              Writeln(GFormat('[OK] Deleted sandbox directory from disk: %s', [FullSandbox]));
            except
              on E: Exception do
                Writeln(GFormat('[WARN] Could not delete sandbox directory: %s (%s)', [FullSandbox, E.Message]));
            end;
          end;
        end;
        ParentSandbox := GPathCombine(GExtractFilePath(ExcludeTrailingPathDelimiter(GetExeDir)), SandboxDir);
        if GDirectoryExists(ParentSandbox) then
        begin
          CanonicalSandbox := GGetFullPath(ParentSandbox);
          CanonicalExeDir := GGetFullPath(GExtractFilePath(ExcludeTrailingPathDelimiter(GetExeDir)));
          if (CanonicalSandbox <> CanonicalExeDir) and (Length(CanonicalSandbox) > Length(CanonicalExeDir)) then
          begin
            try
              GDeleteDirectory(ParentSandbox, True);
              Writeln(GFormat('[OK] Deleted parent sandbox directory from disk: %s', [ParentSandbox]));
            except
            end;
          end;
        end;
      end;
      Writeln;
    end
    else
    begin
      Writeln;
      Writeln(GFormat('[ERROR] User ''%s'' not found.', [AUsername]));
      Writeln;
      ExitCode := 1;
    end;
  finally
    Root.Free;
  end;
end;

procedure ListApps;
var
  Root: TJSONObject;
  AppsArr: TJSONArray;
  AppObj: TJSONObject;
  I: Integer;
  AppId, AppName, Sandbox, NetStr, Cmd, RolesStr: string;
  RolesArr: TJSONArray;
begin
  AppsArr := LoadAppsArray(GetAppsPath, Root);
  try
    if (AppsArr = nil) or (AppsArr.Count = 0) then
    begin
      Writeln('No apps found in: ', GetAppsPath);
      Exit;
    end;

    Writeln(GFormat('%-14s %-24s %-10s %-5s %-26s %-16s', ['ID', 'Name', 'Sandbox', 'Net', 'Command', 'Roles']));
    Writeln(StringOfChar('-', 98));
    for I := 0 to AppsArr.Count - 1 do
    begin
      AppObj := AppsArr.Items[I] as TJSONObject;
      AppId := GetStr(AppObj, 'id');
      AppName := GetStr(AppObj, 'name');
      Sandbox := GetStr(AppObj, 'sandbox', 'standard');
      NetStr := 'NO';
      if GetBool(AppObj, 'network', False) then
        NetStr := 'YES';
      Cmd := GetStr(AppObj, 'command');
      RolesArr := FindArr(AppObj, 'roles');
      if RolesArr <> nil then
        RolesStr := string.Join(', ', JsonArrayToArray(RolesArr))
      else
        RolesStr := 'admin, user';
      Writeln(GFormat('%-14s %-24s %-10s %-5s %-26s %-16s', [AppId, AppName, Sandbox, NetStr, Cmd, RolesStr]));
    end;
    Writeln;
    Writeln(GFormat('Total apps: %d', [AppsArr.Count]));
    Writeln;
  finally
    Root.Free;
  end;
end;

procedure ShowApp(const AAppId: string);
var
  Root: TJSONObject;
  AppsArr: TJSONArray;
  AppObj: TJSONObject;
  I: Integer;
  Found: Boolean;
  AppId, AppName, Sandbox, NetStr, Cmd, RolesStr, WDir, ArgsStr, EnvStr: string;
  ColsVal, RowsVal: Integer;
  RolesArr, ArgsArr, EnvArr: TJSONArray;
begin
  if AAppId = '' then
  begin
    Writeln('[ERROR] App ID required. Usage: ManageUsers show-app <id>');
    Exit;
  end;
  AppsArr := LoadAppsArray(GetAppsPath, Root);
  try
    Found := False;
    for I := 0 to AppsArr.Count - 1 do
    begin
      AppObj := AppsArr.Items[I] as TJSONObject;
      AppId := GetStr(AppObj, 'id');
      if GSameTextASCII(AppId, AAppId) then
      begin
        Found := True;
        AppName := GetStr(AppObj, 'name');
        Cmd := GetStr(AppObj, 'command');
        Sandbox := GetStr(AppObj, 'sandbox', 'standard');
        WDir := GetStr(AppObj, 'workingDir');
        ColsVal := GetInt(AppObj, 'cols', 120);
        RowsVal := GetInt(AppObj, 'rows', 30);
        NetStr := 'NO';
        if GetBool(AppObj, 'network', False) then
          NetStr := 'YES';
        ArgsArr := FindArr(AppObj, 'args');
        if ArgsArr <> nil then
          ArgsStr := string.Join(', ', JsonArrayToArray(ArgsArr))
        else
          ArgsStr := '';
        EnvArr := FindArr(AppObj, 'env');
        if EnvArr <> nil then
          EnvStr := string.Join(', ', JsonArrayToArray(EnvArr))
        else
          EnvStr := '';
        RolesArr := FindArr(AppObj, 'roles');
        if RolesArr <> nil then
          RolesStr := string.Join(', ', JsonArrayToArray(RolesArr))
        else
          RolesStr := 'admin, user';

        Writeln('============================================================');
        Writeln(GFormat(' App Details: %s (%s)', [AppName, AppId]));
        Writeln('============================================================');
        Writeln(GFormat('  Command:          %s', [Cmd]));
        Writeln(GFormat('  Arguments:        %s', [ArgsStr]));
        Writeln(GFormat('  Sandbox Mode:     %s', [Sandbox]));
        Writeln(GFormat('  Working Dir:      %s', [WDir]));
        Writeln(GFormat('  Network Access:   %s', [NetStr]));
        Writeln(GFormat('  Allowed Roles:    %s', [RolesStr]));
        Writeln(GFormat('  Terminal Window:  %d cols x %d rows', [ColsVal, RowsVal]));
        Writeln(GFormat('  Environment:      %s', [EnvStr]));
        Writeln('============================================================');
        Writeln;
        Break;
      end;
    end;
    if not Found then
      Writeln(GFormat('[ERROR] App ''%s'' not found.', [AAppId]));
  finally
    Root.Free;
  end;
end;

procedure AddApp(const AId, AName, ACommand: string; const AArgs: TArray<string>;
  const AWorkingDir: string; const AEnv: TArray<string>; ACols, ARows: Integer;
  const ASandbox: string; ANetwork: Boolean; const ADirsRead, ADirsWrite, ARoles: TArray<string>);
var
  Root: TJSONObject;
  AppsArr: TJSONArray;
  AppObj: TJSONObject;
  ExistingIdx, I: Integer;
begin
  if (AId = '') or (Pos(' ', AId) > 0) or (Pos('/', AId) > 0) or (Pos('\', AId) > 0) then
  begin
    Writeln(GFormat('[ERROR] Invalid app ID ''%s''. App IDs cannot contain spaces or slashes.', [AId]));
    Exit;
  end;

  AppsArr := LoadAppsArray(GetAppsPath, Root);
  try
    AppObj := TJSONObject.Create;
    AppObj.AddPair('id', AId);
    AppObj.AddPair('name', AName);
    AppObj.AddPair('command', ACommand);
    AppObj.AddPair('args', ArrayToJsonArray(AArgs));
    if AWorkingDir <> '' then
      AppObj.AddPair('workingDir', AWorkingDir);
    AppObj.AddPair('env', ArrayToJsonArray(AEnv));
    AppObj.AddPair('cols', TJSONNumber.Create(ACols));
    AppObj.AddPair('rows', TJSONNumber.Create(ARows));
    AppObj.AddPair('sandbox', ASandbox);
    AppObj.AddPair('network', TJSONBool.Create(ANetwork));
    AppObj.AddPair('allowedDirs', ArrayToJsonArray(ADirsRead));
    AppObj.AddPair('allowedDirsWrite', ArrayToJsonArray(ADirsWrite));
    AppObj.AddPair('roles', ArrayToJsonArray(ARoles));

    ExistingIdx := -1;
    for I := 0 to AppsArr.Count - 1 do
    begin
      if GSameTextASCII(GetStr(AppsArr.Items[I] as TJSONObject, 'id'), AId) then
      begin
        ExistingIdx := I;
        Break;
      end;
    end;

    if ExistingIdx >= 0 then
    begin
      AppsArr.Remove(ExistingIdx).Free;
      AppsArr.AddElement(AppObj);
      Writeln(GFormat('[OK] Updated existing app ''%s'' in %s', [AId, GetAppsPath]));
    end
    else
    begin
      AppsArr.AddElement(AppObj);
      Writeln(GFormat('[OK] Added new app ''%s'' to %s', [AId, GetAppsPath]));
    end;

    SaveRootObject(GetAppsPath, Root);

    Writeln;
    Writeln(GFormat('App ''%s'' (%s) successfully configured!', [AId, AName]));
    Writeln('  Command: ', ACommand);
    Writeln('  Sandbox: ', ASandbox);
    Writeln('  Network: ', BoolToStr(ANetwork, True));
    Writeln('  Roles:   ', string.Join(', ', ARoles));
    Writeln;
  finally
    Root.Free;
  end;
end;

procedure DeleteApp(const AId: string);
var
  Root: TJSONObject;
  AppsArr: TJSONArray;
  AppObj: TJSONObject;
  I, J, K: Integer;
  Found: Boolean;
  Sandboxes: TArray<string>;
  SDir, Shim, SAppDir, MasterAppDir, LowerId: string;
  UsersRoot: TJSONObject;
  UsersArr, UserAppsArr: TJSONArray;
  UserObj: TJSONObject;
  UsersModified: Boolean;
begin
  if not IsValidIdentifier(AId) then
  begin
    Writeln(GFormat('[ERROR] Invalid application identifier: %s', [AId]));
    ExitCode := 1;
    Exit;
  end;

  LowerId := LowerCase(AId);
  AppsArr := LoadAppsArray(GetAppsPath, Root);
  try
    Found := False;
    for I := 0 to AppsArr.Count - 1 do
    begin
      AppObj := AppsArr.Items[I] as TJSONObject;
      if GSameTextASCII(GetStr(AppObj, 'id'), AId) then
      begin
        AppsArr.Remove(I).Free;
        Found := True;
        Break;
      end;
    end;

    if Found then
    begin
      SaveRootObject(GetAppsPath, Root);
      Writeln;
      Writeln(GFormat('App ''%s'' deleted from configuration.', [AId]));

      if GFileExists(GetUsersPath) then
      begin
        UsersArr := LoadUsersArray(GetUsersPath, UsersRoot);
        try
          UsersModified := False;
          for J := 0 to UsersArr.Count - 1 do
          begin
            UserObj := UsersArr.Items[J] as TJSONObject;
            UserAppsArr := UserObj.GetValue('apps') as TJSONArray;
            if UserAppsArr <> nil then
            begin
              for K := UserAppsArr.Count - 1 downto 0 do
              begin
                if GSameTextASCII(UserAppsArr.Items[K].Value, AId) then
                begin
                  UserAppsArr.Remove(K).Free;
                  UsersModified := True;
                end;
              end;
            end;
          end;
          if UsersModified then
          begin
            SaveRootObject(GetUsersPath, UsersRoot);
            Writeln(GFormat('[OK] Removed app ''%s'' from user(s) in %s', [AId, GetUsersPath]));
          end;
        finally
          UsersRoot.Free;
        end;
      end;

      if GDirectoryExists(GetExeDir) then
      begin
        Sandboxes := GGetDirectories(GetExeDir, 'sandbox_*');
        for SDir in Sandboxes do
        begin
          Shim := GPathCombine(SDir, AId + '.cmd');
          if GFileExists(Shim) then
          begin
            try
              GDeleteFile(Shim);
              Writeln(GFormat('[OK] Deleted app shim: %s', [Shim]));
            except
            end;
          end;
{$IFDEF LINUX}
          SAppDir := GPathCombine(GPathCombine(SDir, 'apps'), LowerId);
{$ELSE}
          SAppDir := GPathCombine(SDir, 'apps\' + LowerId);
{$ENDIF}
          if GDirectoryExists(SAppDir) then
          begin
            try
              GDeleteDirectory(SAppDir, True);
              Writeln(GFormat('[OK] Deleted app sandbox directory: %s', [SAppDir]));
            except
            end;
          end;
        end;
        MasterAppDir := GPathCombine(GetExeDir, 'apps\' + LowerId);
        if GDirectoryExists(MasterAppDir) then
        begin
          try
            GDeleteDirectory(MasterAppDir, True);
            Writeln(GFormat('[OK] Deleted app directory: %s', [MasterAppDir]));
          except
          end;
        end;
      end;
      Writeln;
    end
    else
    begin
      Writeln;
      Writeln(GFormat('[ERROR] App ''%s'' not found.', [AId]));
      Writeln;
      ExitCode := 1;
    end;
  finally
    Root.Free;
  end;
end;

function GetOptionValue(const AName: string; const ADefault: string = ''): string;
var
  I: Integer;
  Arg: string;
begin
  Result := ADefault;
  for I := 1 to ParamCount do
  begin
    Arg := GParamStr(I);
    if GSameTextASCII(Arg, '--' + AName) and (I < ParamCount) and (not GParamStr(I + 1).StartsWith('--')) then
    begin
      Result := GParamStr(I + 1);
      Exit;
    end;
    if GStartsTextASCII('--' + AName + '=', Arg) then
    begin
      Result := Copy(Arg, Length(AName) + 4, MaxInt);
      Exit;
    end;
  end;
end;

function HasFlag(const AName: string): Boolean;
var
  I: Integer;
begin
  for I := 1 to ParamCount do
    if GSameTextASCII(GParamStr(I), '--' + AName) then
      Exit(True);
  Result := False;
end;

function IsTlsFlag(const AArg: string; out AHasSeparateValue: Boolean): Boolean;
begin
  AHasSeparateValue := False;
  if GSameTextASCII(AArg, '-tls') or GSameTextASCII(AArg, '--tls') or GSameTextASCII(AArg, '/tls') then
  begin
    AHasSeparateValue := True;
    Exit(True);
  end;
  Result := GStartsTextASCII('-tls:', AArg) or GStartsTextASCII('--tls:', AArg) or
            GStartsTextASCII('-tls=', AArg) or GStartsTextASCII('--tls=', AArg) or
            GStartsTextASCII('/tls:', AArg) or GStartsTextASCII('/tls=', AArg) or
            GSameTextASCII(AArg, '--tpopenssl') or GSameTextASCII(AArg, '-tpopenssl') or
            GSameTextASCII(AArg, '--tpschannel') or GSameTextASCII(AArg, '-tpschannel');
end;

function GetPositionalArg(AIndex: Integer): string;
var
  I, PosIdx: Integer;
  Arg: string;
  HasSep, FoundCmd: Boolean;
begin
  Result := '';
  PosIdx := 0;
  FoundCmd := False;
  I := 1;
  while I <= ParamCount do
  begin
    Arg := GParamStr(I);
    if IsTlsFlag(Arg, HasSep) then
    begin
      if HasSep then
        Inc(I);
    end
    else if Arg.StartsWith('--') then
    begin
      if not (GSameTextASCII(Arg, '--network') or GSameTextASCII(Arg, '--no-network') or
              GSameTextASCII(Arg, '--allow-job-only') or GSameTextASCII(Arg, '--no-job-only') or
              GSameTextASCII(Arg, '--full-disk') or GSameTextASCII(Arg, '--no-full-disk') or
              GSameTextASCII(Arg, '--powershell-outside-sandbox') or GSameTextASCII(Arg, '--no-powershell-outside-sandbox') or
              GSameTextASCII(Arg, '--powershell-access-everywhere') or GSameTextASCII(Arg, '--no-powershell-access-everywhere') or
              GSameTextASCII(Arg, '--upload') or GSameTextASCII(Arg, '--no-upload') or
              GSameTextASCII(Arg, '--download') or GSameTextASCII(Arg, '--no-download') or
              GSameTextASCII(Arg, '--force')) then
      begin
        if not Arg.Contains('=') then
          Inc(I);
      end;
    end
    else
    begin
      if not FoundCmd then
        FoundCmd := True
      else
      begin
        Inc(PosIdx);
        if PosIdx = AIndex then
          Exit(Arg);
      end;
    end;
    Inc(I);
  end;
end;

procedure EditUserCLI;
var
  Username, RoleVal, SandboxVal, AppsVal, ReadVal, WriteVal, CertVal, UpVal, DownVal: string;
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj, GrantsObj: TJSONObject;
  I: Integer;
  Found: Boolean;
begin
  Username := GetPositionalArg(1);
  if Username = '' then
  begin
    Writeln('[ERROR] Username required for edit.');
    Exit;
  end;

  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    Found := False;
    for I := 0 to UsersArr.Count - 1 do
    begin
      UserObj := UsersArr.Items[I] as TJSONObject;
      if GSameTextASCII(GetStr(UserObj, 'username'), Username) then
      begin
        Found := True;
        RoleVal := GetOptionValue('role');
        if RoleVal <> '' then
        begin
          UserObj.RemovePair('role').Free;
          UserObj.AddPair('role', RoleVal);
        end;

        CertVal := GetOptionValue('cert');
        if CertVal = '' then
          CertVal := GetOptionValue('client-cert');
        if CertVal <> '' then
        begin
          if UserObj.Values['clientCertificate'] <> nil then
            UserObj.RemovePair('clientCertificate').Free;
          if not GSameTextASCII(CertVal, 'none') and not GSameTextASCII(CertVal, 'clear') then
            UserObj.AddPair('clientCertificate', CertVal);
        end;

        SandboxVal := GetOptionValue('sandbox');
        if SandboxVal <> '' then
        begin
          UserObj.RemovePair('sandbox').Free;
          UserObj.AddPair('sandbox', SandboxVal);
          GForceDirectories(GPathCombine(GetExeDir, SandboxVal));
        end;

        AppsVal := GetOptionValue('apps');
        if AppsVal <> '' then
        begin
          UserObj.RemovePair('apps').Free;
          UserObj.AddPair('apps', ArrayToJsonArray(SplitComma(AppsVal)));
        end;

        GrantsObj := FindObj(UserObj, 'grants');
        if GrantsObj = nil then
        begin
          GrantsObj := TJSONObject.Create;
          UserObj.AddPair('grants', GrantsObj);
        end;

        if HasFlag('network') then
        begin
          GrantsObj.RemovePair('network').Free;
          GrantsObj.AddPair('network', TJSONBool.Create(True));
        end
        else if HasFlag('no-network') then
        begin
          GrantsObj.RemovePair('network').Free;
          GrantsObj.AddPair('network', TJSONBool.Create(False));
        end;

        if HasFlag('allow-job-only') then
        begin
          GrantsObj.RemovePair('allowJobOnly').Free;
          GrantsObj.AddPair('allowJobOnly', TJSONBool.Create(True));
        end
        else if HasFlag('no-job-only') then
        begin
          GrantsObj.RemovePair('allowJobOnly').Free;
          GrantsObj.AddPair('allowJobOnly', TJSONBool.Create(False));
        end;

        if HasFlag('full-disk') then
        begin
          GrantsObj.RemovePair('fullDiskAccess').Free;
          GrantsObj.AddPair('fullDiskAccess', TJSONBool.Create(True));
        end
        else if HasFlag('no-full-disk') then
        begin
          GrantsObj.RemovePair('fullDiskAccess').Free;
          GrantsObj.AddPair('fullDiskAccess', TJSONBool.Create(False));
        end;

        if HasFlag('powershell-outside-sandbox') or HasFlag('powershell-access-everywhere') then
        begin
          GrantsObj.RemovePair('powershellAccessEverywhere').Free;
          GrantsObj.RemovePair('powershellOutsideSandbox').Free;
          GrantsObj.AddPair('powershellAccessEverywhere', TJSONBool.Create(True));
          GrantsObj.AddPair('powershellOutsideSandbox', TJSONBool.Create(True));
        end
        else if HasFlag('no-powershell-outside-sandbox') or HasFlag('no-powershell-access-everywhere') then
        begin
          GrantsObj.RemovePair('powershellAccessEverywhere').Free;
          GrantsObj.RemovePair('powershellOutsideSandbox').Free;
          GrantsObj.AddPair('powershellAccessEverywhere', TJSONBool.Create(False));
          GrantsObj.AddPair('powershellOutsideSandbox', TJSONBool.Create(False));
        end;

        if HasFlag('upload') then
        begin
          GrantsObj.RemovePair('upload').Free;
          GrantsObj.AddPair('upload', TJSONBool.Create(True));
        end
        else if HasFlag('no-upload') then
        begin
          GrantsObj.RemovePair('upload').Free;
          GrantsObj.AddPair('upload', TJSONBool.Create(False));
        end
        else
        begin
          UpVal := GetOptionValue('upload');
          if UpVal <> '' then
          begin
            GrantsObj.RemovePair('upload').Free;
            GrantsObj.AddPair('upload', TJSONBool.Create(GSameTextASCII(UpVal, 'true') or GSameTextASCII(UpVal, '1') or GSameTextASCII(UpVal, 'yes')));
          end;
        end;

        if HasFlag('download') then
        begin
          GrantsObj.RemovePair('download').Free;
          GrantsObj.AddPair('download', TJSONBool.Create(True));
        end
        else if HasFlag('no-download') then
        begin
          GrantsObj.RemovePair('download').Free;
          GrantsObj.AddPair('download', TJSONBool.Create(False));
        end
        else
        begin
          DownVal := GetOptionValue('download');
          if DownVal <> '' then
          begin
            GrantsObj.RemovePair('download').Free;
            GrantsObj.AddPair('download', TJSONBool.Create(GSameTextASCII(DownVal, 'true') or GSameTextASCII(DownVal, '1') or GSameTextASCII(DownVal, 'yes')));
          end;
        end;

        ReadVal := GetOptionValue('dirs-read');
        if ReadVal <> '' then
        begin
          GrantsObj.RemovePair('allowedDirsRead').Free;
          GrantsObj.AddPair('allowedDirsRead', ArrayToJsonArray(SplitComma(ReadVal)));
        end;

        WriteVal := GetOptionValue('dirs-write');
        if WriteVal <> '' then
        begin
          GrantsObj.RemovePair('allowedDirsWrite').Free;
          GrantsObj.AddPair('allowedDirsWrite', ArrayToJsonArray(SplitComma(WriteVal)));
        end;
        Break;
      end;
    end;

    if Found then
    begin
      SaveRootObject(GetUsersPath, Root);
      Writeln;
      Writeln(GFormat('User ''%s'' parameters successfully updated!', [Username]));
      Writeln;
    end
    else
    begin
      Writeln;
      Writeln(GFormat('[ERROR] User ''%s'' not found.', [Username]));
      Writeln;
    end;
  finally
    Root.Free;
  end;
end;

procedure BindClientCert(const AUsername, ACertFileOrThumb: string);
var
  Root: TJSONObject;
  UsersArr: TJSONArray;
  UserObj: TJSONObject;
  I: Integer;
  Found: Boolean;
begin
  UsersArr := LoadUsersArray(GetUsersPath, Root);
  try
    Found := False;
    for I := 0 to UsersArr.Count - 1 do
    begin
      UserObj := UsersArr.Items[I] as TJSONObject;
      if GSameTextASCII(GetStr(UserObj, 'username'), AUsername) then
      begin
        Found := True;
        if UserObj.Values['clientCertificate'] <> nil then
          UserObj.RemovePair('clientCertificate').Free;
        if (ACertFileOrThumb <> '') and not GSameTextASCII(ACertFileOrThumb, 'none') and not GSameTextASCII(ACertFileOrThumb, 'clear') then
          UserObj.AddPair('clientCertificate', ACertFileOrThumb);
        SaveRootObject(GetUsersPath, Root);
        Writeln(GFormat('[OK] Successfully bound client certificate ''%s'' to user ''%s''.', [ACertFileOrThumb, AUsername]));
        Break;
      end;
    end;
    if not Found then
      Writeln(GFormat('[ERROR] User ''%s'' not found.', [AUsername]));
  finally
    Root.Free;
  end;
end;

procedure EditAppCLI;
var
  AppId, NameVal, CmdVal, SandboxVal, ArgsVal, EnvVal, ReadVal, WriteVal, RolesVal: string;
  ColsVal, RowsVal: string;
  Root: TJSONObject;
  AppsArr: TJSONArray;
  AppObj: TJSONObject;
  I: Integer;
  Found: Boolean;
begin
  AppId := GetPositionalArg(1);
  if AppId = '' then
  begin
    Writeln('[ERROR] App ID required for edit-app.');
    Exit;
  end;

  AppsArr := LoadAppsArray(GetAppsPath, Root);
  try
    Found := False;
    for I := 0 to AppsArr.Count - 1 do
    begin
      AppObj := AppsArr.Items[I] as TJSONObject;
      if GSameTextASCII(GetStr(AppObj, 'id'), AppId) then
      begin
        Found := True;
        NameVal := GetOptionValue('name');
        if NameVal <> '' then
        begin
          AppObj.RemovePair('name').Free;
          AppObj.AddPair('name', NameVal);
        end;

        CmdVal := GetOptionValue('command');
        if CmdVal <> '' then
        begin
          AppObj.RemovePair('command').Free;
          AppObj.AddPair('command', CmdVal);
        end;

        SandboxVal := GetOptionValue('sandbox');
        if SandboxVal <> '' then
        begin
          AppObj.RemovePair('sandbox').Free;
          AppObj.AddPair('sandbox', SandboxVal);
        end;

        ColsVal := GetOptionValue('cols');
        if ColsVal <> '' then
        begin
          AppObj.RemovePair('cols').Free;
          AppObj.AddPair('cols', TJSONNumber.Create(GStrToIntDef(ColsVal, 120)));
        end;

        RowsVal := GetOptionValue('rows');
        if RowsVal <> '' then
        begin
          AppObj.RemovePair('rows').Free;
          AppObj.AddPair('rows', TJSONNumber.Create(GStrToIntDef(RowsVal, 30)));
        end;

        if HasFlag('network') then
        begin
          AppObj.RemovePair('network').Free;
          AppObj.AddPair('network', TJSONBool.Create(True));
        end
        else if HasFlag('no-network') then
        begin
          AppObj.RemovePair('network').Free;
          AppObj.AddPair('network', TJSONBool.Create(False));
        end;

        ArgsVal := GetOptionValue('args');
        if ArgsVal <> '' then
        begin
          AppObj.RemovePair('args').Free;
          AppObj.AddPair('args', ArrayToJsonArray(SplitComma(ArgsVal)));
        end;

        EnvVal := GetOptionValue('env');
        if EnvVal <> '' then
        begin
          AppObj.RemovePair('env').Free;
          AppObj.AddPair('env', ArrayToJsonArray(SplitComma(EnvVal)));
        end;

        ReadVal := GetOptionValue('dirs-read');
        if ReadVal <> '' then
        begin
          AppObj.RemovePair('allowedDirs').Free;
          AppObj.AddPair('allowedDirs', ArrayToJsonArray(SplitComma(ReadVal)));
        end;

        WriteVal := GetOptionValue('dirs-write');
        if WriteVal <> '' then
        begin
          AppObj.RemovePair('allowedDirsWrite').Free;
          AppObj.AddPair('allowedDirsWrite', ArrayToJsonArray(SplitComma(WriteVal)));
        end;

        RolesVal := GetOptionValue('roles');
        if RolesVal <> '' then
        begin
          AppObj.RemovePair('roles').Free;
          AppObj.AddPair('roles', ArrayToJsonArray(SplitComma(RolesVal)));
        end;
        Break;
      end;
    end;

    if Found then
    begin
      SaveRootObject(GetAppsPath, Root);
      Writeln;
      Writeln(GFormat('App ''%s'' parameters successfully updated!', [AppId]));
      Writeln;
    end
    else
    begin
      Writeln;
      Writeln(GFormat('[ERROR] App ''%s'' not found.', [AppId]));
      Writeln;
    end;
  finally
    Root.Free;
  end;
end;

procedure CopyDirTree(const ASrcDir, ADstDir: string; const AExcludeSubstrings: TArray<string> = nil);
var
  Files, Dirs: TArray<string>;
  F, D, DstFile, DstSubDir: string;
  Skip: Boolean;
  I: Integer;
begin
  if not GDirectoryExists(ASrcDir) then Exit;
  if not GDirectoryExists(ADstDir) then
    GForceDirectories(ADstDir);

  Files := GGetFiles(ASrcDir);
  for F in Files do
  begin
    Skip := False;
    if Assigned(AExcludeSubstrings) then
    begin
      for I := 0 to High(AExcludeSubstrings) do
      begin
        if Pos(LowerCase(AExcludeSubstrings[I]), LowerCase(F)) > 0 then
        begin
          Skip := True;
          Break;
        end;
      end;
    end;
    if not Skip then
    begin
      DstFile := GPathCombine(ADstDir, ExtractFileName(F));
      try
        GCopyFile(F, DstFile, True);
      except
      end;
    end;
  end;

  Dirs := GGetDirectories(ASrcDir);
  for D in Dirs do
  begin
    Skip := False;
    if Assigned(AExcludeSubstrings) then
    begin
      for I := 0 to High(AExcludeSubstrings) do
      begin
        if Pos(LowerCase(AExcludeSubstrings[I]), LowerCase(D)) > 0 then
        begin
          Skip := True;
          Break;
        end;
      end;
    end;
    if not Skip then
    begin
      DstSubDir := GPathCombine(ADstDir, ExtractFileName(D));
      CopyDirTree(D, DstSubDir, AExcludeSubstrings);
    end;
  end;
end;

function RunIcaclsGrant(const APath, ASidGrant: string): Boolean;
{$IFDEF MSWINDOWS}
var
  SI: TStartupInfo;
  PI: TProcessInformation;
  CmdLine: string;
  WaitRes: DWORD;
  ExitCode: DWORD;
begin
  Result := False;
  if not GDirectoryExists(APath) and not GFileExists(APath) then
    Exit;
  FillChar(SI, SizeOf(SI), 0);
  SI.cb := SizeOf(SI);
  SI.dwFlags := STARTF_USESHOWWINDOW;
  SI.wShowWindow := SW_HIDE;
  CmdLine := GFormat('icacls "%s" /grant %s /T /Q', [APath, ASidGrant]);
  UniqueString(CmdLine);
  if CreateProcess(nil, PChar(CmdLine), nil, nil, False, CREATE_NO_WINDOW, nil, nil, SI, PI) then
  begin
    WaitRes := WaitForSingleObject(PI.hProcess, 15000);
    if WaitRes = WAIT_TIMEOUT then
    begin
      TerminateProcess(PI.hProcess, 1);
      WaitForSingleObject(PI.hProcess, 2000);
      Writeln(GFormat('[WARN] icacls timed out after 15s on "%s"', [APath]));
    end
    else
    begin
      ExitCode := 0;
      if GetExitCodeProcess(PI.hProcess, ExitCode) then
      begin
        if ExitCode <> 0 then
          Writeln(GFormat('[WARN] icacls failed with exit code %d on "%s"', [ExitCode, APath]))
        else
          Result := True;
      end;
    end;
    CloseHandle(PI.hProcess);
    CloseHandle(PI.hThread);
  end;
end;
{$ELSE}
begin
  Result := True;
end;
{$ENDIF}

procedure EnsureDefaultAppsJson(const AFilePath: string);
var
  Root: TJSONObject;
  AppsArr: TJSONArray;
  App: TJSONObject;
  ArgsArr, EnvArr, RolesArr: TJSONArray;
begin
  if GFileExists(AFilePath) then Exit;

  Root := TJSONObject.Create;
  try
    AppsArr := TJSONArray.Create;

    App := TJSONObject.Create;
    App.AddPair('id', 'powershell');
    App.AddPair('name', 'PowerShell');
    App.AddPair('command', 'powershell.exe');
    ArgsArr := TJSONArray.Create;
    ArgsArr.Add('-NoExit');
    ArgsArr.Add('-NoLogo');
    ArgsArr.Add('-ExecutionPolicy');
    ArgsArr.Add('RemoteSigned');
    App.AddPair('args', ArgsArr);
    EnvArr := TJSONArray.Create;
    EnvArr.Add('TERM=xterm-256color');
    EnvArr.Add('COLORTERM=truecolor');
    App.AddPair('env', EnvArr);
    App.AddPair('cols', TJSONNumber.Create(120));
    App.AddPair('rows', TJSONNumber.Create(30));
    App.AddPair('sandbox', 'standard');
    App.AddPair('network', TJSONBool.Create(False));
    App.AddPair('allowedDirs', TJSONArray.Create);
    App.AddPair('allowedDirsWrite', TJSONArray.Create);
    RolesArr := TJSONArray.Create;
    RolesArr.Add('user');
    RolesArr.Add('admin');
    App.AddPair('roles', RolesArr);
    AppsArr.AddElement(App);

    App := TJSONObject.Create;
    App.AddPair('id', 'admin-powershell');
    App.AddPair('name', 'PowerShell Administrator');
    App.AddPair('command', 'powershell.exe');
    ArgsArr := TJSONArray.Create;
    ArgsArr.Add('-NoExit');
    ArgsArr.Add('-NoLogo');
    ArgsArr.Add('-ExecutionPolicy');
    ArgsArr.Add('RemoteSigned');
    App.AddPair('args', ArgsArr);
    EnvArr := TJSONArray.Create;
    EnvArr.Add('TERM=xterm-256color');
    EnvArr.Add('COLORTERM=truecolor');
    App.AddPair('env', EnvArr);
    App.AddPair('cols', TJSONNumber.Create(120));
    App.AddPair('rows', TJSONNumber.Create(30));
    App.AddPair('sandbox', 'job-only');
    App.AddPair('network', TJSONBool.Create(True));
    App.AddPair('allowedDirs', TJSONArray.Create);
    App.AddPair('allowedDirsWrite', TJSONArray.Create);
    RolesArr := TJSONArray.Create;
    RolesArr.Add('admin');
    App.AddPair('roles', RolesArr);
    AppsArr.AddElement(App);

    Root.AddPair('apps', AppsArr);
    GWriteAllTextUtf8(AFilePath, Root.Format(2) + sLineBreak);
  finally
    Root.Free;
  end;
end;

procedure EnsureDefaultUsersJson(const AFilePath: string);
var
  Root, AdminObj, Usr1Obj, AdminGrants, Usr1Grants: TJSONObject;
  UsersArr, AdminApps, Usr1Apps, RArr, WArr: TJSONArray;
  AdminSalt, Usr1Salt: string;
begin
  if GFileExists(AFilePath) then Exit;

  Root := TJSONObject.Create;
  try
    UsersArr := TJSONArray.Create;

    AdminSalt := GenerateSalt('admin');
    AdminObj := TJSONObject.Create;
    AdminObj.AddPair('username', 'admin');
    AdminObj.AddPair('role', 'admin');
    AdminObj.AddPair('salt', AdminSalt);
    AdminObj.AddPair('passwordHash', ComputeHash(AdminSalt, '1234'));
    AdminObj.AddPair('sandbox', 'sandbox_admin');
    AdminObj.AddPair('clientCertificate', 'admin.crt');
    AdminApps := TJSONArray.Create;
    AdminApps.Add('*');
    AdminObj.AddPair('apps', AdminApps);
    AdminGrants := TJSONObject.Create;
    AdminGrants.AddPair('network', TJSONBool.Create(True));
    AdminGrants.AddPair('allowJobOnly', TJSONBool.Create(True));
    AdminGrants.AddPair('fullDiskAccess', TJSONBool.Create(True));
    AdminGrants.AddPair('powershellAccessEverywhere', TJSONBool.Create(True));
    AdminGrants.AddPair('powershellOutsideSandbox', TJSONBool.Create(True));
    AdminGrants.AddPair('upload', TJSONBool.Create(True));
    AdminGrants.AddPair('download', TJSONBool.Create(True));
    RArr := TJSONArray.Create;
    RArr.Add('*');
    AdminGrants.AddPair('allowedDirsRead', RArr);
    WArr := TJSONArray.Create;
    WArr.Add('*');
    AdminGrants.AddPair('allowedDirsWrite', WArr);
    AdminObj.AddPair('grants', AdminGrants);
    UsersArr.AddElement(AdminObj);

    Usr1Salt := GenerateSalt('usr1');
    Usr1Obj := TJSONObject.Create;
    Usr1Obj.AddPair('username', 'usr1');
    Usr1Obj.AddPair('role', 'user');
    Usr1Obj.AddPair('salt', Usr1Salt);
    Usr1Obj.AddPair('passwordHash', ComputeHash(Usr1Salt, '1234'));
    Usr1Obj.AddPair('sandbox', 'sandbox_usr1');
    Usr1Obj.AddPair('clientCertificate', 'usr1.crt');
    Usr1Apps := TJSONArray.Create;
    Usr1Apps.Add('powershell');
    Usr1Obj.AddPair('apps', Usr1Apps);
    Usr1Grants := TJSONObject.Create;
    Usr1Grants.AddPair('network', TJSONBool.Create(False));
    Usr1Grants.AddPair('allowJobOnly', TJSONBool.Create(False));
    Usr1Grants.AddPair('fullDiskAccess', TJSONBool.Create(False));
    Usr1Grants.AddPair('powershellAccessEverywhere', TJSONBool.Create(False));
    Usr1Grants.AddPair('powershellOutsideSandbox', TJSONBool.Create(False));
    Usr1Grants.AddPair('upload', TJSONBool.Create(True));
    Usr1Grants.AddPair('download', TJSONBool.Create(True));
    RArr := TJSONArray.Create;
    RArr.Add('AppData');
    RArr.Add('Documents');
    RArr.Add('tmp');
    RArr.Add('profile');
    RArr.Add('apps');
    Usr1Grants.AddPair('allowedDirsRead', RArr);
    WArr := TJSONArray.Create;
    WArr.Add('AppData');
    WArr.Add('Documents');
    WArr.Add('tmp');
    WArr.Add('profile');
    WArr.Add('apps');
    Usr1Grants.AddPair('allowedDirsWrite', WArr);
    Usr1Obj.AddPair('grants', Usr1Grants);
    UsersArr.AddElement(Usr1Obj);

    Root.AddPair('users', UsersArr);
    GWriteAllTextUtf8(AFilePath, Root.Format(2) + sLineBreak);
  finally
    Root.Free;
  end;
end;

function ResolveSystemPathExecutable(const AExeName: string): string;
{$IFDEF MSWINDOWS}
var
  SBuf: array[0..MAX_PATH] of Char;
  SFPart: PChar;
begin
  Result := '';
  if SearchPath(nil, PChar(AExeName), nil, MAX_PATH, SBuf, SFPart) > 0 then
    Result := PChar(@SBuf[0]);
end;
{$ELSE}
begin
  Result := FileSearch(AExeName, GetEnvironmentVariable('PATH'));
end;
{$ENDIF}

procedure InitializeEnvironment(const ATargetDir: string = '');
var
  BaseDir, SDir, SourceWeb, SourceDll: string;
  RuntimeDlls: array[0..3] of string;
  DllIdx: Integer;
begin
  if ATargetDir <> '' then
    BaseDir := GGetFullPath(ATargetDir)
  else
    BaseDir := GetExeDir;

  Writeln('=== Initializing GTermBox Environment in: ', BaseDir, ' ===');
  GForceDirectories(BaseDir);

  GForceDirectories(GPathCombine(BaseDir, 'web'));
  GForceDirectories(GPathCombine(BaseDir, 'Log'));
  GForceDirectories(GPathCombine(BaseDir, 'trusted_clients'));
  GForceDirectories(GPathCombine(BaseDir, 'client_keys'));

  SDir := GPathCombine(BaseDir, 'sandbox_admin');
  GForceDirectories(GPathCombine(SDir, 'AppData'));
  GForceDirectories(GPathCombine(SDir, 'Documents'));
  GForceDirectories(GPathCombine(SDir, 'tmp'));
  GForceDirectories(GPathCombine(SDir, 'profile'));
  GForceDirectories(GPathCombine(SDir, 'profile\local'));
  GForceDirectories(GPathCombine(SDir, 'profile\PluginsData'));
  GForceDirectories(GPathCombine(SDir, 'profile\local\PluginsData'));
  GForceDirectories(GPathCombine(SDir, 'profile\Menus'));
  GForceDirectories(GPathCombine(SDir, 'profile\Macros\scripts'));
  GForceDirectories(GPathCombine(SDir, 'apps'));
  GrantSandboxPermissions(SDir);

  SDir := GPathCombine(BaseDir, 'sandbox_usr1');
  GForceDirectories(GPathCombine(SDir, 'AppData'));
  GForceDirectories(GPathCombine(SDir, 'Documents'));
  GForceDirectories(GPathCombine(SDir, 'tmp'));
  GForceDirectories(GPathCombine(SDir, 'profile'));
  GForceDirectories(GPathCombine(SDir, 'profile\local'));
  GForceDirectories(GPathCombine(SDir, 'profile\PluginsData'));
  GForceDirectories(GPathCombine(SDir, 'profile\local\PluginsData'));
  GForceDirectories(GPathCombine(SDir, 'profile\Menus'));
  GForceDirectories(GPathCombine(SDir, 'profile\Macros\scripts'));
  GForceDirectories(GPathCombine(SDir, 'apps'));
  GrantSandboxPermissions(SDir);

  if not GFileExists(GPathCombine(BaseDir, 'web\index.html')) then
  begin
    SourceWeb := GPathCombine(GetExeDir, 'web');
    if GFileExists(GPathCombine(SourceWeb, 'index.html')) and not GSameTextASCII(SourceWeb, GPathCombine(BaseDir, 'web')) then
    begin
      CopyDirTree(SourceWeb, GPathCombine(BaseDir, 'web'));
      Writeln('[OK] Deployed web assets from: ', SourceWeb);
    end;
  end;

  if not GFileExists(GPathCombine(BaseDir, 'msquic.dll')) then
  begin
    SourceDll := GPathCombine(GetExeDir, 'msquic.dll');
    if GFileExists(SourceDll) and not GSameTextASCII(SourceDll, GPathCombine(BaseDir, 'msquic.dll')) then
    begin
      GCopyFile(SourceDll, GPathCombine(BaseDir, 'msquic.dll'), True);
      Writeln('[OK] Copied msquic.dll');
    end;
  end;

  RuntimeDlls[0] := 'ls-qpack.dll';
  RuntimeDlls[1] := 'libcrypto-3-x64.dll';
  RuntimeDlls[2] := 'libssl-3-x64.dll';
  RuntimeDlls[3] := 'msquicSSL.dll';
  for DllIdx := 0 to High(RuntimeDlls) do
  begin
    if not GFileExists(GPathCombine(BaseDir, RuntimeDlls[DllIdx])) then
    begin
      SourceDll := GPathCombine(GetExeDir, RuntimeDlls[DllIdx]);
      if GFileExists(SourceDll) and not GSameTextASCII(SourceDll, GPathCombine(BaseDir, RuntimeDlls[DllIdx])) then
      begin
        GCopyFile(SourceDll, GPathCombine(BaseDir, RuntimeDlls[DllIdx]), True);
        Writeln('[OK] Copied ', RuntimeDlls[DllIdx]);
      end;
    end;
  end;

  EnsureDefaultAppsJson(GPathCombine(BaseDir, 'apps.json'));
  EnsureDefaultUsersJson(GPathCombine(BaseDir, 'users.json'));

  if not RunIcaclsGrant(GPathCombine(BaseDir, 'web'), '*S-1-15-2-1:(OI)(CI)RX') then
    Writeln('[WARN] Failed to set permissions on web assets.');
  if GDirectoryExists(GPathCombine(BaseDir, 'Python')) then
    if not RunIcaclsGrant(GPathCombine(BaseDir, 'Python'), '*S-1-15-2-1:(OI)(CI)RX') then
      Writeln('[WARN] Failed to set permissions on Python folder.');
  if GDirectoryExists(GPathCombine(BaseDir, 'PyTui')) then
    if not RunIcaclsGrant(GPathCombine(BaseDir, 'PyTui'), '*S-1-15-2-1:(OI)(CI)RX') then
      Writeln('[WARN] Failed to set permissions on PyTui folder.');
  if GDirectoryExists(GPathCombine(BaseDir, 'Far')) then
    if not RunIcaclsGrant(GPathCombine(BaseDir, 'Far'), '*S-1-15-2-1:(OI)(CI)RX') then
      Writeln('[WARN] Failed to set permissions on Far folder.');
  if GDirectoryExists(GPathCombine(BaseDir, 'Edit')) then
    if not RunIcaclsGrant(GPathCombine(BaseDir, 'Edit'), '*S-1-15-2-1:(OI)(CI)RX') then
      Writeln('[WARN] Failed to set permissions on Edit folder.');

  Writeln('=== GTermBox environment initialization complete! ===');
  Writeln;
end;

procedure PrintHelp;
begin
  Writeln('========================================================================');
  Writeln('                GTermBox User & App Management Utility                  ');
  Writeln('========================================================================');
  Writeln;
  Writeln('USAGE:');
  Writeln('  ManageUsers <command> [arguments] [options]');
  Writeln;
  Writeln('USER COMMANDS (users.json):');
  Writeln('  list                             List all configured users in tabular format');
  Writeln('  show <username>                  Display detailed configuration card for a user');
  Writeln('  add <username> <password>        Create a new user with standard/custom grants');
  Writeln('  edit <username> [options]        Update role, sandbox, apps, cert or privilege grants');
  Writeln('  bind-cert <user> <cert_file>     Bind client certificate (.crt or thumbprint) for mTLS');
  Writeln('  passwd <username> <new_password> Change password and recalculate SHA-256 hash');
  Writeln('  delete <username>                Remove user from configuration');
  Writeln;
  Writeln('APPLICATION COMMANDS (apps.json):');
  Writeln('  list-apps                        List all registered terminal applications');
  Writeln('  show-app <id>                    Display detailed configuration card for an app');
  Writeln('  add-app <id> <name> <command>    Register a new application');
  Writeln('  edit-app <id> [options]          Update application attributes and security mode');
  Writeln('  delete-app <id>                  Remove application from configuration');
  Writeln('  help                             Show this help manual');
  Writeln;
  Writeln('ENVIRONMENT COMMANDS:');
  Writeln('  init-env [path]                  Initialize complete GTermBox directory structure,');
  Writeln('                                   including web, Python, PyTui, Far, Edit, sandboxes,');
  Writeln('                                   trusted_clients, client_keys, configs, and ACLs');
  Writeln;
  Writeln('USER OPTIONS:');
  Writeln('  --role=user|admin                User role (default: user)');
  Writeln('  --cert=<filename_or_thumb>       Bind client certificate for mTLS Zero-Trust auth');
  Writeln('  --sandbox=<directory>            Custom sandbox folder (default: sandbox_<user>)');
  Writeln('  --apps=<app1,app2,...>           Comma-separated allowed apps (default: all tools)');
  Writeln('  --network / --no-network         Enable or disable outbound network access');
  Writeln('  --upload / --no-upload           Enable or disable file upload to sandbox');
  Writeln('  --download / --no-download       Enable or disable file download from sandbox');
  Writeln('  --allow-job-only / --no-job-only Allow unrestricted access under Job Object limit');
  Writeln('  --full-disk / --no-full-disk     Allow full disk host traversal');
  Writeln('  --dirs-read=<dir1,dir2,...>      Allowed read directories');
  Writeln('  --dirs-write=<dir1,dir2,...>     Allowed write directories');
  Writeln('  --force                          Overwrite existing user without error');
  Writeln;
  Writeln('APP OPTIONS:');
  Writeln('  --sandbox=standard|job-only|none Execution sandbox isolation level');
  Writeln('  --args=<arg1,arg2,...>           Default arguments passed to command');
  Writeln('  --working-dir=<path>             Initial working directory');
  Writeln('  --network / --no-network         App network capability');
  Writeln('  --roles=<role1,role2,...>        Allowed roles (e.g. admin,user)');
  Writeln('  --cols=<number> / --rows=<num>   Default ConPTY terminal geometry (120x30)');
  Writeln('  --env=<VAR1=VAL,VAR2=VAL>        Environment variables for session');
  Writeln;
  Writeln('EXAMPLES:');
  Writeln('  ManageUsers add alice Secret123! --role=user --full-disk');
  Writeln('  ManageUsers edit alice --no-network --no-full-disk');
  Writeln('  ManageUsers show alice');
  Writeln('  ManageUsers add-app htop "Htop Monitor" "htop.exe" --sandbox=job-only');
  Writeln('  ManageUsers show-app far');
  Writeln('========================================================================');
  Writeln;
end;

procedure InteractiveMode;
var
  Choice: string;
  UName, Pwd, RoleChoice, AppsInput, SandboxInput, NetChoice, JobChoice, FullDiskChoice, UploadChoice, DownloadChoice, PsChoice: string;
  DirsR, DirsW, Confirm: string;
  AppId, AppName, Cmd, SandboxMode, RolesInput: string;
  UUsersArr, RAppsArr: TJSONArray;
  RObj, ExistingUser, GObj, RRoot, ExistingApp: TJSONObject;
  UserFound, AppFound: Boolean;
  J: Integer;
begin
  while True do
  begin
    Writeln('=== GTermBox Management Tool ===');
    Writeln('--- User Management (users.json) ---');
    Writeln('1. List users');
    Writeln('2. Add new user');
    Writeln('3. Edit user parameters (role, apps, sandbox, grants)');
    Writeln('4. Change user password');
    Writeln('5. Delete user');
    Writeln('6. Show user details');
    Writeln('--- Application Management (apps.json) ---');
    Writeln('7. List applications');
    Writeln('8. Add new application');
    Writeln('9. Edit application parameters');
    Writeln('10. Delete application');
    Writeln('11. Show application details');
    Writeln('12. Initialize complete GTermBox environment');
    Writeln('0. Exit');
    Writeln;
    Write('Select option [0-12]: ');
    Readln(Choice);
    Choice := Trim(Choice);

    if Choice = '0' then
      Break
    else if Choice = '1' then
      ListUsers
    else if Choice = '2' then
    begin
      Write('Enter username: ');
      Readln(UName);
      UName := Trim(UName);
      if UName = '' then
      begin
        Writeln('[ERROR] Username cannot be empty.');
        Continue;
      end;
      Write('Enter password: ');
      Readln(Pwd);
      Pwd := Trim(Pwd);
      if Pwd = '' then
      begin
        Writeln('[ERROR] Password cannot be empty.');
        Continue;
      end;
      Write('Enter role [user/admin, default: user]: ');
      Readln(RoleChoice);
      RoleChoice := Trim(LowerCase(RoleChoice));
      if RoleChoice <> 'admin' then
        RoleChoice := 'user';
      Write('Enter allowed apps comma-separated (default: * for admin, far,edit,powershell,pytui,python for user): ');
      Readln(AppsInput);
      Write('Enter sandbox dir (default: sandbox_' + UName + '): ');
      Readln(SandboxInput);
      Write('Enable network access? [Y/n, default: y]: ');
      Readln(NetChoice);
      Write('Enable full disk access? [y/N, default: n]: ');
      Readln(FullDiskChoice);
      Write('Enable file upload to sandbox? [Y/n, default: y]: ');
      Readln(UploadChoice);
      Write('Enable file download from sandbox? [Y/n, default: y]: ');
      Readln(DownloadChoice);
      Write('Allow PowerShell access outside sandbox? [y/N, default: ' + GIfThenStr(RoleChoice = 'admin', 'y', 'n') + ']: ');
      Readln(PsChoice);
      AddUser(UName, Pwd, SplitComma(AppsInput), Trim(SandboxInput), RoleChoice,
        not GSameTextASCII(Trim(NetChoice), 'n'), False, GSameTextASCII(Trim(FullDiskChoice), 'y'), nil, nil,
        not GSameTextASCII(Trim(UploadChoice), 'n'), not GSameTextASCII(Trim(DownloadChoice), 'n'),
        GSameTextASCII(Trim(PsChoice), 'y') or ((Trim(PsChoice) = '') and (RoleChoice = 'admin')));
    end
    else if Choice = '3' then
    begin
      Write('Enter username to edit: ');
      Readln(UName);
      UName := Trim(UName);
      if UName = '' then
        Continue;
      Write('New role [admin/user] (leave blank to keep): ');
      Readln(RoleChoice);
      Write('New sandbox dir (leave blank to keep): ');
      Readln(SandboxInput);
      Write('New allowed apps comma-separated (leave blank to keep): ');
      Readln(AppsInput);
      Write('Enable network access? (y/n/leave blank to keep): ');
      Readln(NetChoice);
      Write('Allow Job-Only full disk access? (y/n/leave blank to keep): ');
      Readln(JobChoice);
      Write('Enable full disk access? (y/n/leave blank to keep): ');
      Readln(FullDiskChoice);
      Write('Enable file upload? (y/n/leave blank to keep): ');
      Readln(UploadChoice);
      Write('Enable file download? (y/n/leave blank to keep): ');
      Readln(DownloadChoice);
      Write('Allow PowerShell access outside sandbox? (y/n/leave blank to keep): ');
      Readln(PsChoice);
      Write('Allowed read dirs comma-separated (leave blank to keep): ');
      Readln(DirsR);
      Write('Allowed write dirs comma-separated (leave blank to keep): ');
      Readln(DirsW);

      UUsersArr := LoadUsersArray(GetUsersPath, RObj);
      try
        UserFound := False;
        for J := 0 to UUsersArr.Count - 1 do
        begin
          ExistingUser := UUsersArr.Items[J] as TJSONObject;
          if GSameTextASCII(GetStr(ExistingUser, 'username'), UName) then
          begin
            UserFound := True;
            if Trim(RoleChoice) <> '' then
            begin
              ExistingUser.RemovePair('role').Free;
              ExistingUser.AddPair('role', Trim(RoleChoice));
            end;
            if Trim(SandboxInput) <> '' then
            begin
              ExistingUser.RemovePair('sandbox').Free;
              ExistingUser.AddPair('sandbox', Trim(SandboxInput));
              GForceDirectories(GPathCombine(GetExeDir, Trim(SandboxInput)));
              GrantSandboxPermissions(GPathCombine(GetExeDir, Trim(SandboxInput)));
            end;
            if Trim(AppsInput) <> '' then
            begin
              ExistingUser.RemovePair('apps').Free;
              ExistingUser.AddPair('apps', ArrayToJsonArray(SplitComma(AppsInput)));
            end;
            GObj := FindObj(ExistingUser, 'grants');
            if GObj = nil then
            begin
              GObj := TJSONObject.Create;
              ExistingUser.AddPair('grants', GObj);
            end;
            if GSameTextASCII(Trim(NetChoice), 'y') then
            begin
              GObj.RemovePair('network').Free;
              GObj.AddPair('network', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(NetChoice), 'n') then
            begin
              GObj.RemovePair('network').Free;
              GObj.AddPair('network', TJSONBool.Create(False));
            end;
            if GSameTextASCII(Trim(JobChoice), 'y') then
            begin
              GObj.RemovePair('allowJobOnly').Free;
              GObj.AddPair('allowJobOnly', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(JobChoice), 'n') then
            begin
              GObj.RemovePair('allowJobOnly').Free;
              GObj.AddPair('allowJobOnly', TJSONBool.Create(False));
            end;
            if GSameTextASCII(Trim(FullDiskChoice), 'y') then
            begin
              GObj.RemovePair('fullDiskAccess').Free;
              GObj.AddPair('fullDiskAccess', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(FullDiskChoice), 'n') then
            begin
              GObj.RemovePair('fullDiskAccess').Free;
              GObj.AddPair('fullDiskAccess', TJSONBool.Create(False));
            end;
            if GSameTextASCII(Trim(UploadChoice), 'y') then
            begin
              GObj.RemovePair('upload').Free;
              GObj.AddPair('upload', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(UploadChoice), 'n') then
            begin
              GObj.RemovePair('upload').Free;
              GObj.AddPair('upload', TJSONBool.Create(False));
            end;
            if GSameTextASCII(Trim(DownloadChoice), 'y') then
            begin
              GObj.RemovePair('download').Free;
              GObj.AddPair('download', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(DownloadChoice), 'n') then
            begin
              GObj.RemovePair('download').Free;
              GObj.AddPair('download', TJSONBool.Create(False));
            end;
            if GSameTextASCII(Trim(PsChoice), 'y') then
            begin
              GObj.RemovePair('powershellAccessEverywhere').Free;
              GObj.RemovePair('powershellOutsideSandbox').Free;
              GObj.AddPair('powershellAccessEverywhere', TJSONBool.Create(True));
              GObj.AddPair('powershellOutsideSandbox', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(PsChoice), 'n') then
            begin
              GObj.RemovePair('powershellAccessEverywhere').Free;
              GObj.RemovePair('powershellOutsideSandbox').Free;
              GObj.AddPair('powershellAccessEverywhere', TJSONBool.Create(False));
              GObj.AddPair('powershellOutsideSandbox', TJSONBool.Create(False));
            end;
            if Trim(DirsR) <> '' then
            begin
              GObj.RemovePair('allowedDirsRead').Free;
              GObj.AddPair('allowedDirsRead', ArrayToJsonArray(SplitComma(DirsR)));
            end;
            if Trim(DirsW) <> '' then
            begin
              GObj.RemovePair('allowedDirsWrite').Free;
              GObj.AddPair('allowedDirsWrite', ArrayToJsonArray(SplitComma(DirsW)));
            end;
            Break;
          end;
        end;
        if UserFound then
        begin
          SaveRootObject(GetUsersPath, RObj);
          Writeln('[OK] User parameters updated successfully.');
        end
        else
          Writeln('[ERROR] User not found.');
      finally
        RObj.Free;
      end;
    end
    else if Choice = '4' then
    begin
      Write('Enter username: ');
      Readln(UName);
      Write('Enter new password: ');
      Readln(Pwd);
      if (Trim(UName) <> '') and (Trim(Pwd) <> '') then
        ChangePassword(Trim(UName), Trim(Pwd));
    end
    else if Choice = '5' then
    begin
      Write('Enter username to delete: ');
      Readln(UName);
      Write('Are you sure you want to delete user ''' + Trim(UName) + '''? (y/N): ');
      Readln(Confirm);
      if GSameTextASCII(Trim(Confirm), 'y') then
        DeleteUser(Trim(UName));
    end
    else if Choice = '6' then
    begin
      Write('Enter username to show: ');
      Readln(UName);
      if Trim(UName) <> '' then
        ShowUser(Trim(UName));
    end
    else if Choice = '7' then
      ListApps
    else if Choice = '8' then
    begin
      Write('Enter app ID (e.g. git-bash): ');
      Readln(AppId);
      if Trim(AppId) = '' then Continue;
      Write('Enter display name: ');
      Readln(AppName);
      Write('Enter command / executable path: ');
      Readln(Cmd);
      if Trim(Cmd) = '' then Continue;
      Write('Sandbox mode [standard/job-only/none, default: standard]: ');
      Readln(SandboxMode);
      if Trim(SandboxMode) = '' then SandboxMode := 'standard';
      Write('Allow network access? [y/N, default: n]: ');
      Readln(NetChoice);
      Write('Allowed roles comma-separated [default: admin,user]: ');
      Readln(RolesInput);
      if Trim(RolesInput) = '' then RolesInput := 'admin,user';
      AddApp(Trim(AppId), Trim(AppName), Trim(Cmd), nil, '', ['TERM=xterm-256color', 'COLORTERM=truecolor'],
        120, 30, Trim(SandboxMode), GSameTextASCII(Trim(NetChoice), 'y'), nil, nil, SplitComma(RolesInput));
    end
    else if Choice = '9' then
    begin
      Write('Enter app ID to edit: ');
      Readln(AppId);
      if Trim(AppId) = '' then Continue;
      Write('New display name (leave blank to keep): ');
      Readln(AppName);
      Write('New command (leave blank to keep): ');
      Readln(Cmd);
      Write('New sandbox mode (leave blank to keep): ');
      Readln(SandboxMode);
      Write('Allow network access? (y/n/leave blank to keep): ');
      Readln(NetChoice);
      Write('New allowed roles comma-separated (leave blank to keep): ');
      Readln(RolesInput);

      RAppsArr := LoadAppsArray(GetAppsPath, RRoot);
      try
        AppFound := False;
        for J := 0 to RAppsArr.Count - 1 do
        begin
          ExistingApp := RAppsArr.Items[J] as TJSONObject;
          if GSameTextASCII(GetStr(ExistingApp, 'id'), Trim(AppId)) then
          begin
            AppFound := True;
            if Trim(AppName) <> '' then
            begin
              ExistingApp.RemovePair('name').Free;
              ExistingApp.AddPair('name', Trim(AppName));
            end;
            if Trim(Cmd) <> '' then
            begin
              ExistingApp.RemovePair('command').Free;
              ExistingApp.AddPair('command', Trim(Cmd));
            end;
            if Trim(SandboxMode) <> '' then
            begin
              ExistingApp.RemovePair('sandbox').Free;
              ExistingApp.AddPair('sandbox', Trim(SandboxMode));
            end;
            if GSameTextASCII(Trim(NetChoice), 'y') then
            begin
              ExistingApp.RemovePair('network').Free;
              ExistingApp.AddPair('network', TJSONBool.Create(True));
            end
            else if GSameTextASCII(Trim(NetChoice), 'n') then
            begin
              ExistingApp.RemovePair('network').Free;
              ExistingApp.AddPair('network', TJSONBool.Create(False));
            end;
            if Trim(RolesInput) <> '' then
            begin
              ExistingApp.RemovePair('roles').Free;
              ExistingApp.AddPair('roles', ArrayToJsonArray(SplitComma(RolesInput)));
            end;
            Break;
          end;
        end;
        if AppFound then
        begin
          SaveRootObject(GetAppsPath, RRoot);
          Writeln('[OK] App parameters updated successfully.');
        end
        else
          Writeln('[ERROR] App not found.');
      finally
        RRoot.Free;
      end;
    end
    else if Choice = '10' then
    begin
      Write('Enter app ID to delete: ');
      Readln(AppId);
      Write('Are you sure you want to delete app ''' + Trim(AppId) + '''? (y/N): ');
      Readln(Confirm);
      if GSameTextASCII(Trim(Confirm), 'y') then
        DeleteApp(Trim(AppId));
    end
    else if Choice = '11' then
    begin
      Write('Enter app ID to show: ');
      Readln(AppId);
      if Trim(AppId) <> '' then
        ShowApp(Trim(AppId));
    end
    else if Choice = '12' then
      InitializeEnvironment('');
    Writeln;
  end;
end;

var
  Cmd: string;
  UName, Pwd, AppId, AppName, ExecCmd: string;
  RolesStr, SandboxStr, AppsStr, ReadStr, WriteStr: string;
  ArgsStr, EnvStr, WDirStr, ColsStr, RowsStr: string;
  NetFlag, UploadFlag, DownloadFlag, PsEverywhereFlag: Boolean;
  UpOpt, DownOpt, ClientCertStr, CertArg: string;
  CmdIdx: Integer;
  HasTlsSep: Boolean;
begin
  try
    if ParamCount = 0 then
    begin
      InteractiveMode;
      Exit;
    end;

    Cmd := '';
    CmdIdx := 1;
    while CmdIdx <= ParamCount do
    begin
      if IsTlsFlag(GParamStr(CmdIdx), HasTlsSep) then
      begin
        if HasTlsSep then
          Inc(CmdIdx);
      end
      else
      begin
        Cmd := LowerCase(GParamStr(CmdIdx));
        Break;
      end;
      Inc(CmdIdx);
    end;

    if Cmd = '' then
    begin
      InteractiveMode;
      Exit;
    end;

    if (Cmd = 'help') or (Cmd = '--help') or (Cmd = '-h') or (Cmd = '/?') then
      PrintHelp
    else if Cmd = 'list' then
      ListUsers
    else if Cmd = 'show' then
      ShowUser(GetPositionalArg(1))
    else if Cmd = 'show-app' then
      ShowApp(GetPositionalArg(1))
    else if Cmd = 'add' then
    begin
      UName := GetPositionalArg(1);
      Pwd := GetPositionalArg(2);
      if (UName = '') or (Pwd = '') then
      begin
        Writeln('[ERROR] Usage: ManageUsers add <username> <password> [options]');
        Exit;
      end;
      RolesStr := GetOptionValue('role', 'user');
      SandboxStr := GetOptionValue('sandbox', '');
      AppsStr := GetOptionValue('apps', '');
      ReadStr := GetOptionValue('dirs-read', '');
      WriteStr := GetOptionValue('dirs-write', '');
      NetFlag := not HasFlag('no-network');
      UploadFlag := True;
      if HasFlag('no-upload') then
        UploadFlag := False
      else if HasFlag('upload') then
        UploadFlag := True
      else
      begin
        UpOpt := GetOptionValue('upload');
        if UpOpt <> '' then
          UploadFlag := GSameTextASCII(UpOpt, 'true') or GSameTextASCII(UpOpt, '1') or GSameTextASCII(UpOpt, 'yes');
      end;

      DownloadFlag := True;
      if HasFlag('no-download') then
        DownloadFlag := False
      else if HasFlag('download') then
        DownloadFlag := True
      else
      begin
        DownOpt := GetOptionValue('download');
        if DownOpt <> '' then
          DownloadFlag := GSameTextASCII(DownOpt, 'true') or GSameTextASCII(DownOpt, '1') or GSameTextASCII(DownOpt, 'yes');
      end;

      PsEverywhereFlag := GSameTextASCII(RolesStr, 'admin') or HasFlag('admin') or HasFlag('powershell-outside-sandbox') or HasFlag('powershell-access-everywhere');
      if HasFlag('no-powershell-outside-sandbox') or HasFlag('no-powershell-access-everywhere') then
        PsEverywhereFlag := False;

      ClientCertStr := GetOptionValue('cert', '');
      if ClientCertStr = '' then
        ClientCertStr := GetOptionValue('client-cert', '');

      AddUser(UName, Pwd, SplitComma(AppsStr), SandboxStr, RolesStr, NetFlag,
        HasFlag('allow-job-only'), HasFlag('full-disk'), SplitComma(ReadStr), SplitComma(WriteStr),
        UploadFlag, DownloadFlag, PsEverywhereFlag, ClientCertStr);
    end
    else if (Cmd = 'bind-cert') or (Cmd = 'set-cert') or (Cmd = 'cert-bind') then
    begin
      UName := GetPositionalArg(1);
      CertArg := GetPositionalArg(2);
      if (UName = '') or (CertArg = '') then
      begin
        Writeln('[ERROR] Usage: ManageUsers bind-cert <username> <cert_file_or_thumbprint>');
        Exit;
      end;
      BindClientCert(UName, CertArg);
    end
    else if Cmd = 'edit' then
      EditUserCLI
    else if Cmd = 'passwd' then
    begin
      UName := GetPositionalArg(1);
      Pwd := GetPositionalArg(2);
      if (UName = '') or (Pwd = '') then
      begin
        Writeln('[ERROR] Usage: ManageUsers passwd <username> <new_password>');
        Exit;
      end;
      ChangePassword(UName, Pwd);
    end
    else if (Cmd = 'delete') or (Cmd = 'delete-user') then
    begin
      UName := GetPositionalArg(1);
      if UName = '' then
      begin
        Writeln('[ERROR] Usage: ManageUsers delete <username>');
        ExitCode := 1;
        Exit;
      end;
      DeleteUser(UName);
    end
    else if Cmd = 'list-apps' then
      ListApps
    else if Cmd = 'add-app' then
    begin
      AppId := GetPositionalArg(1);
      AppName := GetPositionalArg(2);
      ExecCmd := GetPositionalArg(3);
      if (AppId = '') or (AppName = '') or (ExecCmd = '') then
      begin
        Writeln('[ERROR] Usage: ManageUsers add-app <id> <name> <command> [options]');
        Exit;
      end;
      ArgsStr := GetOptionValue('args', '');
      WDirStr := GetOptionValue('working-dir', '');
      EnvStr := GetOptionValue('env', 'TERM=xterm-256color,COLORTERM=truecolor');
      ColsStr := GetOptionValue('cols', '120');
      RowsStr := GetOptionValue('rows', '30');
      SandboxStr := GetOptionValue('sandbox', 'standard');
      ReadStr := GetOptionValue('dirs-read', '');
      WriteStr := GetOptionValue('dirs-write', '');
      RolesStr := GetOptionValue('roles', 'admin,user');
      NetFlag := HasFlag('network');
      AddApp(AppId, AppName, ExecCmd, SplitComma(ArgsStr), WDirStr, SplitComma(EnvStr),
        GStrToIntDef(ColsStr, 120), GStrToIntDef(RowsStr, 30), SandboxStr, NetFlag,
        SplitComma(ReadStr), SplitComma(WriteStr), SplitComma(RolesStr));
    end
    else if Cmd = 'edit-app' then
      EditAppCLI
    else if Cmd = 'delete-app' then
    begin
      AppId := GetPositionalArg(1);
      if AppId = '' then
      begin
        Writeln('[ERROR] Usage: ManageUsers delete-app <id>');
        ExitCode := 1;
        Exit;
      end;
      DeleteApp(AppId);
    end
    else if (Cmd = 'init-env') or (Cmd = 'setup-env') or (Cmd = 'init') then
    begin
      InitializeEnvironment(GetPositionalArg(1));
    end
    else
    begin
      Writeln(GFormat('[ERROR] Unknown command ''%s''.', [Cmd]));
      Writeln('Type ''ManageUsers help'' to see available commands and options.');
    end;
  except
    on E: Exception do
      Writeln('[ERROR] Exception: ', E.Message);
  end;
end.
