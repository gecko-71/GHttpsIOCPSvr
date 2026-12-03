param(
    [string]$ProjectPath = "c:\PRJ\GHttpsIOCPSvr-mainv3\GHttpsIOCPSvr\GTermBox\ManageUsers.dproj",
    [string]$ExeOutDir = "c:\PRJ\GHttpsIOCPSvr-mainv3\GHttpsIOCPSvr\GTermBox\fpc_bin",
    [string]$UnitOutDir = "c:\PRJ\GHttpsIOCPSvr-mainv3\GHttpsIOCPSvr\GTermBox\fpc_obj",
    [string]$LazarusDir = "C:\lazarus"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ProjectPath)) {
    Write-Error "Project file not found: $ProjectPath"
    exit 1
}

$ResolvedProjectPath = (Resolve-Path -LiteralPath $ProjectPath).Path
$ProjectDir = Split-Path -Parent $ResolvedProjectPath

[xml]$DprojXml = Get-Content -LiteralPath $ResolvedProjectPath -Raw
$MainSource = $null
$ProjectName = $null

foreach ($pg in $DprojXml.Project.PropertyGroup) {
    $msNode = $pg.SelectSingleNode("*[local-name()='MainSource']")
    if ($msNode -and $msNode.InnerText) {
        $MainSource = $msNode.InnerText.Trim()
    }
    $pnNode = $pg.SelectSingleNode("*[local-name()='ProjectName']")
    if ($pnNode -and $pnNode.InnerText) {
        $ProjectName = $pnNode.InnerText.Trim()
    }
    $spnNode = $pg.SelectSingleNode("*[local-name()='SanitizedProjectName']")
    if (-not $ProjectName -and $spnNode -and $spnNode.InnerText) {
        $ProjectName = $spnNode.InnerText.Trim()
    }
}

if (-not $MainSource) {
    $MainSource = [System.IO.Path]::ChangeExtension((Split-Path -Leaf $ResolvedProjectPath), ".dpr")
}

if (-not $ProjectName) {
    $ProjectName = [System.IO.Path]::GetFileNameWithoutExtension($MainSource)
}

$MainSourcePath = Join-Path $ProjectDir $MainSource
if (-not (Test-Path -LiteralPath $MainSourcePath)) {
    Write-Error "Main source file not found: $MainSourcePath"
    exit 1
}

if (-not (Test-Path -LiteralPath $ExeOutDir)) {
    New-Item -ItemType Directory -Path $ExeOutDir -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $UnitOutDir)) {
    New-Item -ItemType Directory -Path $UnitOutDir -Force | Out-Null
}

$ResolvedExeOutDir = (Resolve-Path -LiteralPath $ExeOutDir).Path
$ResolvedUnitOutDir = (Resolve-Path -LiteralPath $UnitOutDir).Path

$SystemHashPas = @'
unit System.Hash;

interface

uses
  Windows, SysUtils;

type
  THashSHA2 = record
    class function GetHashString(const AData: string): string; static;
  end;

implementation

const
  BCRYPT_SHA256_ALG = 'SHA256';

function BCryptOpenAlgorithmProvider(out phAlgorithm: THandle; pszAlgId: PWideChar; pszImplementation: PWideChar; dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';
function BCryptCloseAlgorithmProvider(hAlgorithm: THandle; dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';
function BCryptCreateHash(hAlgorithm: THandle; out phHash: THandle; pbHashObject: PByte; cbHashObject: ULONG; pbSecret: PByte; cbSecret: ULONG; dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';
function BCryptHashData(hHash: THandle; pbInput: PByte; cbInput: ULONG; dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';
function BCryptFinishHash(hHash: THandle; pbOutput: PByte; cbOutput: ULONG; dwFlags: ULONG): LongInt; stdcall; external 'bcrypt.dll';
function BCryptDestroyHash(hHash: THandle): LongInt; stdcall; external 'bcrypt.dll';

class function THashSHA2.GetHashString(const AData: string): string;
var
  hAlg, hHash: THandle;
  Bytes: TBytes;
  Digest: array[0..31] of Byte;
  pIn: PByte;
  I: Integer;
begin
  Result := '';
  hAlg := 0;
  hHash := 0;
  Bytes := TEncoding.UTF8.GetBytes(UnicodeString(AData));
  FillChar(Digest[0], SizeOf(Digest), 0);
  if BCryptOpenAlgorithmProvider(hAlg, PWideChar(WideString(BCRYPT_SHA256_ALG)), nil, 0) = 0 then
  begin
    try
      if BCryptCreateHash(hAlg, hHash, nil, 0, nil, 0, 0) = 0 then
      begin
        try
          pIn := nil;
          if Length(Bytes) > 0 then
            pIn := @Bytes[0];
          if (BCryptHashData(hHash, pIn, Length(Bytes), 0) = 0) and
             (BCryptFinishHash(hHash, @Digest[0], SizeOf(Digest), 0) = 0) then
          begin
            for I := 0 to High(Digest) do
              Result := Result + LowerCase(IntToHex(Digest[I], 2));
          end;
        finally
          BCryptDestroyHash(hHash);
        end;
      end;
    finally
      BCryptCloseAlgorithmProvider(hAlg, 0);
    end;
  end;
end;

end.
'@

$SystemIOUtilsPas = @'
unit System.IOUtils;

interface

uses
  Windows, SysUtils, Classes;

type
  TPath = record
    class function Combine(const Path1, Path2: string): string; static;
    class function GetFullPath(const Path: string): string; static;
  end;

  TFile = record
    class function Exists(const Path: string): Boolean; static;
    class procedure Delete(const Path: string); static;
    class procedure Move(const SourceFileName, DestFileName: string); static;
    class procedure Copy(const SourceFileName, DestFileName: string; Overwrite: Boolean = False); static;
    class function ReadAllBytes(const Path: string): TBytes; static;
    class procedure WriteAllBytes(const Path: string; const Bytes: TBytes); static;
    class procedure WriteAllText(const Path, Contents: string; Encoding: TEncoding = nil); static;
  end;

  TDirectory = record
    class function Exists(const Path: string): Boolean; static;
    class procedure CreateDirectory(const Path: string); static;
    class procedure Delete(const Path: string; Recursive: Boolean = False); static;
    class function GetFiles(const Path: string; const SearchPattern: string = '*'): TArray<string>; static;
    class function GetDirectories(const Path: string; const SearchPattern: string = '*'): TArray<string>; static;
  end;

implementation

class function TPath.Combine(const Path1, Path2: string): string;
begin
  if Path1 = '' then
    Exit(Path2);
  if Path2 = '' then
    Exit(Path1);
  if (Length(Path2) >= 1) and ((Path2[1] = '\') or (Path2[1] = '/')) then
    Exit(Path2);
  if (Length(Path2) >= 2) and (Path2[2] = ':') then
    Exit(Path2);
  Result := IncludeTrailingPathDelimiter(Path1) + Path2;
end;

class function TPath.GetFullPath(const Path: string): string;
begin
  Result := ExpandFileName(Path);
end;

class function TFile.Exists(const Path: string): Boolean;
begin
  Result := FileExists(Path);
end;

class procedure TFile.Delete(const Path: string);
begin
  SysUtils.DeleteFile(Path);
end;

class procedure TFile.Move(const SourceFileName, DestFileName: string);
begin
  if FileExists(DestFileName) then
    SysUtils.DeleteFile(DestFileName);
  RenameFile(SourceFileName, DestFileName);
end;

class procedure TFile.Copy(const SourceFileName, DestFileName: string; Overwrite: Boolean);
begin
  Windows.CopyFileW(PWideChar(WideString(SourceFileName)), PWideChar(WideString(DestFileName)), not Overwrite);
end;

class function TFile.ReadAllBytes(const Path: string): TBytes;
var
  FS: TFileStream;
begin
  Result := nil;
  if not FileExists(Path) then
    Exit;
  FS := TFileStream.Create(Path, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, FS.Size);
    if FS.Size > 0 then
      FS.ReadBuffer(Result[0], FS.Size);
  finally
    FS.Free;
  end;
end;

class procedure TFile.WriteAllBytes(const Path: string; const Bytes: TBytes);
var
  FS: TFileStream;
begin
  FS := TFileStream.Create(Path, fmCreate);
  try
    if Length(Bytes) > 0 then
      FS.WriteBuffer(Bytes[0], Length(Bytes));
  finally
    FS.Free;
  end;
end;

class procedure TFile.WriteAllText(const Path, Contents: string; Encoding: TEncoding);
var
  Bytes: TBytes;
begin
  if Encoding <> nil then
    Bytes := Encoding.GetBytes(UnicodeString(Contents))
  else
    Bytes := TEncoding.UTF8.GetBytes(UnicodeString(Contents));
  WriteAllBytes(Path, Bytes);
end;

class function TDirectory.Exists(const Path: string): Boolean;
begin
  Result := DirectoryExists(Path);
end;

class procedure TDirectory.CreateDirectory(const Path: string);
begin
  if Path <> '' then
    ForceDirectories(Path);
end;

class procedure TDirectory.Delete(const Path: string; Recursive: Boolean);
var
  SR: TSearchRec;
  Base, FullEntry: string;
begin
  if not DirectoryExists(Path) then
    Exit;
  if Recursive then
  begin
    Base := IncludeTrailingPathDelimiter(Path);
    if FindFirst(Base + '*', faAnyFile, SR) = 0 then
    begin
      try
        repeat
          if (SR.Name <> '.') and (SR.Name <> '..') then
          begin
            FullEntry := Base + SR.Name;
            if (SR.Attr and faDirectory) <> 0 then
              TDirectory.Delete(FullEntry, True)
            else
            begin
              FileSetAttr(FullEntry, faArchive);
              SysUtils.DeleteFile(FullEntry);
            end;
          end;
        until FindNext(SR) <> 0;
      finally
        SysUtils.FindClose(SR);
      end;
    end;
  end;
  RemoveDir(Path);
end;

class function TDirectory.GetFiles(const Path: string; const SearchPattern: string): TArray<string>;
var
  SR: TSearchRec;
  Base: string;
  Count: Integer;
begin
  Result := nil;
  if not DirectoryExists(Path) then
    Exit;
  Base := IncludeTrailingPathDelimiter(Path);
  Count := 0;
  if FindFirst(Base + SearchPattern, faAnyFile, SR) = 0 then
  begin
    try
      repeat
        if ((SR.Attr and faDirectory) = 0) and (SR.Name <> '.') and (SR.Name <> '..') then
        begin
          SetLength(Result, Count + 1);
          Result[Count] := Base + SR.Name;
          Inc(Count);
        end;
      until FindNext(SR) <> 0;
    finally
      SysUtils.FindClose(SR);
    end;
  end;
end;

class function TDirectory.GetDirectories(const Path: string; const SearchPattern: string): TArray<string>;
var
  SR: TSearchRec;
  Base: string;
  Count: Integer;
begin
  Result := nil;
  if not DirectoryExists(Path) then
    Exit;
  Base := IncludeTrailingPathDelimiter(Path);
  Count := 0;
  if FindFirst(Base + SearchPattern, faDirectory, SR) = 0 then
  begin
    try
      repeat
        if ((SR.Attr and faDirectory) <> 0) and (SR.Name <> '.') and (SR.Name <> '..') then
        begin
          SetLength(Result, Count + 1);
          Result[Count] := Base + SR.Name;
          Inc(Count);
        end;
      until FindNext(SR) <> 0;
    finally
      SysUtils.FindClose(SR);
    end;
  end;
end;

end.
'@

$SystemJsonPas = @'
unit System.JSON;

interface

uses
  SysUtils, Classes, fpjson, jsonparser;

type
  TJSONValue = class
  protected
    function GetTextValue: string; virtual;
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; virtual; abstract;
  public
    function FindValue(const APath: string): TJSONValue; virtual;
    function Format(AIndentation: Integer = 2): string;
    property Value: string read GetTextValue;
  end;

  TJSONString = class(TJSONValue)
  private
    FValue: string;
  protected
    function GetTextValue: string; override;
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; override;
  public
    constructor Create(const AValue: string);
  end;

  TJSONNumber = class(TJSONValue)
  private
    FRaw: string;
    function GetAsInt: Integer;
  protected
    function GetTextValue: string; override;
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; override;
  public
    constructor Create(const AValue: Integer); overload;
    constructor Create(const AValue: Int64); overload;
    constructor Create(const AValue: Double); overload;
    property AsInt: Integer read GetAsInt;
  end;

  TJSONBool = class(TJSONValue)
  private
    FBool: Boolean;
  protected
    function GetTextValue: string; override;
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; override;
  public
    constructor Create(AValue: Boolean);
    property AsBoolean: Boolean read FBool;
  end;

  TJSONTrue = class(TJSONBool)
  public
    constructor Create;
  end;

  TJSONFalse = class(TJSONBool)
  public
    constructor Create;
  end;

  TJSONNull = class(TJSONValue)
  protected
    function GetTextValue: string; override;
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; override;
  end;

  TJSONPair = class
  private
    FName: string;
    FJsonValue: TJSONValue;
  public
    constructor Create(const AName: string; AValue: TJSONValue);
    destructor Destroy; override;
    property Name: string read FName;
    property JsonValue: TJSONValue read FJsonValue;
  end;

  TJSONArray = class(TJSONValue)
  private
    FItems: TList;
    function GetCount: Integer;
    function GetItem(AIndex: Integer): TJSONValue;
  protected
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; override;
  public
    constructor Create;
    destructor Destroy; override;
    function Add(const AElement: string): TJSONArray; overload;
    function AddElement(const AElement: TJSONValue): TJSONArray;
    function Remove(AIndex: Integer): TJSONValue;
    property Count: Integer read GetCount;
    property Items[AIndex: Integer]: TJSONValue read GetItem; default;
  end;

  TJSONObject = class(TJSONValue)
  private
    FPairs: TList;
    function GetCount: Integer;
    function GetPair(AIndex: Integer): TJSONPair;
    function GetValueByName(const AName: string): TJSONValue;
  protected
    function FormatValue(AIndentLevel, AIndentSize: Integer): string; override;
  public
    constructor Create;
    destructor Destroy; override;
    class function ParseJSONValue(const AData: string): TJSONValue; static;
    function AddPair(const AStr: string; const AVal: TJSONValue): TJSONObject; overload;
    function AddPair(const AStr, AVal: string): TJSONObject; overload;
    function RemovePair(const APairName: string): TJSONPair;
    function FindValue(const APath: string): TJSONValue; override;
    function GetValue(const APath: string): TJSONValue;
    property Count: Integer read GetCount;
    property Pairs[AIndex: Integer]: TJSONPair read GetPair;
    property Values[const AName: string]: TJSONValue read GetValueByName;
  end;

implementation

function EscapeJsonString(const S: string): string;
var
  I: Integer;
  Ch: Char;
begin
  Result := '"';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    case Ch of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\';
      #8: Result := Result + '\b';
      #9: Result := Result + '\t';
      #10: Result := Result + '\n';
      #12: Result := Result + '\f';
      #13: Result := Result + '\r';
    else
      if Ord(Ch) < 32 then
        Result := Result + '\u' + IntToHex(Ord(Ch), 4)
      else
        Result := Result + Ch;
    end;
  end;
  Result := Result + '"';
end;

function ConvertFpJson(AData: TJSONData): TJSONValue;
var
  I: Integer;
  Obj: TJSONObject;
  Arr: TJSONArray;
  FpObj: fpjson.TJSONObject;
  FpArr: fpjson.TJSONArray;
begin
  if AData = nil then
    Exit(nil);
  case AData.JSONType of
    jtString:
      Result := TJSONString.Create(AData.AsString);
    jtNumber:
      if fpjson.TJSONNumber(AData).NumberType = ntFloat then
        Result := TJSONNumber.Create(AData.AsFloat)
      else
        Result := TJSONNumber.Create(AData.AsInt64);
    jtBoolean:
      if AData.AsBoolean then
        Result := TJSONTrue.Create
      else
        Result := TJSONFalse.Create;
    jtNull:
      Result := TJSONNull.Create;
    jtArray:
      begin
        Arr := TJSONArray.Create;
        FpArr := fpjson.TJSONArray(AData);
        for I := 0 to FpArr.Count - 1 do
          Arr.AddElement(ConvertFpJson(FpArr.Items[I]));
        Result := Arr;
      end;
    jtObject:
      begin
        Obj := TJSONObject.Create;
        FpObj := fpjson.TJSONObject(AData);
        for I := 0 to FpObj.Count - 1 do
          Obj.AddPair(FpObj.Names[I], ConvertFpJson(FpObj.Items[I]));
        Result := Obj;
      end;
  else
    Result := TJSONNull.Create;
  end;
end;

function TJSONValue.GetTextValue: string;
begin
  Result := '';
end;

function TJSONValue.FindValue(const APath: string): TJSONValue;
begin
  if APath = '' then
    Result := Self
  else
    Result := nil;
end;

function TJSONValue.Format(AIndentation: Integer): string;
begin
  if AIndentation <= 0 then
    AIndentation := 2;
  Result := FormatValue(0, AIndentation);
end;

constructor TJSONString.Create(const AValue: string);
begin
  inherited Create;
  FValue := AValue;
end;

function TJSONString.GetTextValue: string;
begin
  Result := FValue;
end;

function TJSONString.FormatValue(AIndentLevel, AIndentSize: Integer): string;
begin
  Result := EscapeJsonString(FValue);
end;

constructor TJSONNumber.Create(const AValue: Integer);
begin
  inherited Create;
  FRaw := IntToStr(AValue);
end;

constructor TJSONNumber.Create(const AValue: Int64);
begin
  inherited Create;
  FRaw := IntToStr(AValue);
end;

constructor TJSONNumber.Create(const AValue: Double);
var
  FS: TFormatSettings;
begin
  inherited Create;
  FS := DefaultFormatSettings;
  FS.DecimalSeparator := '.';
  FRaw := FloatToStr(AValue, FS);
end;

function TJSONNumber.GetAsInt: Integer;
begin
  Result := StrToIntDef(FRaw, 0);
end;

function TJSONNumber.GetTextValue: string;
begin
  Result := FRaw;
end;

function TJSONNumber.FormatValue(AIndentLevel, AIndentSize: Integer): string;
begin
  Result := FRaw;
end;

constructor TJSONBool.Create(AValue: Boolean);
begin
  inherited Create;
  FBool := AValue;
end;

function TJSONBool.GetTextValue: string;
begin
  if FBool then
    Result := 'true'
  else
    Result := 'false';
end;

function TJSONBool.FormatValue(AIndentLevel, AIndentSize: Integer): string;
begin
  Result := GetTextValue;
end;

constructor TJSONTrue.Create;
begin
  inherited Create(True);
end;

constructor TJSONFalse.Create;
begin
  inherited Create(False);
end;

function TJSONNull.GetTextValue: string;
begin
  Result := 'null';
end;

function TJSONNull.FormatValue(AIndentLevel, AIndentSize: Integer): string;
begin
  Result := 'null';
end;

constructor TJSONPair.Create(const AName: string; AValue: TJSONValue);
begin
  inherited Create;
  FName := AName;
  FJsonValue := AValue;
end;

destructor TJSONPair.Destroy;
begin
  FJsonValue.Free;
  inherited Destroy;
end;

constructor TJSONArray.Create;
begin
  inherited Create;
  FItems := TList.Create;
end;

destructor TJSONArray.Destroy;
var
  I: Integer;
begin
  for I := 0 to FItems.Count - 1 do
    TObject(FItems[I]).Free;
  FItems.Free;
  inherited Destroy;
end;

function TJSONArray.GetCount: Integer;
begin
  Result := FItems.Count;
end;

function TJSONArray.GetItem(AIndex: Integer): TJSONValue;
begin
  Result := TJSONValue(FItems[AIndex]);
end;

function TJSONArray.Add(const AElement: string): TJSONArray;
begin
  FItems.Add(TJSONString.Create(AElement));
  Result := Self;
end;

function TJSONArray.AddElement(const AElement: TJSONValue): TJSONArray;
begin
  FItems.Add(AElement);
  Result := Self;
end;

function TJSONArray.Remove(AIndex: Integer): TJSONValue;
begin
  if (AIndex < 0) or (AIndex >= FItems.Count) then
    Exit(nil);
  Result := TJSONValue(FItems[AIndex]);
  FItems.Delete(AIndex);
end;

function TJSONArray.FormatValue(AIndentLevel, AIndentSize: Integer): string;
var
  I: Integer;
  Pad, InnerPad: string;
begin
  if FItems.Count = 0 then
    Exit('[]');
  Pad := StringOfChar(' ', AIndentLevel * AIndentSize);
  InnerPad := StringOfChar(' ', (AIndentLevel + 1) * AIndentSize);
  Result := '[' + sLineBreak;
  for I := 0 to FItems.Count - 1 do
  begin
    Result := Result + InnerPad + Items[I].FormatValue(AIndentLevel + 1, AIndentSize);
    if I < FItems.Count - 1 then
      Result := Result + ',';
    Result := Result + sLineBreak;
  end;
  Result := Result + Pad + ']';
end;

constructor TJSONObject.Create;
begin
  inherited Create;
  FPairs := TList.Create;
end;

destructor TJSONObject.Destroy;
var
  I: Integer;
begin
  for I := 0 to FPairs.Count - 1 do
    TObject(FPairs[I]).Free;
  FPairs.Free;
  inherited Destroy;
end;

class function TJSONObject.ParseJSONValue(const AData: string): TJSONValue;
var
  Parser: TJSONParser;
  RawData: TJSONData;
begin
  Result := nil;
  if Trim(AData) = '' then
    Exit;
  try
    Parser := TJSONParser.Create(AData, []);
    try
      RawData := Parser.Parse;
      try
        Result := ConvertFpJson(RawData);
      finally
        RawData.Free;
      end;
    finally
      Parser.Free;
    end;
  except
    Result := nil;
  end;
end;

function TJSONObject.GetCount: Integer;
begin
  Result := FPairs.Count;
end;

function TJSONObject.GetPair(AIndex: Integer): TJSONPair;
begin
  Result := TJSONPair(FPairs[AIndex]);
end;

function TJSONObject.GetValueByName(const AName: string): TJSONValue;
var
  I: Integer;
  P: TJSONPair;
begin
  for I := 0 to FPairs.Count - 1 do
  begin
    P := TJSONPair(FPairs[I]);
    if P.Name = AName then
      Exit(P.JsonValue);
  end;
  for I := 0 to FPairs.Count - 1 do
  begin
    P := TJSONPair(FPairs[I]);
    if SameText(P.Name, AName) then
      Exit(P.JsonValue);
  end;
  Result := nil;
end;

function TJSONObject.AddPair(const AStr: string; const AVal: TJSONValue): TJSONObject;
begin
  FPairs.Add(TJSONPair.Create(AStr, AVal));
  Result := Self;
end;

function TJSONObject.AddPair(const AStr, AVal: string): TJSONObject;
begin
  Result := AddPair(AStr, TJSONString.Create(AVal));
end;

function TJSONObject.RemovePair(const APairName: string): TJSONPair;
var
  I: Integer;
  P: TJSONPair;
begin
  for I := 0 to FPairs.Count - 1 do
  begin
    P := TJSONPair(FPairs[I]);
    if P.Name = APairName then
    begin
      FPairs.Delete(I);
      Exit(P);
    end;
  end;
  for I := 0 to FPairs.Count - 1 do
  begin
    P := TJSONPair(FPairs[I]);
    if SameText(P.Name, APairName) then
    begin
      FPairs.Delete(I);
      Exit(P);
    end;
  end;
  Result := nil;
end;

function TJSONObject.FindValue(const APath: string): TJSONValue;
begin
  if APath = '' then
    Result := Self
  else
    Result := GetValueByName(APath);
end;

function TJSONObject.GetValue(const APath: string): TJSONValue;
begin
  Result := FindValue(APath);
end;

function TJSONObject.FormatValue(AIndentLevel, AIndentSize: Integer): string;
var
  I: Integer;
  Pad, InnerPad: string;
  P: TJSONPair;
begin
  if FPairs.Count = 0 then
    Exit('{}');
  Pad := StringOfChar(' ', AIndentLevel * AIndentSize);
  InnerPad := StringOfChar(' ', (AIndentLevel + 1) * AIndentSize);
  Result := '{' + sLineBreak;
  for I := 0 to FPairs.Count - 1 do
  begin
    P := Pairs[I];
    Result := Result + InnerPad + EscapeJsonString(P.Name) + ': ';
    if P.JsonValue <> nil then
      Result := Result + P.JsonValue.FormatValue(AIndentLevel + 1, AIndentSize)
    else
      Result := Result + 'null';
    if I < FPairs.Count - 1 then
      Result := Result + ',';
    Result := Result + sLineBreak;
  end;
  Result := Result + Pad + '}';
end;

end.
'@

Set-Content -LiteralPath (Join-Path $ResolvedUnitOutDir "System.Hash.pas") -Value $SystemHashPas -Encoding UTF8
Set-Content -LiteralPath (Join-Path $ResolvedUnitOutDir "System.IOUtils.pas") -Value $SystemIOUtilsPas -Encoding UTF8
Set-Content -LiteralPath (Join-Path $ResolvedUnitOutDir "System.JSON.pas") -Value $SystemJsonPas -Encoding UTF8

$TargetFileBase = Join-Path $ResolvedExeOutDir $ProjectName
$LpiPath = Join-Path $ProjectDir "$ProjectName.lpi"

$LpiContent = @"
<?xml version="1.0" encoding="UTF-8"?>
<CONFIG>
  <ProjectOptions>
    <Version Value="12"/>
    <PathDelim Value="\"/>
    <General>
      <Flags>
        <MainUnitHasCreateFormStatements Value="False"/>
        <MainUnitHasTitleStatement Value="False"/>
        <MainUnitHasScaledStatement Value="False"/>
      </Flags>
      <SessionStorage Value="InProjectDir"/>
      <Title Value="$ProjectName"/>
      <UseAppBundle Value="False"/>
    </General>
    <BuildModes>
      <Item Name="Default" Default="True"/>
    </BuildModes>
    <PublishOptions>
      <Version Value="2"/>
      <UseFileFilters Value="True"/>
    </PublishOptions>
    <RunParams>
      <FormatVersion Value="2"/>
    </RunParams>
    <Units>
      <Unit>
        <Filename Value="$MainSource"/>
        <IsPartOfProject Value="True"/>
      </Unit>
    </Units>
  </ProjectOptions>
  <CompilerOptions>
    <Version Value="11"/>
    <PathDelim Value="\"/>
    <Target>
      <Filename Value="$TargetFileBase"/>
    </Target>
    <SearchPaths>
      <IncludeFiles Value="$ProjectDir;$ResolvedUnitOutDir"/>
      <OtherUnitFiles Value="$ProjectDir;$ResolvedUnitOutDir"/>
      <UnitOutputDirectory Value="$ResolvedUnitOutDir"/>
    </SearchPaths>
    <Parsing>
      <SyntaxOptions>
        <SyntaxMode Value="Delphi"/>
      </SyntaxOptions>
    </Parsing>
  </CompilerOptions>
</CONFIG>
"@

Set-Content -LiteralPath $LpiPath -Value $LpiContent -Encoding UTF8

$LazBuildExe = Join-Path $LazarusDir "lazbuild.exe"
$FpcExe = Get-ChildItem -Path (Join-Path $LazarusDir "fpc") -Recurse -Filter "fpc.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName

Write-Host "Building $ResolvedProjectPath ($MainSource) with Lazarus..."
Write-Host "Executable output directory : $ResolvedExeOutDir"
Write-Host "Intermediate files directory: $ResolvedUnitOutDir"

if (Test-Path -LiteralPath $LazBuildExe) {
    & $LazBuildExe -B $LpiPath
    $BuildExitCode = $LASTEXITCODE
} elseif ($FpcExe -and (Test-Path -LiteralPath $FpcExe)) {
    & $FpcExe -B -MDelphi -Scghi -O1 -g -gl -Fu"$ProjectDir" -Fu"$ResolvedUnitOutDir" -Fi"$ProjectDir" -Fi"$ResolvedUnitOutDir" -FU"$ResolvedUnitOutDir" -FE"$ResolvedExeOutDir" -o"$TargetFileBase.exe" "$MainSourcePath"
    $BuildExitCode = $LASTEXITCODE
} else {
    Write-Error "Neither lazbuild.exe nor fpc.exe found in $LazarusDir"
    exit 1
}

if ($BuildExitCode -ne 0) {
    Write-Error "Lazarus compilation failed with exit code $BuildExitCode"
    exit $BuildExitCode
}

$CompiledExe = "$TargetFileBase.exe"
if (-not (Test-Path -LiteralPath $CompiledExe)) {
    Write-Error "Compiled executable not found at $CompiledExe"
    exit 1
}

Write-Host "Compilation succeeded: $CompiledExe"
exit 0
