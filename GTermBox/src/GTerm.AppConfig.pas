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
unit GTerm.AppConfig;

{$IFDEF FPC}
  {$I GPlatform.inc}
{$ENDIF}

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
{$ENDIF}
{$IFDEF FPC}
  SysUtils, Classes, system.json, system.ioutils,
  Generics.Collections, SyncObjs,
{$ELSE}
  System.SysUtils, System.Classes, System.JSON, System.IOUtils,
  System.Generics.Collections, System.SyncObjs,
{$ENDIF}
  GPlatformCompat,
  GLogger, GTerm.Types;

type
  TAppEntry = record
    Id: string;
    Name: string;
    Command: string;
    Args: TArray<string>;
    WorkingDir: string;
    Env: TArray<string>;
    Cols: Integer;
    Rows: Integer;
    Sandbox: TSandboxMode;
    Network: Boolean;
    AllowedDirsRead: TArray<string>;
    AllowedDirsWrite: TArray<string>;
    Roles: TArray<string>;
    function CanRoleAccess(const ARole: string): Boolean;
    function ToProfile(const ASandboxDir: string = ''): TGTermAppProfile;
    function IsExecutableAvailable: Boolean;
  end;

  TGTermAppConfig = class
  private
    FLock: TCriticalSection;
    FLastCheckTick: UInt64;
    FApps: TArray<TAppEntry>;
    FConfigPath: string;
    FLastWriteTime: TDateTime;
    class var FInstance: TGTermAppConfig;
    class function GetInstance: TGTermAppConfig; static;
    function ParseSandbox(const S: string): TSandboxMode;
    procedure CheckReload;
  public
    constructor Create;
    destructor Destroy; override;
    procedure LoadFromFile(const APath: string);
    function FindById(const AId: string; out AEntry: TAppEntry): Boolean;
    function FindByIndex(AIndex: Integer; out AEntry: TAppEntry): Boolean;
    function GetAllApps: TArray<TAppEntry>;
    function AppCount: Integer;
    function GetDefaultProfile(const ASandboxDir: string = ''): TGTermAppProfile;
    function GetDefaultAppId: string;
    function CanRoleAccessApp(const ARole: string; const AAppId: string): Boolean;
    class property Instance: TGTermAppConfig read GetInstance;
  end;

procedure DeployAppToSandbox(const ASrcDir, ADstDir: string);

implementation

constructor TGTermAppConfig.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FLastCheckTick := 0;
  SetLength(FApps, 0);
end;

destructor TGTermAppConfig.Destroy;
begin
  FLock.Free;
  SetLength(FApps, 0);
  inherited Destroy;
end;

class function TGTermAppConfig.GetInstance: TGTermAppConfig;
begin
  if FInstance = nil then
    FInstance := TGTermAppConfig.Create;
  Result := FInstance;
end;

function TGTermAppConfig.ParseSandbox(const S: string): TSandboxMode;
var
  Lower: string;
begin
  Lower := LowerCase(Trim(S));
  if Lower = 'job-only' then
    Result := smJobOnly
  else if Lower = 'none' then
    Result := smNone
  else
    Result := smStandard;
end;

procedure TGTermAppConfig.CheckReload;
var
  CurrTime: TDateTime;
  ShouldReload: Boolean;
begin
  if FConfigPath = '' then Exit;

  ShouldReload := False;
  FLock.Enter;
  try
    FLastCheckTick := GGetTickCount64;
    if FileExists(FConfigPath) then
    begin
      if FileAge(FConfigPath, CurrTime) and (CurrTime <> FLastWriteTime) then
        ShouldReload := True;
    end;
  finally
    FLock.Leave;
  end;

  if ShouldReload then
    LoadFromFile(FConfigPath);
end;

procedure TGTermAppConfig.LoadFromFile(const APath: string);
var
  JsonText: string;
  Root: TJSONObject;
  AppsArr: TJSONArray;
  AppObj: TJSONObject;
  EnvArr: TJSONArray;
  ArgsArr: TJSONArray;
  JsonVal: TJSONValue;
  DirArr, DirWArr, RolesArr: TJSONArray;
  Entry: TAppEntry;
  I, J: Integer;
  NewApps: TArray<TAppEntry>;
  NewWriteTime: TDateTime;
begin
  if not FileExists({$IFDEF FPC}AnsiString(UTF8Encode(APath)){$ELSE}APath{$ENDIF}) then
  begin
    Logger.Warn('[Config] apps.json not found at: ' + APath + ' — using hardcoded defaults');
    Exit;
  end;

  FileAge(APath, NewWriteTime);

  try
    with TStringList.Create do
    try
      LoadFromFile({$IFDEF FPC}AnsiString(UTF8Encode(APath)){$ELSE}APath{$ENDIF}, TEncoding.UTF8);
      JsonText := {$IFDEF FPC}UTF8ToString(RawByteString(Text)){$ELSE}Text{$ENDIF};
    finally
      Free;
    end;

    Root := TJSONObject.ParseJSONValue(JsonText) as TJSONObject;
    if Root = nil then
    begin
      Logger.Error('[Config] Failed to parse apps.json — invalid JSON');
      Exit;
    end;

    try
      AppsArr := Root.GetValue<TJSONArray>('apps');
      if AppsArr = nil then
      begin
        Logger.Warn('[Config] apps.json has no "apps" array');
        Exit;
      end;

      SetLength(NewApps, AppsArr.Count);
      for I := 0 to AppsArr.Count - 1 do
      begin
        AppObj := AppsArr.Items[I] as TJSONObject;
        Entry.Id          := AppObj.GetValue<string>('id', '');
        Entry.Name        := AppObj.GetValue<string>('name', Entry.Id);
        Entry.Command     := AppObj.GetValue<string>('command', '');
        Entry.WorkingDir  := AppObj.GetValue<string>('workingDir', '');
        Entry.Cols        := AppObj.GetValue<Integer>('cols', 80);
        Entry.Rows        := AppObj.GetValue<Integer>('rows', 25);
        Entry.Sandbox     := ParseSandbox(AppObj.GetValue<string>('sandbox', 'standard'));
        Entry.Network     := AppObj.GetValue<Boolean>('network', False);

        JsonVal := AppObj.FindValue('allowedDirs');
        if (JsonVal <> nil) and (JsonVal is TJSONArray) then
        begin
          DirArr := TJSONArray(JsonVal);
          SetLength(Entry.AllowedDirsRead, DirArr.Count);
          for J := 0 to DirArr.Count - 1 do
            Entry.AllowedDirsRead[J] := DirArr.Items[J].Value;
        end
        else
          SetLength(Entry.AllowedDirsRead, 0);

        JsonVal := AppObj.FindValue('allowedDirsWrite');
        if (JsonVal <> nil) and (JsonVal is TJSONArray) then
        begin
          DirWArr := TJSONArray(JsonVal);
          SetLength(Entry.AllowedDirsWrite, DirWArr.Count);
          for J := 0 to DirWArr.Count - 1 do
            Entry.AllowedDirsWrite[J] := DirWArr.Items[J].Value;
        end
        else
          SetLength(Entry.AllowedDirsWrite, 0);

        JsonVal := AppObj.FindValue('roles');
        if (JsonVal <> nil) and (JsonVal is TJSONArray) then
        begin
          RolesArr := TJSONArray(JsonVal);
          SetLength(Entry.Roles, RolesArr.Count);
          for J := 0 to RolesArr.Count - 1 do
            Entry.Roles[J] := RolesArr.Items[J].Value;
        end
        else
          Entry.Roles := ['admin', 'user'];

        JsonVal := AppObj.FindValue('env');
        if (JsonVal <> nil) and (JsonVal is TJSONArray) then
        begin
          EnvArr := TJSONArray(JsonVal);
          SetLength(Entry.Env, EnvArr.Count);
          for J := 0 to EnvArr.Count - 1 do
            Entry.Env[J] := EnvArr.Items[J].Value;
        end
        else
          SetLength(Entry.Env, 0);

        JsonVal := AppObj.FindValue('args');
        if (JsonVal <> nil) and (JsonVal is TJSONArray) then
        begin
          ArgsArr := TJSONArray(JsonVal);
          SetLength(Entry.Args, ArgsArr.Count);
          for J := 0 to ArgsArr.Count - 1 do
            Entry.Args[J] := ArgsArr.Items[J].Value;
        end
        else
          SetLength(Entry.Args, 0);

        NewApps[I] := Entry;
      end;

      FLock.Enter;
      try
        FConfigPath := APath;
        FLastWriteTime := NewWriteTime;
        FApps := NewApps;
      finally
        FLock.Leave;
      end;

      Logger.Info(Format('[Config] Loaded %d apps from %s', [Length(NewApps), APath]));

    finally
      Root.Free;
    end;

  except
    on E: Exception do
      Logger.Error(Format('[Config] Error loading apps.json: %s', [E.Message]));
  end;
end;

function TGTermAppConfig.FindByIndex(AIndex: Integer; out AEntry: TAppEntry): Boolean;
begin
  CheckReload;
  FLock.Enter;
  try
    if (AIndex >= 0) and (AIndex < Length(FApps)) then
    begin
      AEntry := FApps[AIndex];
      Exit(True);
    end;
    Result := False;
  finally
    FLock.Leave;
  end;
end;

function TGTermAppConfig.FindById(const AId: string; out AEntry: TAppEntry): Boolean;
var
  I: Integer;
  Lower: string;
begin
  CheckReload;
  Lower := LowerCase(AId);
  FLock.Enter;
  try
    for I := 0 to High(FApps) do
    begin
      if LowerCase(FApps[I].Id) = Lower then
      begin
        AEntry := FApps[I];
        Exit(True);
      end;
    end;
    Result := False;
  finally
    FLock.Leave;
  end;
end;

function TGTermAppConfig.AppCount: Integer;
begin
  CheckReload;
  FLock.Enter;
  try
    Result := Length(FApps);
  finally
    FLock.Leave;
  end;
end;

function TGTermAppConfig.GetDefaultProfile(const ASandboxDir: string = ''): TGTermAppProfile;
var
  HaveApp: Boolean;
  FirstApp: TAppEntry;
begin
  CheckReload;
  FLock.Enter;
  try
    HaveApp := Length(FApps) > 0;
    if HaveApp then
      FirstApp := FApps[0];
  finally
    FLock.Leave;
  end;

  if HaveApp then
    Result := FirstApp.ToProfile(ASandboxDir)
  else
  begin
    Result.ProfileName := 'Command Prompt';
    Result.CommandLine := 'cmd.exe';
    Result.WorkingDirectory := ExtractFilePath(ParamStr(0));
    Result.EnvironmentVars := ['TERM=xterm-256color', 'COLORTERM=truecolor'];
    Result.DefaultCols := 120;
    Result.DefaultRows := 30;
    Result.Sandbox := smStandard;
    Result.NetworkAccess := False;
    SetLength(Result.AllowedDirsRead, 0);
    SetLength(Result.AllowedDirsWrite, 0);
    Result.Roles := ['admin', 'user'];
  end;
end;

function TGTermAppConfig.GetDefaultAppId: string;
begin
  CheckReload;
  FLock.Enter;
  try
    if Length(FApps) > 0 then
      Result := FApps[0].Id
    else
      Result := 'cmd';
  finally
    FLock.Leave;
  end;
end;

function TAppEntry.CanRoleAccess(const ARole: string): Boolean;
var
  I: Integer;
  RoleLower: string;
begin
  if Length(Roles) = 0 then
    Exit(True);
  RoleLower := LowerCase(Trim(ARole));
  for I := 0 to High(Roles) do
  begin
    if (Roles[I] = '*') or (LowerCase(Trim(Roles[I])) = RoleLower) then
      Exit(True);
  end;
  Result := False;
end;

function TGTermAppConfig.GetAllApps: TArray<TAppEntry>;
begin
  CheckReload;
  FLock.Enter;
  try
    Result := Copy(FApps);
  finally
    FLock.Leave;
  end;
end;

function TGTermAppConfig.CanRoleAccessApp(const ARole: string; const AAppId: string): Boolean;
var
  App: TAppEntry;
begin
  Result := False;
  if not FindById(AAppId, App) then Exit;
  Result := App.CanRoleAccess(ARole);
end;

procedure DeployAppToSandbox(const ASrcDir, ADstDir: string);
var
  SearchRec: TSearchRec;
  SrcItem, DstItem: string;
begin
  if not TDirectory.Exists(ADstDir) then
    TDirectory.CreateDirectory(ADstDir);

{$IFDEF FPC}
  if FindFirst(IncludeTrailingPathDelimiter(ASrcDir) + '*', faAnyFile, SearchRec) = 0 then
{$ELSE}
  if FindFirst(TPath.Combine(ASrcDir, '*'), faAnyFile, SearchRec) = 0 then
{$ENDIF}
  begin
    try
      repeat
        if (SearchRec.Name <> '.') and (SearchRec.Name <> '..') then
        begin
          SrcItem := TPath.Combine(ASrcDir, SearchRec.Name);
          DstItem := TPath.Combine(ADstDir, SearchRec.Name);
          if (SearchRec.Attr and faDirectory) <> 0 then
            DeployAppToSandbox(SrcItem, DstItem)
          else
          begin
            if not FileExists(DstItem) then
            begin
              TFile.Copy(SrcItem, DstItem, True);
            end;
          end;
        end;
      until FindNext(SearchRec) <> 0;
    finally
      FindClose(SearchRec);
    end;
  end;
end;

function TAppEntry.ToProfile(const ASandboxDir: string = ''): TGTermAppProfile;
var
  ExeDir: string;
  FullCmd: string;
  FullWorkDir: string;
  I: Integer;
  Arg: string;
  ArgsStr: string;
  ActualSandbox: string;
  ResolvedPath: string;
  LocalPyDir: string;
  HostPyExe: string;
  HostAppPy: string;
  EscArg: string;
begin
  ExeDir := ExtractFilePath(ParamStr(0));

  if ASandboxDir <> '' then
    ActualSandbox := ASandboxDir
  else
    ActualSandbox := WorkingDir;

  if ActualSandbox <> '' then
  begin
    if not TPath.IsPathRooted(ActualSandbox) then
      FullWorkDir := TPath.Combine(ExeDir, ActualSandbox)
    else
      FullWorkDir := ActualSandbox;
    ForceDirectories(FullWorkDir);
  end
  else
    FullWorkDir := ExeDir;

  ArgsStr := '';
  FullCmd := Command;
{$IFDEF LINUX}
  if SameText(ExtractFileName(FullCmd), 'powershell.exe') or SameText(ExtractFileName(FullCmd), 'powershell') or
     SameText(ExtractFileName(FullCmd), 'pwsh.exe') or SameText(ExtractFileName(FullCmd), 'pwsh') then
  begin
    if FileExists('/usr/bin/pwsh') then
      FullCmd := '/usr/bin/pwsh'
    else if FileExists('/bin/pwsh') then
      FullCmd := '/bin/pwsh'
    else
    begin
      ResolvedPath := FileSearch('pwsh', GetEnvironmentVariable('PATH'));
      if (ResolvedPath <> '') and (Copy(ResolvedPath, 1, 5) <> '/mnt/') then
        FullCmd := ResolvedPath
      else
        FullCmd := '/bin/bash';
    end;
  end
  else if SameText(ExtractFileName(FullCmd), 'cmd.exe') or SameText(ExtractFileName(FullCmd), 'cmd') then
  begin
    if FileExists('/bin/bash') then
      FullCmd := '/bin/bash'
    else
      FullCmd := '/bin/sh';
  end
  else if SameText(ExtractFileName(FullCmd), 'python.exe') or SameText(ExtractFileName(FullCmd), 'python') then
  begin
    if FileExists('/usr/bin/python3') then
      FullCmd := '/usr/bin/python3'
    else if FileExists('/usr/bin/python') then
      FullCmd := '/usr/bin/python'
    else
      FullCmd := '/bin/bash';
  end
  else if not TPath.IsPathRooted(FullCmd) then
  begin
    if FileExists(TPath.Combine(ExeDir, FullCmd)) or DirectoryExists(TPath.Combine(ExeDir, FullCmd)) then
      FullCmd := TPath.Combine(ExeDir, FullCmd)
    else
    begin
      ResolvedPath := FileSearch(FullCmd, GetEnvironmentVariable('PATH'));
      if (ResolvedPath <> '') and (Copy(ResolvedPath, 1, 5) <> '/mnt/') then
        FullCmd := ResolvedPath;
    end;
  end;
  if Copy(FullCmd, 1, 5) = '/mnt/' then
    FullCmd := '/bin/bash';
{$ELSE}
  if SameText(FullCmd, 'python.exe') and FileExists(TPath.Combine(ExeDir, 'Python\python.exe')) then
    FullCmd := 'Python\python.exe';

  if not TPath.IsPathRooted(FullCmd) then
  begin
    if FileExists(TPath.Combine(ExeDir, FullCmd)) or DirectoryExists(TPath.Combine(ExeDir, FullCmd)) then
      FullCmd := TPath.Combine(ExeDir, FullCmd)
    else
    begin
      ResolvedPath := FileSearch(FullCmd, GetEnvironmentVariable('PATH'));
      if ResolvedPath <> '' then
        FullCmd := ResolvedPath;
    end;
  end;
{$ENDIF}

  if SameText(Id, 'pytui') then
  begin
    {$IFDEF LINUX}
    HostAppPy := TPath.Combine(ExeDir, 'PyTui/app.py');
    if not FileExists(HostAppPy) then
      HostAppPy := TPath.Combine(ExeDir, 'PyTui' + PathDelim + 'app.py');
    if FileExists(HostAppPy) then
    begin
      if FileExists('/usr/bin/python3') then
        FullCmd := '/usr/bin/python3'
      else
        FullCmd := 'python3';
      ArgsStr := ' "' + HostAppPy + '"';
    end;
    {$ELSE}
    LocalPyDir := TPath.Combine(ExeDir, 'Python');
    if DirectoryExists(LocalPyDir) then
    begin
      HostPyExe := TPath.Combine(LocalPyDir, 'python.exe');
      HostAppPy := TPath.Combine(ExtractFilePath(FullCmd), 'app.py');
      if FileExists(HostPyExe) and FileExists(HostAppPy) then
      begin
        FullCmd := HostPyExe;
        ArgsStr := ' "' + HostAppPy + '"';
      end;
    end;
    {$ENDIF}
  end;

  if (Pos('far.exe', LowerCase(FullCmd)) > 0) or SameText(Id, 'far') then
  begin
    ForceDirectories(TPath.Combine(FullWorkDir, 'profile'));
    ForceDirectories(TPath.Combine(FullWorkDir, 'profile\local'));
    ForceDirectories(TPath.Combine(FullWorkDir, 'profile\PluginsData'));
    ForceDirectories(TPath.Combine(FullWorkDir, 'profile\local\PluginsData'));
    ForceDirectories(TPath.Combine(FullWorkDir, 'profile\Menus'));
    ForceDirectories(TPath.Combine(FullWorkDir, 'profile\Macros\scripts'));
  end;

  for I := 0 to High(Args) do
  begin
    Arg := Args[I];
    if WorkingDir <> '' then
      Arg := StringReplace(Arg, WorkingDir, FullWorkDir, [rfReplaceAll, rfIgnoreCase]);
    Arg := StringReplace(Arg, '%SANDBOX%', FullWorkDir, [rfReplaceAll, rfIgnoreCase]);

    if (Arg = '.') or (Arg = '.\') then
      Arg := FullWorkDir
    else if (Arg <> '') and (Copy(Arg, 1, 1) <> '-') and (Copy(Arg, 1, 1) <> '/') and
       not TPath.IsPathRooted(Arg) and (Copy(Arg, 1, 1) <> '.') and
       (DirectoryExists(ExeDir + Arg) or FileExists(ExeDir + Arg)) then
      Arg := ExeDir + Arg;

    EscArg := StringReplace(Arg, '"', '\"', [rfReplaceAll]);
    if (EscArg = '') or (Pos(' ', EscArg) > 0) or (Pos('"', Arg) > 0) or not ((Copy(Arg, 1, 1) = '-') or (Copy(Arg, 1, 1) = '/')) then
      ArgsStr := ArgsStr + ' "' + EscArg + '"'
    else
      ArgsStr := ArgsStr + ' ' + EscArg;
  end;

  Result.ProfileName      := Name;
  Result.CommandLine      := '"' + FullCmd + '"' + ArgsStr;
  Result.WorkingDirectory := FullWorkDir;
  SetLength(Result.EnvironmentVars, Length(Env));
  for I := 0 to High(Env) do
  begin
    Arg := Env[I];
    if ASandboxDir <> '' then
      Arg := StringReplace(Arg, '%SANDBOX%', FullWorkDir, [rfReplaceAll, rfIgnoreCase]);
    Result.EnvironmentVars[I] := Arg;
  end;
  Result.DefaultCols      := Cols;
  Result.DefaultRows      := Rows;
  Result.Sandbox          := Sandbox;
  Result.NetworkAccess    := Network;
  Result.AllowedDirsRead  := AllowedDirsRead;
  Result.AllowedDirsWrite := AllowedDirsWrite;
  Result.Roles            := Roles;
end;

function TAppEntry.IsExecutableAvailable: Boolean;
var
  ExeDir: string;
  Cmd: string;
{$IFDEF MSWINDOWS}
  WinDir: string;
  SysDir: string;
{$ENDIF}
begin
  ExeDir := ExtractFilePath(ParamStr(0));
  Cmd := Command;
{$IFDEF LINUX}
  if SameText(Id, 'pytui') then
  begin
    if FileExists('/usr/bin/python3') or FileExists('/usr/bin/python') then
      Exit(FileExists(ExeDir + 'PyTui/app.py') or FileExists(ExeDir + 'PyTui/run.cmd'));
  end;
  if SameText(Cmd, 'powershell.exe') or SameText(Cmd, 'powershell') or
     SameText(Cmd, 'pwsh.exe') or SameText(Cmd, 'pwsh') then
    Exit(FileExists('/usr/bin/pwsh') or FileExists('/bin/pwsh') or
         ((FileSearch('pwsh', GetEnvironmentVariable('PATH')) <> '') and
          (Copy(FileSearch('pwsh', GetEnvironmentVariable('PATH')), 1, 5) <> '/mnt/')));
  if SameText(Cmd, 'cmd.exe') or SameText(Cmd, 'cmd') then
    Exit(FileExists('/bin/bash') or FileExists('/bin/sh'));
  if SameText(Cmd, 'python.exe') or SameText(Cmd, 'python') then
    Exit(FileExists('/usr/bin/python3') or FileExists('/usr/bin/python'));
  if TPath.IsPathRooted(Cmd) then
    Exit(FileExists(Cmd) and (Copy(Cmd, 1, 5) <> '/mnt/'));
  if FileExists(ExeDir + Cmd) then
    Exit(True);
  Result := (FileSearch(Cmd, GetEnvironmentVariable('PATH')) <> '') and
            (Copy(FileSearch(Cmd, GetEnvironmentVariable('PATH')), 1, 5) <> '/mnt/');
{$ELSE}
  if TPath.IsPathRooted(Cmd) then
    Exit(FileExists(Cmd));

  if FileExists(ExeDir + Cmd) then
    Exit(True);

  if (Pos('\', Cmd) = 0) and (Pos('/', Cmd) = 0) then
  begin
    WinDir := GetEnvironmentVariable('WINDIR');
    SysDir := WinDir + '\System32\';
    if FileExists(SysDir + Cmd) or
       FileExists(SysDir + 'WindowsPowerShell\v1.0\' + Cmd) or
       (FileSearch(Cmd, GetEnvironmentVariable('PATH')) <> '') then
      Exit(True);
  end;

  Result := False;
{$ENDIF}
end;

initialization

finalization
  if TGTermAppConfig.FInstance <> nil then
  begin
    TGTermAppConfig.FInstance.Free;
    TGTermAppConfig.FInstance := nil;
  end;

end.
