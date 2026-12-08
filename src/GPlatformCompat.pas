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

unit GPlatformCompat;

{$I GPlatform.inc}

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
  Winapi.WinSock2,
  System.SysUtils,
  System.IOUtils;
{$ELSE}
{$IFDEF LINUX}
  fpmonitor,
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
  BaseUnix,
  Unix,
  Linux,
  sockets,
  dynlibs,
  PortableIO.Net;
{$ELSE}
  {$MESSAGE FATAL 'Unsupported platform'}
{$ENDIF}
{$ENDIF}

type
  TGSocket = NativeUInt;
  TGLibHandle = NativeUInt;
{$IFNDEF MSWINDOWS}
  TSocket = NativeUInt;
  HMODULE = THandle;
{$ENDIF}
{$IFDEF FPC}
  PHandle = ^THandle;
{$ENDIF}
{$IFDEF MSWINDOWS}
  TGSockAddrIn = TSockAddrIn;
{$ELSE}
  TGSockAddrIn = packed record
    sin_family: Word;
    sin_port: Word;
    sin_addr: Cardinal;
    sin_zero: array[0..7] of Byte;
  end;
{$ENDIF}

const
  INVALID_GSOCKET = NativeUInt(not 0);

procedure GZeroMemory(Dest: Pointer; Size: NativeUInt); inline;
procedure GCopyMemory(Dest, Src: Pointer; Size: NativeUInt); inline;
function GGetTickCount64: UInt64; inline;
function GFastUnicodeToUtf8(const S: string; Dest: PByte; DestCap: Integer): Integer;
function GBytesLatin1ToString(const ABytes: TBytes): string;
{$IFDEF LINUX}
function GLatin1Encoding: TEncoding;
{$ENDIF}
function GLoadSharedLibrary(const ALibName: string; ASystemFirst: Boolean = False): TGLibHandle;
function GGetSharedProcAddress(AHandle: TGLibHandle; const AProcName: PAnsiChar): Pointer;
procedure GFreeSharedLibrary(AHandle: TGLibHandle);
function GCreatePrivateFile(const APath: string; const AData: TBytes): Boolean;
function GGetFileSize(const APath: string): Int64;
procedure GFlushFileHandle(AHandle: THandle);
function GGetPeerIPv4(ASocket: TGSocket): string;
function GGetPrimaryIPv4Address: string;
procedure GIgnoreSigPipeAndSigHup;
function GInitShutdownSignalPipe: Boolean;
procedure GCloseShutdownSignalPipe;
procedure GRequestShutdown;
function GIsShutdownRequested: Boolean;
procedure GWaitShutdownSignal;
function GSameTextASCII(const A, B: string): Boolean;
function GStartsTextASCII(const APrefix, AStr: string): Boolean;
function GContainsTextASCII(const AStr, ASubStr: string): Boolean;
function GDeleteFile(const AFileName: string): Boolean;
function GGetTempPath: string;
function GBoolToStr(B: Boolean; UseBoolStrs: Boolean = False): string;
function GIntToStr(Value: Int64): string;
function GStringOfChar(Ch: Char; Count: Integer): string;
function GParamStr(AIndex: Integer): string;
function GExtractFilePath(const AFileName: string): string;
function GExtractFileName(const AFileName: string): string;
function GExtractFileExt(const AFileName: string): string;
function GGetFiles(const ADir: string; const APattern: string = ''): TArray<string>;
function GChangeFileExt(const AFileName, AExt: string): string;
function GGetCurrentDir: string;
function GFileExists(const AFileName: string): Boolean;
function GDirectoryExists(const ADir: string): Boolean;
function GForceDirectories(const ADir: string): Boolean;
function GPathCombine(const APath1, APath2: string): string; overload;
function GPathCombine(const APath1, APath2, APath3: string): string; overload;
function GPathCombine(const APath1, APath2, APath3, APath4: string): string; overload;
function GGetFullPath(const APath: string): string;
function GFormat(const AFmt: string; const AArgs: array of const): string; overload;
function GFormat(const AFmt: string; const AArgs: array of const; const AFormatSettings: TFormatSettings): string; overload;
function GStrToIntDef(const AStr: string; ADefault: Integer): Integer;
function GStrToInt64Def(const AStr: string; ADefault: Int64): Int64;
function GLowerCaseASCII(const AStr: string): string;
function GReadAllBytes(const APath: string): TBytes;
function GReadAllTextUtf8(const APath: string): string;
procedure GWriteAllTextUtf8(const APath, AText: string);
function GGetLastWriteTime(const APath: string): TDateTime;
function GCheckPrivateKeyPermissions(const APath: string; AAllowWeakGroupPerms: Boolean; out ADiagnostic: string): Boolean;
{$IFDEF LINUX}
function inet_ntoa(inaddr: Cardinal): PAnsiChar; cdecl; external 'libc.so.6' name 'inet_ntoa';
{$ENDIF}
{$IFDEF FPC}
procedure SetInOutRes(Value: Integer); inline;
{$ENDIF}

{$IFNDEF MSWINDOWS}
const
  INFINITE = DWORD($FFFFFFFF);
  WAIT_OBJECT_0 = 0;
  WAIT_TIMEOUT = $00000102;
  WAIT_FAILED = DWORD($FFFFFFFF);
  STD_OUTPUT_HANDLE = DWORD(-11);
  INVALID_HANDLE_VALUE = THandle(-1);

function CreateEvent(lpEventAttributes: Pointer; bManualReset, bInitialState: Boolean; lpName: Pointer): THandle;
function SetEvent(hEvent: THandle): Boolean;
function ResetEvent(hEvent: THandle): Boolean;
function WaitForSingleObject(hHandle: THandle; dwMilliseconds: DWORD): DWORD;
function CloseHandle(hObject: THandle): Boolean;
function GetStdHandle(nStdHandle: DWORD): THandle;
function WriteFile(hFile: THandle; const Buffer; nNumberOfBytesToWrite: DWORD; var lpNumberOfBytesWritten: DWORD; lpOverlapped: Pointer): Boolean;
{$ENDIF}

implementation

{$IFDEF FPC}
procedure SetInOutRes(Value: Integer);
begin
  InOutRes := Value;
end;
{$ENDIF}

function GBytesLatin1ToString(const ABytes: TBytes): string;
var
  Len, I: Integer;
begin
  Len := Length(ABytes);
  SetLength(Result, Len);
  for I := 0 to Len - 1 do
    Result[I + 1] := WideChar(ABytes[I]);
end;

function GGetFileSize(const APath: string): Int64;
var
  SR: TSearchRec;
begin
  Result := -1;
{$IFDEF FPC}
  if FindFirst(AnsiString(UTF8Encode(APath)), faAnyFile, SR) = 0 then
{$ELSE}
  if FindFirst(APath, faAnyFile, SR) = 0 then
{$ENDIF}
  begin
    Result := SR.Size;
    FindClose(SR);
  end;
end;

procedure GFlushFileHandle(AHandle: THandle);
begin
{$IFDEF MSWINDOWS}
  FlushFileBuffers(AHandle);
{$ELSE}
  fpfsync(cint(AHandle));
{$ENDIF}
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

var
  GWinShutdownFlag: Integer = 0;
  GWinShutdownEvent: THandle = 0;
{$ELSE}
const
  LIBC_NAME = 'libc.so.6';
  IFF_LOOPBACK_FLAG = $8;
  AF_INET_POSIX = 2;

type
  Psockaddr = ^Tsockaddr;
  Tsockaddr = record
    sa_family: Word;
    sa_data: array[0..13] of Byte;
  end;

  Psockaddr_in = ^Tsockaddr_in;
  Tsockaddr_in = record
    sin_family: Word;
    sin_port: Word;
    sin_addr: Cardinal;
    sin_zero: array[0..7] of Byte;
  end;

  Pifaddrs = ^Tifaddrs;
  Tifaddrs = record
    ifa_next: Pifaddrs;
    ifa_name: PAnsiChar;
    ifa_flags: Cardinal;
    ifa_addr: Psockaddr;
    ifa_netmask: Psockaddr;
    ifa_ifu: Pointer;
    ifa_data: Pointer;
  end;

  Tpollfd = record
    fd: cint;
    events: cshort;
    revents: cshort;
  end;
  Ppollfd = ^Tpollfd;

function libc_getifaddrs(var ifap: Pifaddrs): cint; cdecl; external LIBC_NAME name 'getifaddrs';
procedure libc_freeifaddrs(ifa: Pifaddrs); cdecl; external LIBC_NAME name 'freeifaddrs';
function libc_inet_ntop(af: cint; src: Pointer; dst: PAnsiChar; size: Cardinal): PAnsiChar; cdecl; external LIBC_NAME name 'inet_ntop';
function libc_isatty(fd: cint): cint; cdecl; external LIBC_NAME name 'isatty';
function libc_poll(fds: Ppollfd; nfds: culong; timeout: cint): cint; cdecl; external LIBC_NAME name 'poll';
function libc_write_raw(fd: cint; buf: Pointer; count: NativeUInt): NativeInt; cdecl; external LIBC_NAME name 'write';
function libc_read_raw(fd: cint; buf: Pointer; count: NativeUInt): NativeInt; cdecl; external LIBC_NAME name 'read';

var
  GPipeReadFd: cint = -1;
  GPipeWriteFd: cint = -1;
  GLinuxShutdownFlag: Integer = 0;

procedure LinuxShutdownSignalHandler(Sig: cint); cdecl;
var
  ByteVal: Byte;
begin
  GLinuxShutdownFlag := 1;
  if GPipeWriteFd >= 0 then
  begin
    ByteVal := Byte(Sig and $FF);
    libc_write_raw(GPipeWriteFd, @ByteVal, 1);
  end;
end;
{$ENDIF}

procedure GZeroMemory(Dest: Pointer; Size: NativeUInt); inline;
begin
  if (Dest <> nil) and (Size > 0) then
    FillChar(Dest^, Size, 0);
end;

procedure GCopyMemory(Dest, Src: Pointer; Size: NativeUInt); inline;
begin
  if (Dest <> nil) and (Src <> nil) and (Size > 0) then
    Move(Src^, Dest^, Size);
end;

function GGetTickCount64: UInt64; inline;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.Windows.GetTickCount64;
{$ELSE}
  Result := IoGetTickCount64;
{$ENDIF}
end;

function GFastUnicodeToUtf8(const S: string; Dest: PByte; DestCap: Integer): Integer;
var
  I, Len, OutIdx: Integer;
  Ch, Ch2: Word;
  CodePoint: Cardinal;
begin
  Len := Length(S);
  if Len = 0 then
  begin
    Result := 0;
    Exit;
  end;
  if (Dest = nil) or (DestCap <= 0) then
  begin
    Result := -1;
    Exit;
  end;
  OutIdx := 0;
  I := 1;
  while I <= Len do
  begin
    Ch := Ord(S[I]);
    if Ch < $80 then
    begin
      if OutIdx + 1 > DestCap then
      begin
        Result := -1;
        Exit;
      end;
      Dest[OutIdx] := Byte(Ch);
      Inc(OutIdx);
    end
    else if Ch < $800 then
    begin
      if OutIdx + 2 > DestCap then
      begin
        Result := -1;
        Exit;
      end;
      Dest[OutIdx] := Byte($C0 or (Ch shr 6));
      Dest[OutIdx + 1] := Byte($80 or (Ch and $3F));
      Inc(OutIdx, 2);
    end
    else if (Ch >= $D800) and (Ch <= $DBFF) then
    begin
      if (I < Len) and (Ord(S[I + 1]) >= $DC00) and (Ord(S[I + 1]) <= $DFFF) then
      begin
        Ch2 := Ord(S[I + 1]);
        CodePoint := $10000 + ((Cardinal(Ch - $D800) shl 10) or Cardinal(Ch2 - $DC00));
        Inc(I);
        if OutIdx + 4 > DestCap then
        begin
          Result := -1;
          Exit;
        end;
        Dest[OutIdx] := Byte($F0 or (CodePoint shr 18));
        Dest[OutIdx + 1] := Byte($80 or ((CodePoint shr 12) and $3F));
        Dest[OutIdx + 2] := Byte($80 or ((CodePoint shr 6) and $3F));
        Dest[OutIdx + 3] := Byte($80 or (CodePoint and $3F));
        Inc(OutIdx, 4);
      end
      else
      begin
        if OutIdx + 3 > DestCap then
        begin
          Result := -1;
          Exit;
        end;
        Dest[OutIdx] := $EF;
        Dest[OutIdx + 1] := $BF;
        Dest[OutIdx + 2] := $BD;
        Inc(OutIdx, 3);
      end;
    end
    else if (Ch >= $DC00) and (Ch <= $DFFF) then
    begin
      if OutIdx + 3 > DestCap then
      begin
        Result := -1;
        Exit;
      end;
      Dest[OutIdx] := $EF;
      Dest[OutIdx + 1] := $BF;
      Dest[OutIdx + 2] := $BD;
      Inc(OutIdx, 3);
    end
    else
    begin
      if OutIdx + 3 > DestCap then
      begin
        Result := -1;
        Exit;
      end;
      Dest[OutIdx] := Byte($E0 or (Ch shr 12));
      Dest[OutIdx + 1] := Byte($80 or ((Ch shr 6) and $3F));
      Dest[OutIdx + 2] := Byte($80 or (Ch and $3F));
      Inc(OutIdx, 3);
    end;
    Inc(I);
  end;
  Result := OutIdx;
end;

function GLoadSharedLibrary(const ALibName: string; ASystemFirst: Boolean): TGLibHandle;
var
  ExeDir, FullPath: string;
{$IFDEF LINUX}
  H: TLibHandle;
{$ENDIF}
begin
  Result := 0;
  if ALibName = '' then
    Exit;
{$IFDEF MSWINDOWS}
  if ASystemFirst then
  begin
    Result := TGLibHandle(LoadLibraryW(PWideChar(ALibName)));
    if Result <> 0 then
      Exit;
  end;
  ExeDir := ExcludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0)));
  if ExeDir <> '' then
  begin
    FullPath := ExeDir + '\' + ALibName;
    if FileExists(FullPath) then
    begin
      Result := TGLibHandle(LoadLibraryExW(PWideChar(FullPath), 0, LOAD_WITH_ALTERED_SEARCH_PATH));
      if Result <> 0 then
        Exit;
    end;
  end;
  Result := TGLibHandle(LoadLibraryW(PWideChar(ALibName)));
{$ELSE}
  if ASystemFirst then
  begin
    H := dynlibs.LoadLibrary(UTF8String(ALibName));
    if H <> NilHandle then
    begin
      Result := TGLibHandle(H);
      Exit;
    end;
  end;
  ExeDir := ExcludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0)));
  if ExeDir <> '' then
  begin
    FullPath := ExeDir + '/' + ALibName;
    if FileExists(FullPath) then
    begin
      H := dynlibs.LoadLibrary(UTF8String(FullPath));
      if H <> NilHandle then
      begin
        Result := TGLibHandle(H);
        Exit;
      end;
    end;
  end;
  H := dynlibs.LoadLibrary(UTF8String(ALibName));
  if H <> NilHandle then
    Result := TGLibHandle(H);
{$ENDIF}
end;

function GGetSharedProcAddress(AHandle: TGLibHandle; const AProcName: PAnsiChar): Pointer;
begin
  if (AHandle = 0) or (AProcName = nil) then
  begin
    Result := nil;
    Exit;
  end;
{$IFDEF MSWINDOWS}
  Result := Winapi.Windows.GetProcAddress(HMODULE(AHandle), AProcName);
{$ELSE}
  Result := dynlibs.GetProcedureAddress(TLibHandle(AHandle), AProcName);
{$ENDIF}
end;

procedure GFreeSharedLibrary(AHandle: TGLibHandle);
begin
  if AHandle = 0 then
    Exit;
{$IFDEF MSWINDOWS}
  Winapi.Windows.FreeLibrary(HMODULE(AHandle));
{$ELSE}
  dynlibs.UnloadLibrary(TLibHandle(AHandle));
{$ENDIF}
end;

function GCreatePrivateFile(const APath: string; const AData: TBytes): Boolean;
{$IFDEF MSWINDOWS}
var
  FS: THandle;
  Written: DWORD;
  pSD: PSECURITY_DESCRIPTOR;
  pDacl: Pointer;
  bPresent, bDefaulted: BOOL;
begin
  Result := False;
  if APath = '' then
    Exit;
  FS := CreateFileW(PWideChar(APath), GENERIC_WRITE, 0, nil, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if FS = INVALID_HANDLE_VALUE then
    Exit;
  try
    if Length(AData) > 0 then
    begin
      Written := 0;
      if (not WriteFile(FS, AData[0], DWORD(Length(AData)), Written, nil)) or (Written <> DWORD(Length(AData))) then
        Exit;
    end;
  finally
    CloseHandle(FS);
  end;
  pSD := nil;
  pDacl := nil;
  bPresent := False;
  bDefaulted := False;
  if ConvertStringSecurityDescriptorToSecurityDescriptorW('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)', 1, pSD, nil) then
  begin
    try
      if GetSecurityDescriptorDacl(pSD, bPresent, pDacl, bDefaulted) then
        SetNamedSecurityInfoW(PWideChar(APath), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION or PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, pDacl, nil);
    finally
      LocalFree(HLOCAL(pSD));
    end;
  end;
  Result := True;
end;
{$ELSE}
var
  Fd: cint;
  TotalWritten: NativeInt;
  Step: NativeInt;
  Utf8Path: UTF8String;
begin
  Result := False;
  if APath = '' then
    Exit;
  Utf8Path := UTF8String(APath);
  Fd := FpOpen(PAnsiChar(Utf8Path), O_Creat or O_WrOnly or O_Trunc, &600);
  if Fd < 0 then
    Exit;
  try
    TotalWritten := 0;
    while TotalWritten < Length(AData) do
    begin
      Step := libc_write_raw(Fd, @AData[TotalWritten], NativeUInt(Length(AData) - TotalWritten));
      if Step <= 0 then
        Exit;
      Inc(TotalWritten, Step);
    end;
    Result := True;
  finally
    FpClose(Fd);
    FpChmod(PAnsiChar(Utf8Path), &600);
  end;
end;
{$ENDIF}

function GGetPrimaryIPv4Address: string;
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
  IPPtr: PAnsiChar;
  AddrNum: Cardinal;
begin
  Result := '127.0.0.1';
  EnvHost := Trim(GetEnvironmentVariable('GHTTPS_SUBJECT_HOST'));
  if EnvHost <> '' then
  begin
    Result := EnvHost;
    Exit;
  end;
  NeedCleanup := False;
  if WSAStartup(MakeWord(2, 2), WSAData) = 0 then
    NeedCleanup := True;
  try
    Sock := Winapi.WinSock2.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if Sock <> INVALID_SOCKET then
    begin
      try
        FillChar(TargetAddr, SizeOf(TargetAddr), 0);
        TargetAddr.sin_family := AF_INET;
        TargetAddr.sin_port := htons(53);
        TargetAddr.sin_addr.S_addr := inet_addr('8.8.8.8');
        if Winapi.WinSock2.connect(Sock, TSockAddr(TargetAddr), SizeOf(TargetAddr)) = 0 then
        begin
          LocalAddrLen := SizeOf(LocalAddr);
          FillChar(LocalAddr, SizeOf(LocalAddr), 0);
          if getsockname(Sock, TSockAddr(LocalAddr), LocalAddrLen) = 0 then
          begin
            IPPtr := inet_ntoa(LocalAddr.sin_addr);
            if IPPtr <> nil then
            begin
              Result := string(AnsiString(IPPtr));
              if (Result <> '') and (Result <> '0.0.0.0') and (Result <> '127.0.0.1') then
                Exit;
            end;
          end;
        end;
      finally
        closesocket(Sock);
      end;
    end;
    FillChar(HostName, SizeOf(HostName), 0);
    if gethostname(@HostName[0], SizeOf(HostName) - 1) = 0 then
    begin
      HostEnt := gethostbyname(@HostName[0]);
      if (HostEnt <> nil) and (HostEnt^.h_addr_list <> nil) and (HostEnt^.h_addr_list^ <> nil) then
      begin
        AddrNum := PCardinal(HostEnt^.h_addr_list^)^;
        IPPtr := inet_ntoa(in_addr(AddrNum));
        if IPPtr <> nil then
        begin
          Result := string(AnsiString(IPPtr));
          if (Result <> '') and (Result <> '0.0.0.0') then
            Exit;
        end;
      end;
    end;
  finally
    if NeedCleanup then
      WSACleanup;
  end;
  Result := '127.0.0.1';
end;
{$ELSE}
var
  EnvHost: string;
  IfList, Cur: Pifaddrs;
  Sin: Psockaddr_in;
  Buf: array[0..63] of AnsiChar;
  Candidate: string;
begin
  Result := '127.0.0.1';
  EnvHost := Trim(GetEnvironmentVariable('GHTTPS_SUBJECT_HOST'));
  if EnvHost <> '' then
  begin
    Result := EnvHost;
    Exit;
  end;
  IfList := nil;
  if libc_getifaddrs(IfList) <> 0 then
    Exit;
  try
    Cur := IfList;
    while Cur <> nil do
    begin
      if (Cur^.ifa_addr <> nil) and
         (Cur^.ifa_addr^.sa_family = AF_INET_POSIX) and
         ((Cur^.ifa_flags and IFF_LOOPBACK_FLAG) = 0) then
      begin
        Sin := Psockaddr_in(Cur^.ifa_addr);
        FillChar(Buf[0], SizeOf(Buf), 0);
        if libc_inet_ntop(AF_INET_POSIX, @Sin^.sin_addr, @Buf[0], SizeOf(Buf)) <> nil then
        begin
          Candidate := string(AnsiString(PAnsiChar(@Buf[0])));
          if (Candidate <> '') and (Candidate <> '0.0.0.0') and (Candidate <> '127.0.0.1') then
          begin
            Result := Candidate;
            Exit;
          end;
        end;
      end;
      Cur := Cur^.ifa_next;
    end;
  finally
    libc_freeifaddrs(IfList);
  end;
end;

function libc_getpeername(sockfd: cint; addr: Psockaddr; var addrlen: socklen_t): cint; cdecl; external LIBC_NAME name 'getpeername';
{$ENDIF}

function GGetPeerIPv4(ASocket: TGSocket): string;
var
  PeerAddr: TGSockAddrIn;
  AddrLen: {$IFDEF MSWINDOWS}Integer{$ELSE}socklen_t{$ENDIF};
  P: PAnsiChar;
{$IFDEF LINUX}
  Buf: array[0..63] of AnsiChar;
{$ENDIF}
begin
  Result := '';
  if ASocket = INVALID_GSOCKET then
    Exit;
  AddrLen := SizeOf(PeerAddr);
  GZeroMemory(@PeerAddr, AddrLen);
{$IFDEF MSWINDOWS}
  if getpeername(TSocket(ASocket), TSockAddr(PeerAddr), AddrLen) = 0 then
  begin
    P := inet_ntoa(PeerAddr.sin_addr);
    if P <> nil then
      Result := string(P);
  end;
{$ELSE}
  if libc_getpeername(cint(ASocket), Psockaddr(@PeerAddr), AddrLen) = 0 then
  begin
    FillChar(Buf[0], SizeOf(Buf), 0);
    P := libc_inet_ntop(AF_INET_POSIX, @PeerAddr.sin_addr, @Buf[0], SizeOf(Buf));
    if P <> nil then
      Result := string(AnsiString(P));
  end;
{$ENDIF}
end;

procedure GIgnoreSigPipeAndSigHup;
begin
{$IFDEF LINUX}
  fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
  fpSignal(SIGHUP, SignalHandler(SIG_IGN));
{$ENDIF}
end;

function GInitShutdownSignalPipe: Boolean;
{$IFDEF MSWINDOWS}
begin
  GWinShutdownFlag := 0;
  if GWinShutdownEvent = 0 then
    GWinShutdownEvent := CreateEventW(nil, True, False, nil);
  Result := GWinShutdownEvent <> 0;
end;
{$ELSE}
var
  Fds: TFilDes;
  Flags: cint;
begin
  Result := False;
  GLinuxShutdownFlag := 0;
  if GPipeReadFd >= 0 then
  begin
    Result := True;
    Exit;
  end;
  if FpPipe(Fds) <> 0 then
    Exit;
  GPipeReadFd := Fds[0];
  GPipeWriteFd := Fds[1];
  Flags := FpFcntl(GPipeWriteFd, F_GetFl, 0);
  if Flags >= 0 then
    FpFcntl(GPipeWriteFd, F_SetFl, Flags or O_NonBlock);
  fpSignal(SIGINT, SignalHandler(@LinuxShutdownSignalHandler));
  fpSignal(SIGTERM, SignalHandler(@LinuxShutdownSignalHandler));
  Result := True;
end;
{$ENDIF}

procedure GCloseShutdownSignalPipe;
begin
{$IFDEF MSWINDOWS}
  if GWinShutdownEvent <> 0 then
  begin
    CloseHandle(GWinShutdownEvent);
    GWinShutdownEvent := 0;
  end;
{$ELSE}
  if GPipeReadFd >= 0 then
  begin
    FpClose(GPipeReadFd);
    GPipeReadFd := -1;
  end;
  if GPipeWriteFd >= 0 then
  begin
    FpClose(GPipeWriteFd);
    GPipeWriteFd := -1;
  end;
{$ENDIF}
end;

procedure GRequestShutdown;
{$IFDEF LINUX}
var
  ByteVal: Byte;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  InterlockedExchange(GWinShutdownFlag, 1);
  if GWinShutdownEvent <> 0 then
    SetEvent(GWinShutdownEvent);
{$ELSE}
  GLinuxShutdownFlag := 1;
  if GPipeWriteFd >= 0 then
  begin
    ByteVal := 1;
    libc_write_raw(GPipeWriteFd, @ByteVal, 1);
  end;
{$ENDIF}
end;

function GIsShutdownRequested: Boolean;
begin
{$IFDEF MSWINDOWS}
  Result := InterlockedCompareExchange(GWinShutdownFlag, 0, 0) <> 0;
{$ELSE}
  Result := GLinuxShutdownFlag <> 0;
{$ENDIF}
end;

procedure GWaitShutdownSignal;
{$IFDEF MSWINDOWS}
begin
  Readln;
  GRequestShutdown;
end;
{$ELSE}
var
  PollFds: array[0..1] of Tpollfd;
  Nfds: culong;
  Ret: cint;
  Buf: array[0..63] of Byte;
  IsTty0: Boolean;
  ReadBytes: NativeInt;
begin
  if GPipeReadFd < 0 then
    GInitShutdownSignalPipe;
  IsTty0 := libc_isatty(0) <> 0;
  while not GIsShutdownRequested do
  begin
    PollFds[0].fd := GPipeReadFd;
    PollFds[0].events := 1;
    PollFds[0].revents := 0;
    Nfds := 1;
    if IsTty0 then
    begin
      PollFds[1].fd := 0;
      PollFds[1].events := 1;
      PollFds[1].revents := 0;
      Nfds := 2;
    end;
    Ret := libc_poll(@PollFds[0], Nfds, 200);
    if Ret > 0 then
    begin
      if (PollFds[0].revents and 1) <> 0 then
      begin
        libc_read_raw(GPipeReadFd, @Buf[0], SizeOf(Buf));
        Break;
      end;
      if IsTty0 and ((PollFds[1].revents and (1 or 8 or 16)) <> 0) then
      begin
        ReadBytes := libc_read_raw(0, @Buf[0], SizeOf(Buf));
        if (ReadBytes > 0) or ((PollFds[1].revents and (8 or 16)) <> 0) then
        begin
          GRequestShutdown;
          Break;
        end;
      end;
    end;
  end;
end;

type
  TGLatin1Encoding = class(TEncoding)
  strict protected
    function GetByteCount(Chars: PUnicodeChar; CharCount: Integer): Integer; overload; override;
    function GetBytes(Chars: PUnicodeChar; CharCount: Integer; Bytes: PByte; ByteCount: Integer): Integer; overload; override;
    function GetCharCount(Bytes: PByte; ByteCount: Integer): Integer; overload; override;
    function GetChars(Bytes: PByte; ByteCount: Integer; Chars: PUnicodeChar; CharCount: Integer): Integer; overload; override;
    function GetAnsiBytes(Chars: PAnsiChar; CharCount: Integer): TBytes; override;
    function GetAnsiString(Bytes: PByte; ByteCount: Integer): ansistring; override;
    function GetCodePage: Cardinal; override;
    function GetEncodingName: UnicodeString; override;
  public
    constructor Create;
    function Clone: TEncoding; override;
    function GetMaxByteCount(CharCount: Integer): Integer; override;
    function GetMaxCharCount(ByteCount: Integer): Integer; override;
    function GetPreamble: TBytes; override;
  end;

var
  GLatin1Singleton: TEncoding = nil;

constructor TGLatin1Encoding.Create;
begin
  inherited Create;
  FIsSingleByte := True;
  FMaxCharSize := 1;
end;

function TGLatin1Encoding.Clone: TEncoding;
begin
  Result := TGLatin1Encoding.Create;
end;

function TGLatin1Encoding.GetByteCount(Chars: PUnicodeChar; CharCount: Integer): Integer;
begin
  if CharCount < 0 then
    Result := 0
  else
    Result := CharCount;
end;

function TGLatin1Encoding.GetBytes(Chars: PUnicodeChar; CharCount: Integer; Bytes: PByte; ByteCount: Integer): Integer;
var
  I, Count, Code: Integer;
begin
  Count := CharCount;
  if ByteCount < Count then
    Count := ByteCount;
  if Count <= 0 then
    Exit(0);
  for I := 0 to Count - 1 do
  begin
    Code := Ord(Chars[I]);
    if Code <= 255 then
      Bytes[I] := Byte(Code)
    else
      Bytes[I] := Ord('?');
  end;
  Result := Count;
end;

function TGLatin1Encoding.GetCharCount(Bytes: PByte; ByteCount: Integer): Integer;
begin
  if ByteCount < 0 then
    Result := 0
  else
    Result := ByteCount;
end;

function TGLatin1Encoding.GetChars(Bytes: PByte; ByteCount: Integer; Chars: PUnicodeChar; CharCount: Integer): Integer;
var
  I, Count: Integer;
begin
  Count := ByteCount;
  if CharCount < Count then
    Count := CharCount;
  if Count <= 0 then
    Exit(0);
  for I := 0 to Count - 1 do
    Chars[I] := WideChar(Bytes[I]);
  Result := Count;
end;

function TGLatin1Encoding.GetAnsiBytes(Chars: PAnsiChar; CharCount: Integer): TBytes;
begin
  Result := nil;
  if CharCount <= 0 then
    Exit;
  SetLength(Result, CharCount);
  Move(Chars^, Result[0], CharCount);
end;

function TGLatin1Encoding.GetAnsiString(Bytes: PByte; ByteCount: Integer): ansistring;
begin
  if ByteCount <= 0 then
  begin
    Result := '';
    Exit;
  end;
  SetLength(Result, ByteCount);
  Move(Bytes^, Result[1], ByteCount);
end;

function TGLatin1Encoding.GetCodePage: Cardinal;
begin
  Result := 28591;
end;

function TGLatin1Encoding.GetEncodingName: UnicodeString;
begin
  Result := 'iso-8859-1';
end;

function TGLatin1Encoding.GetMaxByteCount(CharCount: Integer): Integer;
begin
  Result := CharCount;
end;

function TGLatin1Encoding.GetMaxCharCount(ByteCount: Integer): Integer;
begin
  Result := ByteCount;
end;

function TGLatin1Encoding.GetPreamble: TBytes;
begin
  Result := nil;
end;

function GLatin1Encoding: TEncoding;
begin
  if GLatin1Singleton = nil then
    GLatin1Singleton := TGLatin1Encoding.Create;
  Result := GLatin1Singleton;
end;
{$ENDIF}

function GSameTextASCII(const A, B: string): Boolean;
var
  I: Integer;
  CA, CB: Word;
begin
  if Length(A) <> Length(B) then
    Exit(False);
  for I := 1 to Length(A) do
  begin
    CA := Ord(A[I]);
    CB := Ord(B[I]);
    if (CA >= Ord('A')) and (CA <= Ord('Z')) then
      CA := CA + 32;
    if (CB >= Ord('A')) and (CB <= Ord('Z')) then
      CB := CB + 32;
    if CA <> CB then
      Exit(False);
  end;
  Result := True;
end;

function GParamStr(AIndex: Integer): string;
begin
{$IFDEF FPC}
  Result := string(ParamStr(AIndex));
{$ELSE}
  Result := ParamStr(AIndex);
{$ENDIF}
end;

function GExtractFilePath(const AFileName: string): string;
begin
{$IFDEF FPC}
  Result := UTF8ToString(RawByteString(ExtractFilePath(AnsiString(UTF8Encode(AFileName)))));
{$ELSE}
  Result := ExtractFilePath(AFileName);
{$ENDIF}
end;

function GExtractFileName(const AFileName: string): string;
begin
{$IFDEF FPC}
  Result := UTF8ToString(RawByteString(ExtractFileName(AnsiString(UTF8Encode(AFileName)))));
{$ELSE}
  Result := ExtractFileName(AFileName);
{$ENDIF}
end;

function GGetFiles(const ADir: string; const APattern: string): TArray<string>;
var
  SR: TSearchRec;
  SearchMask: string;
  Count: Integer;
begin
  Result := nil;
  if APattern <> '' then
    SearchMask := GPathCombine(ADir, APattern)
  else
    SearchMask := GPathCombine(ADir, '*');
  Count := 0;
{$IFDEF FPC}
  if FindFirst(AnsiString(UTF8Encode(SearchMask)), faAnyFile, SR) = 0 then
  begin
    try
      repeat
        if (SR.Attr and faDirectory) = 0 then
        begin
          SetLength(Result, Count + 1);
          Result[Count] := GPathCombine(ADir, UTF8ToString(RawByteString(SR.Name)));
          Inc(Count);
        end;
      until FindNext(SR) <> 0;
    finally
      FindClose(SR);
    end;
  end;
{$ELSE}
  if FindFirst(SearchMask, faAnyFile, SR) = 0 then
  begin
    try
      repeat
        if (SR.Attr and faDirectory) = 0 then
        begin
          SetLength(Result, Count + 1);
          Result[Count] := GPathCombine(ADir, SR.Name);
          Inc(Count);
        end;
      until FindNext(SR) <> 0;
    finally
      FindClose(SR);
    end;
  end;
{$ENDIF}
end;

function GExtractFileExt(const AFileName: string): string;
begin
{$IFDEF FPC}
  Result := UTF8ToString(RawByteString(ExtractFileExt(AnsiString(UTF8Encode(AFileName)))));
{$ELSE}
  Result := ExtractFileExt(AFileName);
{$ENDIF}
end;

function GChangeFileExt(const AFileName, AExt: string): string;
begin
{$IFDEF FPC}
  Result := UTF8ToString(RawByteString(ChangeFileExt(AnsiString(UTF8Encode(AFileName)), AnsiString(UTF8Encode(AExt)))));
{$ELSE}
  Result := ChangeFileExt(AFileName, AExt);
{$ENDIF}
end;

function GGetCurrentDir: string;
begin
{$IFDEF FPC}
  Result := UTF8ToString(RawByteString(GetCurrentDir));
{$ELSE}
  Result := GetCurrentDir;
{$ENDIF}
end;

function GFileExists(const AFileName: string): Boolean;
begin
{$IFDEF FPC}
  Result := FileExists(AnsiString(UTF8Encode(AFileName)));
{$ELSE}
  Result := FileExists(AFileName);
{$ENDIF}
end;

function GDirectoryExists(const ADir: string): Boolean;
begin
{$IFDEF FPC}
  Result := DirectoryExists(AnsiString(UTF8Encode(ADir)));
{$ELSE}
  Result := DirectoryExists(ADir);
{$ENDIF}
end;

function GForceDirectories(const ADir: string): Boolean;
begin
{$IFDEF FPC}
  Result := ForceDirectories(AnsiString(UTF8Encode(ADir)));
{$ELSE}
  Result := ForceDirectories(ADir);
{$ENDIF}
end;

function GPathCombine(const APath1, APath2: string): string;
{$IFNDEF MSWINDOWS}
var
  Sep: string;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  Result := TPath.Combine(APath1, APath2);
{$ELSE}
  if APath1 = '' then
    Exit(APath2);
  if APath2 = '' then
    Exit(APath1);
  if (APath2[1] = '/') or (APath2[1] = '\') then
    Exit(APath2);
  Sep := '/';
  if (APath1[Length(APath1)] = '/') or (APath1[Length(APath1)] = '\') then
    Result := APath1 + APath2
  else
    Result := APath1 + Sep + APath2;
{$ENDIF}
end;

function GPathCombine(const APath1, APath2, APath3: string): string;
begin
  Result := GPathCombine(GPathCombine(APath1, APath2), APath3);
end;

function GPathCombine(const APath1, APath2, APath3, APath4: string): string;
begin
  Result := GPathCombine(GPathCombine(GPathCombine(APath1, APath2), APath3), APath4);
end;

function GGetFullPath(const APath: string): string;
begin
{$IFDEF MSWINDOWS}
  Result := TPath.GetFullPath(APath);
{$ELSE}
  Result := UTF8ToString(RawByteString(ExpandFileName(AnsiString(UTF8Encode(APath)))));
{$ENDIF}
end;

function GFormat(const AFmt: string; const AArgs: array of const): string; overload;
begin
  Result := Format(AFmt, AArgs);
end;

function GFormat(const AFmt: string; const AArgs: array of const; const AFormatSettings: TFormatSettings): string; overload;
begin
  Result := Format(AFmt, AArgs, AFormatSettings);
end;

function GCheckPrivateKeyPermissions(const APath: string; AAllowWeakGroupPerms: Boolean; out ADiagnostic: string): Boolean;
{$IFDEF MSWINDOWS}
begin
  ADiagnostic := '';
  Result := True;
end;
{$ELSE}
var
  SB: BaseUnix.Stat;
  AnsiPath: UTF8String;
  ModeBits: Cardinal;
  OctStr: string;
begin
  ADiagnostic := '';
  Result := False;
  if APath = '' then
  begin
    ADiagnostic := 'Private key file path is empty';
    Exit;
  end;
  AnsiPath := UTF8String(APath);
  if fpStat(PAnsiChar(AnsiPath), SB) <> 0 then
  begin
    ADiagnostic := Format('Cannot stat private key file "%s" (errno=%d)', [APath, fpGetErrno]);
    Exit;
  end;
  ModeBits := Cardinal(SB.st_mode) and $1FF;
  OctStr := string(IntToStr((ModeBits shr 6) and 7)) + string(IntToStr((ModeBits shr 3) and 7)) + string(IntToStr(ModeBits and 7));
  if (ModeBits and $07) <> 0 then
  begin
    if AAllowWeakGroupPerms then
    begin
      ADiagnostic := Format('Weak world permissions (0%s) allowed by -dev-allow-weak-key-perms on "%s"', [OctStr, APath]);
      Result := True;
    end
    else
    begin
      ADiagnostic := Format('Refusing insecure permissions (0%s) on private key "%s": world access forbidden (chmod 600 required, or pass -dev-allow-weak-key-perms for dev)', [OctStr, APath]);
      Result := False;
    end;
    Exit;
  end;
  if (ModeBits and $38) <> 0 then
    ADiagnostic := Format('Private key "%s" has group permissions (0%s); chmod 600 is recommended', [APath, OctStr]);
  Result := True;
end;
{$ENDIF}

{$IFNDEF MSWINDOWS}
var
  GEventLock: TCriticalSection = nil;
  GEventHandles: TDictionary<THandle, TEvent> = nil;
  GNextEventHandle: THandle = 1;

function CreateEvent(lpEventAttributes: Pointer; bManualReset, bInitialState: Boolean; lpName: Pointer): THandle;
var
  Ev: TEvent;
begin
  Ev := TEvent.Create(lpEventAttributes, bManualReset, bInitialState, '');
  GEventLock.Enter;
  try
    Result := GNextEventHandle;
    Inc(GNextEventHandle);
    if GNextEventHandle <= 0 then
      GNextEventHandle := 1;
    while GEventHandles.ContainsKey(Result) do
    begin
      Inc(GNextEventHandle);
      if GNextEventHandle <= 0 then
        GNextEventHandle := 1;
      Result := GNextEventHandle;
    end;
    GEventHandles.Add(Result, Ev);
  finally
    GEventLock.Leave;
  end;
end;

function SetEvent(hEvent: THandle): Boolean;
var
  Ev: TEvent;
begin
  if hEvent = 0 then
    Exit(False);
  GEventLock.Enter;
  try
    Result := GEventHandles.TryGetValue(hEvent, Ev);
    if Result then
      Ev.SetEvent;
  finally
    GEventLock.Leave;
  end;
end;

function ResetEvent(hEvent: THandle): Boolean;
var
  Ev: TEvent;
begin
  if hEvent = 0 then
    Exit(False);
  GEventLock.Enter;
  try
    Result := GEventHandles.TryGetValue(hEvent, Ev);
    if Result then
      Ev.ResetEvent;
  finally
    GEventLock.Leave;
  end;
end;

function WaitForSingleObject(hHandle: THandle; dwMilliseconds: DWORD): DWORD;
var
  Ev: TEvent;
  WaitRes: TWaitResult;
begin
  if hHandle = 0 then
    Exit(WAIT_FAILED);
  GEventLock.Enter;
  try
    if not GEventHandles.TryGetValue(hHandle, Ev) then
      Exit(WAIT_FAILED);
  finally
    GEventLock.Leave;
  end;
  WaitRes := Ev.WaitFor(dwMilliseconds);
  case WaitRes of
    wrSignaled: Result := WAIT_OBJECT_0;
    wrTimeout: Result := WAIT_TIMEOUT;
  else
    Result := WAIT_FAILED;
  end;
end;

function CloseHandle(hObject: THandle): Boolean;
var
  Ev: TEvent;
begin
  if hObject = 0 then
    Exit(False);
  Ev := nil;
  GEventLock.Enter;
  try
    Result := GEventHandles.TryGetValue(hObject, Ev);
    if Result then
      GEventHandles.Remove(hObject);
  finally
    GEventLock.Leave;
  end;
  if Ev <> nil then
    Ev.Free;
end;

function GetStdHandle(nStdHandle: DWORD): THandle;
begin
  Result := 1;
end;

function WriteFile(hFile: THandle; const Buffer; nNumberOfBytesToWrite: DWORD; var lpNumberOfBytesWritten: DWORD; lpOverlapped: Pointer): Boolean;
var
  S: AnsiString;
begin
  if nNumberOfBytesToWrite > 0 then
  begin
    SetString(S, PAnsiChar(@Buffer), nNumberOfBytesToWrite);
    Write(string(S));
    Flush(Output);
    lpNumberOfBytesWritten := nNumberOfBytesToWrite;
    Result := True;
  end
  else
  begin
    lpNumberOfBytesWritten := 0;
    Result := True;
  end;
end;
{$ENDIF}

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

function GStrToInt64Def(const AStr: string; ADefault: Int64): Int64;
var
  Code: Integer;
  ParsedVal: Int64;
begin
  Val(AStr, ParsedVal, Code);
  if Code = 0 then
    Result := ParsedVal
  else
    Result := ADefault;
end;

function GLowerCaseASCII(const AStr: string): string;
var
  I: Integer;
  Ch: Char;
begin
  Result := AStr;
  for I := 1 to Length(Result) do
  begin
    Ch := Result[I];
    if (Ch >= 'A') and (Ch <= 'Z') then
      Result[I] := Char(Ord(Ch) + 32);
  end;
end;

function GReadAllBytes(const APath: string): TBytes;
{$IFNDEF MSWINDOWS}
var
  FS: TFileStream;
  FileSize: Int64;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  Result := TFile.ReadAllBytes(APath);
{$ELSE}
  Result := nil;
  FS := TFileStream.Create(AnsiString(UTF8Encode(APath)), fmOpenRead or fmShareDenyNone);
  try
    FileSize := FS.Size;
    if FileSize > 0 then
    begin
      SetLength(Result, FileSize);
      FS.ReadBuffer(Result[0], FileSize);
    end;
  finally
    FS.Free;
  end;
{$ENDIF}
end;

function GReadAllTextUtf8(const APath: string): string;
var
  Bytes: TBytes;
begin
  Bytes := GReadAllBytes(APath);
  if Length(Bytes) = 0 then
    Exit('');
  if (Length(Bytes) >= 3) and (Bytes[0] = $EF) and (Bytes[1] = $BB) and (Bytes[2] = $BF) then
    Result := TEncoding.UTF8.GetString(Bytes, 3, Length(Bytes) - 3)
  else
    Result := TEncoding.UTF8.GetString(Bytes);
end;

procedure GWriteAllTextUtf8(const APath, AText: string);
{$IFNDEF MSWINDOWS}
var
  FS: TFileStream;
  Bytes: TBytes;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  TFile.WriteAllText(APath, AText, TEncoding.UTF8);
{$ELSE}
  Bytes := TEncoding.UTF8.GetBytes(AText);
  FS := TFileStream.Create(AnsiString(UTF8Encode(APath)), fmCreate);
  try
    if Length(Bytes) > 0 then
      FS.WriteBuffer(Bytes[0], Length(Bytes));
  finally
    FS.Free;
  end;
{$ENDIF}
end;

function GGetLastWriteTime(const APath: string): TDateTime;
var
  DT: TDateTime;
begin
  if FileAge({$IFDEF FPC}AnsiString(UTF8Encode(APath)){$ELSE}APath{$ENDIF}, DT) then
    Result := DT
  else
    Result := 0;
end;

function GStartsTextASCII(const APrefix, AStr: string): Boolean;
begin
  if Length(AStr) < Length(APrefix) then
    Exit(False);
  Result := GSameTextASCII(Copy(AStr, 1, Length(APrefix)), APrefix);
end;

function GContainsTextASCII(const AStr, ASubStr: string): Boolean;
var
  I, SubLen, MaxStart: Integer;
begin
  SubLen := Length(ASubStr);
  if SubLen = 0 then
    Exit(True);
  MaxStart := Length(AStr) - SubLen + 1;
  for I := 1 to MaxStart do
    if GSameTextASCII(Copy(AStr, I, SubLen), ASubStr) then
      Exit(True);
  Result := False;
end;

function GDeleteFile(const AFileName: string): Boolean;
begin
  Result := DeleteFile({$IFDEF FPC}AnsiString(UTF8Encode(AFileName)){$ELSE}AFileName{$ENDIF});
end;

function GGetTempPath: string;
begin
{$IFDEF MSWINDOWS}
  Result := TPath.GetTempPath;
{$ELSE}
  Result := UTF8ToString(RawByteString(GetTempDir(False)));
{$ENDIF}
end;

function GBoolToStr(B: Boolean; UseBoolStrs: Boolean): string;
begin
  if UseBoolStrs then
  begin
    if B then
      Result := 'True'
    else
      Result := 'False';
  end
  else
  begin
    if B then
      Result := '-1'
    else
      Result := '0';
  end;
end;

function GIntToStr(Value: Int64): string;
begin
{$IFDEF MSWINDOWS}
  Result := IntToStr(Value);
{$ELSE}
  Str(Value, Result);
{$ENDIF}
end;

function GStringOfChar(Ch: Char; Count: Integer): string;
var
  I: Integer;
begin
  if Count <= 0 then
    Exit('');
  SetLength(Result, Count);
  for I := 1 to Count do
    Result[I] := Ch;
end;

{$IFDEF LINUX}
initialization
  GLatin1Singleton := TGLatin1Encoding.Create;
  GEventLock := TCriticalSection.Create;
  GEventHandles := TDictionary<THandle, TEvent>.Create;

finalization
  if GEventHandles <> nil then
  begin
    GEventHandles.Free;
    GEventHandles := nil;
  end;
  FreeAndNil(GEventLock);
  FreeAndNil(GLatin1Singleton);
{$ENDIF}

end.
