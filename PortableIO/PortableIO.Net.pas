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
unit PortableIO.Net;

interface

uses
{$IFDEF FPC}
  SysUtils,
{$ELSE}
  System.SysUtils,
{$ENDIF}
  PortableIO.Core
{$IFDEF MSWINDOWS}
  , Winapi.Windows
  , Winapi.WinSock2
{$ENDIF}
  ;

const
{$IFDEF MSWINDOWS}
  IO_AF_INET = 2;
  IO_SOCK_STREAM = 1;
  IO_IPPROTO_TCP = 6;
  IO_SOL_SOCKET = $ffff;
  IO_SO_RCVTIMEO = $1006;
  IO_SO_SNDTIMEO = $1005;
  IO_SO_REUSEADDR = 4;
  IO_SO_EXCLUSIVEADDRUSE = -5;
  IO_SO_REUSEPORT = 0;
  IO_TCP_NODELAY = 1;
  IO_EWOULDBLOCK = 10035;
  IO_EINPROGRESS = 10036;
  WSA_FLAG_REGISTERED_IO = $0100;
{$ELSE}
  IO_AF_INET = 2;
  IO_SOCK_STREAM = 1;
  IO_IPPROTO_TCP = 6;
  IO_SOL_SOCKET = 1;
  IO_SO_RCVTIMEO = 20;
  IO_SO_SNDTIMEO = 21;
  IO_SO_REUSEADDR = 2;
  IO_SO_REUSEPORT = 15;
  IO_TCP_NODELAY = 1;
  IO_EWOULDBLOCK = 11;
  IO_EINPROGRESS = 115;
{$ENDIF}

type
{$IFDEF MSWINDOWS}
  TIOSockAddrIn = TSockAddrIn;
  PIOSockAddrIn = PSockAddrIn;
  TIOSockAddr = TSockAddr;
  PIOSockAddr = PSockAddr;
{$ELSE}
  TIOInAddr = record
    s_addr: Cardinal;
  end;

  TIOSockAddrIn = record
    sin_family: Word;
    sin_port: Word;
    sin_addr: TIOInAddr;
    sin_zero: array[0..7] of Byte;
  end;
  PIOSockAddrIn = ^TIOSockAddrIn;

  TIOSockAddr = record
    sa_family: Word;
    sa_data: array[0..13] of Byte;
  end;
  PIOSockAddr = ^TIOSockAddr;
{$ENDIF}

function IoSocket(AF: Integer; AType: Integer; AProtocol: Integer): TIOSocket;
function IoSocketRio(AF: Integer; AType: Integer; AProtocol: Integer): TIOSocket;
function IoBind(ASocket: TIOSocket; var AAddr: TIOSockAddr; AAddrLen: Integer): Integer;
function IoConnect(ASocket: TIOSocket; const AAddr: TIOSockAddr; AAddrLen: Integer): Integer;
function IoListen(ASocket: TIOSocket; ABacklog: Integer): Integer;
function IoAccept(ASocket: TIOSocket; AAddr: PIOSockAddr; AAddrLen: PInteger): TIOSocket;
function IoSend(ASocket: TIOSocket; const ABuffer; ALength: Integer; AFlags: Integer = 0): Integer;
function IoRecv(ASocket: TIOSocket; var ABuffer; ALength: Integer; AFlags: Integer = 0): Integer;
function IoCloseSocket(ASocket: TIOSocket): Integer;
function IoSetSockOpt(ASocket: TIOSocket; ALevel: Integer; AOptName: Integer; AOptVal: Pointer; AOptLen: Integer): Integer;
function IoSetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean = True): Boolean;
function IoHtons(AHostShort: Word): Word;
function IoNtohs(ANetShort: Word): Word;
function IoHtonl(AHostLong: Cardinal): Cardinal;
function IoNtohl(ANetLong: Cardinal): Cardinal;
function IoInetAddr(const AIP: AnsiString): Cardinal;
function IoInetNtoa(AAddr: Cardinal): string;
function IoGetLastError: Integer;
procedure IoAtomicIncrement(var Target: Int64); overload;
procedure IoAtomicIncrement(var Target: Integer); overload;
procedure IoAtomicDecrement(var Target: Int64); overload;
procedure IoAtomicDecrement(var Target: Integer); overload;
function IoAtomicExchange(var Target: Integer; Value: Integer): Integer;
procedure IoPause; inline;
procedure IoSetListenReuse(ASocket: TIOSocket);
function IoWaitReadable(ASocket: TIOSocket; ATimeoutMs: Integer): Boolean;
function IoGetSockName(ASocket: TIOSocket; var AAddr: TIOSockAddr; var AAddrLen: Integer): Integer;
function IoGetSocketPort(ASocket: TIOSocket): Word;
procedure IoUpdateFastTick; inline;
function IoGetTickCount64: UInt64; inline;

var
  GIoFastTick: UInt64 = 0;

implementation

{$IFNDEF MSWINDOWS}
const
  libc = 'libc.so.6';

function libc_errno_location: PInteger; cdecl; external libc name '__errno_location';
function libc_socket(domain: Integer; type_: Integer; protocol: Integer): Integer; cdecl; external libc name 'socket';
function libc_connect(sockfd: Integer; addr: Pointer; addrlen: Cardinal): Integer; cdecl; external libc name 'connect';
function libc_bind(sockfd: Integer; addr: Pointer; addrlen: Cardinal): Integer; cdecl; external libc name 'bind';
function libc_listen(sockfd: Integer; backlog: Integer): Integer; cdecl; external libc name 'listen';
function libc_accept(sockfd: Integer; addr: Pointer; addrlen: Pointer): Integer; cdecl; external libc name 'accept';
function libc_poll(fds: Pointer; nfds: NativeUInt; timeout: Integer): Integer; cdecl; external libc name 'poll';
function libc_send(sockfd: Integer; buf: Pointer; len: NativeUInt; flags: Integer): NativeInt; cdecl; external libc name 'send';
function libc_recv(sockfd: Integer; buf: Pointer; len: NativeUInt; flags: Integer): NativeInt; cdecl; external libc name 'recv';
function libc_close(fd: Integer): Integer; cdecl; external libc name 'close';
function libc_setsockopt(sockfd: Integer; level: Integer; optname: Integer; optval: Pointer; optlen: Cardinal): Integer; cdecl; external libc name 'setsockopt';
function libc_getsockname(sockfd: Integer; addr: Pointer; addrlen: Pointer): Integer; cdecl; external libc name 'getsockname';
function libc_inet_addr(cp: PAnsiChar): Cardinal; cdecl; external libc name 'inet_addr';
function libc_htons(hostshort: Word): Word; cdecl; external libc name 'htons';
function libc_ntohs(netshort: Word): Word; cdecl; external libc name 'ntohs';
function libc_htonl(hostlong: Cardinal): Cardinal; cdecl; external libc name 'htonl';
function libc_ntohl(netlong: Cardinal): Cardinal; cdecl; external libc name 'ntohl';
function libc_fcntl(fd: Integer; cmd: Integer; arg: Integer): Integer; cdecl; external libc name 'fcntl';
type
  TIOTimeSpec = record
    tv_sec: Int64;
    tv_nsec: Int64;
  end;
  PIOTimeSpec = ^TIOTimeSpec;
function libc_clock_gettime(clk_id: Integer; tp: PIOTimeSpec): Integer; cdecl; external libc name 'clock_gettime';
const
  F_GETFL = 3;
  F_SETFL = 4;
  O_NONBLOCK = 2048;
{$ENDIF}

function IoSocket(AF: Integer; AType: Integer; AProtocol: Integer): TIOSocket;
{$IFNDEF MSWINDOWS}
var
  Fd: Integer;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.socket(AF, AType, AProtocol);
{$ELSE}
  Fd := libc_socket(AF, AType, AProtocol);
  if Fd < 0 then
    Result := INVALID_IO_SOCKET
  else
    Result := TIOSocket(Fd);
{$ENDIF}
end;

function IoSocketRio(AF: Integer; AType: Integer; AProtocol: Integer): TIOSocket;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.WSASocket(AF, AType, AProtocol, nil, 0, $0100);
  if Result = INVALID_IO_SOCKET then
    Result := Winapi.WinSock2.socket(AF, AType, AProtocol);
{$ELSE}
  Result := IoSocket(AF, AType, AProtocol);
{$ENDIF}
end;

function IoBind(ASocket: TIOSocket; var AAddr: TIOSockAddr; AAddrLen: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.bind(ASocket, TSockAddr(AAddr), AAddrLen);
{$ELSE}
  Result := libc_bind(Integer(ASocket), @AAddr, Cardinal(AAddrLen));
{$ENDIF}
end;

function IoConnect(ASocket: TIOSocket; const AAddr: TIOSockAddr; AAddrLen: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.connect(ASocket, PSockAddr(@AAddr)^, AAddrLen);
{$ELSE}
  Result := libc_connect(Integer(ASocket), @AAddr, Cardinal(AAddrLen));
{$ENDIF}
end;

function IoListen(ASocket: TIOSocket; ABacklog: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.listen(ASocket, ABacklog);
{$ELSE}
  Result := libc_listen(Integer(ASocket), ABacklog);
{$ENDIF}
end;

function IoAccept(ASocket: TIOSocket; AAddr: PIOSockAddr; AAddrLen: PInteger): TIOSocket;
{$IFNDEF MSWINDOWS}
var
  Fd: Integer;
{$ENDIF}
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.accept(ASocket, PSockAddr(AAddr), PINT(AAddrLen));
{$ELSE}
  Fd := libc_accept(Integer(ASocket), AAddr, AAddrLen);
  if Fd < 0 then
    Result := INVALID_IO_SOCKET
  else
    Result := TIOSocket(Fd);
{$ENDIF}
end;

function IoSend(ASocket: TIOSocket; const ABuffer; ALength: Integer; AFlags: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.send(ASocket, ABuffer, ALength, AFlags);
{$ELSE}
  Result := Integer(libc_send(Integer(ASocket), @ABuffer, NativeUInt(ALength), AFlags));
{$ENDIF}
end;

function IoRecv(ASocket: TIOSocket; var ABuffer; ALength: Integer; AFlags: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.recv(ASocket, ABuffer, ALength, AFlags);
{$ELSE}
  Result := Integer(libc_recv(Integer(ASocket), @ABuffer, NativeUInt(ALength), AFlags));
{$ENDIF}
end;

function IoCloseSocket(ASocket: TIOSocket): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.closesocket(ASocket);
{$ELSE}
  Result := libc_close(Integer(ASocket));
{$ENDIF}
end;

function IoGetSockName(ASocket: TIOSocket; var AAddr: TIOSockAddr; var AAddrLen: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.getsockname(ASocket, AAddr, AAddrLen);
{$ELSE}
  Result := libc_getsockname(Integer(ASocket), @AAddr, @AAddrLen);
{$ENDIF}
end;

function IoGetSocketPort(ASocket: TIOSocket): Word;
var
  Addr: TIOSockAddr;
  AddrIn: TIOSockAddrIn absolute Addr;
  AddrLen: Integer;
begin
  Result := 0;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  AddrLen := SizeOf(Addr);
  FillChar(Addr, SizeOf(Addr), 0);
  if IoGetSockName(ASocket, Addr, AddrLen) = 0 then
    Result := IoNtohs(AddrIn.sin_port);
end;

procedure IoUpdateFastTick; inline;
{$IFDEF MSWINDOWS}
begin
end;
{$ELSE}
var
  TS: TIOTimeSpec;
begin
  TS.tv_sec := 0;
  TS.tv_nsec := 0;
  libc_clock_gettime(1, @TS);
  GIoFastTick := UInt64(TS.tv_sec) * 1000 + UInt64(TS.tv_nsec div 1000000);
end;
{$ENDIF}

function IoGetTickCount64: UInt64; inline;
{$IFDEF MSWINDOWS}
begin
  Result := Winapi.Windows.GetTickCount64;
end;
{$ELSE}
var
  TS: TIOTimeSpec;
begin
  TS.tv_sec := 0;
  TS.tv_nsec := 0;
  libc_clock_gettime(1, @TS);
  Result := UInt64(TS.tv_sec) * 1000 + UInt64(TS.tv_nsec div 1000000);
end;
{$ENDIF}

function IoSetSockOpt(ASocket: TIOSocket; ALevel: Integer; AOptName: Integer; AOptVal: Pointer; AOptLen: Integer): Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.setsockopt(ASocket, ALevel, AOptName, MarshaledAString(AOptVal), AOptLen);
{$ELSE}
  Result := libc_setsockopt(Integer(ASocket), ALevel, AOptName, AOptVal, Cardinal(AOptLen));
{$ENDIF}
end;

function IoSetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean): Boolean;
{$IFDEF MSWINDOWS}
var
  Mode: u_long;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  if ANonBlocking then
    Mode := 1
  else
    Mode := 0;
  Result := (ioctlsocket(ASocket, Longint(FIONBIO), Mode) = 0);
end;
{$ELSE}
var
  Flags: Integer;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  Flags := libc_fcntl(Integer(ASocket), F_GETFL, 0);
  if Flags < 0 then
    Exit;
  if ANonBlocking then
    Flags := Flags or O_NONBLOCK
  else
    Flags := Flags and not O_NONBLOCK;
  Result := (libc_fcntl(Integer(ASocket), F_SETFL, Flags) >= 0);
end;
{$ENDIF}

function IoHtons(AHostShort: Word): Word;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.htons(AHostShort);
{$ELSE}
  Result := libc_htons(AHostShort);
{$ENDIF}
end;

function IoNtohs(ANetShort: Word): Word;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.ntohs(ANetShort);
{$ELSE}
  Result := libc_ntohs(ANetShort);
{$ENDIF}
end;

function IoHtonl(AHostLong: Cardinal): Cardinal;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.htonl(AHostLong);
{$ELSE}
  Result := libc_htonl(AHostLong);
{$ENDIF}
end;

function IoNtohl(ANetLong: Cardinal): Cardinal;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.ntohl(ANetLong);
{$ELSE}
  Result := libc_ntohl(ANetLong);
{$ENDIF}
end;

function IoInetAddr(const AIP: AnsiString): Cardinal;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.inet_addr(PAnsiChar(AIP));
{$ELSE}
  Result := libc_inet_addr(PAnsiChar(AIP));
{$ENDIF}
end;

function IoInetNtoa(AAddr: Cardinal): string;
var
  B1, B2, B3, B4: Byte;
begin
  B1 := AAddr and $FF;
  B2 := (AAddr shr 8) and $FF;
  B3 := (AAddr shr 16) and $FF;
  B4 := (AAddr shr 24) and $FF;
  Result := IntToStr(B1) + '.' + IntToStr(B2) + '.' + IntToStr(B3) + '.' + IntToStr(B4);
end;

function IoGetLastError: Integer;
begin
{$IFDEF MSWINDOWS}
  Result := Winapi.WinSock2.WSAGetLastError;
{$ELSE}
  Result := libc_errno_location^;
{$ENDIF}
end;

procedure IoAtomicIncrement(var Target: Int64);
begin
{$IFDEF FPC}
  InterlockedIncrement64(QWord(Target));
{$ELSE}
  AtomicIncrement(Target);
{$ENDIF}
end;

procedure IoAtomicIncrement(var Target: Integer);
begin
{$IFDEF FPC}
  InterlockedIncrement(Target);
{$ELSE}
  AtomicIncrement(Target);
{$ENDIF}
end;

procedure IoAtomicDecrement(var Target: Int64);
begin
{$IFDEF FPC}
  InterlockedDecrement64(QWord(Target));
{$ELSE}
  AtomicDecrement(Target);
{$ENDIF}
end;

procedure IoAtomicDecrement(var Target: Integer);
begin
{$IFDEF FPC}
  InterlockedDecrement(Target);
{$ELSE}
  AtomicDecrement(Target);
{$ENDIF}
end;

function IoAtomicExchange(var Target: Integer; Value: Integer): Integer;
begin
{$IFDEF FPC}
  Result := InterLockedExchange(Target, Value);
{$ELSE}
  Result := AtomicExchange(Target, Value);
{$ENDIF}
end;

procedure IoSetListenReuse(ASocket: TIOSocket);
var
  OptVal: Integer;
begin
  OptVal := 1;
{$IFDEF MSWINDOWS}
  IoSetSockOpt(ASocket, IO_SOL_SOCKET, IO_SO_EXCLUSIVEADDRUSE, @OptVal, SizeOf(OptVal));
{$ELSE}
  IoSetSockOpt(ASocket, IO_SOL_SOCKET, IO_SO_REUSEADDR, @OptVal, SizeOf(OptVal));
  IoSetSockOpt(ASocket, IO_SOL_SOCKET, 15, @OptVal, SizeOf(OptVal));
{$ENDIF}
end;

function IoWaitReadable(ASocket: TIOSocket; ATimeoutMs: Integer): Boolean;
{$IFDEF MSWINDOWS}
var
  ReadSet: TFDSet;
  Timeout: TTimeVal;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  ReadSet.fd_count := 1;
  ReadSet.fd_array[0] := ASocket;
  Timeout.tv_sec := ATimeoutMs div 1000;
  Timeout.tv_usec := (ATimeoutMs mod 1000) * 1000;
  Result := Winapi.WinSock2.select(0, @ReadSet, nil, nil, @Timeout) > 0;
end;
{$ELSE}
type
  TIOPollFd = record
    fd: Integer;
    events: SmallInt;
    revents: SmallInt;
  end;
var
  Pfd: TIOPollFd;
begin
  Result := False;
  if ASocket = INVALID_IO_SOCKET then
    Exit;
  Pfd.fd := Integer(ASocket);
  Pfd.events := 1;
  Pfd.revents := 0;
  Result := libc_poll(@Pfd, 1, ATimeoutMs) > 0;
end;
{$ENDIF}

procedure IoPause;
begin
{$IFDEF MSWINDOWS}
  YieldProcessor;
{$ENDIF}
end;

end.
