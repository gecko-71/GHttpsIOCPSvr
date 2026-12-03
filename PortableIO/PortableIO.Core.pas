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
unit PortableIO.Core;

interface

uses
{$IFDEF FPC}
  SysUtils;
{$ELSE}
  System.SysUtils;
{$ENDIF}

const
  INVALID_IO_SOCKET = NativeUInt(not 0);
  DEFAULT_IO_BUFFER_SIZE = 4096;

type
  TIOSocket = NativeUInt;

  TIOBackendKind = (
    bkDefault,
    bkWSAPoll,
    bkEPoll,
    bkIOCP,
    bkRIO,
    bkIOUring
  );

  TIOOperation = (
    ioNone,
    ioAccept,
    ioRead,
    ioWrite,
    ioDisconnect
  );

  TIOStatus = (
    iosSuccess,
    iosPending,
    iosClosed,
    iosError,
    iosCancelled
  );

  TIOInterest = (
    ioiRead,
    ioiWrite
  );

  TIOInterests = set of TIOInterest;

  TIODisconnectReason = (
    drClientClose,
    drServerError,
    drTimeout,
    drCancelled
  );

  TIOConnectionState = (
    csNone,
    csConnecting,
    csConnected,
    csClosing,
    csClosed
  );

  TIOEndpoint = record
    IP: string;
    Port: Word;
  end;

  TIOBuffer = record
    Memory: Pointer;
    Size: Integer;
    Offset: Integer;
  end;

function CreateEndpoint(const AIP: string; APort: Word): TIOEndpoint;
function EndpointToString(const AEndpoint: TIOEndpoint): string;

implementation

function CreateEndpoint(const AIP: string; APort: Word): TIOEndpoint;
begin
  Result.IP := AIP;
  Result.Port := APort;
end;

function EndpointToString(const AEndpoint: TIOEndpoint): string;
begin
  Result := AEndpoint.IP + ':' + IntToStr(AEndpoint.Port);
end;

end.
