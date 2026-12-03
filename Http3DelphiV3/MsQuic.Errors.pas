{
  MIT License

  Copyright (c) 2026 GECKO-71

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

unit MsQuic.Errors;

{$I GPlatform.inc}

interface

uses
{$IFDEF MSWINDOWS}
  System.SysUtils, MsQuic.Types;
{$ELSE}
  SysUtils, MsQuic.Types;
{$ENDIF}

{$IFDEF LINUX}
const
  QUIC_STATUS_SUCCESS            = QUIC_STATUS(0);
  QUIC_STATUS_PENDING            = QUIC_STATUS(UInt32(-2));
  QUIC_STATUS_OUT_OF_MEMORY      = QUIC_STATUS(12);
  QUIC_STATUS_INVALID_PARAMETER  = QUIC_STATUS(22);
  QUIC_STATUS_INVALID_STATE      = QUIC_STATUS(1);
  QUIC_STATUS_NOT_SUPPORTED      = QUIC_STATUS(95);
  QUIC_STATUS_NOT_FOUND          = QUIC_STATUS(2);
  QUIC_STATUS_BUFFER_TOO_SMALL   = QUIC_STATUS(75);
  QUIC_STATUS_HANDSHAKE_FAILURE  = QUIC_STATUS(103);
  QUIC_STATUS_ABORTED            = QUIC_STATUS(125);
  QUIC_STATUS_ADDRESS_IN_USE     = QUIC_STATUS(98);
  QUIC_STATUS_CONNECTION_REFUSED = QUIC_STATUS(111);
{$ENDIF}

type
  EMsQuicError = class(Exception)
  private
    FStatus: QUIC_STATUS;
  public
    constructor Create(const Msg: string; AStatus: QUIC_STATUS);
    property Status: QUIC_STATUS read FStatus;
  end;

function QuicFailed(Status: QUIC_STATUS): Boolean; inline;
function QuicSucceeded(Status: QUIC_STATUS): Boolean; inline;
function QuicStatusToStr(Status: QUIC_STATUS): string;

implementation

constructor EMsQuicError.Create(const Msg: string; AStatus: QUIC_STATUS);
begin
  inherited Create({$IFDEF FPC}AnsiString(UTF8Encode(Format('%s (Status: 0x%x)', [Msg, AStatus]))){$ELSE}Format('%s (Status: 0x%x)', [Msg, AStatus]){$ENDIF});
  FStatus := AStatus;
end;

function QuicFailed(Status: QUIC_STATUS): Boolean; inline;
begin
{$IFDEF MSWINDOWS}
  Result := (Integer(Status) < 0);
{$ELSE}
  Result := (Int32(Status) > 0);
{$ENDIF}
end;

function QuicSucceeded(Status: QUIC_STATUS): Boolean; inline;
begin
{$IFDEF MSWINDOWS}
  Result := (Integer(Status) >= 0);
{$ELSE}
  Result := (Int32(Status) <= 0);
{$ENDIF}
end;

function QuicStatusToStr(Status: QUIC_STATUS): string;
begin
{$IFDEF MSWINDOWS}
  case Status of
    $00000000: Result := 'SUCCESS';
    $C000009A: Result := 'INSUFFICIENT_RESOURCES / OUT_OF_MEMORY';
    $C000000D: Result := 'INVALID_PARAMETER';
    $C00000BB: Result := 'NOT_SUPPORTED';
    $C0000120: Result := 'CANCELED';
    $C0000241: Result := 'CONNECTION_REFUSED';
    else Result := Format('Unknown status 0x%x', [Status]);
  end;
{$ELSE}
  if Int32(Status) = -2 then
    Exit('PENDING');
  if Int32(Status) = -1 then
    Exit('CONTINUE');
  case Status of
    0: Result := 'SUCCESS';
    1: Result := 'INVALID_STATE (EPERM)';
    2: Result := 'NOT_FOUND (ENOENT)';
    5: Result := 'INTERNAL_ERROR (EIO)';
    12: Result := 'OUT_OF_MEMORY (ENOMEM)';
    22: Result := 'INVALID_PARAMETER (EINVAL)';
    71: Result := 'PROTOCOL_ERROR (EPROTO)';
    75: Result := 'BUFFER_TOO_SMALL (EOVERFLOW)';
    95: Result := 'NOT_SUPPORTED (EOPNOTSUPP)';
    98: Result := 'ADDRESS_IN_USE (EADDRINUSE)';
    103: Result := 'HANDSHAKE_FAILURE (ECONNABORTED)';
    110: Result := 'CONNECTION_TIMEOUT (ETIMEDOUT)';
    111: Result := 'CONNECTION_REFUSED (ECONNREFUSED)';
    125: Result := 'ABORTED (ECANCELED)';
    else Result := Format('POSIX QUIC_STATUS %d (0x%x)', [Int32(Status), Status]);
  end;
{$ENDIF}
end;

end.
