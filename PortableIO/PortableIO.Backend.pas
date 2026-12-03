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
unit PortableIO.Backend;

interface

uses
{$IFDEF FPC}
  SysUtils,
{$ELSE}
  System.SysUtils,
{$ENDIF}
  PortableIO.Core;

type
  PIOBackendEvent = ^TIOBackendEvent;
  TIOBackendEvent = record
    Socket: TIOSocket;
    UserData: Pointer;
    CanRead: Boolean;
    CanWrite: Boolean;
    HasError: Boolean;
    IsHangup: Boolean;
    ErrorCode: Integer;
    BytesTransferred: Integer;
  end;

  IIOBackend = interface
    ['{8A462F31-92D0-42E2-936A-D1E16839352A}']
    function RegisterSocket(ASocket: TIOSocket; AInterests: TIOInterests; AUserData: Pointer): Boolean;
    function UnregisterSocket(ASocket: TIOSocket): Boolean;
    function UpdateInterests(ASocket: TIOSocket; AInterests: TIOInterests): Boolean;
    function Poll(ATimeoutMs: Integer; var AEvents: TArray<TIOBackendEvent>): Integer;
    function WakeUp: Boolean;
    function CloseSocket(ASocket: TIOSocket): Boolean;
    function SetNonBlocking(ASocket: TIOSocket; ANonBlocking: Boolean = True): Boolean;
    function SetTcpNoDelay(ASocket: TIOSocket; ANoDelay: Boolean = True): Boolean;
    function GetBackendName: string;
  end;

implementation

end.
