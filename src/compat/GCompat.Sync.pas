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
unit GCompat.Sync;

{$I GPlatform.inc}

interface

{$IFDEF LINUX}
uses
  SysUtils,
  SyncObjs;

type
  TLightweightMREW = record
  private
    FState: Integer;
    FLock: TRTLCriticalSection;
    procedure EnsureInit; inline;
  public
    procedure BeginRead; inline;
    procedure EndRead; inline;
    procedure BeginWrite; inline;
    procedure EndWrite; inline;
  end;
{$ENDIF}

implementation

{$IFDEF LINUX}
procedure TLightweightMREW.EnsureInit;
var
  Prev: Integer;
begin
  if TInterlocked.CompareExchange(FState, 0, 0) = 2 then
    Exit;
  Prev := TInterlocked.CompareExchange(FState, 1, 0);
  if Prev = 0 then
  begin
    InitCriticalSection(FLock);
    TInterlocked.Exchange(FState, 2);
  end
  else
  begin
    while TInterlocked.CompareExchange(FState, 0, 0) <> 2 do
      ThreadSwitch;
  end;
end;

procedure TLightweightMREW.BeginRead;
begin
  EnsureInit;
  EnterCriticalSection(FLock);
end;

procedure TLightweightMREW.EndRead;
begin
  LeaveCriticalSection(FLock);
end;

procedure TLightweightMREW.BeginWrite;
begin
  EnsureInit;
  EnterCriticalSection(FLock);
end;

procedure TLightweightMREW.EndWrite;
begin
  LeaveCriticalSection(FLock);
end;
{$ENDIF}

end.
