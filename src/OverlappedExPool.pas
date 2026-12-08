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

unit OverlappedExPool;

{$I GPlatform.inc}

interface

uses
{$IFDEF FPC}
  SysUtils,
  Classes,
  SyncObjs,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Classes,
  System.SyncObjs,
  System.Generics.Collections,
{$ENDIF}
{$IFDEF MSWINDOWS}
  Winapi.Windows,
{$ENDIF}
  WinApiAdditions;

type
  TOverlappedExPool = class
  private
    FPool: TQueue<POverlappedEx>;
    FAllAllocated: TDictionary<POverlappedEx, Byte>;
{$IFDEF MSWINDOWS}
    FLock: _RTL_SRWLOCK;
{$ELSE}
    FLock: TCriticalSection;
{$ENDIF}
    FInitialSize: Integer;
    FTotalCreated: Integer;
    FMaxSize: Integer;
    FMaxIdlePoolSize: Integer;
    FMinFreeMemoryMb: Cardinal;
    procedure FillPool(ACount: Integer);
    function HasSufficientMemory: Boolean;
  public
    FMaxMemoryLoadPercent: Byte;
    constructor Create(AInitialSize: Integer = 100; AMaxSize: Integer = 500;
            AMinFreeMemoryMb: Cardinal = 50; AMaxMemoryLoadPercent: Byte = 98);
    destructor Destroy; override;
    function Acquire: POverlappedEx;
    procedure Release(AOverlapped: POverlappedEx);
    function IsAllocated(AOverlapped: POverlappedEx): Boolean;
    function GetCount: Integer;
    property Count: Integer read GetCount;
    property TotalCreated: Integer read FTotalCreated;
    property MaxSize: Integer read FMaxSize;
    property MaxIdlePoolSize: Integer read FMaxIdlePoolSize write FMaxIdlePoolSize;
    property MaxMemoryLoadPercent: Byte read FMaxMemoryLoadPercent;
    property MinFreeMemoryMb: Cardinal read FMinFreeMemoryMb;
  end;

implementation

constructor TOverlappedExPool.Create(AInitialSize, AMaxSize: Integer;
  AMinFreeMemoryMb: Cardinal; AMaxMemoryLoadPercent: Byte);
var
  LInitialFillCount: Integer;
begin
  inherited Create;
  FPool := TQueue<POverlappedEx>.Create;
  FAllAllocated := TDictionary<POverlappedEx, Byte>.Create;
{$IFDEF MSWINDOWS}
  InitializeSRWLock(FLock);
{$ELSE}
  FLock := TCriticalSection.Create;
{$ENDIF}
  FInitialSize := AInitialSize;
  FMaxSize := AMaxSize;
  FMaxIdlePoolSize := 256;
  FTotalCreated := 0;
  FMinFreeMemoryMb := AMinFreeMemoryMb;
  FMaxMemoryLoadPercent := AMaxMemoryLoadPercent;
  if FMaxMemoryLoadPercent > 100 then
    FMaxMemoryLoadPercent := 100;
  LInitialFillCount := FInitialSize;
  if (FMaxSize > 0) and (LInitialFillCount > FMaxSize) then
    LInitialFillCount := FMaxSize;
  if LInitialFillCount > 0 then
    FillPool(LInitialFillCount);
end;

destructor TOverlappedExPool.Destroy;
var
  Overlapped: POverlappedEx;
  Req, Resp: TObject;
begin
{$IFDEF MSWINDOWS}
  AcquireSRWLockExclusive(FLock);
{$ELSE}
  FLock.Acquire;
{$ENDIF}
  try
    if Assigned(FPool) then
      FPool.Clear;
    if Assigned(FAllAllocated) then
    begin
      for Overlapped in FAllAllocated.Keys do
      begin
        if Assigned(Overlapped) then
        begin
          try
            if Assigned(GOverlappedTlsCleanupProc) then
              GOverlappedTlsCleanupProc(Overlapped^);
          except
          end;
          try
{$IFDEF MSWINDOWS}
            Req := TObject(InterlockedExchangePointer(Pointer(Overlapped^.Request), nil));
{$ELSE}
            Req := TObject(TInterlocked.Exchange(Pointer(Overlapped^.Request), nil));
{$ENDIF}
            if Assigned(Req) then
              Req.Free;
          except
          end;
          try
{$IFDEF MSWINDOWS}
            Resp := TObject(InterlockedExchangePointer(Pointer(Overlapped^.Response), nil));
{$ELSE}
            Resp := TObject(TInterlocked.Exchange(Pointer(Overlapped^.Response), nil));
{$ENDIF}
            if Assigned(Resp) then
              Resp.Free;
          except
          end;
          try
{$IFDEF MSWINDOWS}
            Resp := TObject(InterlockedExchangePointer(Pointer(Overlapped^.CachedResponse), nil));
{$ELSE}
            Resp := TObject(TInterlocked.Exchange(Pointer(Overlapped^.CachedResponse), nil));
{$ENDIF}
            if Assigned(Resp) then
              Resp.Free;
          except
          end;
          Overlapped^.Magic := 0;
          Dispose(Overlapped);
        end;
      end;
      FAllAllocated.Free;
      FAllAllocated := nil;
    end;
  finally
{$IFDEF MSWINDOWS}
    ReleaseSRWLockExclusive(FLock);
{$ELSE}
    FLock.Release;
{$ENDIF}
  end;
{$IFDEF LINUX}
  FreeAndNil(FLock);
{$ENDIF}
  FPool.Free;
  inherited;
end;

procedure TOverlappedExPool.FillPool(ACount: Integer);
var
  i: Integer;
  Overlapped: POverlappedEx;
begin
  for i := 1 to ACount do
  begin
    New(Overlapped);
    Finalize(Overlapped^);
    FillChar(Overlapped^, SizeOf(TOverlappedEx), 0);
    Initialize(Overlapped^);
{$IFDEF MSWINDOWS}
    InitializeSRWLock(Overlapped^.SSLLock);
{$ENDIF}
    Overlapped^.InPool := 1;
    Overlapped^.Magic := OVERLAPPED_EX_MAGIC;
    FAllAllocated.AddOrSetValue(Overlapped, 1);
    FPool.Enqueue(Overlapped);
    Inc(FTotalCreated);
  end;
end;

function TOverlappedExPool.HasSufficientMemory: Boolean;
{$IFDEF MSWINDOWS}
var
  MemStatus: TMemoryStatusEx;
begin
  if (FMinFreeMemoryMb = 0) and (FMaxMemoryLoadPercent = 0) then
    Exit(True);
  MemStatus.dwLength := SizeOf(TMemoryStatusEx);
  if not GlobalMemoryStatusEx(MemStatus) then
  begin
    Exit(True);
  end;
  if (FMaxMemoryLoadPercent > 0) and (MemStatus.dwMemoryLoad > FMaxMemoryLoadPercent) then
    Exit(False);
  if (FMinFreeMemoryMb > 0) and (MemStatus.ullAvailPhys < UInt64(FMinFreeMemoryMb) * 1024 * 1024) then
    Exit(False);
  Result := True;
end;
{$ELSE}
var
  SL: TStringList;
  I: Integer;
  LineStr: string;
  ValStr: string;
  MemTotalKB: UInt64;
  MemAvailKB: UInt64;
  MemLoadPct: UInt64;
  AvailBytes: UInt64;
begin
  if (FMinFreeMemoryMb = 0) and (FMaxMemoryLoadPercent = 0) then
    Exit(True);
  if not FileExists('/proc/meminfo') then
    Exit(True);
  MemTotalKB := 0;
  MemAvailKB := 0;
  SL := TStringList.Create;
  try
    try
      SL.LoadFromFile('/proc/meminfo');
      for I := 0 to SL.Count - 1 do
      begin
        LineStr := SL[I];
        if Pos('MemTotal:', LineStr) = 1 then
        begin
          ValStr := Trim(StringReplace(Copy(LineStr, 10, MaxInt), 'kB', '', [rfIgnoreCase]));
          MemTotalKB := StrToUInt64Def(ValStr, 0);
        end
        else if Pos('MemAvailable:', LineStr) = 1 then
        begin
          ValStr := Trim(StringReplace(Copy(LineStr, 14, MaxInt), 'kB', '', [rfIgnoreCase]));
          MemAvailKB := StrToUInt64Def(ValStr, 0);
        end;
        if (MemTotalKB > 0) and (MemAvailKB > 0) then
          Break;
      end;
    except
      Exit(True);
    end;
  finally
    SL.Free;
  end;
  if MemTotalKB = 0 then
    Exit(True);
  if (FMaxMemoryLoadPercent > 0) and (MemTotalKB >= MemAvailKB) then
  begin
    MemLoadPct := ((MemTotalKB - MemAvailKB) * 100) div MemTotalKB;
    if MemLoadPct > FMaxMemoryLoadPercent then
      Exit(False);
  end;
  AvailBytes := MemAvailKB * 1024;
  if (FMinFreeMemoryMb > 0) and (AvailBytes < UInt64(FMinFreeMemoryMb) * 1024 * 1024) then
    Exit(False);
  Result := True;
end;
{$ENDIF}

function TOverlappedExPool.Acquire: POverlappedEx;
var
  LNewTotal: Integer;
begin
{$IFDEF MSWINDOWS}
  AcquireSRWLockExclusive(FLock);
{$ELSE}
  FLock.Acquire;
{$ENDIF}
  try
    if FPool.Count > 0 then
      Result := FPool.Dequeue
    else
      Result := nil;
  finally
{$IFDEF MSWINDOWS}
    ReleaseSRWLockExclusive(FLock);
{$ELSE}
    FLock.Release;
{$ENDIF}
  end;
  if not Assigned(Result) then
  begin
    if FMaxSize > 0 then
    begin
{$IFDEF MSWINDOWS}
      LNewTotal := InterlockedIncrement(FTotalCreated);
{$ELSE}
      LNewTotal := TInterlocked.Increment(FTotalCreated);
{$ENDIF}
      if LNewTotal > FMaxSize then
      begin
{$IFDEF MSWINDOWS}
        InterlockedDecrement(FTotalCreated);
{$ELSE}
        TInterlocked.Decrement(FTotalCreated);
{$ENDIF}
        Exit(nil);
      end;
    end
    else
{$IFDEF MSWINDOWS}
      InterlockedIncrement(FTotalCreated);
{$ELSE}
      TInterlocked.Increment(FTotalCreated);
{$ENDIF}
    if not HasSufficientMemory then
    begin
{$IFDEF MSWINDOWS}
      InterlockedDecrement(FTotalCreated);
{$ELSE}
      TInterlocked.Decrement(FTotalCreated);
{$ENDIF}
      Exit(nil);
    end;
    try
      New(Result);
    except
{$IFDEF MSWINDOWS}
      InterlockedDecrement(FTotalCreated);
{$ELSE}
      TInterlocked.Decrement(FTotalCreated);
{$ENDIF}
      raise;
    end;
{$IFDEF MSWINDOWS}
    AcquireSRWLockExclusive(FLock);
{$ELSE}
    FLock.Acquire;
{$ENDIF}
    try
      FAllAllocated.AddOrSetValue(Result, 1);
    finally
{$IFDEF MSWINDOWS}
      ReleaseSRWLockExclusive(FLock);
{$ELSE}
      FLock.Release;
{$ENDIF}
    end;
  end;
  if Assigned(Result) then
  begin
    Finalize(Result^);
    FillChar(Result^, SizeOf(TOverlappedEx), 0);
    Initialize(Result^);
{$IFDEF MSWINDOWS}
    InitializeSRWLock(Result^.SSLLock);
{$ENDIF}
    Result^.InPool := 0;
    Result^.Magic := OVERLAPPED_EX_MAGIC;
  end;
end;

procedure TOverlappedExPool.Release(AOverlapped: POverlappedEx);
var
  Req, Resp: TObject;
  ShouldFree: Boolean;
begin
  if not Assigned(AOverlapped) then
    Exit;
{$IFDEF MSWINDOWS}
  if InterlockedCompareExchange(AOverlapped^.InPool, 1, 0) <> 0 then
    Exit;
{$ELSE}
  if TInterlocked.CompareExchange(AOverlapped^.InPool, 1, 0) <> 0 then
    Exit;
{$ENDIF}

  try
    if Assigned(GOverlappedTlsCleanupProc) then
      GOverlappedTlsCleanupProc(AOverlapped^);
  except
  end;

  ShouldFree := False;
{$IFDEF MSWINDOWS}
  AcquireSRWLockExclusive(FLock);
{$ELSE}
  FLock.Acquire;
{$ENDIF}
  try
    if (FMaxIdlePoolSize > 0) and (FPool.Count >= FMaxIdlePoolSize) then
    begin
      if Assigned(FAllAllocated) then
        FAllAllocated.Remove(AOverlapped);
{$IFDEF MSWINDOWS}
      InterlockedDecrement(FTotalCreated);
{$ELSE}
      TInterlocked.Decrement(FTotalCreated);
{$ENDIF}
      ShouldFree := True;
    end
    else
      FPool.Enqueue(AOverlapped);
  finally
{$IFDEF MSWINDOWS}
    ReleaseSRWLockExclusive(FLock);
{$ELSE}
    FLock.Release;
{$ENDIF}
  end;

  if ShouldFree then
  begin
    try
{$IFDEF MSWINDOWS}
      Req := TObject(InterlockedExchangePointer(Pointer(AOverlapped^.Request), nil));
{$ELSE}
      Req := TObject(TInterlocked.Exchange(Pointer(AOverlapped^.Request), nil));
{$ENDIF}
      if Assigned(Req) then
        Req.Free;
    except
    end;
    try
{$IFDEF MSWINDOWS}
      Resp := TObject(InterlockedExchangePointer(Pointer(AOverlapped^.Response), nil));
{$ELSE}
      Resp := TObject(TInterlocked.Exchange(Pointer(AOverlapped^.Response), nil));
{$ENDIF}
      if Assigned(Resp) then
        Resp.Free;
    except
    end;
    try
{$IFDEF MSWINDOWS}
      Resp := TObject(InterlockedExchangePointer(Pointer(AOverlapped^.CachedResponse), nil));
{$ELSE}
      Resp := TObject(TInterlocked.Exchange(Pointer(AOverlapped^.CachedResponse), nil));
{$ENDIF}
      if Assigned(Resp) then
        Resp.Free;
    except
    end;
    AOverlapped^.Magic := 0;
    Dispose(AOverlapped);
  end;
end;

function TOverlappedExPool.IsAllocated(AOverlapped: POverlappedEx): Boolean;
begin
  if AOverlapped = nil then
    Exit(False);
{$IFDEF MSWINDOWS}
  AcquireSRWLockShared(FLock);
{$ELSE}
  FLock.Acquire;
{$ENDIF}
  try
    Result := FAllAllocated.ContainsKey(AOverlapped);
  finally
{$IFDEF MSWINDOWS}
    ReleaseSRWLockShared(FLock);
{$ELSE}
    FLock.Release;
{$ENDIF}
  end;
end;

function TOverlappedExPool.GetCount: Integer;
begin
{$IFDEF MSWINDOWS}
  AcquireSRWLockShared(FLock);
{$ELSE}
  FLock.Acquire;
{$ENDIF}
  try
    Result := FPool.Count;
  finally
{$IFDEF MSWINDOWS}
    ReleaseSRWLockShared(FLock);
{$ELSE}
    FLock.Release;
{$ENDIF}
  end;
end;

end.

