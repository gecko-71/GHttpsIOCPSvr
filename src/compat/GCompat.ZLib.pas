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
unit GCompat.ZLib;

{$I GPlatform.inc}

interface

uses
  Classes,
  SysUtils,
  ZLib;

type
  TZCompressionLevel = (zcNone, zcFastest, zcDefault, zcMax);

  EZLibError = class(Exception);

  TZCompressionStream = class(TStream)
  private
    FDest: TStream;
    FZStream: z_stream;
    FBuffer: array[0..32767] of Byte;
    FInitialized: Boolean;
    procedure FlushOut(AFlushMode: Integer);
  public
    constructor Create(Dest: TStream; CompressionLevel: TZCompressionLevel = zcDefault; WindowBits: Integer = 15); overload;
    destructor Destroy; override;
    function Write(const Buffer; Count: Longint): Longint; override;
    function Read(var Buffer; Count: Longint): Longint; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

  TZDecompressionStream = class(TStream)
  private
    FSource: TStream;
    FZStream: z_stream;
    FInBuffer: array[0..32767] of Byte;
    FInitialized: Boolean;
    FStreamEnded: Boolean;
  public
    constructor Create(Source: TStream; WindowBits: Integer = 15); overload;
    destructor Destroy; override;
    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

implementation

const
  Z_OK = 0;
  Z_STREAM_END = 1;
  Z_NO_FLUSH = 0;
  Z_FINISH = 4;
  Z_DEFLATED = 8;
  Z_DEFAULT_STRATEGY = 0;

function LevelToZLevel(ALevel: TZCompressionLevel): Integer;
begin
  case ALevel of
    zcNone: Result := 0;
    zcFastest: Result := 1;
    zcDefault: Result := -1;
    zcMax: Result := 9;
  end;
end;

constructor TZCompressionStream.Create(Dest: TStream; CompressionLevel: TZCompressionLevel; WindowBits: Integer);
var
  Res: Integer;
begin
  inherited Create;
  FDest := Dest;
  FInitialized := False;
  FillChar(FZStream, SizeOf(FZStream), 0);
  Res := deflateInit2(FZStream, LevelToZLevel(CompressionLevel), Z_DEFLATED, WindowBits, 8, Z_DEFAULT_STRATEGY);
  if Res <> Z_OK then
    raise EZLibError.CreateFmt('deflateInit2 failed: %d', [Res]);
  FInitialized := True;
end;

destructor TZCompressionStream.Destroy;
begin
  if FInitialized then
  begin
    try
      FlushOut(Z_FINISH);
    finally
      deflateEnd(FZStream);
      FInitialized := False;
    end;
  end;
  inherited Destroy;
end;

procedure TZCompressionStream.FlushOut(AFlushMode: Integer);
var
  Res: Integer;
  Have: NativeInt;
begin
  repeat
    FZStream.next_out := @FBuffer[0];
    FZStream.avail_out := SizeOf(FBuffer);
    Res := deflate(FZStream, AFlushMode);
    if (Res < 0) and (Res <> -5) then
      raise EZLibError.CreateFmt('deflate failed: %d', [Res]);
    Have := SizeOf(FBuffer) - FZStream.avail_out;
    if Have > 0 then
      FDest.WriteBuffer(FBuffer[0], Have);
    if AFlushMode = Z_FINISH then
    begin
      if Res = Z_STREAM_END then
        Break;
    end
    else
    begin
      if (FZStream.avail_in = 0) and (FZStream.avail_out <> 0) then
        Break;
    end;
  until False;
end;

function TZCompressionStream.Write(const Buffer; Count: Longint): Longint;
begin
  Result := 0;
  if Count <= 0 then
    Exit;
  FZStream.next_in := @Buffer;
  FZStream.avail_in := Cardinal(Count);
  FlushOut(Z_NO_FLUSH);
  Result := Count;
end;

function TZCompressionStream.Read(var Buffer; Count: Longint): Longint;
begin
  Result := 0;
end;

function TZCompressionStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  Result := 0;
end;

constructor TZDecompressionStream.Create(Source: TStream; WindowBits: Integer);
var
  Res: Integer;
begin
  inherited Create;
  FSource := Source;
  FInitialized := False;
  FStreamEnded := False;
  FillChar(FZStream, SizeOf(FZStream), 0);
  Res := inflateInit2(FZStream, WindowBits);
  if Res <> Z_OK then
    raise EZLibError.CreateFmt('inflateInit2 failed: %d', [Res]);
  FInitialized := True;
end;

destructor TZDecompressionStream.Destroy;
begin
  if FInitialized then
  begin
    inflateEnd(FZStream);
    FInitialized := False;
  end;
  inherited Destroy;
end;

function TZDecompressionStream.Read(var Buffer; Count: Longint): Longint;
var
  Res: Integer;
  InRead: Integer;
begin
  Result := 0;
  if (Count <= 0) or FStreamEnded then
    Exit;
  FZStream.next_out := @Buffer;
  FZStream.avail_out := Cardinal(Count);
  while FZStream.avail_out > 0 do
  begin
    if FZStream.avail_in = 0 then
    begin
      InRead := FSource.Read(FInBuffer[0], SizeOf(FInBuffer));
      if InRead = 0 then
        Break;
      FZStream.next_in := @FInBuffer[0];
      FZStream.avail_in := Cardinal(InRead);
    end;
    Res := inflate(FZStream, Z_NO_FLUSH);
    if Res = Z_STREAM_END then
    begin
      FStreamEnded := True;
      Break;
    end;
    if (Res = -5) and (FZStream.avail_in = 0) then
      Break;
    if (Res <> Z_OK) and (Res <> -5) then
      raise EZLibError.CreateFmt('inflate failed: %d', [Res]);
  end;
  Result := Count - Integer(FZStream.avail_out);
end;

function TZDecompressionStream.Write(const Buffer; Count: Longint): Longint;
begin
  Result := 0;
end;

function TZDecompressionStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  Result := 0;
end;

end.
