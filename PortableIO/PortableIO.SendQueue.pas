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
unit PortableIO.SendQueue;

interface

uses
{$IFDEF FPC}
  SysUtils,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Generics.Collections,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net;

type
  TIOSendChunk = record
    Data: TBytes;
    Offset: Integer;
  end;

  TIOSendQueue = class
  private
    FChunks: TList<TIOSendChunk>;
    FHeadIndex: Integer;
    FPendingBytes: Int64;
    FHighWatermark: Int64;
    FLowWatermark: Int64;
    function GetCount: Integer;
    function GetIsEmpty: Boolean;
  public
    constructor Create(AHighWatermark: Int64 = 16777216; ALowWatermark: Int64 = 4194304);
    destructor Destroy; override;

    function Enqueue(const AData: Pointer; ALength: Integer): Boolean;
    function EnqueueBytes(const ABytes: TBytes): Boolean;
    function PeekHead(out ADataPtr: Pointer; out ALength: Integer): Boolean;
    procedure Consume(ABytes: Integer);
    function Drain(ASocket: TIOSocket; var ATotalSent: Integer; var AIsBlocked: Boolean): Boolean;
    procedure Clear;

    property PendingBytes: Int64 read FPendingBytes;
    property Count: Integer read GetCount;
    property IsEmpty: Boolean read GetIsEmpty;
    property HighWatermark: Int64 read FHighWatermark write FHighWatermark;
    property LowWatermark: Int64 read FLowWatermark write FLowWatermark;
  end;

implementation

constructor TIOSendQueue.Create(AHighWatermark: Int64; ALowWatermark: Int64);
begin
  inherited Create;
  FChunks := TList<TIOSendChunk>.Create;
  FHeadIndex := 0;
  FPendingBytes := 0;
  FHighWatermark := AHighWatermark;
  FLowWatermark := ALowWatermark;
end;

destructor TIOSendQueue.Destroy;
begin
  Clear;
  if Assigned(FChunks) then
    FreeAndNil(FChunks);
  inherited Destroy;
end;

function TIOSendQueue.GetCount: Integer;
begin
  Result := FChunks.Count - FHeadIndex;
end;

function TIOSendQueue.GetIsEmpty: Boolean;
begin
  Result := (FHeadIndex = FChunks.Count);
end;

function TIOSendQueue.Enqueue(const AData: Pointer; ALength: Integer): Boolean;
var
  Chunk: TIOSendChunk;
begin
  Result := False;
  if (AData = nil) or (ALength <= 0) then
    Exit;
  if (FHighWatermark > 0) and (FPendingBytes + ALength > FHighWatermark) then
    Exit;

  SetLength(Chunk.Data, ALength);
  Move(AData^, Chunk.Data[0], ALength);
  Chunk.Offset := 0;

  FChunks.Add(Chunk);
  Inc(FPendingBytes, ALength);
  Result := True;
end;

function TIOSendQueue.EnqueueBytes(const ABytes: TBytes): Boolean;
var
  Chunk: TIOSendChunk;
  ByteCount: Integer;
begin
  Result := False;
  ByteCount := Length(ABytes);
  if ByteCount = 0 then
    Exit;
  if (FHighWatermark > 0) and (FPendingBytes + ByteCount > FHighWatermark) then
    Exit;

  Chunk.Data := Copy(ABytes, 0, ByteCount);
  Chunk.Offset := 0;

  FChunks.Add(Chunk);
  Inc(FPendingBytes, ByteCount);
  Result := True;
end;

function TIOSendQueue.PeekHead(out ADataPtr: Pointer; out ALength: Integer): Boolean;
var
  Chunk: TIOSendChunk;
  Remaining: Integer;
begin
  Result := False;
  ADataPtr := nil;
  ALength := 0;

  while FHeadIndex < FChunks.Count do
  begin
    Chunk := FChunks[FHeadIndex];
    Remaining := Length(Chunk.Data) - Chunk.Offset;
    if Remaining > 0 then
    begin
      ADataPtr := @Chunk.Data[Chunk.Offset];
      ALength := Remaining;
      Result := True;
      Exit;
    end;
    FChunks[FHeadIndex] := Default(TIOSendChunk);
    Inc(FHeadIndex);
  end;

  if FHeadIndex = FChunks.Count then
  begin
    FChunks.Clear;
    FHeadIndex := 0;
  end;
end;

procedure TIOSendQueue.Consume(ABytes: Integer);
var
  Chunk: TIOSendChunk;
  Remaining: Integer;
  ToConsume: Integer;
begin
  if ABytes <= 0 then
    Exit;

  while (ABytes > 0) and (FHeadIndex < FChunks.Count) do
  begin
    Chunk := FChunks[FHeadIndex];
    Remaining := Length(Chunk.Data) - Chunk.Offset;
    if Remaining <= 0 then
    begin
      FChunks[FHeadIndex] := Default(TIOSendChunk);
      Inc(FHeadIndex);
      Continue;
    end;

    if ABytes >= Remaining then
      ToConsume := Remaining
    else
      ToConsume := ABytes;

    Inc(Chunk.Offset, ToConsume);
    Dec(FPendingBytes, ToConsume);
    Dec(ABytes, ToConsume);

    if Chunk.Offset >= Length(Chunk.Data) then
    begin
      FChunks[FHeadIndex] := Default(TIOSendChunk);
      Inc(FHeadIndex);
    end
    else
      FChunks[FHeadIndex] := Chunk;
  end;

  if FHeadIndex = FChunks.Count then
  begin
    FChunks.Clear;
    FHeadIndex := 0;
  end
  else if (FHeadIndex >= 64) and (FHeadIndex * 2 >= FChunks.Count) then
  begin
    FChunks.DeleteRange(0, FHeadIndex);
    FHeadIndex := 0;
  end;
end;

function TIOSendQueue.Drain(ASocket: TIOSocket; var ATotalSent: Integer; var AIsBlocked: Boolean): Boolean;
var
  Chunk: TIOSendChunk;
  Remaining: Integer;
  SentBytes: Integer;
  Err: Integer;
begin
  Result := True;
  ATotalSent := 0;
  AIsBlocked := False;

  while FHeadIndex < FChunks.Count do
  begin
    Chunk := FChunks[FHeadIndex];
    Remaining := Length(Chunk.Data) - Chunk.Offset;
    if Remaining <= 0 then
    begin
      FChunks[FHeadIndex] := Default(TIOSendChunk);
      Inc(FHeadIndex);
      Continue;
    end;

    SentBytes := IoSend(ASocket, Chunk.Data[Chunk.Offset], Remaining, 0);
    if SentBytes > 0 then
    begin
      Inc(Chunk.Offset, SentBytes);
      Inc(ATotalSent, SentBytes);
      Dec(FPendingBytes, SentBytes);

      if Chunk.Offset >= Length(Chunk.Data) then
      begin
        FChunks[FHeadIndex] := Default(TIOSendChunk);
        Inc(FHeadIndex);
      end
      else
      begin
        FChunks[FHeadIndex] := Chunk;
        AIsBlocked := True;
        Break;
      end;
    end
    else
    begin
      Err := IoGetLastError;
      if Err = IO_EWOULDBLOCK then
      begin
        AIsBlocked := True;
        Break;
      end
      else
      begin
        Result := False;
        Break;
      end;
    end;
  end;

  if FHeadIndex = FChunks.Count then
  begin
    FChunks.Clear;
    FHeadIndex := 0;
  end
  else if (FHeadIndex >= 64) and (FHeadIndex * 2 >= FChunks.Count) then
  begin
    FChunks.DeleteRange(0, FHeadIndex);
    FHeadIndex := 0;
  end;
end;

procedure TIOSendQueue.Clear;
begin
  if Assigned(FChunks) then
    FChunks.Clear;
  FHeadIndex := 0;
  FPendingBytes := 0;
end;

end.
