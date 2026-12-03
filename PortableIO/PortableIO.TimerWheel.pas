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
unit PortableIO.TimerWheel;

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
{$ENDIF}
{$IFDEF FPC}
  SysUtils,
  Generics.Collections,
{$ELSE}
  System.SysUtils,
  System.Generics.Collections,
{$ENDIF}
  PortableIO.Core,
  PortableIO.Net,
  PortableIO.Connection;

const
  DEFAULT_TIMER_WHEEL_SLOTS = 1024;
  DEFAULT_TIMER_WHEEL_MASK = DEFAULT_TIMER_WHEEL_SLOTS - 1;
  DEFAULT_TIMER_WHEEL_RESOLUTION_MS = 1000;

type
  TIOClockProc = function: UInt64;

  TIOTimerWheel = class
  private
    FCustomClock: TIOClockProc;
    FSlots: TArray<TIOConnection>;
    FSlotCount: Integer;
    FSlotMask: Integer;
    FResolutionMs: Cardinal;
    FCurrentTick: UInt64;
    FCurrentSlot: Integer;
    FRearm: TIOConnectionList;
    function GetNowTick: UInt64; inline;
    procedure ScheduleAt(AConnection: TIOConnection; AExpireTick: UInt64);
  public
    constructor Create(ASlotCount: Integer = DEFAULT_TIMER_WHEEL_SLOTS; AResolutionMs: Cardinal = DEFAULT_TIMER_WHEEL_RESOLUTION_MS);
    destructor Destroy; override;

    procedure SetCustomClock(AClock: TIOClockProc);
    procedure Schedule(AConnection: TIOConnection; ATimeoutMs: Cardinal);
    procedure Cancel(AConnection: TIOConnection);
    procedure Advance(ANowTick: UInt64; AExpired: TIOConnectionList);
    procedure Clear;

    property SlotCount: Integer read FSlotCount;
    property ResolutionMs: Cardinal read FResolutionMs;
    property CurrentSlot: Integer read FCurrentSlot;
  end;

implementation

function TIOTimerWheel.GetNowTick: UInt64;
begin
  if Assigned(FCustomClock) then
    Result := FCustomClock
  else
    Result := IoGetTickCount64;
end;

procedure TIOTimerWheel.SetCustomClock(AClock: TIOClockProc);
begin
  FCustomClock := AClock;
  FCurrentTick := GetNowTick;
end;

constructor TIOTimerWheel.Create(ASlotCount: Integer; AResolutionMs: Cardinal);
var
  Idx: Integer;
begin
  inherited Create;
  FCustomClock := nil;
  FSlotCount := ASlotCount;
  FSlotMask := ASlotCount - 1;
  FResolutionMs := AResolutionMs;
  if FResolutionMs = 0 then
    FResolutionMs := 1000;
  SetLength(FSlots, FSlotCount);
  FRearm := TIOConnectionList.Create;
  for Idx := 0 to FSlotCount - 1 do
    FSlots[Idx] := nil;
  FCurrentTick := GetNowTick;
  FCurrentSlot := 0;
end;

destructor TIOTimerWheel.Destroy;
begin
  Clear;
  SetLength(FSlots, 0);
  FreeAndNil(FRearm);
  inherited Destroy;
end;

procedure TIOTimerWheel.Clear;
var
  Idx: Integer;
  CurrConn: TIOConnection;
  NextConn: TIOConnection;
begin
  for Idx := 0 to FSlotCount - 1 do
  begin
    CurrConn := FSlots[Idx];
    while CurrConn <> nil do
    begin
      NextConn := CurrConn.TimerNext;
      CurrConn.TimerPrev := nil;
      CurrConn.TimerNext := nil;
      CurrConn.TimerSlot := -1;
      CurrConn := NextConn;
    end;
    FSlots[Idx] := nil;
  end;
end;

procedure TIOTimerWheel.ScheduleAt(AConnection: TIOConnection; AExpireTick: UInt64);
var
  Delta: UInt64;
  TicksAhead: UInt64;
  TargetSlot: Integer;
  OldHead: TIOConnection;
begin
  if AConnection.TimerSlot >= 0 then
    Cancel(AConnection);

  if AExpireTick > FCurrentTick then
    Delta := AExpireTick - FCurrentTick
  else
    Delta := 0;

  TicksAhead := (Delta + FResolutionMs - 1) div FResolutionMs;
  if TicksAhead = 0 then
    TicksAhead := 1;
  if TicksAhead >= UInt64(FSlotCount) then
    TicksAhead := UInt64(FSlotCount - 1);

  TargetSlot := (FCurrentSlot + Integer(TicksAhead)) and FSlotMask;
  AConnection.TimerExpireTick := AExpireTick;
  AConnection.TimerSlot := TargetSlot;
  AConnection.TimerPrev := nil;

  OldHead := FSlots[TargetSlot];
  AConnection.TimerNext := OldHead;
  if OldHead <> nil then
    OldHead.TimerPrev := AConnection;

  FSlots[TargetSlot] := AConnection;
end;

procedure TIOTimerWheel.Schedule(AConnection: TIOConnection; ATimeoutMs: Cardinal);
begin
  if AConnection = nil then
    Exit;
  ScheduleAt(AConnection, GetNowTick + ATimeoutMs);
end;

procedure TIOTimerWheel.Cancel(AConnection: TIOConnection);
var
  Slot: Integer;
  PrevNode: TIOConnection;
  NextNode: TIOConnection;
begin
  if (AConnection = nil) or (AConnection.TimerSlot < 0) then
    Exit;

  Slot := AConnection.TimerSlot;
  PrevNode := AConnection.TimerPrev;
  NextNode := AConnection.TimerNext;

  if PrevNode <> nil then
    PrevNode.TimerNext := NextNode
  else if FSlots[Slot] = AConnection then
    FSlots[Slot] := NextNode;

  if NextNode <> nil then
    NextNode.TimerPrev := PrevNode;

  AConnection.TimerPrev := nil;
  AConnection.TimerNext := nil;
  AConnection.TimerSlot := -1;
end;

procedure TIOTimerWheel.Advance(ANowTick: UInt64; AExpired: TIOConnectionList);
var
  Elapsed: UInt64;
  Steps: Integer;
  StepIdx: Integer;
  TargetSlot: Integer;
  Idx: Integer;
  CurrConn: TIOConnection;
  NextConn: TIOConnection;
begin
  if ANowTick <= FCurrentTick then
    Exit;

  Elapsed := ANowTick - FCurrentTick;
  Steps := Integer(Elapsed div FResolutionMs);
  if Steps = 0 then
    Exit;

  if Steps > FSlotCount then
    Steps := FSlotCount;

  FRearm.Clear;
  for StepIdx := 1 to Steps do
  begin
    TargetSlot := (FCurrentSlot + StepIdx) and FSlotMask;
    CurrConn := FSlots[TargetSlot];
    while CurrConn <> nil do
    begin
      NextConn := CurrConn.TimerNext;
      Cancel(CurrConn);
      if CurrConn.TimerExpireTick <= ANowTick then
      begin
        if AExpired <> nil then
          AExpired.Add(CurrConn);
      end
      else
        FRearm.Add(CurrConn);
      CurrConn := NextConn;
    end;
  end;

  FCurrentSlot := (FCurrentSlot + Steps) and FSlotMask;
  FCurrentTick := FCurrentTick + UInt64(Steps) * FResolutionMs;

  for Idx := 0 to FRearm.Count - 1 do
    ScheduleAt(FRearm[Idx], FRearm[Idx].TimerExpireTick);
  FRearm.Clear;
end;

end.
