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
unit GPortableIOAdapter;

{$I GPlatform.inc}

interface

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows,
  Winapi.WinSock2,
{$ENDIF}
{$IFDEF FPC}
  SysUtils,
  Classes,
  SyncObjs,
{$ELSE}
  System.SysUtils,
  System.Classes,
  System.SyncObjs,
{$ENDIF}
  GPlatformCompat,
  WinApiAdditions,
  OverlappedExPool,
  GHttpsServerTypes,
  PortableIO.Core,
{$IFNDEF MSWINDOWS}
  PortableIO.Net,
{$ENDIF}
  PortableIO.Backend,
  PortableIO.Connection,
  PortableIO.Service,
  PortableIO.Engine;

type
  TGPortableIOAdapterProcessProc = reference to procedure(OverlappedEx: POverlappedEx);

  TGPortableIOAdapter = class
  private
    FEngine: TPortableIOEngine;
    FPort: Word;
    FBindAddress: string;
    FWorkerThreadCount: Integer;
    FBackendKind: TIOBackendKind;
    FRunning: Boolean;
    FOnProcessHttpRequest: TGPortableIOAdapterProcessProc;
    FOverlappedPool: TOverlappedExPool;

    procedure HandleFastProcessHttp(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
    procedure HandleDisconnect(AConnection: TIOConnection; AReason: TIODisconnectReason);
  public
    constructor Create(
      APort: Word;
      const ABindAddress: string = '0.0.0.0';
      AWorkerThreadCount: Integer = 0;
      ABackendKind: TIOBackendKind = {$IFDEF MSWINDOWS}bkWSAPoll{$ELSE}bkEPoll{$ENDIF}
    );
    destructor Destroy; override;

    function Start: Boolean;
    procedure Stop;

    function PostWrite(ASocket: {$IFDEF MSWINDOWS}TSocket{$ELSE}TGSocket{$ENDIF}; const AData: Pointer; ALength: Integer): Boolean;
    procedure CloseSocket(ASocket: {$IFDEF MSWINDOWS}TSocket{$ELSE}TGSocket{$ENDIF});

    property Port: Word read FPort;
    property BindAddress: string read FBindAddress;
    property Running: Boolean read FRunning;
    property Engine: TPortableIOEngine read FEngine;
    property OnProcessHttpRequest: TGPortableIOAdapterProcessProc read FOnProcessHttpRequest write FOnProcessHttpRequest;
  end;

implementation

constructor TGPortableIOAdapter.Create(
  APort: Word;
  const ABindAddress: string;
  AWorkerThreadCount: Integer;
  ABackendKind: TIOBackendKind
);
begin
  inherited Create;
  FPort := APort;
  FBindAddress := ABindAddress;
  FWorkerThreadCount := AWorkerThreadCount;
  FBackendKind := ABackendKind;
  FRunning := False;
  FOnProcessHttpRequest := nil;
  FOverlappedPool := TOverlappedExPool.Create;

  FEngine := TPortableIOEngine.Create(FPort, FWorkerThreadCount, FBindAddress, FBackendKind);
  FEngine.OnProcessHttpRequest := procedure(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer)
  begin
    HandleFastProcessHttp(AConnection, ABuffer, ACount);
  end;
  FEngine.OnDisconnect := procedure(AConnection: TIOConnection; AReason: TIODisconnectReason)
  begin
    HandleDisconnect(AConnection, AReason);
  end;
end;

destructor TGPortableIOAdapter.Destroy;
begin
  Stop;
  if Assigned(FEngine) then
    FreeAndNil(FEngine);
  if Assigned(FOverlappedPool) then
    FreeAndNil(FOverlappedPool);
  inherited Destroy;
end;

function TGPortableIOAdapter.Start: Boolean;
begin
  Result := False;
  if FRunning then
    Exit(True);

  if Assigned(FEngine) then
  begin
    Result := FEngine.Start;
    FRunning := Result;
  end;
end;

procedure TGPortableIOAdapter.Stop;
begin
  if not FRunning then
    Exit;

  FRunning := False;
  if Assigned(FEngine) then
    FEngine.Stop;
end;

procedure TGPortableIOAdapter.HandleFastProcessHttp(AConnection: TIOConnection; ABuffer: Pointer; ACount: Integer);
var
  Ov: POverlappedEx;
  CopyLen: Integer;
  AnsiIP: AnsiString;
begin
  if (AConnection = nil) or (ABuffer = nil) or (ACount <= 0) then
    Exit;

  if Assigned(FOnProcessHttpRequest) then
  begin
    Ov := FOverlappedPool.Acquire;
    try
      Ov.Socket := AConnection.Socket;
      Ov.OpType := otRead;
      Ov.BytesTransferred := ACount;
      AnsiIP := AnsiString(AConnection.RemoteEndpoint.IP);
      if Length(AnsiIP) < SizeOf(Ov.ClientIP) then
      begin
        Move(PAnsiChar(AnsiIP)^, Ov.ClientIP[0], Length(AnsiIP));
        Ov.ClientIP[Length(AnsiIP)] := #0;
      end
      else
        Ov.ClientIP[0] := #0;
      Ov.ListenerPort := AConnection.LocalEndpoint.Port;
      Ov.IsTLS := False;

      CopyLen := ACount;
      if CopyLen > SizeOf(Ov.Buffer) then
        CopyLen := SizeOf(Ov.Buffer);
      Move(ABuffer^, Ov.Buffer[0], CopyLen);

      FOnProcessHttpRequest(Ov);
    finally
      FOverlappedPool.Release(Ov);
    end;
  end
  else
{$IFDEF MSWINDOWS}
    Winapi.WinSock2.send(AConnection.Socket, PAnsiChar(ABuffer)^, ACount, 0);
{$ELSE}
    IoSend(AConnection.Socket, PByte(ABuffer)^, ACount, 0);
{$ENDIF}
end;

procedure TGPortableIOAdapter.HandleDisconnect(AConnection: TIOConnection; AReason: TIODisconnectReason);
begin
end;

function TGPortableIOAdapter.PostWrite(ASocket: {$IFDEF MSWINDOWS}TSocket{$ELSE}TGSocket{$ENDIF}; const AData: Pointer; ALength: Integer): Boolean;
var
  Sent: Integer;
begin
  Result := False;
  if (ASocket = {$IFDEF MSWINDOWS}INVALID_SOCKET{$ELSE}INVALID_GSOCKET{$ENDIF}) or (AData = nil) or (ALength <= 0) then
    Exit;

{$IFDEF MSWINDOWS}
  Sent := Winapi.WinSock2.send(ASocket, PAnsiChar(AData)^, ALength, 0);
{$ELSE}
  Sent := IoSend(ASocket, PByte(AData)^, ALength, 0);
{$ENDIF}
  Result := (Sent = ALength);
end;

procedure TGPortableIOAdapter.CloseSocket(ASocket: {$IFDEF MSWINDOWS}TSocket{$ELSE}TGSocket{$ENDIF});
begin
  if ASocket <> {$IFDEF MSWINDOWS}INVALID_SOCKET{$ELSE}INVALID_GSOCKET{$ENDIF} then
{$IFDEF MSWINDOWS}
    Winapi.WinSock2.closesocket(ASocket);
{$ELSE}
    IoCloseSocket(ASocket);
{$ENDIF}
end;

end.