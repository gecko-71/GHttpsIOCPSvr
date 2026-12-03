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

unit Http3.Request;

{$I GPlatform.inc}

interface

uses
{$IFDEF MSWINDOWS}
  System.SysUtils, System.Classes, System.Generics.Collections,
{$ELSE}
  SysUtils, Classes, Generics.Collections,
{$ENDIF}
  MsQuic.Types;

type
  TQuicHttp3Request = class
  private
    FStream: HQUIC;
    FHeaders: TDictionary<string, string>;
    FMethod: string;
    FPath: string;
    FScheme: string;
    FAuthority: string;
    FBody: TBytes;
    FHasInvalidHeader: Boolean;
    FHasRegularHeaderSeen: Boolean;
    FErrorMessage: string;
  public
    constructor Create(AStream: HQUIC);
    destructor Destroy; override;

    function AddHeader(const Name, Value: string): Boolean;
    procedure AppendBody(const Data: PByte; Length: Integer);

    property Stream: HQUIC read FStream;
    property Method: string read FMethod;
    property Path: string read FPath;
    property Scheme: string read FScheme;
    property Authority: string read FAuthority;
    property Headers: TDictionary<string, string> read FHeaders;
    property Body: TBytes read FBody;
    property HasInvalidHeader: Boolean read FHasInvalidHeader;
    property ErrorMessage: string read FErrorMessage;
  end;

implementation

constructor TQuicHttp3Request.Create(AStream: HQUIC);
begin
  inherited Create;
  FStream := AStream;
  FHeaders := TDictionary<string, string>.Create;
  SetLength(FBody, 0);
end;

destructor TQuicHttp3Request.Destroy;
begin
  FHeaders.Free;
  inherited Destroy;
end;

function TQuicHttp3Request.AddHeader(const Name, Value: string): Boolean;
var
  LowerName: string;
  I: Integer;
  Ch: Char;
begin
  if Name = '' then
  begin
    FHasInvalidHeader := True;
    FErrorMessage := 'Empty header name';
    Exit(False);
  end;

  for I := 1 to Length(Name) do
  begin
    Ch := Name[I];
    if ((Ch >= 'A') and (Ch <= 'Z')) or (Ord(Ch) <= 32) or (Ord(Ch) >= 127) then
    begin
      FHasInvalidHeader := True;
      FErrorMessage := 'Invalid character in header name: ' + Name;
      Exit(False);
    end;
  end;

  for I := 1 to Length(Value) do
  begin
    Ch := Value[I];
    if (Ch = #0) or (Ch = #10) or (Ch = #13) then
    begin
      FHasInvalidHeader := True;
      FErrorMessage := 'Invalid control character in header value';
      Exit(False);
    end;
  end;

  LowerName := Name;

  if (LowerName = 'connection') or (LowerName = 'keep-alive') or
     (LowerName = 'proxy-connection') or (LowerName = 'transfer-encoding') or
     (LowerName = 'upgrade') or ((LowerName = 'te') and (LowerCase(Trim(Value)) <> 'trailers')) then
  begin
    FHasInvalidHeader := True;
    FErrorMessage := 'Prohibited connection-specific header: ' + LowerName;
    Exit(False);
  end;

  if LowerName[1] = ':' then
  begin
    if FHasRegularHeaderSeen then
    begin
      FHasInvalidHeader := True;
      FErrorMessage := 'Pseudo-header appeared after regular header: ' + LowerName;
      Exit(False);
    end;
    if not ((LowerName = ':method') or (LowerName = ':path') or
            (LowerName = ':scheme') or (LowerName = ':authority') or
            (LowerName = ':protocol')) then
    begin
      FHasInvalidHeader := True;
      FErrorMessage := 'Unknown or invalid request pseudo-header: ' + LowerName;
      Exit(False);
    end;
    if ((LowerName = ':method') and (FMethod <> '')) or
       ((LowerName = ':path') and (FPath <> '')) or
       ((LowerName = ':scheme') and (FScheme <> '')) or
       ((LowerName = ':authority') and (FAuthority <> '')) or
       ((LowerName = ':protocol') and FHeaders.ContainsKey(':protocol')) then
    begin
      FHasInvalidHeader := True;
      FErrorMessage := 'Duplicate pseudo-header: ' + LowerName;
      Exit(False);
    end;
  end
  else
    FHasRegularHeaderSeen := True;

  if LowerName = ':method' then
    FMethod := Value
  else if LowerName = ':path' then
    FPath := Value
  else if LowerName = ':scheme' then
    FScheme := Value
  else if LowerName = ':authority' then
    FAuthority := Value
  else
    FHeaders.AddOrSetValue(LowerName, Value);
  Result := True;
end;

procedure TQuicHttp3Request.AppendBody(const Data: PByte; Length: Integer);
var
  OldLen: Integer;
begin
  if (Data = nil) or (Length <= 0) then Exit;
  OldLen := System.Length(FBody);
  SetLength(FBody, OldLen + Length);
  Move(Data^, FBody[OldLen], Length);
end;

end.
