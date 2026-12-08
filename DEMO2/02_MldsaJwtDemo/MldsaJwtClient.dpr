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

program MldsaJwtClient;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$APPTYPE CONSOLE}
{$ENDIF}

uses
{$IFDEF LINUX}
  cwstring,
{$ENDIF}
{$IFDEF FPC}
  SysUtils,
  Classes,
  fpjson,
  jsonparser,
  fphttpclient,
  opensslsockets,
  openssl;
{$ELSE}
  System.SysUtils,
  System.Classes,
  System.JSON,
  System.Net.HttpClient,
  OpenSslHttpClient in '..\01_MldsaHttpsDemo\OpenSslHttpClient.pas';
{$ENDIF}

var
  TargetHost: string;
  TargetPort: Word;
  TokenUrl: string;
  ProtectedUrl: string;
  LoginReq: TJSONObject;
  LoginPayload: string;
  AccessToken: string;
  RespBodyText: string;
{$IFDEF FPC}
  Client: TFPHTTPClient;
  ReqStream: TStringStream;
  JsonData: TJSONData;
  JsonObj: TJSONObject;
  TokenNode: TJSONData;
{$ELSE}
  HttpClient: THTTPClient;
  ReqStream: TStringStream;
  Resp: IHTTPResponse;
  JsonObj: TJSONObject;
{$ENDIF}

begin
  TargetHost := '127.0.0.1';
  TargetPort := 28453;
  if ParamCount >= 1 then
    TargetHost := Trim(ParamStr(1));
  if ParamCount >= 2 then
    TargetPort := Word(StrToIntDef({$IFDEF FPC}AnsiString(ParamStr(2)){$ELSE}ParamStr(2){$ENDIF}, 28453));

  TokenUrl := 'https://' + TargetHost + ':' + string(IntToStr(TargetPort)) + '/jwt/token';
  ProtectedUrl := 'https://' + TargetHost + ':' + string(IntToStr(TargetPort)) + '/jwt/protected';

  LoginReq := TJSONObject.Create;
  try
    {$IFDEF FPC}
    LoginReq.Add('username', 'admin');
    LoginReq.Add('password', 'admin123');
    LoginPayload := string(LoginReq.AsJSON);
    {$ELSE}
    LoginReq.AddPair('username', 'admin');
    LoginReq.AddPair('password', 'admin123');
    LoginPayload := LoginReq.ToJSON;
    {$ENDIF}
  finally
    LoginReq.Free;
  end;

  Writeln('Requesting ML-DSA-65 JWT token from ', TokenUrl, '...');
{$IFDEF FPC}
  InitSSLInterface;
  Client := TFPHTTPClient.Create(nil);
  try
    try
      Client.AllowRedirect := False;
      Client.AddHeader('Content-Type', 'application/json');
      ReqStream := TStringStream.Create(UTF8String(LoginPayload));
      try
        Client.RequestBody := ReqStream;
        RespBodyText := string(Client.Post(AnsiString(TokenUrl)));
      finally
        Client.RequestBody := nil;
        ReqStream.Free;
      end;
      if Client.ResponseStatusCode <> 200 then
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|TOKEN_HTTP=', Client.ResponseStatusCode, '|BODY=', RespBodyText);
        Halt(1);
      end;

      JsonData := GetJSON(UTF8String(RespBodyText));
      try
        JsonObj := JsonData as TJSONObject;
        TokenNode := JsonObj.Find(UTF8String('access_token'));
        if not Assigned(TokenNode) then
        begin
          Writeln('MLDSA_JWT_CLIENT_FAIL|NO_ACCESS_TOKEN|BODY=', RespBodyText);
          Halt(1);
        end;
        AccessToken := string(TokenNode.AsString);
      finally
        JsonData.Free;
      end;
      Writeln('Received ML-DSA-65 JWT (length=', Length(AccessToken), '). Verifying on ', ProtectedUrl, '...');

      Client.RequestHeaders.Clear;
      Client.AddHeader('Authorization', AnsiString('Bearer ' + AccessToken));
      RespBodyText := string(Client.Get(AnsiString(ProtectedUrl)));
      if Client.ResponseStatusCode <> 200 then
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|PROTECTED_HTTP=', Client.ResponseStatusCode, '|BODY=', RespBodyText);
        Halt(1);
      end;
      Writeln('MLDSA_JWT_CLIENT_OK|HTTP=', Client.ResponseStatusCode, '|BODY=', RespBodyText);
      Halt(0);
    except
      on E: Exception do
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|', E.Message);
        Halt(1);
      end;
    end;
  finally
    Client.Free;
  end;
{$ELSE}
  HttpClient := THTTPClient.Create;
  try
    try
      if HttpClient is TOpenSslHTTPClient then
      begin
        TOpenSslHTTPClient(HttpClient).SigAlg := osaMlDsa65;
        TOpenSslHTTPClient(HttpClient).KeyGroup := ogX25519MlKem768;
      end;

      ReqStream := TStringStream.Create(LoginPayload, TEncoding.UTF8);
      try
        HttpClient.CustomHeaders['Content-Type'] := 'application/json';
        Resp := HttpClient.Post(TokenUrl, ReqStream);
      finally
        ReqStream.Free;
      end;
      RespBodyText := Resp.ContentAsString;
      if Resp.StatusCode <> 200 then
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|TOKEN_HTTP=', Resp.StatusCode, '|BODY=', RespBodyText);
        Halt(1);
      end;

      JsonObj := TJSONObject.ParseJSONValue(RespBodyText) as TJSONObject;
      if not Assigned(JsonObj) then
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|INVALID_JSON|BODY=', RespBodyText);
        Halt(1);
      end;
      try
        AccessToken := JsonObj.GetValue<string>('access_token', '');
      finally
        JsonObj.Free;
      end;
      if AccessToken = '' then
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|NO_ACCESS_TOKEN|BODY=', RespBodyText);
        Halt(1);
      end;
      Writeln('Received ML-DSA-65 JWT (length=', Length(AccessToken), '). Verifying on ', ProtectedUrl, '...');

      HttpClient.CustomHeaders['Authorization'] := 'Bearer ' + AccessToken;
      Resp := HttpClient.Get(ProtectedUrl);
      RespBodyText := Resp.ContentAsString;
      if Resp.StatusCode <> 200 then
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|PROTECTED_HTTP=', Resp.StatusCode, '|BODY=', RespBodyText);
        Halt(1);
      end;
      Writeln('MLDSA_JWT_CLIENT_OK|HTTP=', Resp.StatusCode, '|BODY=', RespBodyText);
      Halt(0);
    except
      on E: Exception do
      begin
        Writeln('MLDSA_JWT_CLIENT_FAIL|', E.ClassName, ': ', E.Message);
        Halt(1);
      end;
    end;
  finally
    HttpClient.Free;
  end;
{$ENDIF}
end.
