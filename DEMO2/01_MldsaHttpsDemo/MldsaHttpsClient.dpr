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

program MldsaHttpsClient;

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
  fphttpclient,
  opensslsockets,
  openssl;
{$ELSE}
  System.SysUtils,
  System.Net.HttpClient,
  OpenSslHttpClient in 'OpenSslHttpClient.pas';
{$ENDIF}

var
  TargetHost: string;
  TargetPort: Word;
{$IFDEF FPC}
  Client: TFPHTTPClient;
  RespBody: RawByteString;
  UrlAnsi: AnsiString;
{$ELSE}
  HttpClient: THTTPClient;
  Resp: IHTTPResponse;
{$ENDIF}

begin
  TargetHost := '127.0.0.1';
  TargetPort := 28443;
  if ParamCount >= 1 then
    TargetHost := Trim(ParamStr(1));
  if ParamCount >= 2 then
    TargetPort := Word(StrToIntDef({$IFDEF FPC}AnsiString(ParamStr(2)){$ELSE}ParamStr(2){$ENDIF}, 28443));

  Writeln('Connecting to https://', TargetHost, ':', TargetPort, '/status using ML-DSA-65...');
{$IFDEF FPC}
  InitSSLInterface;
  Client := TFPHTTPClient.Create(nil);
  try
    try
      Client.AllowRedirect := False;
      UrlAnsi := AnsiString('https://') + AnsiString(TargetHost) + AnsiString(':') + AnsiString(IntToStr(TargetPort)) + AnsiString('/status');
      RespBody := Client.Get(UrlAnsi);
      Writeln('MLDSA_CLIENT_OK|HTTP=', Client.ResponseStatusCode, '|BODY=', string(RespBody));
      Halt(0);
    except
      on E: Exception do
      begin
        Writeln('MLDSA_CLIENT_FAIL|', E.Message);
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
      Resp := HttpClient.Get('https://' + TargetHost + ':' + IntToStr(TargetPort) + '/status');
      if HttpClient is TOpenSslHTTPClient then
        Writeln('MLDSA_CLIENT_OK|VER=', TOpenSslHTTPClient(HttpClient).LastTlsVersion,
          '|GROUP=', TOpenSslHTTPClient(HttpClient).LastGroup,
          '|PEER_SIG=', TOpenSslHTTPClient(HttpClient).LastPeerSigAlg,
          '|HTTP=', Resp.StatusCode, '|BODY=', Resp.ContentAsString)
      else
        Writeln('MLDSA_CLIENT_OK|HTTP=', Resp.StatusCode, '|BODY=', Resp.ContentAsString);
      Halt(0);
    except
      on E: Exception do
      begin
        Writeln('MLDSA_CLIENT_FAIL|', E.ClassName, ': ', E.Message);
        Halt(1);
      end;
    end;
  finally
    HttpClient.Free;
  end;
{$ENDIF}
end.
