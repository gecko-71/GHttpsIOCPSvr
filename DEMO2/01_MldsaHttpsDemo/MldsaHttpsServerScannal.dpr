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

program MldsaHttpsServerScannal;

{$IFDEF FPC}
  {$I GPlatform.inc}
{$ENDIF}

{$IFDEF MSWINDOWS}
{$APPTYPE CONSOLE}
{$ENDIF}

uses
{$IFDEF FPC}
{$IFNDEF FPC_HEAPTRC}
  cmem,
{$ENDIF}
  cthreads,
  cwstring,
{$ENDIF}
  {$IF DEFINED(DCC) AND DEFINED(DEBUG) AND DEFINED(MSWINDOWS)}
  FASTMM5,
  {$IFEND}
  GLogger,
{$IFDEF FPC}
  SysUtils,
  GPlatformCompat,
  Classes,
{$ELSE}
  System.SysUtils,
  GPlatformCompat,
  System.Classes,
{$ENDIF}
  GHttpsServerTypes in '..\..\src\GHttpsServerTypes.pas',
  {$IFDEF MSWINDOWS}
  GSchannelTlsManager in '..\..\src\GSchannelTlsManager.pas',
  {$ENDIF}
  GHttpsServerIOCP in '..\..\src\GHttpsServerIOCP.pas',
  GRequest in '..\..\src\GRequest.pas',
  GResponse in '..\..\src\GResponse.pas';

var
  ServerHost: string;
  ServerPort: Word;
  CertErr: string;
  Server: TGHttpsServerIOCP;

begin
  {$IFNDEF MSWINDOWS}
  Writeln('ERROR: MldsaHttpsServerScannal is only supported on Windows.');
  Halt(1);
  {$ENDIF}
  try
    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'MldsaHttpsServerScannal.log'), True, True, True, 50, False, 10);
    ServerHost := '127.0.0.1';
    ServerPort := 28444;
    if ParamCount >= 1 then
      ServerHost := Trim(ParamStr(1));
    if ParamCount >= 2 then
      ServerPort := Word(StrToIntDef({$IFDEF FPC}AnsiString(ParamStr(2)){$ELSE}ParamStr(2){$ENDIF}, 28444));

    {$IFDEF MSWINDOWS}
    if not EnsureSchannelMlDsaCertificate(saMlDsa65, 'localhost', CertErr) then
    begin
      Writeln('ERROR: Failed to ensure Schannel ML-DSA-65 certificate: ', CertErr);
      Halt(1);
    end;
    {$ENDIF}

    Server := TGHttpsServerIOCP.Create(
      ServerPort,
      ServerHost,
      'GHttpsIOCPSvr',
      'Abcd1234Efgh5678Ijkl9012Mnop3456Qrst7890Uvwx1234Yz!',
      2000,
      1000000);
    try
      Server.SetSSLShutdownOptions(True, 200);
      Server.EnableHttp3 := False;
      Server.TlsProvider := tpSchannel;
      Server.SecurityProfile := spStrict;
      Server.SigAlgPolicy := saMlDsa65;

      Server.RegisterEndpointProc('/status', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        begin
          AResponse.SetStatus(200);
          AResponse.AddHeader('Cache-Control', 'no-cache');
          AResponse.AddJSONContent('{"status":"ok","tls":"TLSv1.3","provider":"tpSchannel","sigalg":"ML-DSA-65","endpoint":"/status"}');
        end);

      if Server.Start then
      begin
        Writeln(GFormat('MLDSA_SERVER_READY|https://%s:%d/status|TLS=tpSchannel|SIGALG=ML-DSA-65', [ServerHost, ServerPort]));
        Writeln('Press [ENTER] to stop the server...');
        Readln;
        Server.Stop;
      end
      else
      begin
        Writeln(GFormat('ERROR: Failed to start HTTPS server on https://%s:%d/', [ServerHost, ServerPort]));
        Halt(1);
      end;
    finally
      Server.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln('CRITICAL ERROR: ', E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
