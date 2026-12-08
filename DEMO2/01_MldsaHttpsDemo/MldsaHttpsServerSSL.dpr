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

program MldsaHttpsServerSSL;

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
  {$IFNDEF MSWINDOWS}
  BaseUnix,
  {$ENDIF}
  GPlatformCompat,
  Classes,
{$ELSE}
  System.SysUtils,
  GPlatformCompat,
  System.Classes,
{$ENDIF}
  GHttpsServerTypes in '..\..\src\GHttpsServerTypes.pas',
  GHttpsServerIOCP in '..\..\src\GHttpsServerIOCP.pas',
  GRequest in '..\..\src\GRequest.pas',
  GResponse in '..\..\src\GResponse.pas',
  GSec.Types in '..\..\GSecLib\GSec.Types.pas',
  GSec.OpenSsl in '..\..\GSecLib\GSec.OpenSsl.pas',
  GSec.Tls in '..\..\GSecLib\GSec.Tls.pas';

var
  ServerHost: string;
  ServerPort: Word;
  ExeDir: string;
  CertsDir: string;
  CertPath: string;
  KeyPath: string;
  CertRes: TGSecCertPairResult;
  Server: TGHttpsServerIOCP;

begin
  try
    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'MldsaHttpsServerSSL.log'), True, True, True, 50, False, 10);
    ServerHost := '127.0.0.1';
    ServerPort := 28443;
    if ParamCount >= 1 then
      ServerHost := Trim(ParamStr(1));
    if ParamCount >= 2 then
      ServerPort := Word(StrToIntDef({$IFDEF FPC}AnsiString(ParamStr(2)){$ELSE}ParamStr(2){$ENDIF}, 28443));

    ExeDir := GExtractFilePath(GParamStr(0));
    CertsDir := GPathCombine(ExeDir, 'certs');
    if not GDirectoryExists(CertsDir) then
      GForceDirectories(CertsDir);

    CertPath := GPathCombine(CertsDir, 'mldsa65.crt');
    KeyPath := GPathCombine(CertsDir, 'mldsa65.key');
    if (not GFileExists(CertPath)) or (not GFileExists(KeyPath)) then
    begin
      CertRes := GenerateKeyAndSelfSignedCert(kkMlDsa65, 'localhost', 365, CertPath, KeyPath);
      if not CertRes.Success then
      begin
        Writeln('ERROR: Failed to generate ML-DSA-65 certificate: ', CertRes.ErrorMsg);
        Halt(1);
      end;
    end;
    {$IFNDEF MSWINDOWS}
    FpChmod(PAnsiChar(AnsiString(KeyPath)), $180);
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
      Server.TlsProvider := tpOpenSSL;
      Server.SecurityProfile := spStrict;
      Server.SigAlgPolicy := saMlDsa65;
      Server.TlsCertFile := CertPath;
      Server.TlsKeyFile := KeyPath;

      Server.RegisterEndpointProc('/status', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        begin
          AResponse.SetStatus(200);
          AResponse.AddHeader('Cache-Control', 'no-cache');
          AResponse.AddJSONContent('{"status":"ok","tls":"TLSv1.3","provider":"tpOpenSSL","sigalg":"ML-DSA-65","endpoint":"/status"}');
        end);

      if Server.Start then
      begin
        Writeln(GFormat('MLDSA_SERVER_READY|https://%s:%d/status|TLS=tpOpenSSL|SIGALG=ML-DSA-65', [ServerHost, ServerPort]));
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
