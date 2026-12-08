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

program MldsaJwtServer;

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
  SysUtils,
  {$IFNDEF MSWINDOWS}
  BaseUnix,
  {$ENDIF}
  GPlatformCompat,
  Classes,
  System.JSON,
{$ELSE}
  {$IF DEFINED(DCC) AND DEFINED(DEBUG) AND DEFINED(MSWINDOWS)}
  FASTMM5,
  {$IFEND}
  System.SysUtils,
  GPlatformCompat,
  System.Classes,
  System.JSON,
{$ENDIF}
  GLogger,
  GHttpsServerTypes in '..\..\src\GHttpsServerTypes.pas',
  GHttpsServerIOCP in '..\..\src\GHttpsServerIOCP.pas',
  GRequest in '..\..\src\GRequest.pas',
  GResponse in '..\..\src\GResponse.pas',
  GJWTManager in '..\..\src\GJWTManager.pas',
  GSec.Types in '..\..\GSecLib\GSec.Types.pas',
  GSec.OpenSsl in '..\..\GSecLib\GSec.OpenSsl.pas',
  GSec.Jwt in '..\..\GSecLib\GSec.Jwt.pas',
  GSec.Tls in '..\..\GSecLib\GSec.Tls.pas';

const
  JWT_KEY_ID = 'mldsa65-demo-1';

var
  ServerHost: string;
  ServerPort: Word;
  ExeDir: string;
  CertsDir: string;
  CertPath: string;
  KeyPath: string;
  CertRes: TGSecCertPairResult;
  JwtKeyErr: string;
  Server: TGHttpsServerIOCP;

begin
  try
    GLog.InitDefault(GPathCombine(GExtractFilePath(GParamStr(0)), 'Log', 'MldsaJwtServer.log'), True, True, True, 50, False, 10);
    ServerHost := '127.0.0.1';
    ServerPort := 28453;
    if ParamCount >= 1 then
      ServerHost := Trim(ParamStr(1));
    if ParamCount >= 2 then
      ServerPort := Word(StrToIntDef({$IFDEF FPC}AnsiString(ParamStr(2)){$ELSE}ParamStr(2){$ENDIF}, 28453));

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
        Writeln('ERROR: Failed to generate ML-DSA-65 TLS certificate: ', CertRes.ErrorMsg);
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
      'Demo2MldsaJwtFallbackSecretKey_AtLeast32Chars!',
      2000,
      1000000);
    try
      Server.SetSSLShutdownOptions(True, 200);
      Server.EnableHttp3 := False;
      Server.TlsProvider := tpOpenSSL;
      Server.SecurityProfile := spModern;
      Server.SigAlgPolicy := saMlDsa65;
      Server.TlsCertFile := CertPath;
      Server.TlsKeyFile := KeyPath;

      Server.JWTManager.Issuer := 'mldsa-jwt-demo';
      Server.JWTManager.Audience := 'demo2-api';
      Server.JWTManager.TokenExpiration := 60;
      Server.JWTManager.SetAllowedJwtAlgorithms([jaMLDSA65]);
      if not Server.JWTManager.GenerateAndAddAsymmetricKey(JWT_KEY_ID, jaMLDSA65, JwtKeyErr) then
      begin
        Writeln('ERROR: Failed to initialize ML-DSA-65 JWT key: ', JwtKeyErr);
        Halt(1);
      end;

      Server.RegisterEndpointProc('/jwt/token', hmPOST,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          ReqJson: TJSONObject;
          CustomClaims: TJSONObject;
          RespJson: TJSONObject;
          Username: string;
          Password: string;
          Token: string;
        begin
          try
            ReqJson := TJSONObject.ParseJSONValue(ARequest.GetBodyString) as TJSONObject;
          except
            ReqJson := nil;
          end;
          if not Assigned(ReqJson) then
          begin
            AResponse.SetStatus(400);
            AResponse.AddJSONContent('{"error":"Invalid JSON body"}');
            Exit;
          end;

          try
            Username := ReqJson.GetValue<string>('username', '');
            Password := ReqJson.GetValue<string>('password', '');
            if (Username <> 'admin') or (Password <> 'admin123') then
            begin
              AResponse.SetStatus(401);
              AResponse.AddJSONContent('{"error":"Invalid credentials"}');
              Exit;
            end;

            CustomClaims := TJSONObject.Create;
            try
              CustomClaims.AddPair('role', 'admin');
              Token := AServer.JWTManager.CreateToken(Username, CustomClaims);
            finally
              CustomClaims.Free;
            end;

            if Token = '' then
            begin
              AResponse.SetStatus(500);
              AResponse.AddJSONContent('{"error":"Failed to sign ML-DSA-65 JWT"}');
              Exit;
            end;

            RespJson := TJSONObject.Create;
            try
              RespJson.AddPair('token_type', 'Bearer');
              RespJson.AddPair('alg', JwtAlgToStr(jaMLDSA65));
              RespJson.AddPair('kid', JWT_KEY_ID);
              RespJson.AddPair('access_token', Token);
              RespJson.AddPair('expires_in', TJSONNumber.Create(AServer.JWTManager.TokenExpiration * 60));
              AResponse.SetStatus(200);
              AResponse.AddHeader('Cache-Control', 'no-cache');
              AResponse.AddJSONContent(RespJson.ToJSON);
            finally
              RespJson.Free;
            end;
          finally
            ReqJson.Free;
          end;
        end);

      Server.RegisterEndpointProc('/jwt/protected', hmGET,
        procedure(Sender: TObject; const ARequest: TRequest; const AResponse: TResponse; AServer: TGHttpsServerIOCP)
        var
          Token: string;
          JwtObj: TJWTToken;
          RespJson: TJSONObject;
        begin
          Token := AServer.JWTManager.ExtractTokenFromAuthHeader(ARequest.Headers.GetHeader('Authorization'));
          if Token = '' then
          begin
            AResponse.SetStatus(401);
            AResponse.AddJSONContent('{"error":"Missing Authorization Bearer token"}');
            Exit;
          end;

          if not AServer.JWTManager.ValidateToken(Token, JwtObj) then
          begin
            AResponse.SetStatus(401);
            AResponse.AddJSONContent('{"error":"Invalid or expired ML-DSA JWT token"}');
            Exit;
          end;

          try
            RespJson := TJSONObject.Create;
            try
              RespJson.AddPair('status', 'authorized');
              RespJson.AddPair('alg', JwtAlgToStr(jaMLDSA65));
              RespJson.AddPair('kid', JWT_KEY_ID);
              RespJson.AddPair('subject', JwtObj.Subject);
              RespJson.AddPair('role', JwtObj.GetClaim('role'));
              RespJson.AddPair('jti', JwtObj.JwtId);
              AResponse.SetStatus(200);
              AResponse.AddHeader('Cache-Control', 'no-cache');
              AResponse.AddJSONContent(RespJson.ToJSON);
            finally
              RespJson.Free;
            end;
          finally
            JwtObj.Free;
          end;
        end);

      if Server.Start then
      begin
        Writeln(GFormat('MLDSA_JWT_SERVER_READY|https://%s:%d|TLS=tpOpenSSL|JWT=ML-DSA-65', [ServerHost, ServerPort]));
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
