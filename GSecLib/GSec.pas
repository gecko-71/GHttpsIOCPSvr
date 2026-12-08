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

unit GSec;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  GSec.Types,
  GSec.OpenSsl,
  GSec.Tls,
  GSec.Jwt,
  GSec.Quic;

type
  TGSecJwtEngine = GSec.Jwt.TGSecJwtEngine;

  TGSecLib = class
  public
    class function Initialize(out AError: string): Boolean;
    class function OpenSslVersion: string;
    class function HasPqcSupport: Boolean;
    class function DefaultTlsConfig(AProfile: TGSecSecurityProfile = spModern): TGSecTlsServerConfig;
    class function GenerateSelfSignedCert(AKind: TGSecKeyKind; const ACommonName: string;
      ADays: Integer; const ACertOutFile, AKeyOutFile: string): TGSecCertPairResult;
    class function CreateTlsServerCtx(const AConfig: TGSecTlsServerConfig;
      out AFallbackUsed: Boolean; out AStatusMsg: string; out AError: string): PSSL_CTX;
    class function RotateTicketKeys(ACtx: PSSL_CTX): Boolean;
    class function CreateJwtEngine: TGSecJwtEngine;
    class function DefaultJwtOptions: TGSecJwtVerifyOptions;
    class function ProbeQuic(AUseOpenSslVariant: Boolean = True): TMsQuicProbeResult;
  end;

implementation

class function TGSecLib.Initialize(out AError: string): Boolean;
begin
  Result := EnsureOpenSslLoaded(AError);
end;

class function TGSecLib.OpenSslVersion: string;
begin
  Result := GetOpenSslVersionStr;
end;

class function TGSecLib.HasPqcSupport: Boolean;
var
  Ver: string;
begin
  Ver := GetOpenSslVersionStr;
  Result := (Pos('OpenSSL 3.5', Ver) > 0) or (Pos('OpenSSL 3.6', Ver) > 0) or (Pos('OpenSSL 4.', Ver) > 0);
end;

class function TGSecLib.DefaultTlsConfig(AProfile: TGSecSecurityProfile): TGSecTlsServerConfig;
begin
  Result := DefaultTlsServerConfig(AProfile);
end;

class function TGSecLib.GenerateSelfSignedCert(AKind: TGSecKeyKind; const ACommonName: string;
  ADays: Integer; const ACertOutFile, AKeyOutFile: string): TGSecCertPairResult;
begin
  Result := GenerateKeyAndSelfSignedCert(AKind, ACommonName, ADays, ACertOutFile, AKeyOutFile);
end;

class function TGSecLib.CreateTlsServerCtx(const AConfig: TGSecTlsServerConfig;
  out AFallbackUsed: Boolean; out AStatusMsg: string; out AError: string): PSSL_CTX;
begin
  Result := CreateConfiguredServerCtx(AConfig, AFallbackUsed, AStatusMsg, AError);
end;

class function TGSecLib.RotateTicketKeys(ACtx: PSSL_CTX): Boolean;
begin
  Result := RotateTicketKeys48(ACtx);
end;

class function TGSecLib.CreateJwtEngine: TGSecJwtEngine;
begin
  Result := TGSecJwtEngine.Create;
end;

class function TGSecLib.DefaultJwtOptions: TGSecJwtVerifyOptions;
begin
  Result := DefaultJwtVerifyOptions;
end;

class function TGSecLib.ProbeQuic(AUseOpenSslVariant: Boolean): TMsQuicProbeResult;
begin
  Result := ProbeMsQuicVariant(AUseOpenSslVariant);
end;

end.
