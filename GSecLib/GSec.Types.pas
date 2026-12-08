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

unit GSec.Types;

{$IFDEF FPC}
  {$MODE DELPHI}
  {$MODESWITCH UNICODESTRINGS}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils;

const
  RFC9000_ANTI_AMPLIFICATION_BUDGET = 3600;

type
  TGSecSecurityProfile = (spCompat, spModern, spStrict);
  TGSecSigAlgPolicy = (saDefault, saMlDsa44, saMlDsa65, saMlDsa87, saRsaPss256, saEcdsaP256, saEd25519);
  TGSecKeyKind = (kkRsa2048, kkRsa3072, kkEcdsaP256, kkEcdsaP384, kkEd25519, kkMlDsa44, kkMlDsa65, kkMlDsa87);

  TGSecCertPairResult = record
    Success: Boolean;
    CertFile: string;
    KeyFile: string;
    Sha256Hex: string;
    CertBytes: Integer;
    ErrorMsg: string;
  end;

  TGSecTlsHandshakeResult = record
    Success: Boolean;
    TlsVersion: string;
    CipherName: string;
    NegotiatedGroup: string;
    AlpnProtocol: string;
    SessionReused: Boolean;
    FallbackUsed: Boolean;
    StatusMessage: string;
    ErrorMsg: string;
  end;

  TGSecTlsServerConfig = record
    Profile: TGSecSecurityProfile;
    PrimaryCertFile: string;
    PrimaryKeyFile: string;
    SecondaryCertFile: string;
    SecondaryKeyFile: string;
    TertiaryCertFile: string;
    TertiaryKeyFile: string;
    ClientCaFile: string;
    RequireClientCert: Boolean;
    VerifyChainDepth: Integer;
    EnableAlpnH2: Boolean;
    EnablePqcHybrid: Boolean;
    EnableTicketKeyRotation: Boolean;
    CustomCipherList: string;
    CustomGroupsList: string;
    CustomSigAlgsList: string;
    SigAlgPolicy: TGSecSigAlgPolicy;
    CrlFile: string;
    OcspStapleFile: string;
  end;

  TGSecJwtAlg = (jaNone, jaHS256, jaHS384, jaHS512, jaES256, jaEdDSA, jaRS256, jaMLDSA44, jaMLDSA65, jaMLDSA87);

  TGSecJwtKeyEntry = record
    Kid: string;
    Alg: TGSecJwtAlg;
    HmacSecret: TBytes;
    PrivateKeyPem: string;
    PublicKeyPem: string;
  end;

  TGSecJwtVerifyOptions = record
    AllowedAlgorithms: TArray<TGSecJwtAlg>;
    ExpectedIssuer: string;
    ExpectedAudience: string;
    ClockSkewSeconds: Int64;
    MaxTokenBytes: Integer;
    EnableRfc9964: Boolean;
    CheckJtiReplay: Boolean;
    JtiTtlSeconds: Int64;
  end;

  TGSecJwtVerifyResult = record
    Valid: Boolean;
    Alg: TGSecJwtAlg;
    Kid: string;
    Subject: string;
    Jti: string;
    ErrorMsg: string;
  end;

  TMsQuicProbeResult = record
    Available: Boolean;
    VariantName: string;
    DllPath: string;
    OpenStatus: Cardinal;
    RegistrationOk: Boolean;
    ErrorMsg: string;
  end;

  TQuicCertBudgetReport = record
    AlgName: string;
    CertPemBytes: Integer;
    EstimatedInitialFlights: Integer;
    FitsSingleUdpMtu: Boolean;
    FitsRfc9000AntiAmplification: Boolean;
    Sha256Hex: string;
  end;

function DefaultTlsServerConfig(AProfile: TGSecSecurityProfile = spModern): TGSecTlsServerConfig;
function DefaultJwtVerifyOptions: TGSecJwtVerifyOptions;

implementation

function DefaultTlsServerConfig(AProfile: TGSecSecurityProfile): TGSecTlsServerConfig;
begin
  Result := Default(TGSecTlsServerConfig);
  Result.Profile := AProfile;
  Result.VerifyChainDepth := 4;
  Result.EnableAlpnH2 := True;
  Result.EnablePqcHybrid := True;
  Result.EnableTicketKeyRotation := True;
end;

function DefaultJwtVerifyOptions: TGSecJwtVerifyOptions;
begin
  Result := Default(TGSecJwtVerifyOptions);
  Result.ClockSkewSeconds := 60;
  Result.MaxTokenBytes := 16384;
  Result.EnableRfc9964 := False;
  Result.CheckJtiReplay := True;
  Result.JtiTtlSeconds := 300;
end;

end.
