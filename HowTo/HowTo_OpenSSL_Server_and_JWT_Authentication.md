# HowTo: JWT Authorization in `GHttpsIOCPSvr` (Based on `DEMO2\02_MldsaJwtDemo`)

This document focuses exclusively on configuring, generating, and verifying **JWT** tokens using `TJWTManager` (`src\GJWTManager.pas`) and the `DEMO2\02_MldsaJwtDemo` example (`MldsaJwtServer.dpr` and `MldsaJwtClient.dpr`).

---

## 1. Configuring `Server.JWTManager` (Server Side)

`TGHttpsServerIOCP` creates the `Server.JWTManager` object automatically during server initialization. In `DEMO2\02_MldsaJwtDemo\MldsaJwtServer.dpr`, the JWT configuration looks like this:

```pascal
Server.JWTManager.Issuer := 'mldsa-jwt-demo';
Server.JWTManager.Audience := 'demo2-api';
Server.JWTManager.TokenExpiration := 60;
Server.JWTManager.SetAllowedJwtAlgorithms([jaMLDSA65]);
if not Server.JWTManager.GenerateAndAddAsymmetricKey(JWT_KEY_ID, jaMLDSA65, JwtKeyErr) then
begin
  Writeln('ERROR: Failed to initialize ML-DSA-65 JWT key: ', JwtKeyErr);
  Halt(1);
end;
```

What happens at this stage:
- `Issuer` and `Audience` set the expected `iss` and `aud` values for both signing and verifying tokens.
- `TokenExpiration` sets the token lifetime in minutes (used to compute `exp` relative to `iat`).
- `SetAllowedJwtAlgorithms([jaMLDSA65])` restricts the accepted signature algorithms via the `TGSecJwtAlg` enum (for `ML-DSA` algorithms it also automatically raises `MaxTokenSize` to at least `16384`).
- `GenerateAndAddAsymmetricKey` generates an `ML-DSA-65` key pair via OpenSSL, registers it under `kid` (`JWT_KEY_ID`), sets it as the default signing key (`DefaultSigningKid`, `DefaultSigningAlg`), and enables `EnableRfc9964Jwt`.

---

## 2. Generating a JWT Token (`POST /jwt/token`)

In `MldsaJwtServer.dpr`, the login endpoint parses JSON credentials via `TJSONObject.ParseJSONValue`, adds custom claims (`role`) to `CustomClaims: TJSONObject`, and calls `CreateToken`:

```pascal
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
```

`CreateToken` automatically builds a JSON payload containing `sub`, `iss`, `aud`, `iat`, `exp`, a cryptographically random `jti` (`GenerateSecureJti`), and claims from `CustomClaims`, then signs it using the default `ML-DSA-65` key (or `HS256` if `DefaultSigningKid` is not set).

---

## 3. Receiving and Verifying a JWT Token (`GET /jwt/protected`)

The protected endpoint in `MldsaJwtServer.dpr` extracts the token from the `Authorization: Bearer <token>` header, verifies the signature and claims with `ValidateToken`, and reads the decoded data from `JwtObj: TJWTToken`:

```pascal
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
```

---

## 4. Client-Side Flow (`MldsaJwtClient.dpr`)

1. The client sends a `POST /jwt/token` request with JSON body `{"username":"admin","password":"admin123"}` and header `Content-Type: application/json`.
2. From the JSON response, it reads the `access_token` field.
3. It sends a `GET /jwt/protected` request with the header `Authorization: Bearer <access_token>`.

---

## 5. Available Parameters (`TJWTManager` Properties)

| Property | Type | Description |
| :--- | :--- | :--- |
| `SecretKey` | `string` | Secret key used for symmetric algorithms (`HS256`, etc.). |
| `Issuer` | `string` | Token issuer (`iss`) added on creation and required during verification (when non-empty). |
| `Audience` | `string` | Token audience (`aud`) added on creation and required during verification (when non-empty). |
| `TokenExpiration` | `Integer` | Lifetime of newly issued tokens in minutes (default `60`). |
| `ClockSkewTolerance` | `Integer` | Clock skew tolerance in seconds when checking `exp`/`nbf` (default `30`). |
| `MaxTokenSize` | `Integer` | Maximum allowed token size in bytes (default `8192`; `16384` for `ML-DSA`). |
| `AllowedAlgorithms` | `TArray<string>` | List of allowed algorithm names (recommended to set via `SetAllowedJwtAlgorithms`). |
| `DefaultSigningKid` | `string` | Default key ID (`kid`) used by `CreateToken` for asymmetric signing. |
| `DefaultSigningAlg` | `TGSecJwtAlg` | Default asymmetric signing algorithm associated with `DefaultSigningKid`. |
| `EnableRfc9964Jwt` | `Boolean` | Enables RFC 9964 profiles (e.g., `ML-DSA` / JWK `kty: "AKP"`). |
| `EnforceJtiReplay` | `Boolean` | Enforces protection against reusing the same `jti` identifier (anti-replay). |
| `MaxValidationAttempts` | `Integer` | Maximum failed validation attempts per `ClientId` within the time window (rate limiting). |
| `ValidationWindowMinutes` | `Integer` | Length of the time window (in minutes) for counting validation attempts. |
| `EnableSecurityLogging` | `Boolean` | Enables logging of JWT security events to `GLogger`. |
| `RevocationStorePath` | `string` | File path used to persist the revoked tokens list. |

---

## 6. Available Functions and Procedures (`TJWTManager` and `TJWTToken`)

### Token Creation, Key and Algorithm Configuration (`TJWTManager`)
- `SetAllowedJwtAlgorithms(const AAlgorithms: array of TGSecJwtAlg)` — sets the list of allowed algorithms using the enum (`jaHS256`, `jaES256`, `jaEdDSA`, `jaRS256`, `jaMLDSA44`, `jaMLDSA65`, `jaMLDSA87`).
- `GenerateAndAddAsymmetricKey(const AKid: string; AAlg: TGSecJwtAlg; out AError: string; ASetAsDefault: Boolean = True): Boolean` — generates a key pair via OpenSSL, registers it under `AKid`, and optionally sets it as the default signing key.
- `AddAsymmetricKey(const AKid: string; AAlg: TGSecJwtAlg; const APublicKeyPem: string; const APrivateKeyPem: string = '')` — registers an existing PEM key pair (or public key only for verification).
- `AddMlDsaAkpJwk(const AKid: string; const AJwkJson: string; out AError: string): Boolean` — imports an `ML-DSA` key from JWK format (`kty: "AKP"`).
- `CreateToken(const Subject: string; const CustomClaims: TJSONObject = nil; const JwtId: string = ''): string` — creates a signed JWT token (using the default asymmetric key if `DefaultSigningKid` is set, otherwise `HS256`).
- `CreateAsymmetricOrRfc9964Token(const AKid, APayloadJson: string; out AError: string): string` — signs the provided raw JSON payload with the specified asymmetric key `AKid`.

### Extraction, Verification, and Refreshing (`TJWTManager`)
- `ExtractTokenFromAuthHeader(const AuthHeader: string): string` — extracts the token from the `Authorization: Bearer <token>` header.
- `ValidateToken(const Token: string; out JWT: TJWTToken): Boolean` (plus overload with `ClientId`) — full verification of the signature (symmetric and asymmetric), header, `exp`/`nbf`/`iss`/`aud`, attempt rate limit, and revocations.
- `ValidateAsymmetricOrRfc9964Token(const AToken: string; out AResult: TGSecJwtVerifyResult): Boolean` — asymmetric / RFC 9964 verification returning a `TGSecJwtVerifyResult` record.
- `RefreshToken(const Token: string; out NewToken: string): Boolean` (plus overload with `ClientId`) — verifies a valid token and issues a new one with a refreshed expiration time.
- `ClearValidationHistory` — clears the validation attempt history (rate limiting).

### Token Revocation (`TJWTManager`)
- `RevokeToken(const Token: string)` — revokes a specific token.
- `RevokeTokenByJti(const AJti: string; AExpiresAt: TDateTime = 0)` — revokes a token by its `jti`.
- `IsTokenRevoked(const Token: string): Boolean` — checks whether a token has been revoked.
- `IsJtiRevoked(const AJti: string): Boolean` — checks whether a `jti` is in the revocation list.
- `PruneExpiredRevocations` — removes expired entries from the revocation list.
- `SetRevocationStorePath(const APath: string)`, `SaveRevocationsToFile(const APath: string)`, `LoadRevocationsFromFile(const APath: string)` — saves and loads the revocation list from a file.

### Reading a Verified Token (`TJWTToken`)
- `Subject` (`string`) — value of the `sub` claim.
- `Issuer` (`string`) — value of the `iss` claim.
- `Audience` (`string`) — value of the `aud` claim.
- `JwtId` (`string`) — value of the `jti` claim.
- `IssuedAt`, `NotBefore`, `ExpirationTime` (`TDateTime`) — `iat`, `nbf`, `exp` timestamps.
- `IsValid` (`Boolean`), `LastError` (`TJWTError`), `ErrorMessage` (`string`) — validation status and error code/description (`jeNone`, `jeInvalidFormat`, `jeInvalidSignature`, `jeExpiredToken`, `jeInvalidIssuer`, `jeInvalidAudience`, `jeNotYetValid`, `jeInvalidAlgorithm`, `jeTokenRevoked`, etc.).
- `GetClaim(const Name: string): string` — reads any custom claim from the payload (e.g., `JwtObj.GetClaim('role')`).
- `Decoded`, `HeaderDecoded` (`TJSONObject`) — parsed JSON objects for the payload and header.
- `Clear`, `SecureClear` — clears token data from memory.
