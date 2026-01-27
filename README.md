# SAP Principal Propagation POC (Java Tool + SAP Mock)

This repository contains a proof‑of‑concept (POC) implementation that simulates **SAP on‑prem principal propagation** using a **short‑lived X.509 leaf certificate** derived from a JWT user identity.

It includes:

- **Java POC Tool** (`sap-poc-tool`)
  - Generates a sample JWT (or uses a provided one)
  - Optionally validates the JWT signature and standard claims (`iss`, `aud`, `exp`)
  - Extracts the user identity (`sub`/`email`) and maps it to an SAP user id
  - Issues a short‑lived X.509 **leaf** certificate for that SAP user id
  - Signs the leaf certificate using a locally generated POC Certificate Authority (CA)
  - Sends the certificate to an endpoint in an HTTP header (default: `SSL_CLIENT_CERT`) as Base64(DER)

- **SAP Mock Server** (`sap-mock`)
  - Runs locally using Node.js/Express
  - Loads a trusted CA certificate (PEM) and verifies incoming leaf certificates
  - Validates the certificate time window
  - Extracts the SAP user id from certificate Subject (CN) and returns a JSON response

> **Note:** For a real SAP on‑prem test, SAP must expose an HTTPS endpoint with certificate-based logon/principal propagation enabled and must trust the issuing CA.

## Repository layout

```
.
├── pom.xml
├── src/main/java/org/sappoc
│   ├── App.java                 # Main entry point
│   ├── config/PocConfig.java    # POC configuration (edit for your environment)
│   ├── jwt/JwtProcessor.java    # JWT generation/validation/parsing
│   ├── cert/PocCaStore.java     # Create/load CA material (PKCS12)
│   ├── cert/CertIssuer.java     # Issue CA-signed leaf cert
│   ├── sap/SapClient.java       # HTTP client to call SAP endpoint
│   └── util/PemUtil.java        # PEM/Base64 helpers
├── sap-mock/
│   ├── server.mjs               # Mock SAP endpoint
│   └── package.json
└── (generated files)
    ├── poc-ca.p12
    ├── trusted-ca.pem
    ├── poc-jwk-private.json
    └── poc-jwks.json
```

## Prerequisites

- Java 17+
- Maven 3.8+
- Node.js 18+ (for the mock server)

## Quick start (local mock)

### 1) Build the Java tool

From the project root:

```bash
mvn -q clean package
```

### 2) Start the SAP mock server

In another terminal:

```bash
cd sap-mock
npm install
npm start
```

By default it starts on `http://localhost:3005`.

### 3) Run the Java tool

From the project root:

```bash
mvn -q exec:java -Dexec.mainClass="org.sappoc.App"
```

Expected output includes `SELF-TEST PASSED` and an HTTP 200 response from the mock.

## Configuration

Configuration is currently centralized in:

- `src/main/java/org/sappoc/config/PocConfig.java`

Edit the fields in `PocConfig` to match your environment.

### JWT settings

| Field | Description | Default |
|---|---|---|
| `validateJwt` | If `true`, verify signature + validate `iss`, `aud`, `exp` | `true` |
| `expectedIssuer` | Expected `iss` claim | `https://poc-idp.example.com` |
| `expectedAudience` | Expected `aud` claim value | `sap-gateway` |
| `jwksPath` | Where the public JWKS is written on first run | `poc-jwks.json` |
| `jwtInput` | If empty, the tool generates a sample JWT; otherwise uses this value | empty |

### Identity mapping

| Field | Description | Default |
|---|---|---|
| `sapUserClaim` | Intended mapping claim (`sub` / `email`). Current implementation maps `subject()`; see notes below. | `sub` |
| `stripEmailDomain` | `john.doe@enel.com` → `john.doe` | `true` |
| `sapUserUppercase` | `john.doe` → `JOHN.DOE` (then dots removed) | `true` |

**Current mapping behavior:** `App.mapToSapUser()` strips the email domain, uppercases, then removes dots, so `john.doe@enel.com` becomes `JOHNDOE`.

### Certificate settings

| Field | Description | Default |
|---|---|---|
| `leafCertTtl` | Leaf cert validity (short-lived recommended) | 10 minutes |
| `caKeystorePath` | PKCS12 keystore used to persist the POC CA | `poc-ca.p12` |
| `caKeystorePassword` | Password for the PKCS12 keystore | `changeit` |
| `caAlias` | Alias for the CA key/cert in the keystore | `poc-ca` |
| `subjectDnTemplate` | Subject template for the leaf cert. `%s` is replaced with SAP user id. | `CN=%s, O=ENEL-POC, C=IT` |

### SAP invocation settings

| Field | Description | Default |
|---|---|---|
| `sapUrl` | Endpoint URL to call | `http://localhost:3005/sap/mock/odata/users` |
| `certHeaderName` | Header used to propagate the leaf certificate | `SSL_CLIENT_CERT` |
| `sendCertAsPem` | If `false`, send Base64(DER) (HTTP-header safe). If `true`, send PEM (not header-safe). | `false` |
| `httpTimeoutSeconds` | HTTP timeout | 20 |

## Generated files

On first run, the tool creates or updates:

- `poc-ca.p12` — POC CA private key + CA certificate (PKCS12)
- `trusted-ca.pem` — exported CA certificate (PEM). The mock server trusts this
- `poc-jwk-private.json` — private JWK used to sign the sample JWT (POC only)
- `poc-jwks.json` — public JWKS containing the JWT verification key

> Security note: do not commit private keys to source control (`poc-ca.p12`, `poc-jwk-private.json`).

## Running against real SAP (what you need)

To test end-to-end with SAP on-prem instead of the mock server, SAP must provide:

1. An HTTPS endpoint (ICF/OData service) enabled for certificate-based logon/principal propagation
2. A trust-store configuration where the issuing CA is trusted (or SAP provides a CA signing service/sub-CA)
3. A certificate-to-user mapping rule (CN vs SAN and pattern)
4. The exact header name/format expected (commonly `SSL_CLIENT_CERT` with Base64(DER))

Once those are in place, update only:

- `sapUrl`
- `certHeaderName` (if different)
- `subjectDnTemplate` (to match the mapping rule)

## Troubleshooting

- **"invalid header value"**: You are likely sending PEM (multi-line). Keep `sendCertAsPem=false` so the tool sends Base64(DER).
- **"CA private key is null"**: Ensure `poc-jwk-private.json` exists when generating a sample JWT, or provide `jwtInput` and set `validateJwt=false`.

## License

POC / internal use.
