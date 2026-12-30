# Infosec backend (Rust, Axum + SQLx)

Secure document management backend for legal and investigation documents. It implements every
endpoint in `../docs/API_CONTRACT.md` under `/api`, uses PostgreSQL (Supabase) through SQLx with
bound parameters only, encrypts every stored file with the application-layer **IVE1** format,
and writes an append-only, hash-chained audit entry for security-relevant actions.

## Requirements

- Rust stable (developed with rustc/cargo 1.100.1) and Cargo.
- A Supabase project with `../sql/infosec_supabase.sql` already run **once** in the SQL Editor
  on an empty project (the script creates tables, triggers, functions, RLS and the private
  `documents` storage bucket). Do not run it twice and do not edit it from the backend.
- The backend connects with `DATABASE_URL` (Supabase Session pooler, port 5432,
  `sslmode=require`). The backend uses the Supabase **secret** key for Storage; the publishable
  key is never used by the backend or frontend.

## Configuration

All real values live in `D:\infosec\.env` (loaded automatically from the current directory or
`../.env`; never committed, never logged, never printed). `.env.example` in the repository root
lists the variable names with empty values:

| Variable | Notes |
|---|---|
| `APP_ENV` | `dev` locally, `prod` in Kubernetes |
| `DATABASE_URL` | Supabase Session pooler connection string with `sslmode=require` |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_BUCKET` | Storage REST API; bucket is `documents` (private) |
| `JWT_SECRET` | Base64 HS256 signing key; must decode to at least 32 bytes |
| `FILE_ENCRYPTION_ACTIVE_KEY_ID` | Key id for new files, e.g. `k1` |
| `FILE_ENCRYPTION_KEY_<ID>` | Base64 of **exactly 32 random bytes** per key id (variable name uses the id uppercased, e.g. `FILE_ENCRYPTION_KEY_K1`) |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Optional first-run bootstrap admin; remove after first login |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `MAIL_FROM` | Email settings; required in `prod` |
| `MAIL_REPLY_TO` | Optional reply-to header |
| `APP_MAIL_MODE` | `smtp` (send real mail) or `log` (development only; print link instead). Defaults to `log` in dev; `prod` refuses `log` |
| `APP_FRONTEND_URL` | Frontend base URL for email links and the default CORS origin (no trailing slash; must be HTTPS in `prod`) |
| `APP_CORS_ALLOWED_ORIGINS` | Comma-separated allowed origins; wildcard `*` is refused; required in `prod` |
| `APP_RESET_TOKEN_MINUTES`, `APP_INVITE_TOKEN_HOURS` | Optional token lifetimes (defaults 30 minutes / 72 hours) |
| `APP_ACCESS_TOKEN_MINUTES` | Optional JWT lifetime (default 60 minutes; not required in `.env`) |
| `SWAGGER_ENABLED` | `false` in production (default `false` in prod, `true` in dev) |
| `APP_LEGAL_TERMS_VERSION`, `APP_LEGAL_PRIVACY_VERSION` | Current versions of the legal documents (default `1.0`) |

`APP_ENV=prod` fails startup when required values are missing or malformed (short JWT secret,
encryption key not exactly 32 bytes, missing SMTP settings, log mail mode, non-HTTPS frontend
URL, wildcard CORS, no allowed origin). Configuration errors only name the variable, never
print its value.

### Generating keys and values

Generate the JWT secret and every file-encryption key from a cryptographically secure random
source (never reuse a key or commit one):

```bash
# Linux/macOS/WSL/Git Bash
openssl rand -base64 32
```

PowerShell 7+ equivalent using the OS CSPRNG:

```powershell
$b = [byte[]]::new(32)
[System.Security.Cryptography.RandomNumberGenerator]::Fill($b)
[Convert]::ToBase64String($b)
```

Copy `../.env.example` to `../.env`, fill in the values locally, and keep the file out of Git.
`FILE_ENCRYPTION_KEY_K1` (base64 of 32 bytes) must match `FILE_ENCRYPTION_ACTIVE_KEY_ID=k1`.

### IVE1 key rotation and backup

- **Never lose the encryption keys.** The wrapped per-file data keys in Supabase can only be
  unwrapped with the matching master key. Losing every copy of a key makes every file written
  under that key id **permanently unrecoverable**, even with full Supabase access. Keep an
  offline backup of every key outside Git.
- **Rotate:** add `FILE_ENCRYPTION_KEY_K2=<new base64 32-byte key>`, change
  `FILE_ENCRYPTION_ACTIVE_KEY_ID=k2`, and **keep `FILE_ENCRYPTION_KEY_K1` configured**. New
  uploads use `k2`; existing files remain readable because each header names its `kid`. Remove
  an old key only after you have re-encrypted every file that uses it.
- Supabase also encrypts storage at rest; IVE1 is a second, independent application-layer
  encryption layer (AES-256-GCM, per-file DEK wrapped by the KEK with AAD bound to the storage
  path, 1 MiB chunks authenticated with AAD = SHA-256(header) || chunk index || last flag).
- The current `EnvKeyProvider` reads KEKs from environment variables. The `KeyProvider` trait
  isolates key lookup so an AWS KMS provider can be added later without changing the IVE1 file
  format.

## Running locally

From `D:\infosec\backend`:

```bash
cargo run
```

Startup connects to PostgreSQL, runs schema probes for every table/enum/function used by the
app (`verify_database_schema`), installs the Prometheus recorder, starts the share-expiry
scheduler, and listens on `0.0.0.0:8080`. Failure to connect or a schema mismatch stops startup
with an error. Configure `RUST_LOG` if you need different log levels; logs are structured JSON
and include the `X-Request-Id` correlation id.

### First admin bootstrap

The database starts empty. Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env` and start the
backend; if and only if the `users` table has no rows, an ACTIVE ADMIN user is created. Once
you have signed in (and accepted the legal terms), remove `ADMIN_EMAIL`/`ADMIN_PASSWORD` from
`.env` and restart. If any user already exists, bootstrap does nothing.

The account is created with the configured password directly (no password-policy check on
bootstrap), so use a strong unique password. Invites and password resets created through the
API enforce the password policy (minimum 12 characters, not the email, not a common password).

1. Create/invite users with `POST /api/users/invite` (ADMIN). In `APP_MAIL_MODE=log` the
   invitation/reset link is written to the backend log instead of being emailed; copy that link
   and set the password through `POST /api/auth/reset-password` (also used for invite links).
2. Log in with `POST /api/auth/login` (`{identifier, password}`, email or badge ID). The
   response includes `token`, `expiresAt`, `user` and `legalAccepted`.
3. Before using any protected endpoint other than `/auth/*`, `/legal/*` and `/actuator/health`,
   fetch `GET /api/legal/status` and accept the current versions with `POST /api/legal/accept`.
   Until then those endpoints return `403` with error code `LEGAL_ACCEPTANCE_REQUIRED`.

`MFA`/two-factor is stored on users but not implemented in this phase.

## Swagger UI

`GET /swagger-ui.html` and `GET /api-docs/openapi.json` are served when `SWAGGER_ENABLED` is
not `false`. Both the UI and the OpenAPI document require an `Authorization: Bearer <token>`
header from an ADMIN who has accepted the current legal versions (the JWT bearer scheme is
configured in the OpenAPI document). Because a normal browser navigation cannot add an
Authorization header, use a browser extension or local reverse proxy that injects the header,
or fetch the OpenAPI JSON with `curl` and use the Authorize button once the UI is loaded:

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api-docs/openapi.json
```

In production set `SWAGGER_ENABLED=false` (the default in `prod`), which removes the Swagger
and OpenAPI routes entirely.

## Health and metrics

- `GET /actuator/health`, `/actuator/health/liveness` — public `{"status":"UP"}`.
- `GET /actuator/health/readiness` — public; checks the database with `select 1` and returns
  `503` when unavailable.
- `GET /actuator/prometheus` — requires an ADMIN Bearer token that has accepted the current
  legal versions.
- `cargo run -- healthcheck` (or `infosec-backend healthcheck`) probes
  `http://127.0.0.1:8080/actuator/health` and exits 0/1; it is a dependency-free container
  `HEALTHCHECK` helper.

Prometheus counters/histograms are exposed as `infosec_http_requests_total` and
`infosec_http_request_duration_seconds` with `method` and `status` labels.

## Document handling and security notes

- **Allowed types:** PDF, JPEG, PNG, TXT, DOC, DOCX. The real content is checked (magic bytes
  plus `infer` cross-check, extension consistency, DOCX ZIP structure containing
  `[Content_Types].xml` and `word/document.xml`, TXT valid UTF-8 without NUL bytes), never only
  the filename or client content type.
- **Limits:** upload 50 MB (`DefaultBodyLimit` 55 MB to allow multipart overhead). Files are
  spooled to a temporary file in `std::env::temp_dir()` while hashing, then encrypted in a
  second temporary file; whole files are never held in memory. Temporary files are deleted
  when dropped.
- **Storage object names:** `{caseId}/{documentId}/v{versionNo}.ive`. Original names, titles
  and document types never appear in the storage path. Uploaded bytes are IVE1 ciphertext
  with `Content-Type: application/octet-stream` to the private bucket.
- **Version uploads:** concurrent uploads for one document are serialized with a `FOR UPDATE`
  row lock on the parent document row across number allocation, encryption, upload and insert,
  so no two uploads can target the same `v{n}.ive` path.
- **Search text:** extracted at upload time from PDF, DOCX and TXT for `documents.extracted_text`
  (used by the generated `search_vector`). **SECRET documents are never indexed by content** —
  only title and tags are searchable. Legacy `.doc` is not content-indexed. When a document is
  downgraded from SECRET to a lower classification, the current version is decrypted and its
  text is re-extracted so it becomes searchable; raising a document to SECRET clears its
  extracted text.
- **Downloads** stream the original plaintext after verifying every chunk authentication tag;
  `Content-Type` comes from the stored `mime_type`, `Content-Disposition: attachment` includes
  the stored file name, and `Cache-Control: no-store` / `X-Content-Type-Options: nosniff` are
  set. The IVE1 header/DEK is validated before a 200 response is started; a header failure
  returns an error and writes `DECRYPTION_FAILED`; a later chunk/truncation failure aborts the
  response stream and writes `DECRYPTION_FAILED`. Completed streams write `DOCUMENT_DOWNLOADED`.
- **Integrity verification:** `POST /api/documents/{id}/versions/{versionId}/verify` decrypts
  the whole object (every chunk tag must verify) and recomputes SHA-256 of the plaintext,
  returning `{valid, encryptionValid, expectedSha256, actualSha256, checkedAt}` and writing
  `INTEGRITY_VERIFIED`.
- **Access control:** all role, case-membership, classification, share and approval rules live
  in `src/security/access_policy.rs` (with unit tests) and are used by every handler and query
  filter. AUDITOR is read-only everywhere; ADMIN can edit all cases; SECRET requires lead
  officer, ADMIN, AUDITOR or EDIT membership (a share alone is not enough). Case responses
  (`documentCount`) omit SECRET documents the caller is not cleared to see. Case opens without access return `403` + `ACCESS_DENIED` audit; unknown
  documents return `404`, while classification/access denial on an accessible case returns
  `403` + audit. Role and account status are reloaded from the database on every request; the
  JWT only carries the user id/role/iat/exp.
- **Auth hardening:** BCrypt cost 12, dummy verification for unknown users to reduce timing
  leaks, account lockout for 15 minutes after 5 consecutive failed passwords, reset/invite
  tokens are 32 random bytes (only SHA-256 hash stored, single-use, previous tokens
  invalidated on reissue), password policy minimum 12 characters and common-password/email
  checks. Rate limits: login per IP 20/5 min and per identifier 10/5 min; forgot-password per
  IP 10/hour (per email 5/hour silent, 60 s email cooldown, always 204 for valid requests);
  reset per IP 20/hour and per token 5/hour. 429 responses include `Retry-After`.
- **Security headers / CORS / CSRF:** security headers are applied by middleware; CORS only
  allows configured origins; no CSRF tokens because auth is stateless Bearer JWT.
- **JWT expiry** defaults to 60 minutes (`APP_ACCESS_TOKEN_MINUTES` can override). Tokens are
  signed with HS256; `alg` must be HS256 (none/other algorithms rejected).
- **Errors:** all errors use `{timestamp, status, error, message, path, fieldErrors?, code?}`
  with no stack traces or SQL. Upload too large returns `413` with code `FILE_TOO_LARGE`.
- **Audit log:** writes go only through `AuditService` (`insert into audit_log ...`), which
  relies on the database trigger to fill id/hash fields. Actions covered include login
  success/failure, terms acceptance, uploads, downloads, shares, signatures, approval
  decisions, legal holds, password changes/resets, decryption/integrity checks and access
  denials. `GET /api/audit/verify` calls `verify_audit_chain()`. Audit details never contain
  file content, keys or secrets.
- **Dashboard recent activity** filters out audit entries tied to SECRET documents for callers
  who are not cleared (lead/ADMIN/AUDITOR/EDIT members). Audit document-id extraction validates
  the UUID shape before casting.

## Contract notes / assumptions

- Frontend approval lists need decided items too; `GET /api/approvals/pending` accepts an
  optional `status=PENDING|APPROVED|REJECTED` query (default `PENDING`; decided items are
  limited to the caller's requests/reviewer assignments or ADMIN scope).
- Creating cases is allowed for ADMIN, INVESTIGATING_OFFICER and PROSECUTOR (the contract
  does not enumerate who may create).
- `POST /api/users/invite` currently returns the created user DTO; the `emailSent` field and a
  resend-invite endpoint are planned for the email phase after confirming a contract addition.
- `GET /api/documents/{id}` returns `integrityStatus`-style data only through
  `/dashboard`; verification status is obtained from `POST .../verify` (the contract's verify
  endpoint).
- `DOC` and legacy binary formats are accepted and encrypted but not content-indexed.
- Health/liveness/readiness are public as required for Kubernetes probes.

## Tests and checks

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Unit tests cover configuration validation, IVE1 encryption (round trip for empty/1 byte/1 MiB/
1 MiB+1/10 MB, header/chunk tampering, truncation, chunk reorder, swapped storage path, wrong
key, unknown key id, key rotation), file validation (magic types, extension mismatches, UTF-8,
DOCX structure), JWT creation/validation/tampering/expiry/alg-none rejection, signature
verification (RSA PKCS#1 v1.5 SHA-256 and ECDSA P-256), `AccessPolicy` rules, password policy,
rate limiting, email template escaping/header injection, request-id handling, paging/date
filters, storage path sanitization and login lockout transitions.

The login and case-access controllers depend on PostgreSQL (Supabase); there is no local
database in this environment and `D:\infosec\.env` is not present yet, so end-to-end checks
against the live database (bootstrap admin login, file upload/download/verify, audit chain
verification, access-denial auditing) must be run once the database and `.env` are ready.

## Manual smoke test (after `.env` and schema are ready)

1. `cargo run` — confirm logs show database connection and schema probe succeeded.
2. `POST /api/auth/login` as bootstrap admin, then `POST /api/legal/accept` with the current
   legal versions from `.env.example`/config.
3. `POST /api/cases`, `POST /api/users/invite` (or reset password for an officer), create a
   case and upload a PDF via `POST /api/documents` multipart (`metadata` JSON + `file`).
4. Check the response `sha256`, download via `GET /api/documents/{id}/versions/{v}/download`
   and compare bytes, call `POST .../verify` (expect `valid=true`, `encryptionValid=true`),
   and `GET /api/audit/verify` (expect `isValid=true`).
5. Log in as a non-member and call `GET /api/cases/{id}` -> expect `403` and an
   `ACCESS_DENIED` entry in `GET /api/audit`.
6. Download the `.ive` object from the Supabase dashboard (storage bucket `documents`) and
   confirm its first four bytes are `IVE1` and the payload is not the original file.
