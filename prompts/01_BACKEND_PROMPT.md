# Prompt: Build the Infosec backend (Rust, Axum)

Paste everything below into your AI coding tool (Claude Code, Cursor, Copilot Chat or similar) with **`D:\infosec`** open as the workspace, and work only in **`D:\infosec\backend`**. Read `docs/API_CONTRACT.md` first if present (if missing, stop and ask for it before inventing endpoints): it is the exact API you must implement. Deployment (Docker, Kubernetes, Jenkins) is handled separately, so do not create those files here.

---

## Role and goal

You are a senior Rust backend engineer. Build the backend for **Infosec**, a secure document management system for legal and investigation documents (cases, evidence, versions, approvals, audit trail). Work in the Cargo project in `D:\infosec\backend`. Do the work in the steps listed under "Order of work", and make sure the project compiles and starts after each step.

## Stack and environment

- **Rust** stable, Cargo, crate `infosec-backend` in `D:\infosec\backend`.
- **axum**, **tokio**, **tower-http**, **sqlx** (Postgres, rustls, no ORM), **reqwest** (rustls), **serde**, **jsonwebtoken**, **bcrypt**, **aes-gcm**, **sha2**, **rand**, **validator**, **lettre**, **infer** (file type), **utoipa** with **utoipa-swagger-ui**, **tracing**, **metrics-exporter-prometheus**, **thiserror**. Check current compatible versions before adding. Commit `Cargo.lock`.
- The database is Supabase project `cobiuuizvfloffsapjeq`. The schema is created by `sql/infoveri_supabase.sql`, which I run by hand. Do NOT create or alter database objects and do not run migrations.
- The backend connects as the `postgres` role. The Rust (Leptos) frontend calls only this backend.

## Configuration (environment variables only; no secrets in code or Git)

All real values live in **`D:\infosec\backend\.env`** (git-ignored; never read it into the chat or output). Load it locally with `dotenvy`; Docker Compose uses `env_file`, Kubernetes a Secret. Use only the names below. Add missing names, with safe placeholders or empty values, to `backend/.env.example`. Never print, log or commit values.

| Variable | Purpose |
|---|---|
| `APP_ENV` | `dev` locally, `prod` in Kubernetes |
| `DATABASE_URL` | Supabase Session pooler string (port 5432) with `sslmode=require` |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_BUCKET` | Storage REST API (`https://cobiuuizvfloffsapjeq.supabase.co`, bucket `documents`). The backend uses only the **secret** key; the publishable key (`SUPABASE_PUBLISHABLE_KEY`, if present in `.env`) is not used by the backend. |
| `JWT_SECRET` | HS256 signing key, base64, at least 32 bytes |
| `FILE_ENCRYPTION_ACTIVE_KEY_ID` | id of the key used for new files, for example `k1` |
| `FILE_ENCRYPTION_KEY_<ID>` | one variable per key, base64 of exactly 32 random bytes, for example `FILE_ENCRYPTION_KEY_K1` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | first-run bootstrap of the first admin (the database starts empty); remove afterwards |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | email (optional in dev; log links instead) |
| `APP_FRONTEND_URL`, `APP_CORS_ALLOWED_ORIGINS` | email links and CORS (`http://localhost:5173` in dev) |
| `SWAGGER_ENABLED` | `false` in production |
| `APP_LEGAL_TERMS_VERSION`, `APP_LEGAL_PRIVACY_VERSION` | current versions of the legal documents, for example `1.0` |

Parse them once into a typed `Config` struct. Fail startup in `prod` if a required value is missing or malformed. Limit uploads to 50 MB (request body 55 MB).

## Database schema (created by `sql/infoveri_supabase.sql`, map exactly)

Enums (Postgres named enums, map with `#[derive(sqlx::Type)]` and `#[sqlx(type_name = "...")]`):
- `user_role`: ADMIN, INVESTIGATING_OFFICER, PROSECUTOR, COURT_CLERK, FORENSIC_ANALYST, AUDITOR
- `user_status`: ACTIVE, INVITED, DISABLED
- `classification_level`: PUBLIC, CONFIDENTIAL, SECRET
- `case_status`: UNDER_INVESTIGATION, CHARGE_SHEET_FILED, IN_COURT, CLOSED
- `document_type`: FIR, POLICE_REPORT, INVESTIGATION_RECORD, WITNESS_STATEMENT, CHARGE_SHEET, COURT_FILING, EVIDENCE_RECORD, FORENSIC_REPORT, LEGAL_NOTICE, JUDGMENT, MEMO, OTHER
- `access_level`: VIEW, COMMENT, UPLOAD, EDIT
- `approval_status`: NOT_REQUESTED, PENDING, APPROVED, REJECTED

Tables (all in schema `public`, ids are `uuid` with database default `gen_random_uuid()`, timestamps are `timestamptz`):

| Table | Columns |
|---|---|
| `departments` | id, name (unique), created_at |
| `users` | id, email (unique, case-insensitive), password_hash (nullable), full_name, badge_id (unique, nullable), role, department_id → departments, status (default INVITED), two_factor_enabled, signing_public_key, key_fingerprint, failed_login_count, locked_until, last_login_at, created_at, updated_at |
| `retention_policies` | id, name (unique), applies_to `document_type[]`, retention_years (nullable), keep_until_case_closed, created_at |
| `cases` | id, case_number (unique), title, description, classification, status, lead_officer_id → users, created_by → users, created_at, updated_at, closed_at |
| `case_members` | (case_id, user_id) primary key, access, added_by, added_at |
| `documents` | id, case_id → cases, doc_type, title, classification, tags `text[]`, extracted_text, approval_status, retention_policy_id, current_version_id → document_versions, created_by, created_at, updated_at, **search_vector (generated tsvector: do not map for writing)** |
| `document_versions` | id, document_id, version_no (unique per document), storage_path (unique), file_name, mime_type, size_bytes, sha256 (64 lowercase hex), signature, signed_by, signed_at, uploaded_by, uploaded_at |
| `document_shares` | id, document_id, shared_with, shared_by, access (VIEW or COMMENT only), expires_at, revoked_at, created_at |
| `document_comments` | id, document_id, user_id, body, created_at |
| `approvals` | id, document_id, version_id, requested_by, reviewer_id, status (PENDING, APPROVED or REJECTED; a comment is required when REJECTED), comment, requested_at, decided_at |
| `legal_holds` | id, document_id, reason, placed_by, placed_at, released_by, released_at (only one active hold, `released_at is null`, per document) |
| `notifications` | id, user_id, type, message, document_id, read_at, created_at |
| `password_reset_tokens` | id, user_id, token_hash (unique), expires_at, used_at, created_at |
| `audit_log` | id (bigint), occurred_at, user_id, user_email, action, entity_type, entity_id (uuid), case_id (uuid), details (jsonb), ip_address (inet), prev_hash, row_hash |

Database rules that already exist (the app must work with them, not duplicate them):
- **`audit_log` is append-only.** A trigger fills `prev_hash`, `row_hash` and `id` and blocks UPDATE, DELETE and TRUNCATE. The function `public.verify_audit_chain()` returns `(is_valid, first_broken_id)`.
- **`document_versions` content is immutable.** Only `signature`, `signed_by` and `signed_at` may be updated. Rows cannot be deleted.
- Cases and documents cannot be deleted while they have dependent records (foreign keys restrict). The app should not offer delete for cases, documents or versions.

SQLx mapping notes:
- Arrays map to `Vec<T>` (implement the array type for `document_type`), `jsonb` to `serde_json::Value`, `inet` with an `::inet` cast on insert and `host()` on read.
- Never write `search_vector`. Use bound parameters everywhere.
- Write `audit_log` only through the audit service: `insert into audit_log (user_id, user_email, action, entity_type, entity_id, case_id, details, ip_address) values ($1,$2,$3,$4,$5,$6,$7,$8::inet)`. The trigger fills the rest.

## Features to build

### 1. Authentication and authorization
- Login `POST /api/auth/login` (email or badge ID plus password). BCrypt for passwords. Reject DISABLED and INVITED users. Count failed logins; lock the account for 15 minutes after 5 failures.
- Stateless JWT (HS256, `JWT_SECRET`). Claims: user id, role. Middleware/extractor validates the token on every request.
- `GET /api/auth/me`, `POST /api/auth/forgot-password`, `POST /api/auth/reset-password`. The reset token is random, only its SHA-256 hash is stored, it expires in 30 minutes and is single-use. Do not reveal whether an email exists. For now, log the reset link to the console (email sending comes later).
- Change password and store/update the user's `signing_public_key` and `key_fingerprint` (`PUT /api/users/me`, `PUT /api/users/me/signing-key`).
- **First admin bootstrap:** on startup, if there are no users and `ADMIN_EMAIL` and `ADMIN_PASSWORD` are set, create an ACTIVE ADMIN user. Do nothing otherwise.
- Authentication as an axum extractor and role checks through `AccessPolicy` on every handler. Return JSON errors: 401 for not signed in, 403 for no permission (and write an audit entry for denied access to a case or document).
- CORS from `APP_CORS_ALLOWED_ORIGINS`. Security headers on. CSRF off (stateless JWT).
- **Legal acceptance gate:** see section 8. Login returns `legalAccepted`.

### 2. Roles and access rules (defaults, keep them in one `AccessPolicy` module)
- **ADMIN:** manages users, departments and retention policies; can see all cases.
- **AUDITOR:** read-only access to cases, documents (metadata and files), audit log and reports; no changes.
- **Case access:** a user can open a case if they are the lead officer, a row in `case_members` exists, or they are ADMIN or AUDITOR.
- **Case member access levels:** VIEW (read), COMMENT (read plus comments), UPLOAD (plus new documents and versions), EDIT (plus edit metadata, manage team, request approvals).
- **Classification gate:** PUBLIC documents need case access. CONFIDENTIAL needs case access. SECRET needs lead officer, ADMIN, AUDITOR, or EDIT-level membership.
- **Approvals:** only PROSECUTOR, COURT_CLERK or ADMIN can approve or reject.
- **Shares:** a user can read a document through an active share (not revoked, not expired) even without case access.
- Put these rules in `AccessPolicy` only, with unit tests, so they are easy to change.

### 3. REST API
Implement every endpoint in `docs/API_CONTRACT.md` exactly (paths, methods, field names, status codes, paging and error formats). If something in the contract is impossible or unwise, stop and tell me instead of changing it silently.

### 4. Document upload, encrypted storage and download (the most important flow)
- Accept PDF, JPEG, PNG, TXT, DOC and DOCX only. Check the real type with `infer` on the **plaintext** (inspect the ZIP entries for DOCX; validate TXT as UTF-8), not only the extension or the client's content type. Max 50 MB.
- **Upload pipeline:** read the multipart stream once, computing **SHA-256 of the plaintext** and its size. At the same time, encrypt it in the Infosec file format (section 7) into a temporary file in `std::env::temp_dir()` (use the `tempfile` crate so it is cleaned up on drop), then upload that encrypted file to the private Supabase bucket with `reqwest` (streaming body), the secret key, and `Content-Type: application/octet-stream`. Never keep whole files in memory.
- **Object name:** `{caseId}/{documentId}/v{versionNo}.ive`. Do **not** put the original file name, the title or the file type in the storage path. The original name stays in `document_versions.file_name` in the database.
- In one database transaction: create the `documents` row (if new) and the `document_versions` row (`sha256` and `size_bytes` describe the **original plaintext**, `storage_path` is the object name), and set `current_version_id`. Generate the document and version UUIDs in the application before the upload, so the encryption can bind to the storage path. If the database step fails after the upload, delete the uploaded object; if the upload fails, write nothing to the database.
- **Search text:** extract text for full-text search (`extracted_text`) from PDF, DOCX and TXT at upload time (`pdf-extract`, `zip` with `quick-xml`; legacy DOC is not indexed), **except for SECRET documents**, which are not indexed by content (only by title and tags). Say so in the README.
- **Download:** check access, fetch the encrypted object, **decrypt as a stream**, set `Content-Type` from `mime_type` and `Content-Disposition: attachment` with the stored `file_name`. Every chunk's authentication tag is verified before its plaintext is released; if any check fails or the file is truncated, abort the response (do not complete it) and write a `DECRYPTION_FAILED` audit entry.
- **Verify integrity** (`POST .../verify`): decrypt the whole file (this checks every authentication tag, giving `encryptionValid`), recompute SHA-256 of the plaintext and compare it with the stored `sha256` (giving `valid`). Write an audit entry with the result.
- Write an audit entry for every upload, download, share, signature, approval decision, legal hold, login success and failure, terms acceptance, and access denial. `details` holds relevant ids and the file hash, never file content, keys or secrets.

### 5. Quality
- A single `AppError` type implementing `IntoResponse` with a consistent error JSON (`timestamp`, `status`, `error`, `message`, `path`). No stack traces or SQL in responses.
- `validator` on all request DTOs. Pagination everywhere lists can grow.
- Swagger UI at `/swagger-ui.html` with JWT bearer auth configured, restricted to ADMIN, disabled when `SWAGGER_ENABLED=false`.
- Health and metrics routes: `/health`, `/health/live`, `/health/ready`, and `/metrics` (Prometheus); secure everything except health.
- Tests: unit tests for `AccessPolicy`, the SHA-256 and storage-path logic, JWT creation/validation and signature verification. Add handler or integration tests for login and a case-access check (put storage and mail behind traits and use fakes).
- Write a `README.md` with how to set the environment variables, run with `cargo run`, create the first admin, and call the API from Swagger.

### 6. Email and rate limiting
- Use `lettre` with STARTTLS. `SMTP_USERNAME` and `SMTP_FROM` are `harikrishnan290604@gmail.com`; `SMTP_PASSWORD` is a Google app password set only in `backend/.env`. Templates (text and HTML) for invite and password reset. See `05_EMAIL_SMTP_PROMPT.md`.
- Rate-limit `POST /api/auth/login`, `/api/auth/forgot-password` and `/api/auth/reset-password` per IP and per identifier (`tower_governor` or a small in-memory limiter behind a trait so it can move to Redis later). Return 429 with a `Retry-After` header.
- Limit upload and request sizes (`DefaultBodyLimit`).
- Add a request correlation ID (header `X-Request-Id`) to logs and error responses. Log in a structured way, without personal data or secrets.

### 7. File encryption (application-layer, envelope encryption)

Goal: even if someone gets full access to the Supabase Storage bucket, its backups or the service key, they see only unreadable data. Use the RustCrypto crates (`aes-gcm`, `sha2`, `OsRng`) with the formats below. **Do not invent other schemes, do not use ECB or unauthenticated modes, and do not implement your own ciphers.**

**Keys**
- **Master keys (KEKs):** 256-bit AES keys loaded from `FILE_ENCRYPTION_KEY_<ID>` (base64, exactly 32 bytes). `FILE_ENCRYPTION_ACTIVE_KEY_ID` selects the key for new files. Older keys stay configured so old files remain readable.
- **Per-file data key (DEK):** a fresh random 256-bit key from `OsRng` for every file version. It is never stored in plaintext.
- Put key access behind a `KeyProvider` trait with an `EnvKeyProvider` implementation now. The design must allow adding an `AwsKmsKeyProvider` (KMS envelope encryption with `GenerateDataKey`) later without changing the file format.
- Never log keys, DEKs or wrapped DEKs. Wipe key bytes with `zeroize`. Do not expose key ids to clients.

**File format "IVE1"** (stored object = this exact layout)
```
bytes 0-3    : ASCII "IVE1"
bytes 4-7    : header length N (unsigned 32-bit, big-endian)
next N bytes : header, UTF-8 JSON:
               {"v":1,"alg":"AES-256-GCM","kid":"<key id>",
                "wdek":"<base64 of wrapped DEK>","np":"<base64 of 8 random bytes>","cs":1048576}
rest         : chunks 0..k, each = AES-256-GCM ciphertext || 16-byte tag
```
- **Wrapped DEK (`wdek`):** `nonce(12 random bytes) || AES-256-GCM(KEK[kid], DEK)` with AAD = `"IVE1-wrap|" + storagePath`. This binds the key to the object name, so a file copied to another path will not decrypt.
- **Chunks:** the plaintext is split into `cs` = 1 MiB chunks (the last one may be shorter; an empty file still has one empty chunk). Chunk `i` uses nonce = `np` (8 bytes) followed by `i` as 4 bytes big-endian, so a nonce is never reused with the same DEK. **AAD for chunk i** = `SHA-256(header bytes)` || `i` (4 bytes) || `lastFlag` (1 byte: 1 only for the final chunk, else 0). This detects reordering, removal, truncation, and header tampering.
- **Decryption** parses the header, unwraps the DEK with the key named by `kid` (fail clearly if that key is not configured), then verifies and decrypts chunk by chunk.
- Write unit tests for: round trip (empty file, 1 byte, exactly 1 MiB, 1 MiB + 1, 10 MB), tampering with any byte of header or chunk, truncation, reordered chunks, a swapped storage path, wrong key, unknown key id, and key rotation (file written under `k1` is readable after the active key becomes `k2`).
- Document in the README: how to generate a key (`openssl rand -base64 32`, or PowerShell `[Convert]::ToBase64String((1..32 | % { Get-Random -Maximum 256 }))` is acceptable only for development; prefer a cryptographically secure generator), how to rotate (add a new key, switch the active id, keep old keys), that **losing every copy of a key makes the files that use it permanently unrecoverable** (keep an offline backup outside Git), and that Supabase also encrypts at rest, so this is a second, independent layer.

### 8. Terms and privacy acceptance
- Config: `APP_LEGAL_TERMS_VERSION`, `APP_LEGAL_PRIVACY_VERSION`. The legal texts are in `D:\infosec\legal\` (do not edit them; if missing, ask for them).
- `GET /api/legal/status`: the caller's acceptance of the **current** versions, found by looking for the latest `audit_log` entry with `action = 'TERMS_ACCEPTED'` for the user whose `details->>'termsVersion'` and `details->>'privacyVersion'` match the current versions. No database table change is needed.
- `POST /api/legal/accept`: accept only the current versions (reject others with 400). Write the audit entry through the audit service, with `details` = `{termsVersion, privacyVersion}` and the IP address.
- Enforce the gate described in `docs/API_CONTRACT.md`, in one place (an Axum middleware layer). A new version of either document means users must accept again.

## Order of work

1. **Dependencies and configuration:** Cargo dependencies, the typed `Config` (dev and prod), `backend/.env.example`, `.gitignore` entries. The app must start against the database with no schema errors.
2. **Entities and repositories** for all 14 tables, with the enum, array, jsonb and inet mappings above. A startup test must confirm every query matches the schema.
3. **Security foundation:** JWT, login, `/api/auth/me`, password reset, admin bootstrap (inactive when the admin exists), `AccessPolicy`, audit service (SQLx), global error handling, paging and error conventions, the legal gate (section 8).
4. **Users, departments, profile, cases and members.**
5. **File encryption module** (section 7) with its unit tests, **then** the storage service and the document flow (section 4): upload, versions, download, integrity verification, signing.
6. **Shares, comments, approvals, legal holds, retention policies, notifications.**
7. **Search, audit endpoints, dashboard, reports, chain of custody.**
8. **Email, rate limiting, scheduled jobs (share-expiry notices).**
9. **Tests, Swagger and README.**

After each step: run `cargo fmt --check; cargo clippy -- -D warnings; cargo test`, fix errors, and give me a short summary of what changed, what to test, and which contract endpoints now work. Stop and ask me if something in this prompt conflicts with the crate APIs, the database, or `docs/API_CONTRACT.md`, rather than guessing silently.

## Rules

- Do not modify the database schema. If you think a table, column or index is missing, list the exact change you recommend and wait.
- Do not put secrets in code, logs, tests or the README, and do not open or print `D:\infosec\backend\.env`.
- Do not write cryptography code beyond what section 7 specifies.
- Never offer endpoints that edit or delete `audit_log` rows or the content of `document_versions`.
- Keep code in clear modules: `config`, `security`, `crypto`, `domain` (entities), `repository` (SQLx queries), `service`, `web` (handlers and DTOs), `storage`, `audit`, `legal`.
- Prefer constructor injection, structs for DTOs, and small focused functions.

## Done when

- The app starts with `cargo run` and connects to Supabase.
- I can log in as the bootstrap admin, create a user and a case, upload a PDF, see its SHA-256, download it, verify its integrity, and see every step in the audit log.
- `GET /api/audit/verify` reports `is_valid = true`.
- A user without access to a case receives 403 and the denial appears in the audit log.
- `cargo fmt --check, cargo clippy -- -D warnings, cargo test` passes.
- Every endpoint in the API contract exists and behaves as described, so the Leptos frontend works against it without changes.
- A file I upload is stored in Supabase as unreadable `.ive` data (I can confirm by downloading the object from the Supabase dashboard and opening it), yet downloads through the API return the original file, and tampering with the stored object makes download and verification fail.
- A user who has not accepted the current terms and privacy versions gets `LEGAL_ACCEPTANCE_REQUIRED`, and accepting is recorded in the audit log.
