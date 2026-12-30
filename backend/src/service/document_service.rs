use crate::config::MAX_UPLOAD_BYTES;
use crate::crypto::{self, KeyProvider};
use crate::domain::{ClassificationLevel, DocumentType};
use crate::error::AppError;
use crate::service::file_validation::{
    extract_text, sanitize_file_name, validate_plaintext_file, FileKind,
};
use crate::state::AppState;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;
use uuid::Uuid;

pub const IVE_EXTENSION: &str = "ive";

/// Object key for a version: `{caseId}/{documentId}/v{versionNo}.ive`.
/// The original file name, title and type never appear in storage paths.
pub fn storage_path(case_id: Uuid, document_id: Uuid, version_no: i32) -> String {
    format!("{case_id}/{document_id}/v{version_no}.{IVE_EXTENSION}")
}

pub struct RawSpool {
    pub temp: NamedTempFile,
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
}

pub struct ValidatedSpool {
    pub temp: NamedTempFile,
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub kind: FileKind,
    pub extracted_text: Option<String>,
}

pub struct PreparedFile {
    pub encrypted_temp: NamedTempFile,
    pub file_name: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub extracted_text: Option<String>,
}

fn temp_file(prefix: &str) -> Result<NamedTempFile, AppError> {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(std::env::temp_dir())
        .map_err(|e| {
            tracing::error!(error = %e, "failed to create temporary file");
            AppError::Internal
        })
}

/// Reads one multipart file field once, hashing the plaintext and spooling it to a
/// temporary file in `std::env::temp_dir()`. Never holds the whole file in memory.
pub async fn spool_multipart_field(
    field: &mut axum::extract::multipart::Field<'_>,
) -> Result<RawSpool, AppError> {
    let raw_name = field
        .file_name()
        .ok_or_else(|| AppError::validation("file", "File part requires a filename"))?;
    let file_name = sanitize_file_name(raw_name)?;
    let mut temp = temp_file("infosec-upload-")?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    {
        let file = temp.as_file_mut();
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|_| AppError::bad_request("Malformed multipart upload"))?
        {
            size = size.saturating_add(chunk.len() as u64);
            if size > MAX_UPLOAD_BYTES as u64 {
                return Err(AppError::PayloadTooLarge);
            }
            hasher.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.flush()?;
    }
    let sha256 = hex::encode(hasher.finalize());
    Ok(RawSpool {
        temp,
        file_name,
        sha256,
        size_bytes: size,
    })
}

/// Validates the real file content and optionally extracts searchable text.
pub fn validate_spool(
    raw: RawSpool,
    classification: ClassificationLevel,
) -> Result<ValidatedSpool, AppError> {
    let kind = validate_plaintext_file(raw.temp.path(), &raw.file_name)?;
    let index_content = classification != ClassificationLevel::Secret;
    let extracted_text = extract_text(raw.temp.path(), kind, index_content);
    Ok(ValidatedSpool {
        temp: raw.temp,
        file_name: raw.file_name,
        sha256: raw.sha256,
        size_bytes: raw.size_bytes,
        kind,
        extracted_text,
    })
}

/// Encrypts the validated plaintext temp file into a second temporary file in IVE1 format,
/// bound to `storage_path`.
pub fn encrypt_spool(
    spool: ValidatedSpool,
    storage_path: &str,
    keys: &dyn KeyProvider,
) -> Result<PreparedFile, AppError> {
    let mut encrypted = temp_file("infosec-encrypted-")?;
    {
        let mut reader = File::open(spool.temp.path())?;
        let writer = encrypted.as_file_mut();
        crypto::encrypt_stream(&mut reader, writer, storage_path, keys).map_err(|e| {
            tracing::error!(error = %e, "file encryption failed");
            AppError::Internal
        })?;
    }
    Ok(PreparedFile {
        encrypted_temp: encrypted,
        file_name: spool.file_name,
        mime_type: spool.kind.mime_type().to_string(),
        size_bytes: spool.size_bytes as i64,
        sha256: spool.sha256,
        extracted_text: spool.extracted_text,
    })
}

pub struct NewDocumentInput {
    pub document_id: Uuid,
    pub version_id: Uuid,
    pub case_id: Uuid,
    pub doc_type: DocumentType,
    pub title: String,
    pub classification: ClassificationLevel,
    pub tags: Vec<String>,
    pub retention_policy_id: Option<Uuid>,
    pub created_by: Uuid,
    pub storage_path: String,
}

/// Inserts a new document and its version 1 in one transaction and sets current_version_id.
pub async fn insert_new_document(
    state: &AppState,
    input: NewDocumentInput,
    prepared: &PreparedFile,
) -> Result<(), AppError> {
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "insert into documents (id, case_id, doc_type, title, classification, tags, extracted_text, retention_policy_id, created_by) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(input.document_id)
    .bind(input.case_id)
    .bind(input.doc_type)
    .bind(&input.title)
    .bind(input.classification)
    .bind(&input.tags)
    .bind(&prepared.extracted_text)
    .bind(input.retention_policy_id)
    .bind(input.created_by)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "insert into document_versions (id, document_id, version_no, storage_path, file_name, mime_type, size_bytes, sha256, uploaded_by) \
         values ($1, $2, 1, $3, $4, $5, $6, $7, $8)",
    )
    .bind(input.version_id)
    .bind(input.document_id)
    .bind(&input.storage_path)
    .bind(&prepared.file_name)
    .bind(&prepared.mime_type)
    .bind(prepared.size_bytes)
    .bind(&prepared.sha256)
    .bind(input.created_by)
    .execute(&mut *tx)
    .await?;
    sqlx::query("update documents set current_version_id = $1 where id = $2")
        .bind(input.version_id)
        .bind(input.document_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub struct NewVersionInput {
    pub document_id: Uuid,
    pub version_id: Uuid,
    pub version_no: i32,
    pub storage_path: String,
    pub uploaded_by: Uuid,
}

/// Inserts the next version and makes it current inside an existing transaction. The caller
/// must already hold a `FOR UPDATE` lock on the parent `documents` row so that version
/// numbers and storage paths cannot collide between concurrent uploads. A new version resets
/// approval_status.
pub async fn insert_new_version(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    input: NewVersionInput,
    prepared: &PreparedFile,
) -> Result<(), AppError> {
    let existing: i32 = sqlx::query_scalar(
        "select coalesce(max(version_no), 0) from document_versions where document_id = $1",
    )
    .bind(input.document_id)
    .fetch_one(&mut **tx)
    .await?;
    if existing + 1 != input.version_no {
        return Err(AppError::conflict(
            "A new version was uploaded at the same time; please retry",
        ));
    }
    sqlx::query(
        "insert into document_versions (id, document_id, version_no, storage_path, file_name, mime_type, size_bytes, sha256, uploaded_by) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(input.version_id)
    .bind(input.document_id)
    .bind(input.version_no)
    .bind(&input.storage_path)
    .bind(&prepared.file_name)
    .bind(&prepared.mime_type)
    .bind(prepared.size_bytes)
    .bind(&prepared.sha256)
    .bind(input.uploaded_by)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "update documents set current_version_id = $1, approval_status = 'NOT_REQUESTED', extracted_text = $2 where id = $3",
    )
    .bind(input.version_id)
    .bind(&prepared.extracted_text)
    .bind(input.document_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Decrypts a stored version to a temporary plaintext file and extracts searchable text.
/// Used when a document is downgraded from SECRET so content indexing is restored.
pub async fn extract_text_from_encrypted_version(
    state: &AppState,
    storage_path: &str,
    mime_type: &str,
) -> Result<Option<String>, AppError> {
    let Some(kind) = FileKind::from_mime(mime_type) else {
        return Ok(None);
    };
    if !kind.indexed() {
        return Ok(None);
    }
    let encrypted = fetch_encrypted_temp(state, storage_path).await?;
    let encrypted_path = encrypted.path().to_path_buf();
    let keys = state.keys.clone();
    let storage_path = storage_path.to_string();
    tokio::task::spawn_blocking(move || -> Result<Option<String>, AppError> {
        let file = File::open(&encrypted_path)?;
        let mut reader = crypto::decrypt_reader(file, &storage_path, &*keys).map_err(|err| {
            tracing::error!(error = %err, "failed to decrypt version for text extraction");
            AppError::Internal
        })?;
        let mut plaintext = temp_file("infosec-extract-")?;
        {
            let out = plaintext.as_file_mut();
            std::io::copy(&mut reader, out)?;
            out.flush()?;
        }
        Ok(extract_text(plaintext.path(), kind, true))
    })
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "text extraction task failed");
        AppError::Internal
    })?
}

pub async fn fetch_encrypted_temp(
    state: &AppState,
    storage_path: &str,
) -> Result<NamedTempFile, AppError> {
    let temp = temp_file("infosec-download-enc-")?;
    match state
        .storage
        .download_to_file(storage_path, temp.path())
        .await
    {
        Ok(()) => Ok(temp),
        Err(crate::storage::StorageError::NotFound) => {
            tracing::error!("stored object missing for version");
            Err(AppError::Internal)
        }
        Err(err) => {
            tracing::error!(error = %err, "storage download failed");
            Err(AppError::Internal)
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResult {
    pub valid: bool,
    pub encryption_valid: bool,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub checked_at: DateTime<Utc>,
}

struct HashSink(Sha256);

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decrypts the whole encrypted temp file, checks every chunk tag, and recomputes SHA-256
/// of the plaintext. Never writes plaintext to disk.
pub fn verify_encrypted_file(
    encrypted: &Path,
    storage_path: &str,
    expected_sha256: &str,
    keys: &dyn KeyProvider,
) -> VerifyResult {
    let checked_at = Utc::now();
    let ok = (|| -> Result<String, crypto::CryptoError> {
        let mut reader = File::open(encrypted)?;
        let mut sink = HashSink(Sha256::new());
        crypto::decrypt_stream(&mut reader, &mut sink, storage_path, keys)?;
        Ok(hex::encode(sink.0.finalize()))
    })();
    match ok {
        Ok(actual) => {
            let valid = actual == expected_sha256;
            VerifyResult {
                valid,
                encryption_valid: true,
                expected_sha256: expected_sha256.to_string(),
                actual_sha256: Some(actual),
                checked_at,
            }
        }
        Err(_) => VerifyResult {
            valid: false,
            encryption_valid: false,
            expected_sha256: expected_sha256.to_string(),
            actual_sha256: None,
            checked_at,
        },
    }
}

/// Decrypts an encrypted temp file into a plaintext temp file (used by tests/diagnostics;
/// downloads stream directly to the client without this step).
#[allow(dead_code)]
pub fn decrypt_to_plaintext_temp(
    encrypted: &Path,
    storage_path: &str,
    keys: &dyn KeyProvider,
) -> Result<NamedTempFile, AppError> {
    let mut out = temp_file("infosec-plain-")?;
    let mut reader = File::open(encrypted)?;
    {
        let writer = out.as_file_mut();
        crypto::decrypt_stream(&mut reader, writer, storage_path, keys).map_err(|e| {
            tracing::error!(error = %e, "decryption failed");
            AppError::bad_request("Decryption failed")
        })?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt_stream, EnvKeyProvider};
    use std::collections::HashMap;

    fn provider() -> EnvKeyProvider {
        let mut map = HashMap::new();
        map.insert("k1".to_string(), [5u8; 32]);
        EnvKeyProvider::new("k1", map)
    }

    #[test]
    fn storage_paths_have_no_original_name_or_type() {
        let case = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let doc = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let path = storage_path(case, doc, 2);
        assert_eq!(
            path,
            "11111111-1111-1111-1111-111111111111/22222222-2222-2222-2222-222222222222/v2.ive"
        );
        assert!(!path.contains("pdf"));
    }

    #[test]
    fn verify_detects_valid_tampered_and_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let keys = provider();
        let storage_path = "case/doc/v1.ive";
        let enc_path = dir.path().join("v1.ive");
        let data = b"document body for verification";
        let expected = hex::encode(Sha256::digest(data));
        {
            let mut input = std::io::Cursor::new(&data[..]);
            let mut out = File::create(&enc_path).unwrap();
            encrypt_stream(&mut input, &mut out, storage_path, &keys).unwrap();
        }
        let ok = verify_encrypted_file(&enc_path, storage_path, &expected, &keys);
        assert!(ok.valid && ok.encryption_valid);
        assert_eq!(ok.actual_sha256.as_deref(), Some(expected.as_str()));

        // Wrong expected hash.
        let wrong = verify_encrypted_file(&enc_path, storage_path, &"0".repeat(64), &keys);
        assert!(!wrong.valid && wrong.encryption_valid);

        // Tampered ciphertext.
        let mut bytes = std::fs::read(&enc_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let tampered_path = dir.path().join("tampered.ive");
        std::fs::write(&tampered_path, &bytes).unwrap();
        let tampered = verify_encrypted_file(&tampered_path, storage_path, &expected, &keys);
        assert!(!tampered.valid && !tampered.encryption_valid);

        // Truncated.
        let trunc_path = dir.path().join("trunc.ive");
        std::fs::write(&trunc_path, &bytes[..bytes.len() - 5]).unwrap();
        let truncated = verify_encrypted_file(&trunc_path, storage_path, &expected, &keys);
        assert!(!truncated.valid && !truncated.encryption_valid);

        // Swapped path.
        let swapped = verify_encrypted_file(&enc_path, "other/doc/v1.ive", &expected, &keys);
        assert!(!swapped.valid && !swapped.encryption_valid);
    }
}
