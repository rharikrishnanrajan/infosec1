use async_trait::async_trait;
use futures_util::StreamExt;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("object not found")]
    NotFound,
    #[error("storage request failed: {0}")]
    Http(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<reqwest::Error> for StorageError {
    fn from(err: reqwest::Error) -> Self {
        StorageError::Http(err.to_string())
    }
}

/// Private object storage. Paths are opaque keys like `{caseId}/{documentId}/v{n}.ive`.
#[async_trait]
pub trait Storage: Send + Sync {
    async fn upload_file(&self, path: &str, local_file: &Path) -> Result<(), StorageError>;
    async fn download_to_file(&self, path: &str, local_file: &Path) -> Result<(), StorageError>;
    async fn delete(&self, path: &str) -> Result<(), StorageError>;
}

pub struct SupabaseStorage {
    client: reqwest::Client,
    base_url: String,
    secret_key: String,
    bucket: String,
}

impl SupabaseStorage {
    pub fn new(
        base_url: impl Into<String>,
        secret_key: impl Into<String>,
        bucket: impl Into<String>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            secret_key: secret_key.into(),
            bucket: bucket.into(),
        }
    }

    fn object_url(&self, path: &str) -> String {
        let encoded: Vec<String> = path
            .split('/')
            .map(|segment| urlencode_segment(segment))
            .collect();
        format!(
            "{}/storage/v1/object/{}/{}",
            self.base_url,
            urlencode_segment(&self.bucket),
            encoded.join("/")
        )
    }
}

fn urlencode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[async_trait]
impl Storage for SupabaseStorage {
    async fn upload_file(&self, path: &str, local_file: &Path) -> Result<(), StorageError> {
        let file = tokio::fs::File::open(local_file).await?;
        let metadata = file.metadata().await?;
        let stream = ReaderStream::new(file);
        let body = reqwest::Body::wrap_stream(stream);
        let response = self
            .client
            .post(self.object_url(path))
            .bearer_auth(&self.secret_key)
            .header("apikey", &self.secret_key)
            .header("Content-Type", "application/octet-stream")
            .header("x-upsert", "false")
            .header("Content-Length", metadata.len().to_string())
            .body(body)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            tracing::error!(status = status.as_u16(), "storage upload failed");
            return Err(StorageError::Http(format!("upload failed with status {}", status.as_u16())));
        }
        Ok(())
    }

    async fn download_to_file(&self, path: &str, local_file: &Path) -> Result<(), StorageError> {
        let response = self
            .client
            .get(self.object_url(path))
            .bearer_auth(&self.secret_key)
            .header("apikey", &self.secret_key)
            .send()
            .await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound);
        }
        if !status.is_success() {
            tracing::error!(status = status.as_u16(), "storage download failed");
            return Err(StorageError::Http(format!(
                "download failed with status {}",
                status.as_u16()
            )));
        }
        let mut file = tokio::fs::File::create(local_file).await?;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok(())
    }

    async fn delete(&self, path: &str) -> Result<(), StorageError> {
        let response = self
            .client
            .delete(self.object_url(path))
            .bearer_auth(&self.secret_key)
            .header("apikey", &self.secret_key)
            .send()
            .await?;
        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        tracing::error!(status = status.as_u16(), "storage delete failed");
        Err(StorageError::Http(format!(
            "delete failed with status {}",
            status.as_u16()
        )))
    }
}

/// In-memory storage used by tests and local fakes.
#[derive(Default)]
pub struct InMemoryStorage {
    objects: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, path: &str, data: Vec<u8>) {
        if let Ok(mut map) = self.objects.lock() {
            map.insert(path.to_string(), data);
        }
    }

    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.objects.lock().ok()?.get(path).cloned()
    }

    pub fn tamper(&self, path: &str, f: impl FnOnce(&mut Vec<u8>)) -> bool {
        if let Ok(mut map) = self.objects.lock() {
            if let Some(data) = map.get_mut(path) {
                f(data);
                return true;
            }
        }
        false
    }
}

#[async_trait]
impl Storage for InMemoryStorage {
    async fn upload_file(&self, path: &str, local_file: &Path) -> Result<(), StorageError> {
        let data = tokio::fs::read(local_file).await?;
        self.put(path, data);
        Ok(())
    }

    async fn download_to_file(&self, path: &str, local_file: &Path) -> Result<(), StorageError> {
        let data = self.get(path).ok_or(StorageError::NotFound)?;
        tokio::fs::write(local_file, data).await?;
        Ok(())
    }

    async fn delete(&self, path: &str) -> Result<(), StorageError> {
        if let Ok(mut map) = self.objects.lock() {
            map.remove(path);
        }
        Ok(())
    }
}
