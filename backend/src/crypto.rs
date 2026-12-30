use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"IVE1";
pub const CHUNK_SIZE: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const WRAP_PREFIX: &[u8] = b"IVE1-wrap|";

/// Provides master key-encryption keys (KEKs). Implementations may later be backed by AWS KMS.
pub trait KeyProvider: Send + Sync {
    fn active_key_id(&self) -> &str;
    /// Returns the 32-byte KEK for the given key id. Callers must not log or retain it.
    fn get_key(&self, id: &str) -> Option<Zeroizing<[u8; 32]>>;
}

#[derive(Debug, Clone)]
pub struct EnvKeyProvider {
    active_key_id: String,
    keys: HashMap<String, [u8; 32]>,
}

impl EnvKeyProvider {
    pub fn new(active_key_id: impl Into<String>, keys: HashMap<String, [u8; 32]>) -> Self {
        let active_key_id = active_key_id.into().to_ascii_lowercase();
        let keys = keys
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        Self {
            active_key_id,
            keys,
        }
    }
}

impl KeyProvider for EnvKeyProvider {
    fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    fn get_key(&self, id: &str) -> Option<Zeroizing<[u8; 32]>> {
        self.keys
            .get(&id.to_ascii_lowercase())
            .map(|k| Zeroizing::new(*k))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("invalid header")]
    InvalidHeader,
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error("storage path is too long or empty")]
    InvalidStoragePath,
    #[error("key not configured")]
    UnknownKey,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("truncated file")]
    Truncated,
    #[error("header too large")]
    HeaderTooLarge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Header {
    v: u32,
    alg: String,
    kid: String,
    wdek: String,
    np: String,
    cs: usize,
}

fn wrap_key(kek: &[u8; 32], dek: &[u8; 32], storage_path: &str) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| CryptoError::InvalidHeader)?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let mut aad = Vec::with_capacity(WRAP_PREFIX.len() + storage_path.len());
    aad.extend_from_slice(WRAP_PREFIX);
    aad.extend_from_slice(storage_path.as_bytes());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: dek,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn unwrap_key(
    kek: &[u8; 32],
    wdek: &[u8],
    storage_path: &str,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if wdek.len() < 12 + 16 {
        return Err(CryptoError::InvalidHeader);
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| CryptoError::InvalidHeader)?;
    let mut aad = Vec::with_capacity(WRAP_PREFIX.len() + storage_path.len());
    aad.extend_from_slice(WRAP_PREFIX);
    aad.extend_from_slice(storage_path.as_bytes());
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&wdek[..12]),
            Payload {
                msg: &wdek[12..],
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if plaintext.len() != 32 {
        return Err(CryptoError::DecryptionFailed);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Encrypts `reader` into the IVE1 format written to `writer`, bound to `storage_path`.
/// The caller owns hashing/size accounting of the plaintext stream.
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    storage_path: &str,
    keys: &dyn KeyProvider,
) -> Result<(), CryptoError> {
    if storage_path.is_empty() || storage_path.len() > 1024 {
        return Err(CryptoError::InvalidStoragePath);
    }
    let kid = keys.active_key_id().to_string();
    let kek = keys.get_key(&kid).ok_or(CryptoError::UnknownKey)?;
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(dek.as_mut());
    let wdek = wrap_key(&kek, &dek, storage_path)?;
    let mut np = [0u8; 8];
    OsRng.fill_bytes(&mut np);

    let header = Header {
        v: 1,
        alg: "AES-256-GCM".to_string(),
        kid,
        wdek: STANDARD.encode(wdek),
        np: STANDARD.encode(np),
        cs: CHUNK_SIZE,
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|_| CryptoError::InvalidHeader)?;
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err(CryptoError::HeaderTooLarge);
    }
    writer.write_all(MAGIC)?;
    writer.write_all(&(header_bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&header_bytes)?;

    let header_hash = Sha256::digest(&header_bytes);
    let cipher = Aes256Gcm::new_from_slice(&*dek).map_err(|_| CryptoError::InvalidHeader)?;

    let mut carry: Option<u8> = None;
    let mut index: u32 = 0;
    loop {
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut filled = 0usize;
        if let Some(b) = carry.take() {
            buf[0] = b;
            filled = 1;
        }
        while filled < CHUNK_SIZE {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(CryptoError::Io(e)),
            }
        }
        if filled == 0 {
            // Empty plaintext: one final empty chunk.
            if index != 0 {
                return Err(CryptoError::InvalidHeader);
            }
            encrypt_chunk(&cipher, &np, &header_hash, index, true, &[], writer)?;
            break;
        }
        let mut probe = [0u8; 1];
        let last = loop {
            match reader.read(&mut probe) {
                Ok(0) => break true,
                Ok(_) => break false,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(CryptoError::Io(e)),
            }
        };
        if !last {
            carry = Some(probe[0]);
        }
        encrypt_chunk(
            &cipher,
            &np,
            &header_hash,
            index,
            last,
            &buf[..filled],
            writer,
        )?;
        if last {
            break;
        }
        index = index.checked_add(1).ok_or(CryptoError::InvalidHeader)?;
    }
    writer.flush()?;
    Ok(())
}

fn chunk_nonce(np: &[u8; 8], index: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(np);
    nonce[8..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn chunk_aad(header_hash: &[u8], index: u32, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + 4 + 1);
    aad.extend_from_slice(header_hash);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(if last { 1 } else { 0 });
    aad
}

fn encrypt_chunk<W: Write>(
    cipher: &Aes256Gcm,
    np: &[u8; 8],
    header_hash: &[u8],
    index: u32,
    last: bool,
    plaintext: &[u8],
    writer: &mut W,
) -> Result<(), CryptoError> {
    let nonce = chunk_nonce(np, index);
    let aad = chunk_aad(header_hash, index, last);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    writer.write_all(&ciphertext)?;
    Ok(())
}

fn read_exact_or_eof<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    already: usize,
) -> Result<usize, CryptoError> {
    let mut filled = already;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CryptoError::Io(e)),
        }
    }
    Ok(filled)
}

/// Parses the IVE1 header and unwraps the per-file DEK. The returned reader yields
/// plaintext only after each chunk's authentication tag has been verified.
pub fn decrypt_reader<R: Read>(
    reader: R,
    storage_path: &str,
    keys: &dyn KeyProvider,
) -> Result<IveDecryptReader<R>, CryptoError> {
    if storage_path.is_empty() || storage_path.len() > 1024 {
        return Err(CryptoError::InvalidStoragePath);
    }
    let mut reader = reader;
    let mut magic = [0u8; 4];
    read_exact_or_eof(&mut reader, &mut magic, 0)?;
    if &magic != MAGIC {
        return Err(CryptoError::InvalidHeader);
    }
    let mut len_bytes = [0u8; 4];
    read_exact_or_eof(&mut reader, &mut len_bytes, 0)?;
    let header_len = u32::from_be_bytes(len_bytes) as usize;
    if header_len == 0 {
        return Err(CryptoError::InvalidHeader);
    }
    if header_len > MAX_HEADER_BYTES {
        return Err(CryptoError::HeaderTooLarge);
    }
    let mut header_bytes = vec![0u8; header_len];
    let got = read_exact_or_eof(&mut reader, &mut header_bytes, 0)?;
    if got != header_len {
        return Err(CryptoError::Truncated);
    }
    let header: Header =
        serde_json::from_slice(&header_bytes).map_err(|_| CryptoError::InvalidHeader)?;
    if header.v != 1 {
        return Err(CryptoError::UnsupportedVersion);
    }
    if header.alg != "AES-256-GCM" {
        return Err(CryptoError::InvalidHeader);
    }
    if header.cs == 0 || header.cs > 16 * 1024 * 1024 {
        return Err(CryptoError::InvalidHeader);
    }
    let np_vec = STANDARD
        .decode(&header.np)
        .map_err(|_| CryptoError::InvalidHeader)?;
    if np_vec.len() != 8 {
        return Err(CryptoError::InvalidHeader);
    }
    let mut np = [0u8; 8];
    np.copy_from_slice(&np_vec);
    let wdek = STANDARD
        .decode(&header.wdek)
        .map_err(|_| CryptoError::InvalidHeader)?;
    let kek = keys.get_key(&header.kid).ok_or(CryptoError::UnknownKey)?;
    let dek = unwrap_key(&kek, &wdek, storage_path)?;
    let cipher = Aes256Gcm::new_from_slice(&*dek).map_err(|_| CryptoError::InvalidHeader)?;
    let header_hash = Sha256::digest(&header_bytes).to_vec();

    Ok(IveDecryptReader {
        reader,
        cipher,
        np,
        header_hash,
        cs: header.cs,
        index: 0,
        pending: None,
        finished: false,
        plaintext: Vec::new(),
        plaintext_pos: 0,
    })
}

pub struct IveDecryptReader<R: Read> {
    reader: R,
    cipher: Aes256Gcm,
    np: [u8; 8],
    header_hash: Vec<u8>,
    cs: usize,
    index: u32,
    pending: Option<u8>,
    finished: bool,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
}

impl<R: Read> IveDecryptReader<R> {
    fn next_chunk(&mut self) -> Result<bool, CryptoError> {
        if self.finished {
            return Ok(false);
        }
        let enc_len = self.cs + 16;
        let mut enc = vec![0u8; enc_len];
        let mut filled = 0usize;
        if let Some(b) = self.pending.take() {
            enc[0] = b;
            filled = 1;
        }
        filled = read_exact_or_eof(&mut self.reader, &mut enc, filled)?;
        if filled == 0 {
            return Err(CryptoError::Truncated);
        }
        if filled < 16 {
            return Err(CryptoError::Truncated);
        }
        let last = if filled == enc_len {
            let mut probe = [0u8; 1];
            loop {
                match self.reader.read(&mut probe) {
                    Ok(0) => break true,
                    Ok(_) => {
                        self.pending = Some(probe[0]);
                        break false;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(CryptoError::Io(e)),
                }
            }
        } else {
            true
        };
        let nonce = chunk_nonce(&self.np, self.index);
        let aad = chunk_aad(&self.header_hash, self.index, last);
        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &enc[..filled],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        self.index = self
            .index
            .checked_add(1)
            .ok_or(CryptoError::InvalidHeader)?;
        if last {
            self.finished = true;
        }
        self.plaintext = plaintext;
        self.plaintext_pos = 0;
        Ok(true)
    }
}

impl<R: Read> Read for IveDecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.plaintext_pos < self.plaintext.len() {
                let available = self.plaintext.len() - self.plaintext_pos;
                let take = available.min(buf.len());
                buf[..take].copy_from_slice(
                    &self.plaintext[self.plaintext_pos..self.plaintext_pos + take],
                );
                self.plaintext_pos += take;
                return Ok(take);
            }
            if self.finished {
                return Ok(0);
            }
            match self.next_chunk() {
                Ok(true) => continue,
                Ok(false) => return Ok(0),
                Err(e) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                }
            }
        }
    }
}

/// Decrypts a complete IVE1 stream into `writer`, returning the number of plaintext bytes.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    storage_path: &str,
    keys: &dyn KeyProvider,
) -> Result<u64, CryptoError> {
    let mut decrypt = decrypt_reader(reader, storage_path, keys)?;
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = decrypt.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total += n as u64;
    }
    writer.flush()?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn provider(active: &str, keys: &[(&str, u8)]) -> EnvKeyProvider {
        let map: HashMap<String, [u8; 32]> = keys
            .iter()
            .map(|(id, fill)| (id.to_string(), [*fill; 32]))
            .collect();
        EnvKeyProvider::new(active, map)
    }

    fn encrypt(data: &[u8], path: &str, keys: &dyn KeyProvider) -> Vec<u8> {
        let mut out = Vec::new();
        let mut input = Cursor::new(data);
        encrypt_stream(&mut input, &mut out, path, keys).expect("encrypt");
        out
    }

    fn decrypt(data: &[u8], path: &str, keys: &dyn KeyProvider) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        let mut input = Cursor::new(data);
        decrypt_stream(&mut input, &mut out, path, keys)?;
        Ok(out)
    }

    #[test]
    fn round_trip_sizes() {
        let keys = provider("k1", &[("k1", 1)]);
        let path = "case/doc/v1.ive";
        for size in [
            0usize,
            1,
            1024,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            10 * 1024 * 1024,
        ] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let enc = encrypt(&data, path, &keys);
            assert!(enc.starts_with(b"IVE1"));
            assert_ne!(enc, data);
            let dec = decrypt(&enc, path, &keys).expect("decrypt");
            assert_eq!(dec.len(), data.len());
            assert_eq!(dec, data, "size {size}");
        }
    }

    #[test]
    fn tampering_header_fails() {
        let keys = provider("k1", &[("k1", 1)]);
        let data = b"hello world".repeat(100);
        let enc = encrypt(&data, "p", &keys);
        // Flip a byte inside the JSON header (after magic+length).
        let mut tampered = enc.clone();
        tampered[10] ^= 0x01;
        assert!(decrypt(&tampered, "p", &keys).is_err());
        // Flip a byte in header length.
        let mut tampered = enc.clone();
        tampered[5] ^= 0x01;
        assert!(decrypt(&tampered, "p", &keys).is_err());
    }

    #[test]
    fn tampering_chunk_fails() {
        let keys = provider("k1", &[("k1", 1)]);
        let data = b"confidential".repeat(1000);
        let enc = encrypt(&data, "p", &keys);
        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(decrypt(&tampered, "p", &keys).is_err());
        let mut tampered = enc.clone();
        let pos = tampered.len() - 100;
        tampered[pos] ^= 0x01;
        assert!(decrypt(&tampered, "p", &keys).is_err());
    }

    #[test]
    fn truncation_fails() {
        let keys = provider("k1", &[("k1", 1)]);
        let data = vec![9u8; CHUNK_SIZE + 500];
        let enc = encrypt(&data, "p", &keys);
        for cut in [1usize, 8, 16, 17, 1000] {
            let truncated = &enc[..enc.len() - cut];
            assert!(decrypt(truncated, "p", &keys).is_err(), "cut {cut}");
        }
        // Header only, no chunks.
        let header_len = u32::from_be_bytes([enc[4], enc[5], enc[6], enc[7]]) as usize;
        let header_only = &enc[..8 + header_len];
        assert!(decrypt(header_only, "p", &keys).is_err());
    }

    #[test]
    fn reordered_chunks_fail() {
        let keys = provider("k1", &[("k1", 1)]);
        let data = vec![3u8; CHUNK_SIZE * 2];
        let enc = encrypt(&data, "p", &keys);
        let header_len = u32::from_be_bytes([enc[4], enc[5], enc[6], enc[7]]) as usize;
        let start = 8 + header_len;
        let chunk_len = CHUNK_SIZE + 16;
        let mut reordered = Vec::new();
        reordered.extend_from_slice(&enc[..start]);
        reordered.extend_from_slice(&enc[start + chunk_len..start + 2 * chunk_len]);
        reordered.extend_from_slice(&enc[start..start + chunk_len]);
        assert!(decrypt(&reordered, "p", &keys).is_err());
    }

    #[test]
    fn swapped_storage_path_fails() {
        let keys = provider("k1", &[("k1", 1)]);
        let enc = encrypt(b"data", "case/a/v1.ive", &keys);
        assert!(decrypt(&enc, "case/b/v1.ive", &keys).is_err());
    }

    #[test]
    fn wrong_key_and_unknown_key_fail() {
        let enc = encrypt(b"data", "p", &provider("k1", &[("k1", 1)]));
        let wrong = provider("k1", &[("k1", 2)]);
        assert!(matches!(
            decrypt(&enc, "p", &wrong),
            Err(CryptoError::DecryptionFailed)
        ));
        let unknown = provider("k2", &[("k2", 3)]);
        assert!(matches!(
            decrypt(&enc, "p", &unknown),
            Err(CryptoError::UnknownKey)
        ));
    }

    #[test]
    fn key_rotation_keeps_old_files_readable() {
        let old = provider("k1", &[("k1", 1)]);
        let enc = encrypt(b"old file", "p", &old);
        let rotated = provider("k2", &[("k1", 1), ("k2", 2)]);
        assert_eq!(decrypt(&enc, "p", &rotated).expect("readable"), b"old file");
        let new_enc = encrypt(b"new file", "p", &rotated);
        // New files use k2; a provider without k2 cannot read them.
        let only_old = provider("k1", &[("k1", 1)]);
        assert!(matches!(
            decrypt(&new_enc, "p", &only_old),
            Err(CryptoError::UnknownKey)
        ));
    }
}
