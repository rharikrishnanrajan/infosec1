use crate::error::AppError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

const BCRYPT_COST: u32 = 12;
pub const PASSWORD_MIN_LENGTH: usize = 12;
pub const PASSWORD_MAX_LENGTH: usize = 128;

const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "password1",
    "password123",
    "password1234",
    "123456789012",
    "1234567890123",
    "qwertyuiop12",
    "qwerty123456",
    "letmein12345",
    "welcome12345",
    "admin1234567",
    "changeme1234",
    "iloveyou1234",
    "abcdefghijkl",
    "111111111111",
    "000000000000",
    "infosec12345",
    "infosec123456",
];

static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    bcrypt::hash("infosec-dummy-password-for-timing", BCRYPT_COST).unwrap_or_else(|_| {
        "$2b$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidinva".to_string()
    })
});

pub fn hash_password(password: &str) -> Result<String, AppError> {
    bcrypt::hash(password, BCRYPT_COST).map_err(|e| {
        tracing::error!(error = %e, "password hashing failed");
        AppError::Internal
    })
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

/// Runs a BCrypt verification against a dummy hash to keep timing similar when a user
/// (or password hash) does not exist.
pub fn dummy_verify(password: &str) {
    let _ = bcrypt::verify(password, &DUMMY_HASH);
}

/// Checks the project password policy. Returns field-level validation errors.
pub fn validate_password(password: &str, email: &str) -> Result<(), AppError> {
    let mut errors = Vec::new();
    let len = password.chars().count();
    if len < PASSWORD_MIN_LENGTH {
        errors.push(crate::error::FieldError {
            field: "newPassword".to_string(),
            message: format!("Password must be at least {PASSWORD_MIN_LENGTH} characters"),
        });
    }
    if len > PASSWORD_MAX_LENGTH {
        errors.push(crate::error::FieldError {
            field: "newPassword".to_string(),
            message: format!("Password must be at most {PASSWORD_MAX_LENGTH} characters"),
        });
    }
    if password.trim().is_empty() {
        errors.push(crate::error::FieldError {
            field: "newPassword".to_string(),
            message: "Password cannot be blank".to_string(),
        });
    }
    let lower = password.to_lowercase();
    if COMMON_PASSWORDS.contains(&lower.as_str()) {
        errors.push(crate::error::FieldError {
            field: "newPassword".to_string(),
            message: "Password is too common; choose a stronger password".to_string(),
        });
    }
    if !email.trim().is_empty() && lower == email.trim().to_lowercase() {
        errors.push(crate::error::FieldError {
            field: "newPassword".to_string(),
            message: "Password cannot be the same as your email address".to_string(),
        });
    }
    if errors.is_empty() {
        Ok(())
    } else {
        let message = errors
            .first()
            .map(|e| e.message.clone())
            .unwrap_or_else(|| "Validation failed".to_string());
        Err(AppError::BadRequest {
            message,
            field_errors: errors,
            code: None,
        })
    }
}

/// Creates a random reset/invitation token. Returns `(raw_token, sha256_hex_hash)`.
pub fn generate_reset_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let raw = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_token(&raw);
    (raw, hash)
}

pub fn hash_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let hash = hash_password("Correct-Horse-Battery-99").unwrap();
        assert!(verify_password("Correct-Horse-Battery-99", &hash));
        assert!(!verify_password("wrong", &hash));
        assert!(hash.starts_with("$2"));
    }

    #[test]
    fn policy_rejects_weak_passwords() {
        assert!(validate_password("short", "a@b.com").is_err());
        assert!(validate_password("password1234", "a@b.com").is_err());
        assert!(validate_password("a@b.com", "a@b.com").is_err());
        assert!(validate_password("Correct-Horse-Battery-99", "a@b.com").is_ok());
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let (raw1, hash1) = generate_reset_token();
        let (raw2, _hash2) = generate_reset_token();
        assert_ne!(raw1, raw2);
        assert_eq!(hash1, hash_token(&raw1));
        assert_ne!(hash1, raw1);
        assert_eq!(hash1.len(), 64);
        assert_eq!(raw1.len(), 43);
    }
}
