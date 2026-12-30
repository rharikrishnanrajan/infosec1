use crate::error::AppError;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use p256::pkcs8::DecodePublicKey as _;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::RsaPublicKey;
use sha2::{Digest, Sha256};

pub const ALG_RSA_PKCS1_SHA256: &str = "RSASSA-PKCS1-v1_5-SHA256";
pub const ALG_ECDSA_P256_SHA256: &str = "ECDSA-P256-SHA256";

pub fn normalize_algorithm(algorithm: &str) -> Option<&'static str> {
    match algorithm.trim() {
        "RSASSA-PKCS1-v1_5-SHA256" | "RSASSA-PKCS1-v1_5" | "RS256" | "SHA256withRSA" => {
            Some(ALG_RSA_PKCS1_SHA256)
        }
        "ECDSA-P256-SHA256" | "ECDSA-P256" | "ES256" => Some(ALG_ECDSA_P256_SHA256),
        _ => None,
    }
}

/// Computes the fingerprint stored for a user's public signing key: SHA-256 of the
/// trimmed UTF-8 PEM, lowercase hex.
pub fn compute_key_fingerprint(public_key_pem: &str) -> String {
    let digest = Sha256::digest(public_key_pem.trim().as_bytes());
    hex::encode(digest)
}

/// Validates that the PEM contains a supported RSA or P-256 ECDSA public key.
pub fn validate_public_key(public_key_pem: &str) -> Result<(), AppError> {
    let pem = public_key_pem.trim();
    if pem.len() > 16 * 1024 || pem.contains('\0') {
        return Err(AppError::validation("publicKeyPem", "Invalid public key"));
    }
    let rsa_ok = RsaPublicKey::from_public_key_pem(pem).is_ok();
    let ec_ok = P256VerifyingKey::from_public_key_pem(pem).is_ok();
    if rsa_ok || ec_ok {
        Ok(())
    } else {
        Err(AppError::validation(
            "publicKeyPem",
            "Public key must be an RSA or P-256 ECDSA public key in PEM format",
        ))
    }
}

/// Verifies `signature_base64` over the 32 raw bytes of the version's SHA-256 digest
/// using the caller's public key PEM. Supported algorithms are RSASSA-PKCS1-v1_5-SHA256
/// and ECDSA-P256-SHA256 (Web Crypto produces IEEE P1363 raw signatures for ECDSA).
pub fn verify_signature(
    public_key_pem: &str,
    sha256_hex: &str,
    signature_base64: &str,
    algorithm: &str,
) -> Result<(), AppError> {
    let alg = normalize_algorithm(algorithm)
        .ok_or_else(|| AppError::validation("algorithm", "Unsupported signature algorithm"))?;
    let digest_bytes = hex::decode(sha256_hex)
        .map_err(|_| AppError::validation("sha256", "Invalid stored document hash"))?;
    if digest_bytes.len() != 32 {
        return Err(AppError::validation(
            "sha256",
            "Invalid stored document hash",
        ));
    }
    let signature_bytes = STANDARD
        .decode(signature_base64.trim())
        .map_err(|_| AppError::validation("signatureBase64", "Signature must be base64"))?;
    if signature_bytes.is_empty() || signature_bytes.len() > 2048 {
        return Err(AppError::validation("signatureBase64", "Invalid signature"));
    }
    let pem = public_key_pem.trim();
    let valid = match alg {
        ALG_RSA_PKCS1_SHA256 => {
            let key = RsaPublicKey::from_public_key_pem(pem)
                .map_err(|_| AppError::validation("publicKeyPem", "Invalid RSA public key"))?;
            let verifying_key = RsaVerifyingKey::<Sha256>::new(key);
            let signature = RsaSignature::try_from(signature_bytes.as_slice())
                .map_err(|_| AppError::bad_request("Invalid signature"))?;
            verifying_key.verify(&digest_bytes, &signature).is_ok()
        }
        ALG_ECDSA_P256_SHA256 => {
            let key = P256VerifyingKey::from_public_key_pem(pem)
                .map_err(|_| AppError::validation("publicKeyPem", "Invalid ECDSA public key"))?;
            let signature = p256::ecdsa::Signature::from_slice(&signature_bytes)
                .map_err(|_| AppError::bad_request("Invalid signature"))?;
            key.verify(&digest_bytes, &signature).is_ok()
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(AppError::BadRequest {
            message: "Signature verification failed".to_string(),
            field_errors: vec![crate::error::FieldError {
                field: "signatureBase64".to_string(),
                message: "Signature does not match this document version and your public key"
                    .to_string(),
            }],
            code: Some("INVALID_SIGNATURE".to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::pkcs8::{EncodePublicKey, LineEnding};
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::RsaPrivateKey;

    #[test]
    fn rsa_pkcs1_round_trip_and_tamper() {
        let mut rng = OsRng;
        let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
        let public = RsaPublicKey::from(&private);
        let pem = public.to_public_key_pem(LineEnding::LF).unwrap();
        validate_public_key(&pem).unwrap();
        let digest = Sha256::digest(b"document contents");
        let digest_hex = hex::encode(digest);
        let signing = RsaSigningKey::<Sha256>::new(private);
        let sig = signing.sign(digest.as_slice());
        let sig_b64 = STANDARD.encode(sig.to_bytes());
        verify_signature(&pem, &digest_hex, &sig_b64, ALG_RSA_PKCS1_SHA256).unwrap();
        // Tampered digest fails.
        let other_hex = hex::encode(Sha256::digest(b"other contents"));
        assert!(verify_signature(&pem, &other_hex, &sig_b64, ALG_RSA_PKCS1_SHA256).is_err());
        // Wrong algorithm fails.
        assert!(verify_signature(&pem, &digest_hex, &sig_b64, ALG_ECDSA_P256_SHA256).is_err());
        // Unknown algorithm fails.
        assert!(verify_signature(&pem, &digest_hex, &sig_b64, "MD5").is_err());
    }

    #[test]
    fn ecdsa_p256_round_trip() {
        use p256::ecdsa::{signature::Signer as _, SigningKey};
        let signing = SigningKey::random(&mut OsRng);
        let verifying = signing.verifying_key();
        let pem = verifying.to_public_key_pem(LineEnding::LF).unwrap();
        validate_public_key(&pem).unwrap();
        let digest = Sha256::digest(b"document contents");
        let digest_hex = hex::encode(digest);
        let sig: p256::ecdsa::Signature = signing.sign(digest.as_slice());
        let sig_b64 = STANDARD.encode(sig.to_bytes());
        verify_signature(&pem, &digest_hex, &sig_b64, ALG_ECDSA_P256_SHA256).unwrap();
        let other_hex = hex::encode(Sha256::digest(b"tampered"));
        assert!(verify_signature(&pem, &other_hex, &sig_b64, ALG_ECDSA_P256_SHA256).is_err());
    }

    #[test]
    fn invalid_key_rejected() {
        assert!(validate_public_key("not a pem").is_err());
        assert!(
            validate_public_key("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
                .is_err()
        );
    }

    #[test]
    fn fingerprint_is_stable() {
        let a = compute_key_fingerprint("  PEM  ");
        let b = compute_key_fingerprint("PEM");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
