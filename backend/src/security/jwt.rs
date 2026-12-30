use crate::domain::UserRole;
use crate::error::AppError;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub role: UserRole,
    pub iat: i64,
    pub exp: i64,
}

pub fn create_token(
    secret: &[u8],
    user_id: Uuid,
    role: UserRole,
    ttl_minutes: i64,
) -> Result<(String, DateTime<Utc>), AppError> {
    let now = Utc::now();
    let expires_at = now + Duration::minutes(ttl_minutes);
    let claims = Claims {
        sub: user_id,
        role,
        iat: now.timestamp(),
        exp: expires_at.timestamp(),
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| {
        tracing::error!(error = %e, "failed to create JWT");
        AppError::Internal
    })?;
    Ok((token, expires_at))
}

pub fn decode_token(secret: &[u8], token: &str) -> Result<Claims, AppError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp", "sub", "role", "iat"]);
    validation.leeway = 0;
    validation.validate_exp = true;
    decode::<Claims>(token, &DecodingKey::from_secret(secret), &validation)
        .map(|data| data.claims)
        .map_err(|_| AppError::unauthorized("Invalid or expired token"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let secret = [3u8; 32];
        let id = Uuid::new_v4();
        let (token, expires) = create_token(&secret, id, UserRole::Prosecutor, 60).unwrap();
        assert!(expires > Utc::now());
        let claims = decode_token(&secret, &token).unwrap();
        assert_eq!(claims.sub, id);
        assert_eq!(claims.role, UserRole::Prosecutor);
    }

    #[test]
    fn wrong_secret_fails() {
        let (token, _) = create_token(&[1u8; 32], Uuid::new_v4(), UserRole::Admin, 60).unwrap();
        assert!(decode_token(&[2u8; 32], &token).is_err());
    }

    #[test]
    fn tampered_token_fails() {
        let secret = [4u8; 32];
        let (token, _) = create_token(&secret, Uuid::new_v4(), UserRole::Admin, 60).unwrap();
        let mut parts: Vec<&str> = token.split('.').collect();
        let bad_sig = format!("{}x", parts[2]);
        parts[2] = &bad_sig;
        let tampered = parts.join(".");
        assert!(decode_token(&secret, &tampered).is_err());
    }

    #[test]
    fn expired_token_fails() {
        let secret = [5u8; 32];
        let (token, _) = create_token(&secret, Uuid::new_v4(), UserRole::Admin, -1).unwrap();
        assert!(decode_token(&secret, &token).is_err());
    }

    #[test]
    fn alg_none_is_rejected() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"sub":"{}","role":"ADMIN","iat":1,"exp":9999999999}}"#,
            Uuid::new_v4()
        ));
        let token = format!("{header}.{payload}.");
        assert!(decode_token(&[7u8; 32], &token).is_err());
    }
}
