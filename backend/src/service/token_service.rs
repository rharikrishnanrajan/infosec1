use crate::error::AppError;
use crate::security::password::{generate_reset_token, hash_token};
use chrono::{Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Issues a new one-time token for the user, invalidating previous unused tokens.
/// Returns the raw token (only ever placed in the email link). Only its SHA-256 hash is stored.
pub async fn issue_token(pool: &PgPool, user_id: Uuid, ttl: Duration) -> Result<String, AppError> {
    let (raw, hash) = generate_reset_token();
    let expires_at = Utc::now() + ttl;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "update password_reset_tokens set used_at = now() where user_id = $1 and used_at is null",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "insert into password_reset_tokens (user_id, token_hash, expires_at) values ($1, $2, $3)",
    )
    .bind(user_id)
    .bind(&hash)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(raw)
}

pub fn hash_raw_token(raw: &str) -> String {
    hash_token(raw)
}

pub fn reset_link(frontend_url: &str, raw_token: &str) -> String {
    format!(
        "{}/reset-password?token={}",
        frontend_url.trim_end_matches('/'),
        raw_token
    )
}
