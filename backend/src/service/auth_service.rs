use crate::audit::NewAudit;
use crate::config::MailMode;
use crate::domain::{User, UserStatus};
use crate::error::AppError;
use crate::repository;
use crate::security::password::{hash_password, validate_password};
use crate::service::token_service::{issue_token, reset_link};
use crate::state::AppState;
use chrono::{Duration, Utc};
use serde_json::json;
use uuid::Uuid;

/// Performs the forgot-password work asynchronously. The HTTP handler always returns 204
/// before this runs, so timing does not reveal whether the email exists.
pub fn spawn_forgot_password(state: AppState, email: String, ip: Option<String>) {
    tokio::spawn(async move {
        let normalized = email.trim().to_ascii_lowercase();
        // Cooldown: at most one email per address per 60 seconds (silent).
        if state
            .rate_limiter
            .check(
                &format!("mail-cooldown:{normalized}"),
                1,
                std::time::Duration::from_secs(60),
            )
            .is_err()
        {
            return;
        }
        let user = match sqlx::query_as::<_, User>(
            "select * from users where lower(email) = lower($1) limit 1",
        )
        .bind(&email)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(u)) => u,
            Ok(None) => return,
            Err(err) => {
                tracing::error!(error = %err, "forgot-password lookup failed");
                return;
            }
        };
        match user.status {
            UserStatus::Disabled => return,
            UserStatus::Active => {
                let ttl = Duration::minutes(state.config.reset_token_minutes);
                let token = match issue_token(&state.pool, user.id, ttl).await {
                    Ok(t) => t,
                    Err(err) => {
                        tracing::error!(error = %err, "failed to issue reset token");
                        return;
                    }
                };
                let link = reset_link(&state.config.app_frontend_url, &token);
                state
                    .audit
                    .log_best_effort(
                        NewAudit::action("PASSWORD_RESET_REQUESTED")
                            .actor(Some(user.id), Some(&user.email))
                            .entity("USER", user.id)
                            .details(json!({"channel": "email"}))
                            .ip(ip.clone()),
                    )
                    .await;
                if let Err(err) = state
                    .mail
                    .send_password_reset(
                        &user.email,
                        &user.full_name,
                        &link,
                        state.config.reset_token_minutes,
                    )
                    .await
                {
                    tracing::warn!(error = %err, "password reset email failed");
                    state
                        .audit
                        .log_best_effort(
                            NewAudit::action("MAIL_SEND_FAILED")
                                .actor(Some(user.id), Some(&user.email))
                                .entity("USER", user.id)
                                .details(json!({"kind": "PASSWORD_RESET"}))
                                .ip(ip),
                        )
                        .await;
                }
            }
            UserStatus::Invited => {
                // Re-send the invitation with a fresh invitation token.
                let ttl = Duration::hours(state.config.invite_token_hours);
                let token = match issue_token(&state.pool, user.id, ttl).await {
                    Ok(t) => t,
                    Err(err) => {
                        tracing::error!(error = %err, "failed to issue invitation token");
                        return;
                    }
                };
                let link = reset_link(&state.config.app_frontend_url, &token);
                state
                    .audit
                    .log_best_effort(
                        NewAudit::action("PASSWORD_RESET_REQUESTED")
                            .actor(Some(user.id), Some(&user.email))
                            .entity("USER", user.id)
                            .details(json!({"channel": "email", "kind": "INVITATION_RESEND"}))
                            .ip(ip.clone()),
                    )
                    .await;
                if let Err(err) = state
                    .mail
                    .send_invitation(
                        &user.email,
                        &user.full_name,
                        "An administrator",
                        user.role.as_str(),
                        &link,
                        state.config.invite_token_hours,
                    )
                    .await
                {
                    tracing::warn!(error = %err, "invitation resend email failed");
                    state
                        .audit
                        .log_best_effort(
                            NewAudit::action("MAIL_SEND_FAILED")
                                .actor(Some(user.id), Some(&user.email))
                                .entity("USER", user.id)
                                .details(json!({"kind": "INVITATION_RESEND"}))
                                .ip(ip),
                        )
                        .await;
                }
            }
        }
    });
}

/// Generic error for wrong, expired, used or disabled-account reset attempts.
fn invalid_token_error() -> AppError {
    AppError::bad_request_code("This link is invalid or has expired", "INVALID_RESET_TOKEN")
}

pub async fn reset_password(
    state: &AppState,
    token: &str,
    new_password: &str,
    ip: Option<String>,
) -> Result<(), AppError> {
    let token = token.trim();
    if token.is_empty() || token.len() > 200 {
        audit_reset_failed(state, None, ip).await;
        return Err(invalid_token_error());
    }
    let hash = crate::service::token_service::hash_raw_token(token);
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "select id, user_id, expires_at, used_at from password_reset_tokens where token_hash = $1 for update",
    )
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await.ok();
        audit_reset_failed(state, None, ip).await;
        return Err(invalid_token_error());
    };
    let token_id: Uuid = sqlx::Row::try_get(&row, "id")?;
    let user_id: Uuid = sqlx::Row::try_get(&row, "user_id")?;
    let used_at: Option<chrono::DateTime<Utc>> = sqlx::Row::try_get(&row, "used_at")?;
    let expires_at: chrono::DateTime<Utc> = sqlx::Row::try_get(&row, "expires_at")?;
    if used_at.is_some() || expires_at <= Utc::now() {
        tx.rollback().await.ok();
        audit_reset_failed(state, Some(user_id), ip).await;
        return Err(invalid_token_error());
    }
    let user = sqlx::query_as::<_, User>("select * from users where id = $1 for update")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(user) = user else {
        tx.rollback().await.ok();
        audit_reset_failed(state, Some(user_id), ip).await;
        return Err(invalid_token_error());
    };
    if user.status == UserStatus::Disabled {
        tx.rollback().await.ok();
        audit_reset_failed(state, Some(user_id), ip).await;
        return Err(invalid_token_error());
    }
    if let Err(err) = validate_password(new_password, &user.email) {
        tx.rollback().await.ok();
        return Err(err);
    }
    let password_hash = hash_password(new_password)?;
    let was_invited = user.status == UserStatus::Invited;
    let new_status = if was_invited {
        UserStatus::Active
    } else {
        UserStatus::Active
    };
    sqlx::query(
        "update users set password_hash = $1, status = $2, failed_login_count = 0, locked_until = null where id = $3",
    )
    .bind(&password_hash)
    .bind(new_status)
    .bind(user.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("update password_reset_tokens set used_at = now() where id = $1")
        .bind(token_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("update password_reset_tokens set used_at = now() where user_id = $1 and used_at is null")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    if was_invited {
        state
            .audit
            .log(
                NewAudit::action("INVITATION_ACCEPTED")
                    .actor(Some(user.id), Some(&user.email))
                    .entity("USER", user.id)
                    .details(json!({"role": user.role.as_str()}))
                    .ip(ip.clone()),
            )
            .await?;
    }
    state
        .audit
        .log(
            NewAudit::action("PASSWORD_RESET_COMPLETED")
                .actor(Some(user.id), Some(&user.email))
                .entity("USER", user.id)
                .details(json!({"accountActivated": was_invited}))
                .ip(ip),
        )
        .await?;
    Ok(())
}

async fn audit_reset_failed(state: &AppState, user_id: Option<Uuid>, ip: Option<String>) {
    state
        .audit
        .log_best_effort(
            NewAudit::action("PASSWORD_RESET_FAILED")
                .actor(user_id, None)
                .details(json!({}))
                .ip(ip),
        )
        .await;
}

pub fn is_log_mode(state: &AppState) -> bool {
    state.config.mail_mode == MailMode::Log
}

pub async fn bootstrap_admin(state: &AppState) -> Result<bool, sqlx::Error> {
    let row = sqlx::query("select count(*)::bigint as c from users")
        .fetch_one(&state.pool)
        .await?;
    let count: i64 = sqlx::Row::try_get(&row, "c")?;
    if count > 0 {
        return Ok(false);
    }
    let Some(email) = state.config.admin_email.as_deref() else {
        return Ok(false);
    };
    let Some(password) = state.config.admin_password.as_deref() else {
        return Ok(false);
    };
    let hash = match hash_password(password) {
        Ok(h) => h,
        Err(_) => {
            tracing::error!("bootstrap admin password hashing failed");
            return Ok(false);
        }
    };
    let existing = sqlx::query("select id from users where lower(email) = lower($1)")
        .bind(email)
        .fetch_optional(&state.pool)
        .await?;
    if existing.is_some() {
        return Ok(false);
    }
    sqlx::query(
        "insert into users (email, password_hash, full_name, role, status) values ($1, $2, $3, 'ADMIN', 'ACTIVE')",
    )
    .bind(email)
    .bind(hash)
    .bind("Administrator")
    .execute(&state.pool)
    .await?;
    let _ = repository::find_user_by_identifier(&state.pool, email).await?;
    Ok(true)
}
