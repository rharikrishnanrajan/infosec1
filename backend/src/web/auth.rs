use crate::audit::NewAudit;
use crate::domain::{User, UserRole, UserStatus};
use crate::error::AppError;
use crate::mail::is_valid_email;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::security::password::{dummy_verify, hash_password, validate_password, verify_password};
use crate::security::{compute_key_fingerprint, create_token, validate_public_key};
use crate::service::auth_service;
use crate::service::token_service::hash_raw_token;
use crate::state::AppState;
use crate::web::extract::ApiJson;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration as StdDuration;
use uuid::Uuid;
use validator::Validate;

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    #[validate(length(min = 1, max = 254, message = "Identifier is required"))]
    pub identifier: String,
    #[validate(length(min = 1, max = 256, message = "Password is required"))]
    pub password: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDto {
    pub id: Uuid,
    pub full_name: String,
    pub email: String,
    pub role: UserRole,
    pub department_id: Option<Uuid>,
    pub department: Option<String>,
    pub status: UserStatus,
    pub two_factor_enabled: bool,
    pub key_fingerprint: Option<String>,
    pub signing_public_key: Option<String>,
    pub badge_id: Option<String>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub async fn user_dto(state: &AppState, user: &User) -> Result<UserDto, sqlx::Error> {
    let department: Option<String> = match user.department_id {
        Some(id) => {
            sqlx::query_scalar("select name from departments where id = $1")
                .bind(id)
                .fetch_optional(&state.pool)
                .await?
        }
        None => None,
    };
    Ok(UserDto {
        id: user.id,
        full_name: user.full_name.clone(),
        email: user.email.clone(),
        role: user.role,
        department_id: user.department_id,
        department,
        status: user.status,
        two_factor_enabled: user.two_factor_enabled,
        key_fingerprint: user.key_fingerprint.clone(),
        signing_public_key: user.signing_public_key.clone(),
        badge_id: user.badge_id.clone(),
        last_login_at: user.last_login_at,
        created_at: user.created_at,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub user: UserDto,
    pub legal_accepted: bool,
}

/// Computes the failed-login state after a wrong password. The fifth consecutive failure
/// locks the account for 15 minutes and resets the counter so a fresh window starts later.
fn failed_login_transition(failed_count: i32, now: DateTime<Utc>) -> (i32, Option<DateTime<Utc>>) {
    let new_count = failed_count.saturating_add(1);
    if new_count >= 5 {
        (0, Some(now + Duration::minutes(15)))
    } else {
        (new_count, None)
    }
}

pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    req.validate()?;
    let identifier = req.identifier.trim().to_string();
    let ip_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    let id_key = identifier.to_ascii_lowercase();
    if let Err(retry) = state.rate_limiter.check(
        &format!("login:ip:{ip_key}"),
        20,
        StdDuration::from_secs(5 * 60),
    ) {
        return Err(AppError::too_many_requests(retry));
    }
    if let Err(retry) = state.rate_limiter.check(
        &format!("login:identifier:{id_key}"),
        10,
        StdDuration::from_secs(5 * 60),
    ) {
        return Err(AppError::too_many_requests(retry));
    }

    let user = repository::find_user_by_identifier(&state.pool, &identifier).await?;
    let Some(user) = user else {
        dummy_verify(&req.password);
        state
            .audit
            .log_best_effort(
                NewAudit::action("LOGIN_FAILED")
                    .details(json!({"reason": "invalid credentials"}))
                    .ip(ip),
            )
            .await;
        return Err(AppError::unauthorized("Invalid credentials"));
    };

    if let Some(locked_until) = user.locked_until {
        if locked_until > Utc::now() {
            dummy_verify(&req.password);
            state
                .audit
                .log_best_effort(
                    NewAudit::action("LOGIN_FAILED")
                        .actor(Some(user.id), Some(&user.email))
                        .entity("USER", user.id)
                        .details(json!({"reason": "account locked"}))
                        .ip(ip),
                )
                .await;
            return Err(AppError::forbidden_code(
                "Account is locked. Try again later.",
                "ACCOUNT_LOCKED",
            ));
        }
    }

    let password_ok = match &user.password_hash {
        Some(hash) => verify_password(&req.password, hash),
        None => {
            dummy_verify(&req.password);
            false
        }
    };
    if !password_ok {
        let new_count = user.failed_login_count.saturating_add(1);
        let (count_to_store, locked_until) =
            failed_login_transition(user.failed_login_count, Utc::now());
        sqlx::query(
            "update users set failed_login_count = $1, locked_until = coalesce($2, locked_until) where id = $3",
        )
        .bind(count_to_store)
        .bind(locked_until)
        .bind(user.id)
        .execute(&state.pool)
        .await?;
        state
            .audit
            .log_best_effort(
                NewAudit::action("LOGIN_FAILED")
                    .actor(Some(user.id), Some(&user.email))
                    .entity("USER", user.id)
                    .details(json!({"reason": "invalid credentials", "attempts": new_count}))
                    .ip(ip),
            )
            .await;
        if locked_until.is_some() {
            return Err(AppError::forbidden_code(
                "Account locked for 15 minutes due to repeated failed sign-ins.",
                "ACCOUNT_LOCKED",
            ));
        }
        return Err(AppError::unauthorized("Invalid credentials"));
    }

    match user.status {
        UserStatus::Disabled => {
            state
                .audit
                .log_best_effort(
                    NewAudit::action("LOGIN_FAILED")
                        .actor(Some(user.id), Some(&user.email))
                        .entity("USER", user.id)
                        .details(json!({"reason": "account disabled"}))
                        .ip(ip),
                )
                .await;
            return Err(AppError::forbidden_code(
                "This account has been disabled.",
                "ACCOUNT_DISABLED",
            ));
        }
        UserStatus::Invited => {
            state
                .audit
                .log_best_effort(
                    NewAudit::action("LOGIN_FAILED")
                        .actor(Some(user.id), Some(&user.email))
                        .entity("USER", user.id)
                        .details(json!({"reason": "invitation not accepted"}))
                        .ip(ip),
                )
                .await;
            return Err(AppError::forbidden_code(
                "This invitation has not been accepted yet. Use the link in your invitation email.",
                "INVITATION_PENDING",
            ));
        }
        UserStatus::Active => {}
    }

    sqlx::query(
        "update users set failed_login_count = 0, locked_until = null, last_login_at = now() where id = $1",
    )
    .bind(user.id)
    .execute(&state.pool)
    .await?;
    let (token, expires_at) = create_token(
        &state.config.jwt_secret,
        user.id,
        user.role,
        state.config.access_token_minutes,
    )?;
    let legal_accepted = state
        .audit
        .latest_legal_acceptance(
            user.id,
            &state.config.legal_terms_version,
            &state.config.legal_privacy_version,
        )
        .await?
        .is_some();
    let dto = user_dto(&state, &user).await?;
    state
        .audit
        .log(
            NewAudit::action("LOGIN_SUCCESS")
                .actor(Some(user.id), Some(&user.email))
                .entity("USER", user.id)
                .details(json!({"legalAccepted": legal_accepted}))
                .ip(ip),
        )
        .await?;
    Ok(Json(LoginResponse {
        token,
        expires_at,
        user: dto,
        legal_accepted,
    }))
}

pub async fn me(State(state): State<AppState>, user: AuthUser) -> Result<Json<UserDto>, AppError> {
    let db_user = repository::find_user_by_id(&state.pool, user.id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    Ok(Json(user_dto(&state, &db_user).await?))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct ForgotPasswordRequest {
    #[validate(length(min = 3, max = 254, message = "Email is required"))]
    pub email: String,
}

pub async fn forgot_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<ForgotPasswordRequest>,
) -> Result<StatusCode, AppError> {
    req.validate()?;
    let email = req.email.trim().to_string();
    if !is_valid_email(&email) {
        return Err(AppError::validation("email", "Enter a valid email address"));
    }
    let ip_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    if let Err(retry) = state.rate_limiter.check(
        &format!("forgot:ip:{ip_key}"),
        10,
        StdDuration::from_secs(60 * 60),
    ) {
        return Err(AppError::too_many_requests(retry));
    }
    // Per-email limit: over the limit still returns 204 but does not send (no leak).
    if state
        .rate_limiter
        .check(
            &format!("forgot:email:{}", email.to_ascii_lowercase()),
            5,
            StdDuration::from_secs(60 * 60),
        )
        .is_err()
    {
        return Ok(StatusCode::NO_CONTENT);
    }
    auth_service::spawn_forgot_password(state, email, ip);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordRequest {
    #[validate(length(min = 1, max = 200, message = "Token is required"))]
    pub token: String,
    #[validate(length(min = 1, max = 200, message = "New password is required"))]
    pub new_password: String,
}

pub async fn reset_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<ResetPasswordRequest>,
) -> Result<StatusCode, AppError> {
    req.validate()?;
    let ip_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    if let Err(retry) = state.rate_limiter.check(
        &format!("reset:ip:{ip_key}"),
        20,
        StdDuration::from_secs(60 * 60),
    ) {
        return Err(AppError::too_many_requests(retry));
    }
    let token_hash = hash_raw_token(req.token.trim());
    if let Err(retry) = state.rate_limiter.check(
        &format!("reset:token:{token_hash}"),
        5,
        StdDuration::from_secs(60 * 60),
    ) {
        return Err(AppError::too_many_requests(retry));
    }
    auth_service::reset_password(&state, &req.token, &req.new_password, ip).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegalStatusResponse {
    pub terms_version: String,
    pub privacy_version: String,
    pub accepted: bool,
    pub accepted_at: Option<DateTime<Utc>>,
}

pub async fn legal_status(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<LegalStatusResponse>, AppError> {
    let accepted_at = state
        .audit
        .latest_legal_acceptance(
            user.id,
            &state.config.legal_terms_version,
            &state.config.legal_privacy_version,
        )
        .await?;
    Ok(Json(LegalStatusResponse {
        terms_version: state.config.legal_terms_version.clone(),
        privacy_version: state.config.legal_privacy_version.clone(),
        accepted: accepted_at.is_some(),
        accepted_at,
    }))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct LegalAcceptRequest {
    #[validate(length(min = 1, max = 32, message = "Terms version is required"))]
    pub terms_version: String,
    #[validate(length(min = 1, max = 32, message = "Privacy version is required"))]
    pub privacy_version: String,
}

pub async fn legal_accept(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<LegalAcceptRequest>,
) -> Result<StatusCode, AppError> {
    req.validate()?;
    if req.terms_version != state.config.legal_terms_version
        || req.privacy_version != state.config.legal_privacy_version
    {
        return Err(AppError::bad_request_code(
            "The legal documents have changed. Please reload and review the current versions.",
            "LEGAL_VERSION_MISMATCH",
        ));
    }
    state
        .audit
        .log(
            NewAudit::action("TERMS_ACCEPTED")
                .user(user.id, &user.email)
                .entity("USER", user.id)
                .details(json!({
                    "termsVersion": req.terms_version,
                    "privacyVersion": req.privacy_version
                }))
                .ip(ip),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProfileRequest {
    #[validate(length(min = 1, max = 200, message = "Full name is required"))]
    pub full_name: String,
}

pub async fn update_me(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<UpdateProfileRequest>,
) -> Result<Json<UserDto>, AppError> {
    req.validate()?;
    let full_name = req.full_name.trim();
    if full_name.is_empty() || full_name.chars().any(|c| c.is_control()) {
        return Err(AppError::validation("fullName", "Enter a valid full name"));
    }
    sqlx::query("update users set full_name = $1 where id = $2")
        .bind(full_name)
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    state
        .audit
        .log(
            NewAudit::action("PROFILE_UPDATED")
                .user(user.id, &user.email)
                .entity("USER", user.id)
                .ip(ip),
        )
        .await?;
    let db_user = repository::find_user_by_id(&state.pool, user.id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    Ok(Json(user_dto(&state, &db_user).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    let db_user = repository::find_user_by_id(&state.pool, user.id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let hash = db_user
        .password_hash
        .as_deref()
        .ok_or_else(|| AppError::validation("currentPassword", "Current password is incorrect"))?;
    if !verify_password(&req.current_password, hash) {
        return Err(AppError::validation(
            "currentPassword",
            "Current password is incorrect",
        ));
    }
    validate_password(&req.new_password, &db_user.email)?;
    if req.current_password == req.new_password {
        return Err(AppError::validation(
            "newPassword",
            "New password must be different from the current password",
        ));
    }
    let new_hash = hash_password(&req.new_password)?;
    sqlx::query("update users set password_hash = $1, failed_login_count = 0, locked_until = null where id = $2")
        .bind(new_hash)
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    state
        .audit
        .log(
            NewAudit::action("PASSWORD_CHANGED")
                .user(user.id, &user.email)
                .entity("USER", user.id)
                .ip(ip),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct SigningKeyRequest {
    #[validate(length(min = 20, max = 16384, message = "Public key is required"))]
    pub public_key_pem: String,
}

pub async fn update_signing_key(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<SigningKeyRequest>,
) -> Result<Json<UserDto>, AppError> {
    req.validate()?;
    validate_public_key(&req.public_key_pem)?;
    let pem = req.public_key_pem.trim().to_string();
    let fingerprint = compute_key_fingerprint(&pem);
    sqlx::query("update users set signing_public_key = $1, key_fingerprint = $2 where id = $3")
        .bind(&pem)
        .bind(&fingerprint)
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    state
        .audit
        .log(
            NewAudit::action("SIGNING_KEY_UPDATED")
                .user(user.id, &user.email)
                .entity("USER", user.id)
                .details(json!({"keyFingerprint": fingerprint}))
                .ip(ip),
        )
        .await?;
    let db_user = repository::find_user_by_id(&state.pool, user.id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    Ok(Json(user_dto(&state, &db_user).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_request_requires_identifier_and_password() {
        let empty = LoginRequest {
            identifier: String::new(),
            password: String::new(),
        };
        let err = empty.validate().unwrap_err();
        assert!(err.field_errors().contains_key("identifier"));
        assert!(err.field_errors().contains_key("password"));

        let valid = LoginRequest {
            identifier: "officer@example.com".into(),
            password: "correct horse battery staple".into(),
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn fifth_failed_login_locks_for_fifteen_minutes() {
        let now = Utc::now();
        let (count, locked) = failed_login_transition(0, now);
        assert_eq!(count, 1);
        assert!(locked.is_none());
        let (count, locked) = failed_login_transition(3, now);
        assert_eq!(count, 4);
        assert!(locked.is_none());
        let (count, locked) = failed_login_transition(4, now);
        assert_eq!(count, 0);
        assert_eq!(locked, Some(now + Duration::minutes(15)));
    }
}
