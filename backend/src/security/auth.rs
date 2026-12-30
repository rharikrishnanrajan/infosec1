use crate::domain::{UserRole, UserStatus};
use crate::error::AppError;
use crate::repository;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub email: String,
    pub full_name: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub department_id: Option<Uuid>,
}

impl From<crate::domain::User> for AuthUser {
    fn from(user: crate::domain::User) -> Self {
        Self {
            id: user.id,
            email: user.email,
            full_name: user.full_name,
            role: user.role,
            status: user.status,
            department_id: user.department_id,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientIp(pub Option<String>);

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<ClientIp>()
            .cloned()
            .unwrap_or(ClientIp(None)))
    }
}

impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AuthUser>()
            .cloned()
            .ok_or_else(|| AppError::unauthorized("Authentication required"))
    }
}

pub fn bearer_token(req: &Request) -> Option<String> {
    let value = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = value.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

pub async fn authenticate_token(state: &AppState, token: &str) -> Result<AuthUser, AppError> {
    let claims = crate::security::decode_token(&state.config.jwt_secret, token)?;
    let user = repository::find_user_by_id(&state.pool, claims.sub)
        .await?
        .ok_or_else(|| AppError::unauthorized("Invalid or expired token"))?;
    if user.status != UserStatus::Active {
        return Err(AppError::unauthorized("Account is not active"));
    }
    Ok(AuthUser::from(user))
}

fn request_token(req: &Request) -> Result<String, AppError> {
    bearer_token(req).ok_or_else(|| AppError::unauthorized("Authentication required"))
}

/// Middleware: authenticates the bearer token, loads the user from the database (role is
/// taken from the database, not trusted from the token), and inserts `AuthUser`.
pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let token = request_token(&req)?;
    let user = authenticate_token(&state, &token).await?;
    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}

/// Middleware: `require_auth` plus the legal acceptance gate.
pub async fn require_auth_legal(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let token = request_token(&req)?;
    let user = authenticate_token(&state, &token).await?;
    let accepted = state
        .audit
        .latest_legal_acceptance(
            user.id,
            &state.config.legal_terms_version,
            &state.config.legal_privacy_version,
        )
        .await?;
    if accepted.is_none() {
        return Ok(AppError::forbidden_code(
            "You must accept the Terms and Conditions and Privacy Policy to continue",
            "LEGAL_ACCEPTANCE_REQUIRED",
        )
        .into_response());
    }
    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}

/// Middleware for operational/admin-only surfaces (metrics, Swagger): requires a valid
/// token, the current legal acceptance and the ADMIN role.
pub async fn require_auth_legal_admin(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let token = request_token(&req)?;
    let user = authenticate_token(&state, &token).await?;
    let accepted = state
        .audit
        .latest_legal_acceptance(
            user.id,
            &state.config.legal_terms_version,
            &state.config.legal_privacy_version,
        )
        .await?;
    if accepted.is_none() {
        return Ok(AppError::forbidden_code(
            "You must accept the Terms and Conditions and Privacy Policy to continue",
            "LEGAL_ACCEPTANCE_REQUIRED",
        )
        .into_response());
    }
    if !state.policy.can_manage_users(user.role) {
        return Err(AppError::forbidden("Administrator access required"));
    }
    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}
