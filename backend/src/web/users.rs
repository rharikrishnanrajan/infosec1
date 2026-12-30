use crate::audit::NewAudit;
use crate::domain::{Department, User, UserRole, UserStatus};
use crate::error::AppError;
use crate::mail::is_valid_email;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::service::token_service::{issue_token, reset_link};
use crate::state::AppState;
use crate::web::auth::{user_dto, UserDto};
use crate::web::common::{parse_sort, Page, PageQuery};
use crate::web::extract::{ApiJson, ApiPath, ApiQuery};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

fn require_admin(state: &AppState, user: &AuthUser) -> Result<(), AppError> {
    if !state.policy.can_manage_users(user.role) {
        return Err(AppError::forbidden("Administrator access required"));
    }
    Ok(())
}

pub fn role_label(role: UserRole) -> &'static str {
    match role {
        UserRole::Admin => "Admin",
        UserRole::InvestigatingOfficer => "Investigating Officer",
        UserRole::Prosecutor => "Prosecutor",
        UserRole::CourtClerk => "Court Clerk",
        UserRole::ForensicAnalyst => "Forensic Analyst",
        UserRole::Auditor => "Auditor",
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserListQuery {
    pub q: Option<String>,
    pub role: Option<UserRole>,
    pub status: Option<UserStatus>,
    pub page: Option<i64>,
    pub size: Option<i64>,
    pub sort: Option<String>,
}

pub async fn list_users(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<UserListQuery>,
) -> Result<Json<Page<UserDto>>, AppError> {
    require_admin(&state, &user)?;
    let page_query = PageQuery {
        page: query.page,
        size: query.size,
        sort: query.sort.clone(),
    };
    let (page, size) = page_query.page_and_size()?;
    let order = parse_sort(
        query.sort.as_deref(),
        &[
            ("fullName", "u.full_name"),
            ("email", "u.email"),
            ("role", "u.role"),
            ("status", "u.status"),
            ("createdAt", "u.created_at"),
        ],
        "u.created_at desc",
    )?;
    let q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from users u \
         where ($1::text is null or u.full_name ilike '%' || $1 || '%' or u.email ilike '%' || $1 || '%' \
                or coalesce(u.badge_id, '') ilike '%' || $1 || '%') \
           and ($2::user_role is null or u.role = $2) \
           and ($3::user_status is null or u.status = $3)",
    )
    .bind(q)
    .bind(query.role)
    .bind(query.status)
    .fetch_one(&state.pool)
    .await?;
    let sql = format!(
        "select u.* from users u \
         where ($1::text is null or u.full_name ilike '%' || $1 || '%' or u.email ilike '%' || $1 || '%' \
                or coalesce(u.badge_id, '') ilike '%' || $1 || '%') \
           and ($2::user_role is null or u.role = $2) \
           and ($3::user_status is null or u.status = $3) \
         order by {order} limit $4 offset $5"
    );
    let users = sqlx::query_as::<_, User>(&sql)
        .bind(q)
        .bind(query.role)
        .bind(query.status)
        .bind(size)
        .bind(page * size)
        .fetch_all(&state.pool)
        .await?;
    let mut content = Vec::with_capacity(users.len());
    for u in &users {
        content.push(user_dto(&state, u).await?);
    }
    Ok(Json(Page::new(content, page, size, total)))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct InviteUserRequest {
    #[validate(length(min = 3, max = 254, message = "Email is required"))]
    pub email: String,
    #[validate(length(min = 1, max = 200, message = "Full name is required"))]
    pub full_name: String,
    pub role: UserRole,
    pub department_id: Option<Uuid>,
    pub badge_id: Option<String>,
}

pub async fn invite_user(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<InviteUserRequest>,
) -> Result<(StatusCode, Json<UserDto>), AppError> {
    require_admin(&state, &user)?;
    req.validate()?;
    let email = req.email.trim().to_string();
    if !is_valid_email(&email) {
        return Err(AppError::validation("email", "Enter a valid email address"));
    }
    let full_name = req.full_name.trim();
    if full_name.is_empty() || full_name.chars().any(|c| c.is_control()) {
        return Err(AppError::validation("fullName", "Enter a valid full name"));
    }
    let badge_id = req
        .badge_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    if let Some(badge) = &badge_id {
        if badge.len() > 64 || badge.chars().any(|c| c.is_control()) {
            return Err(AppError::validation("badgeId", "Enter a valid badge ID"));
        }
    }
    if let Some(dept) = req.department_id {
        let exists: Option<Uuid> = sqlx::query_scalar("select id from departments where id = $1")
            .bind(dept)
            .fetch_optional(&state.pool)
            .await?;
        if exists.is_none() {
            return Err(AppError::validation("departmentId", "Department not found"));
        }
    }
    let existing: Option<Uuid> =
        sqlx::query_scalar("select id from users where lower(email) = lower($1)")
            .bind(&email)
            .fetch_optional(&state.pool)
            .await?;
    if existing.is_some() {
        return Err(AppError::conflict_code(
            "A user with this email already exists",
            "EMAIL_EXISTS",
        ));
    }
    if let Some(badge) = &badge_id {
        let existing: Option<Uuid> = sqlx::query_scalar("select id from users where badge_id = $1")
            .bind(badge)
            .fetch_optional(&state.pool)
            .await?;
        if existing.is_some() {
            return Err(AppError::conflict_code(
                "This badge ID is already in use",
                "BADGE_EXISTS",
            ));
        }
    }
    let created = sqlx::query_as::<_, User>(
        "insert into users (email, full_name, badge_id, role, department_id, status, password_hash) \
         values ($1, $2, $3, $4, $5, 'INVITED', null) returning *",
    )
    .bind(&email)
    .bind(full_name)
    .bind(&badge_id)
    .bind(req.role)
    .bind(req.department_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.code().as_deref() == Some("23505") {
                return AppError::conflict_code("A user with this email or badge ID already exists", "USER_EXISTS");
            }
        }
        AppError::from(e)
    })?;
    let ttl = Duration::hours(state.config.invite_token_hours);
    let raw_token = issue_token(&state.pool, created.id, ttl).await?;
    let link = reset_link(&state.config.app_frontend_url, &raw_token);
    let mail_result = state
        .mail
        .send_invitation(
            &created.email,
            &created.full_name,
            &user.full_name,
            role_label(created.role),
            &link,
            state.config.invite_token_hours,
        )
        .await;
    let email_sent = mail_result.is_ok();
    if let Err(err) = mail_result {
        tracing::warn!(error = %err, "invitation email failed");
        state
            .audit
            .log_best_effort(
                NewAudit::action("MAIL_SEND_FAILED")
                    .user(user.id, &user.email)
                    .entity("USER", created.id)
                    .details(json!({"kind": "INVITATION"}))
                    .ip(ip.clone()),
            )
            .await;
    }
    state
        .audit
        .log(
            NewAudit::action("USER_INVITED")
                .user(user.id, &user.email)
                .entity("USER", created.id)
                .details(json!({
                    "role": created.role.as_str(),
                    "departmentId": created.department_id,
                    "emailSent": email_sent
                }))
                .ip(ip),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(user_dto(&state, &created).await?)))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserRequest {
    pub role: Option<UserRole>,
    pub status: Option<UserStatus>,
    #[serde(default)]
    pub department_id: Option<Option<Uuid>>,
}

pub async fn update_user(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(target_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateUserRequest>,
) -> Result<Json<UserDto>, AppError> {
    require_admin(&state, &user)?;
    let target = repository::find_user_by_id(&state.pool, target_id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    if target.id == user.id {
        let role_changed = req.role.map(|r| r != target.role).unwrap_or(false);
        let status_changed = req.status.map(|s| s != target.status).unwrap_or(false);
        if role_changed || status_changed {
            return Err(AppError::bad_request(
                "You cannot change your own role or status",
            ));
        }
    }
    if let Some(Some(dept)) = req.department_id {
        let exists: Option<Uuid> = sqlx::query_scalar("select id from departments where id = $1")
            .bind(dept)
            .fetch_optional(&state.pool)
            .await?;
        if exists.is_none() {
            return Err(AppError::validation("departmentId", "Department not found"));
        }
    }
    let loses_admin = target.role == UserRole::Admin
        && target.status == UserStatus::Active
        && (req.role.map(|r| r != UserRole::Admin).unwrap_or(false)
            || req.status.map(|s| s != UserStatus::Active).unwrap_or(false));
    if loses_admin {
        let other_admins: i64 = sqlx::query_scalar(
            "select count(*)::bigint from users where role = 'ADMIN' and status = 'ACTIVE' and id <> $1",
        )
        .bind(target.id)
        .fetch_one(&state.pool)
        .await?;
        if other_admins == 0 {
            return Err(AppError::conflict_code(
                "The last active administrator cannot be disabled or demoted",
                "LAST_ADMIN",
            ));
        }
    }
    let set_department = req.department_id.is_some();
    let new_department = req.department_id.flatten();
    let new_role = req.role.unwrap_or(target.role);
    let new_status = req.status.unwrap_or(target.status);
    let updated = sqlx::query_as::<_, User>(
        "update users set role = $1, status = $2, \
           department_id = case when $3 then $4 else department_id end \
         where id = $5 returning *",
    )
    .bind(new_role)
    .bind(new_status)
    .bind(set_department)
    .bind(new_department)
    .bind(target.id)
    .fetch_one(&state.pool)
    .await?;
    state
        .audit
        .log(
            NewAudit::action("USER_UPDATED")
                .user(user.id, &user.email)
                .entity("USER", target.id)
                .details(json!({
                    "role": updated.role.as_str(),
                    "status": updated.status.as_str(),
                    "departmentId": updated.department_id
                }))
                .ip(ip),
        )
        .await?;
    Ok(Json(user_dto(&state, &updated).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupQuery {
    pub q: Option<String>,
    pub role: Option<UserRole>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupDto {
    pub id: Uuid,
    pub full_name: String,
    pub role: UserRole,
}

pub async fn lookup_users(
    State(state): State<AppState>,
    _user: AuthUser,
    ApiQuery(query): ApiQuery<LookupQuery>,
) -> Result<Json<Vec<LookupDto>>, AppError> {
    let q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let rows = sqlx::query_as::<_, (Uuid, String, UserRole)>(
        "select id, full_name, role from users \
         where status = 'ACTIVE' \
           and ($1::text is null or full_name ilike '%' || $1 || '%' or email ilike '%' || $1 || '%') \
           and ($2::user_role is null or role = $2) \
         order by full_name asc limit 50",
    )
    .bind(q)
    .bind(query.role)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, full_name, role)| LookupDto {
                id,
                full_name,
                role,
            })
            .collect(),
    ))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DepartmentDto {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

impl From<Department> for DepartmentDto {
    fn from(d: Department) -> Self {
        Self {
            id: d.id,
            name: d.name,
            created_at: d.created_at,
        }
    }
}

pub async fn list_departments(
    State(state): State<AppState>,
    _user: AuthUser,
) -> Result<Json<Vec<DepartmentDto>>, AppError> {
    let rows = sqlx::query_as::<_, Department>("select * from departments order by name asc")
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows.into_iter().map(DepartmentDto::from).collect()))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct DepartmentRequest {
    #[validate(length(min = 1, max = 120, message = "Name is required"))]
    pub name: String,
}

pub async fn create_department(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<DepartmentRequest>,
) -> Result<(StatusCode, Json<DepartmentDto>), AppError> {
    require_admin(&state, &user)?;
    req.validate()?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().any(|c| c.is_control()) {
        return Err(AppError::validation(
            "name",
            "Enter a valid department name",
        ));
    }
    let existing: Option<Uuid> =
        sqlx::query_scalar("select id from departments where lower(name) = lower($1)")
            .bind(name)
            .fetch_optional(&state.pool)
            .await?;
    if existing.is_some() {
        return Err(AppError::conflict(
            "A department with this name already exists",
        ));
    }
    let created =
        sqlx::query_as::<_, Department>("insert into departments (name) values ($1) returning *")
            .bind(name)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| {
                if let sqlx::Error::Database(db) = &e {
                    if db.code().as_deref() == Some("23505") {
                        return AppError::conflict("A department with this name already exists");
                    }
                }
                AppError::from(e)
            })?;
    state
        .audit
        .log(
            NewAudit::action("DEPARTMENT_CREATED")
                .user(user.id, &user.email)
                .entity("DEPARTMENT", created.id)
                .ip(ip),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(created.into())))
}
