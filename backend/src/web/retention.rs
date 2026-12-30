use crate::audit::NewAudit;
use crate::domain::{ClassificationLevel, DocumentType, LegalHold, RetentionPolicy};
use crate::error::AppError;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::service::access::load_document_for_user;
use crate::state::AppState;
use crate::web::common::{Page, PageQuery};
use crate::web::extract::{ApiJson, ApiPath, ApiQuery};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use uuid::Uuid;
use validator::Validate;

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct LegalHoldDto {
    pub id: Uuid,
    pub document_id: Uuid,
    pub document_title: String,
    pub case_id: Uuid,
    pub case_number: String,
    pub classification: ClassificationLevel,
    pub reason: String,
    pub placed_by: Uuid,
    pub placed_by_name: Option<String>,
    pub placed_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct LegalHoldRequest {
    #[validate(length(min = 1, max = 2000, message = "Reason is required"))]
    pub reason: String,
}

pub async fn place_legal_hold(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<LegalHoldRequest>,
) -> Result<(StatusCode, Json<LegalHoldDto>), AppError> {
    req.validate()?;
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_manage_hold {
        return Err(AppError::forbidden(
            "You do not have permission to place this document on legal hold",
        ));
    }
    let reason = req.reason.trim();
    if reason.is_empty() || reason.contains('\0') {
        return Err(AppError::validation("reason", "Reason is required"));
    }
    let existing = repository::find_active_legal_hold(&state.pool, document_id).await?;
    if existing.is_some() {
        return Err(AppError::conflict_code(
            "This document is already on legal hold",
            "LEGAL_HOLD_EXISTS",
        ));
    }
    let hold_id = Uuid::new_v4();
    let inserted = sqlx::query(
        "insert into legal_holds (id, document_id, reason, placed_by) values ($1, $2, $3, $4)",
    )
    .bind(hold_id)
    .bind(document_id)
    .bind(reason)
    .bind(user.id)
    .execute(&state.pool)
    .await;
    if let Err(err) = inserted {
        if let sqlx::Error::Database(db) = &err {
            if db.code().as_deref() == Some("23505") {
                return Err(AppError::conflict_code(
                    "This document is already on legal hold",
                    "LEGAL_HOLD_EXISTS",
                ));
            }
        }
        return Err(AppError::from(err));
    }
    state
        .audit
        .log(
            NewAudit::action("LEGAL_HOLD_PLACED")
                .user(user.id, &user.email)
                .entity("LEGAL_HOLD", hold_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "holdId": hold_id,
                    "reason": reason
                }))
                .ip(ip),
        )
        .await?;
    let dto = sqlx::query_as::<_, LegalHoldDto>(
        "select lh.id, lh.document_id, d.title as document_title, d.case_id, c.case_number, \
           d.classification, lh.reason, lh.placed_by, u.full_name as placed_by_name, lh.placed_at \
         from legal_holds lh \
         join documents d on d.id = lh.document_id \
         join cases c on c.id = d.case_id \
         left join users u on u.id = lh.placed_by \
         where lh.id = $1",
    )
    .bind(hold_id)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(dto)))
}

pub async fn release_legal_hold(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
) -> Result<StatusCode, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_manage_hold {
        return Err(AppError::forbidden(
            "You do not have permission to release this legal hold",
        ));
    }
    let hold: Option<LegalHold> = sqlx::query_as::<_, LegalHold>(
        "select * from legal_holds where document_id = $1 and released_at is null limit 1",
    )
    .bind(document_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(hold) = hold else {
        return Err(AppError::not_found("This document is not on legal hold"));
    };
    sqlx::query(
        "update legal_holds set released_by = $1, released_at = now() \
         where id = $2 and released_at is null",
    )
    .bind(user.id)
    .bind(hold.id)
    .execute(&state.pool)
    .await?;
    state
        .audit
        .log(
            NewAudit::action("LEGAL_HOLD_RELEASED")
                .user(user.id, &user.email)
                .entity("LEGAL_HOLD", hold.id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "holdId": hold.id
                }))
                .ip(ip),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LegalHoldsQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
}

pub async fn list_legal_holds(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<LegalHoldsQuery>,
) -> Result<Json<Page<LegalHoldDto>>, AppError> {
    let see_all = state.policy.can_see_all_cases(user.role);
    let secret_cleared = state.policy.has_global_secret_clearance(user.role);
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from legal_holds lh \
         join documents d on d.id = lh.document_id \
         join cases c on c.id = d.case_id \
         where lh.released_at is null \
           and ($2 or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm where cm.case_id = d.case_id and cm.user_id = $1)) \
           and (d.classification <> 'SECRET' or $3 \
                or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                           and cm2.user_id = $1 and cm2.access = 'EDIT'))",
    )
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .fetch_one(&state.pool)
    .await?;
    let rows = sqlx::query_as::<_, LegalHoldDto>(
        "select lh.id, lh.document_id, d.title as document_title, d.case_id, c.case_number, \
           d.classification, lh.reason, lh.placed_by, u.full_name as placed_by_name, lh.placed_at \
         from legal_holds lh \
         join documents d on d.id = lh.document_id \
         join cases c on c.id = d.case_id \
         left join users u on u.id = lh.placed_by \
         where lh.released_at is null \
           and ($2 or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm where cm.case_id = d.case_id and cm.user_id = $1)) \
           and (d.classification <> 'SECRET' or $3 \
                or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                           and cm2.user_id = $1 and cm2.access = 'EDIT')) \
         order by lh.placed_at desc limit $4 offset $5",
    )
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(Page::new(rows, page, size, total)))
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPolicyDto {
    pub id: Uuid,
    pub name: String,
    pub applies_to: Vec<DocumentType>,
    pub retention_years: Option<i32>,
    pub keep_until_case_closed: bool,
    pub created_at: DateTime<Utc>,
    #[sqlx(default)]
    pub document_count: i64,
}

const POLICY_SELECT: &str = "select rp.id, rp.name, rp.applies_to, rp.retention_years, \
    rp.keep_until_case_closed, rp.created_at, \
    (select count(*) from documents d where d.retention_policy_id = rp.id)::bigint as document_count \
    from retention_policies rp";

pub async fn list_retention_policies(
    State(state): State<AppState>,
    _user: AuthUser,
) -> Result<Json<Vec<RetentionPolicyDto>>, AppError> {
    let sql = format!("{POLICY_SELECT} order by rp.name asc");
    let rows = sqlx::query_as::<_, RetentionPolicyDto>(&sql)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPolicyRequest {
    #[validate(length(min = 1, max = 160, message = "Name is required"))]
    pub name: String,
    pub applies_to: Vec<DocumentType>,
    pub retention_years: Option<i32>,
    #[serde(default)]
    pub keep_until_case_closed: bool,
}

struct ValidatedPolicy {
    name: String,
    applies_to: Vec<DocumentType>,
    retention_years: Option<i32>,
    keep_until_case_closed: bool,
}

fn validate_policy(req: &RetentionPolicyRequest) -> Result<ValidatedPolicy, AppError> {
    req.validate()?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().any(|c| c.is_control()) {
        return Err(AppError::validation("name", "Enter a valid policy name"));
    }
    if req.applies_to.is_empty() {
        return Err(AppError::validation(
            "appliesTo",
            "Select at least one document type",
        ));
    }
    let mut applies_to = Vec::new();
    for t in &req.applies_to {
        if !applies_to.contains(t) {
            applies_to.push(*t);
        }
    }
    if let Some(years) = req.retention_years {
        if !(1..=1000).contains(&years) {
            return Err(AppError::validation(
                "retentionYears",
                "Retention period must be between 1 and 1000 years",
            ));
        }
    }
    if req.retention_years.is_none() && !req.keep_until_case_closed {
        return Err(AppError::validation(
            "retentionYears",
            "Set a retention period or keep until the case is closed",
        ));
    }
    Ok(ValidatedPolicy {
        name,
        applies_to,
        retention_years: req.retention_years,
        keep_until_case_closed: req.keep_until_case_closed,
    })
}

fn policy_conflict(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db) = &err {
        if db.code().as_deref() == Some("23505") {
            return AppError::conflict_code(
                "A retention policy with this name already exists",
                "POLICY_NAME_EXISTS",
            );
        }
    }
    AppError::from(err)
}

pub async fn create_retention_policy(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<RetentionPolicyRequest>,
) -> Result<(StatusCode, Json<RetentionPolicyDto>), AppError> {
    if !state.policy.can_manage_retention_policies(user.role) {
        return Err(AppError::forbidden(
            "Administrator access required to manage retention policies",
        ));
    }
    let valid = validate_policy(&req)?;
    let created: RetentionPolicy = sqlx::query_as(
        "insert into retention_policies (name, applies_to, retention_years, keep_until_case_closed) \
         values ($1, $2, $3, $4) returning *",
    )
    .bind(&valid.name)
    .bind(&valid.applies_to)
    .bind(valid.retention_years)
    .bind(valid.keep_until_case_closed)
    .fetch_one(&state.pool)
    .await
    .map_err(policy_conflict)?;
    state
        .audit
        .log(
            NewAudit::action("RETENTION_POLICY_CREATED")
                .user(user.id, &user.email)
                .entity("RETENTION_POLICY", created.id)
                .details(json!({
                    "name": created.name,
                    "appliesTo": created.applies_to.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
                    "retentionYears": created.retention_years,
                    "keepUntilCaseClosed": created.keep_until_case_closed
                }))
                .ip(ip),
        )
        .await?;
    let sql = format!("{POLICY_SELECT} where rp.id = $1");
    let dto = sqlx::query_as::<_, RetentionPolicyDto>(&sql)
        .bind(created.id)
        .fetch_one(&state.pool)
        .await?;
    Ok((StatusCode::CREATED, Json(dto)))
}

pub async fn update_retention_policy(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(policy_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RetentionPolicyRequest>,
) -> Result<Json<RetentionPolicyDto>, AppError> {
    if !state.policy.can_manage_retention_policies(user.role) {
        return Err(AppError::forbidden(
            "Administrator access required to manage retention policies",
        ));
    }
    if repository::find_retention_policy(&state.pool, policy_id)
        .await?
        .is_none()
    {
        return Err(AppError::not_found("Retention policy not found"));
    }
    let valid = validate_policy(&req)?;
    sqlx::query(
        "update retention_policies set name = $1, applies_to = $2, retention_years = $3, \
           keep_until_case_closed = $4 where id = $5",
    )
    .bind(&valid.name)
    .bind(&valid.applies_to)
    .bind(valid.retention_years)
    .bind(valid.keep_until_case_closed)
    .bind(policy_id)
    .execute(&state.pool)
    .await
    .map_err(policy_conflict)?;
    state
        .audit
        .log(
            NewAudit::action("RETENTION_POLICY_UPDATED")
                .user(user.id, &user.email)
                .entity("RETENTION_POLICY", policy_id)
                .details(json!({
                    "name": valid.name,
                    "appliesTo": valid.applies_to.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
                    "retentionYears": valid.retention_years,
                    "keepUntilCaseClosed": valid.keep_until_case_closed
                }))
                .ip(ip),
        )
        .await?;
    let sql = format!("{POLICY_SELECT} where rp.id = $1");
    let dto = sqlx::query_as::<_, RetentionPolicyDto>(&sql)
        .bind(policy_id)
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(dto))
}
