use crate::audit::NewAudit;
use crate::domain::{AccessLevel, ClassificationLevel, DocumentType, UserStatus};
use crate::error::AppError;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::service::access::load_document_for_user;
use crate::service::notification_service;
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
pub struct ShareDto {
    pub id: Uuid,
    pub document_id: Uuid,
    pub shared_with: Uuid,
    pub shared_with_name: String,
    pub shared_with_email: String,
    pub shared_by: Uuid,
    pub shared_by_name: Option<String>,
    pub access: AccessLevel,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareRequest {
    pub user_id: Uuid,
    pub access: AccessLevel,
    pub expires_at: Option<DateTime<Utc>>,
}

fn valid_share_access(access: AccessLevel) -> bool {
    matches!(access, AccessLevel::View | AccessLevel::Comment)
}

pub async fn create_share(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateShareRequest>,
) -> Result<(StatusCode, Json<ShareDto>), AppError> {
    req.validate()?;
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_share {
        return Err(AppError::forbidden(
            "You do not have permission to share this document",
        ));
    }
    if !valid_share_access(req.access) {
        return Err(AppError::validation(
            "access",
            "Shares can only grant VIEW or COMMENT access",
        ));
    }
    if req.user_id == user.id {
        return Err(AppError::validation(
            "userId",
            "You cannot share a document with yourself",
        ));
    }
    if let Some(expires_at) = req.expires_at {
        if expires_at <= Utc::now() {
            return Err(AppError::validation(
                "expiresAt",
                "Expiry time must be in the future",
            ));
        }
    }
    let target = repository::find_user_by_id(&state.pool, req.user_id)
        .await?
        .ok_or_else(|| AppError::validation("userId", "User not found"))?;
    if target.status != UserStatus::Active {
        return Err(AppError::validation(
            "userId",
            "Documents can only be shared with active users",
        ));
    }
    // Lock the parent document so two concurrent share requests for the same document and
    // user cannot both pass the duplicate check (the schema has no unique index for shares).
    let mut tx = state.pool.begin().await?;
    let locked = sqlx::query("select id from documents where id = $1 for update")
        .bind(document_id)
        .fetch_optional(&mut *tx)
        .await?;
    if locked.is_none() {
        return Err(AppError::not_found("Document not found"));
    }
    let existing: Option<Uuid> = sqlx::query_scalar(
        "select id from document_shares \
         where document_id = $1 and shared_with = $2 and revoked_at is null \
           and (expires_at is null or expires_at > now()) limit 1",
    )
    .bind(document_id)
    .bind(target.id)
    .fetch_optional(&mut *tx)
    .await?;
    if existing.is_some() {
        return Err(AppError::conflict_code(
            "This document is already shared with that user",
            "SHARE_EXISTS",
        ));
    }
    let share_id = Uuid::new_v4();
    sqlx::query(
        "insert into document_shares (id, document_id, shared_with, shared_by, access, expires_at) \
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(share_id)
    .bind(document_id)
    .bind(target.id)
    .bind(user.id)
    .bind(req.access)
    .bind(req.expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if let Err(err) = notification_service::notify(
        &state.pool,
        target.id,
        "DOCUMENT_SHARED",
        "A document has been shared with you.",
        Some(document_id),
    )
    .await
    {
        tracing::error!(error = %err, "failed to create share notification");
    }

    state
        .audit
        .log(
            NewAudit::action("DOCUMENT_SHARED")
                .user(user.id, &user.email)
                .entity("DOCUMENT_SHARE", share_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "shareId": share_id,
                    "sharedWith": target.id,
                    "access": req.access.as_str(),
                    "expiresAt": req.expires_at
                }))
                .ip(ip),
        )
        .await?;

    let dto = sqlx::query_as::<_, ShareDto>(
        "select s.id, s.document_id, s.shared_with, u.full_name as shared_with_name, \
           u.email as shared_with_email, s.shared_by, sb.full_name as shared_by_name, \
           s.access, s.expires_at, s.revoked_at, s.created_at \
         from document_shares s \
         join users u on u.id = s.shared_with \
         left join users sb on sb.id = s.shared_by \
         where s.id = $1",
    )
    .bind(share_id)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(dto)))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SharesQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
}

pub async fn list_shares(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<SharesQuery>,
) -> Result<Json<Page<ShareDto>>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip), document_id).await?;
    if !ctx.can_share {
        return Err(AppError::forbidden(
            "You do not have permission to view shares for this document",
        ));
    }
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from document_shares where document_id = $1 and revoked_at is null",
    )
    .bind(document_id)
    .fetch_one(&state.pool)
    .await?;
    let rows = sqlx::query_as::<_, ShareDto>(
        "select s.id, s.document_id, s.shared_with, u.full_name as shared_with_name, \
           u.email as shared_with_email, s.shared_by, sb.full_name as shared_by_name, \
           s.access, s.expires_at, s.revoked_at, s.created_at \
         from document_shares s \
         join users u on u.id = s.shared_with \
         left join users sb on sb.id = s.shared_by \
         where s.document_id = $1 and s.revoked_at is null \
         order by s.created_at desc limit $2 offset $3",
    )
    .bind(document_id)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(Page::new(rows, page, size, total)))
}

pub async fn revoke_share(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath((document_id, share_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_share {
        return Err(AppError::forbidden(
            "You do not have permission to revoke shares for this document",
        ));
    }
    let updated = sqlx::query(
        "update document_shares set revoked_at = now() \
         where id = $1 and document_id = $2 and revoked_at is null",
    )
    .bind(share_id)
    .bind(document_id)
    .execute(&state.pool)
    .await?;
    if updated.rows_affected() == 0 {
        let exists: Option<Uuid> =
            sqlx::query_scalar("select id from document_shares where id = $1 and document_id = $2")
                .bind(share_id)
                .bind(document_id)
                .fetch_optional(&state.pool)
                .await?;
        if exists.is_none() {
            return Err(AppError::not_found("Share not found"));
        }
    }
    state
        .audit
        .log(
            NewAudit::action("SHARE_REVOKED")
                .user(user.id, &user.email)
                .entity("DOCUMENT_SHARE", share_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({"documentId": document_id, "shareId": share_id}))
                .ip(ip),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct WithMeDto {
    pub share_id: Uuid,
    pub document_id: Uuid,
    pub title: String,
    pub case_id: Uuid,
    pub case_number: String,
    pub doc_type: DocumentType,
    pub classification: ClassificationLevel,
    pub access: AccessLevel,
    pub shared_by: Uuid,
    pub shared_by_name: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SharesWithMeQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
}

pub async fn shares_with_me(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<SharesWithMeQuery>,
) -> Result<Json<Page<WithMeDto>>, AppError> {
    let admin_auditor = state.policy.has_global_secret_clearance(user.role);
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from document_shares s \
         join documents d on d.id = s.document_id \
         join cases c on c.id = d.case_id \
         where s.shared_with = $1 and s.revoked_at is null \
           and (s.expires_at is null or s.expires_at > now()) \
           and (d.classification <> 'SECRET' or $2 \
                or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm \
                           where cm.case_id = d.case_id and cm.user_id = $1 and cm.access = 'EDIT'))",
    )
    .bind(user.id)
    .bind(admin_auditor)
    .fetch_one(&state.pool)
    .await?;
    let rows = sqlx::query_as::<_, WithMeDto>(
        "select s.id as share_id, d.id as document_id, d.title, c.id as case_id, \
           c.case_number, d.doc_type, d.classification, s.access, s.shared_by, \
           sb.full_name as shared_by_name, s.expires_at, s.created_at \
         from document_shares s \
         join documents d on d.id = s.document_id \
         join cases c on c.id = d.case_id \
         left join users sb on sb.id = s.shared_by \
         where s.shared_with = $1 and s.revoked_at is null \
           and (s.expires_at is null or s.expires_at > now()) \
           and (d.classification <> 'SECRET' or $2 \
                or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm \
                           where cm.case_id = d.case_id and cm.user_id = $1 and cm.access = 'EDIT')) \
         order by s.created_at desc limit $3 offset $4",
    )
    .bind(user.id)
    .bind(admin_auditor)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(Page::new(rows, page, size, total)))
}
