use crate::audit::NewAudit;
use crate::domain::{Approval, ApprovalStatus, UserStatus};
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
pub struct ApprovalDto {
    pub id: Uuid,
    pub document_id: Uuid,
    pub document_title: String,
    pub case_id: Uuid,
    pub case_number: String,
    pub version_id: Uuid,
    pub version_no: i32,
    pub requested_by: Uuid,
    pub requested_by_name: Option<String>,
    pub reviewer_id: Option<Uuid>,
    pub reviewer_name: Option<String>,
    pub status: ApprovalStatus,
    pub comment: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    #[sqlx(default)]
    pub can_decide: bool,
}

fn compute_can_decide(
    state: &AppState,
    user: &AuthUser,
    status: ApprovalStatus,
    reviewer_id: Option<Uuid>,
) -> bool {
    status == ApprovalStatus::Pending
        && state
            .policy
            .can_decide_approval(user.role, user.id, reviewer_id)
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalsQuery {
    pub status: Option<ApprovalStatus>,
    pub page: Option<i64>,
    pub size: Option<i64>,
}

const APPROVALS_BASE: &str = "from approvals a \
    join documents d on d.id = a.document_id \
    join cases c on c.id = d.case_id \
    join document_versions v on v.id = a.version_id \
    left join users rq on rq.id = a.requested_by \
    left join users rv on rv.id = a.reviewer_id \
    where a.status = $2 \
      and ($3 or a.requested_by = $1 or a.reviewer_id = $1 \
           or (a.reviewer_id is null and $4)) \
      and ($5 or c.lead_officer_id = $1 \
           or exists (select 1 from case_members cm where cm.case_id = d.case_id and cm.user_id = $1) \
           or exists (select 1 from document_shares s where s.document_id = d.id \
                      and s.shared_with = $1 and s.revoked_at is null \
                      and (s.expires_at is null or s.expires_at > now()))) \
      and (d.classification <> 'SECRET' or $6 \
           or c.lead_officer_id = $1 \
           or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                      and cm2.user_id = $1 and cm2.access = 'EDIT'))";

pub async fn list_approvals(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<ApprovalsQuery>,
) -> Result<Json<Page<ApprovalDto>>, AppError> {
    let status = query.status.unwrap_or(ApprovalStatus::Pending);
    if status == ApprovalStatus::NotRequested {
        return Err(AppError::validation(
            "status",
            "status must be PENDING, APPROVED or REJECTED",
        ));
    }
    let admin = state.policy.can_manage_all_approvals(user.role);
    let can_approve = state.policy.can_approve(user.role);
    let see_all = state.policy.can_see_all_cases(user.role);
    let secret_cleared = state.policy.has_global_secret_clearance(user.role);
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 = sqlx::query_scalar(&format!("select count(*)::bigint {APPROVALS_BASE}"))
        .bind(user.id)
        .bind(status)
        .bind(admin)
        .bind(can_approve)
        .bind(see_all)
        .bind(secret_cleared)
        .fetch_one(&state.pool)
        .await?;
    let rows = sqlx::query_as::<_, ApprovalDto>(&format!(
        "select a.id, a.document_id, d.title as document_title, d.case_id, c.case_number, \
           a.version_id, v.version_no, a.requested_by, rq.full_name as requested_by_name, \
           a.reviewer_id, rv.full_name as reviewer_name, a.status, a.comment, \
           a.requested_at, a.decided_at {APPROVALS_BASE} \
         order by a.requested_at desc, a.id asc limit $7 offset $8"
    ))
    .bind(user.id)
    .bind(status)
    .bind(admin)
    .bind(can_approve)
    .bind(see_all)
    .bind(secret_cleared)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    let content = rows
        .into_iter()
        .map(|mut row| {
            row.can_decide = compute_can_decide(&state, &user, row.status, row.reviewer_id);
            row
        })
        .collect();
    Ok(Json(Page::new(content, page, size, total)))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct CreateApprovalRequest {
    pub reviewer_id: Option<Uuid>,
}

pub async fn request_approval(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateApprovalRequest>,
) -> Result<(StatusCode, Json<ApprovalDto>), AppError> {
    req.validate()?;
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_request_approval {
        return Err(AppError::forbidden(
            "You do not have permission to request approval for this document",
        ));
    }
    if let Some(reviewer_id) = req.reviewer_id {
        let reviewer = repository::find_user_by_id(&state.pool, reviewer_id)
            .await?
            .ok_or_else(|| AppError::validation("reviewerId", "Reviewer not found"))?;
        if reviewer.status != UserStatus::Active {
            return Err(AppError::validation("reviewerId", "Reviewer is not active"));
        }
        if !state.policy.can_approve(reviewer.role) {
            return Err(AppError::validation(
                "reviewerId",
                "Reviewer must be a prosecutor, court clerk or administrator",
            ));
        }
    }
    let approval_id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    let doc_state: Option<(ApprovalStatus, Option<Uuid>)> = sqlx::query_as(
        "select approval_status, current_version_id from documents where id = $1 for update",
    )
    .bind(document_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((doc_status, current_version_id)) = doc_state else {
        return Err(AppError::not_found("Document not found"));
    };
    let Some(version_id) = current_version_id else {
        return Err(AppError::conflict(
            "This document has no version to approve",
        ));
    };
    let existing_pending: Option<Uuid> = sqlx::query_scalar(
        "select id from approvals where document_id = $1 and status = 'PENDING' limit 1",
    )
    .bind(document_id)
    .fetch_optional(&mut *tx)
    .await?;
    if existing_pending.is_some() || doc_status == ApprovalStatus::Pending {
        return Err(AppError::conflict_code(
            "An approval request is already pending for this document",
            "APPROVAL_PENDING",
        ));
    }
    sqlx::query(
        "insert into approvals (id, document_id, version_id, requested_by, reviewer_id, status) \
         values ($1, $2, $3, $4, $5, 'PENDING')",
    )
    .bind(approval_id)
    .bind(document_id)
    .bind(version_id)
    .bind(user.id)
    .bind(req.reviewer_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("update documents set approval_status = 'PENDING' where id = $1")
        .bind(document_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    match req.reviewer_id {
        Some(reviewer_id) => {
            if let Err(err) = notification_service::notify(
                &state.pool,
                reviewer_id,
                "APPROVAL_REQUESTED",
                "A document is awaiting your approval.",
                Some(document_id),
            )
            .await
            {
                tracing::error!(error = %err, "failed to notify reviewer");
            }
        }
        None => {
            let reviewers: Vec<Uuid> = sqlx::query_scalar(
                "select id from users where status = 'ACTIVE' and role in ('PROSECUTOR','COURT_CLERK','ADMIN')",
            )
            .fetch_all(&state.pool)
            .await?;
            for reviewer_id in reviewers {
                if let Err(err) = notification_service::notify(
                    &state.pool,
                    reviewer_id,
                    "APPROVAL_REQUESTED",
                    "A document is awaiting your approval.",
                    Some(document_id),
                )
                .await
                {
                    tracing::error!(error = %err, "failed to notify approver");
                }
            }
        }
    }

    state
        .audit
        .log(
            NewAudit::action("APPROVAL_REQUESTED")
                .user(user.id, &user.email)
                .entity("APPROVAL", approval_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "approvalId": approval_id,
                    "versionId": version_id,
                    "reviewerId": req.reviewer_id
                }))
                .ip(ip),
        )
        .await?;

    let dto = fetch_approval_dto(&state, approval_id).await?;
    let mut dto = dto;
    dto.can_decide = compute_can_decide(&state, &user, dto.status, dto.reviewer_id);
    Ok((StatusCode::CREATED, Json(dto)))
}

async fn fetch_approval_dto(state: &AppState, approval_id: Uuid) -> Result<ApprovalDto, AppError> {
    sqlx::query_as::<_, ApprovalDto>(
        "select a.id, a.document_id, d.title as document_title, d.case_id, c.case_number, \
           a.version_id, v.version_no, a.requested_by, rq.full_name as requested_by_name, \
           a.reviewer_id, rv.full_name as reviewer_name, a.status, a.comment, \
           a.requested_at, a.decided_at \
         from approvals a \
         join documents d on d.id = a.document_id \
         join cases c on c.id = d.case_id \
         join document_versions v on v.id = a.version_id \
         left join users rq on rq.id = a.requested_by \
         left join users rv on rv.id = a.reviewer_id \
         where a.id = $1",
    )
    .bind(approval_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("Approval not found"))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApproveRequest {
    pub comment: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RejectRequest {
    pub comment: Option<String>,
}

async fn decide(
    state: &AppState,
    user: &AuthUser,
    ip: &ClientIp,
    approval_id: Uuid,
    approve: bool,
    comment: Option<String>,
) -> Result<Json<ApprovalDto>, AppError> {
    let approval = sqlx::query_as::<_, Approval>("select * from approvals where id = $1")
        .bind(approval_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::not_found("Approval not found"))?;
    let ctx = load_document_for_user(state, user, ip, approval.document_id).await?;
    if !state.policy.can_approve(user.role) {
        return Err(AppError::forbidden(
            "Only a prosecutor, court clerk or administrator can decide approvals",
        ));
    }
    if !state
        .policy
        .can_decide_approval(user.role, user.id, approval.reviewer_id)
    {
        return Err(AppError::forbidden(
            "This approval was assigned to a different reviewer",
        ));
    }
    if approval.status != ApprovalStatus::Pending {
        return Err(AppError::conflict_code(
            "This approval has already been decided",
            "APPROVAL_ALREADY_DECIDED",
        ));
    }
    if Some(approval.version_id) != ctx.doc.current_version_id {
        return Err(AppError::conflict(
            "This approval belongs to an older version of the document",
        ));
    }
    let comment = comment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    if let Some(c) = &comment {
        if c.len() > 5000 || c.contains('\0') {
            return Err(AppError::validation("comment", "Comment is too long"));
        }
    }
    if !approve && comment.is_none() {
        return Err(AppError::validation(
            "comment",
            "A comment is required when rejecting a document",
        ));
    }
    let new_status = if approve {
        ApprovalStatus::Approved
    } else {
        ApprovalStatus::Rejected
    };
    let mut tx = state.pool.begin().await?;
    let updated = sqlx::query(
        "update approvals set status = $1, comment = $2, decided_at = now(), \
           reviewer_id = coalesce(reviewer_id, $3) \
         where id = $4 and status = 'PENDING'",
    )
    .bind(new_status)
    .bind(&comment)
    .bind(user.id)
    .bind(approval_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(AppError::conflict_code(
            "This approval has already been decided",
            "APPROVAL_ALREADY_DECIDED",
        ));
    }
    sqlx::query("update documents set approval_status = $1 where id = $2")
        .bind(new_status)
        .bind(approval.document_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    if let Err(err) = notification_service::notify(
        &state.pool,
        approval.requested_by,
        if approve {
            "APPROVAL_APPROVED"
        } else {
            "APPROVAL_REJECTED"
        },
        if approve {
            "Your document approval request was approved."
        } else {
            "Your document approval request was rejected."
        },
        Some(approval.document_id),
    )
    .await
    {
        tracing::error!(error = %err, "failed to notify requester");
    }

    state
        .audit
        .log(
            NewAudit::action(if approve {
                "APPROVAL_APPROVED"
            } else {
                "APPROVAL_REJECTED"
            })
            .user(user.id, &user.email)
            .entity("APPROVAL", approval_id)
            .case(Some(ctx.doc.case_id))
            .details(json!({
                "documentId": approval.document_id,
                "approvalId": approval_id,
                "versionId": approval.version_id,
                "status": new_status.as_str(),
                "comment": comment
            }))
            .ip(ip.0.clone()),
        )
        .await?;

    let dto = fetch_approval_dto(state, approval_id).await?;
    Ok(Json(dto))
}

pub async fn approve_approval(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ApproveRequest>,
) -> Result<Json<ApprovalDto>, AppError> {
    decide(&state, &user, &ClientIp(ip), approval_id, true, req.comment).await
}

pub async fn reject_approval(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RejectRequest>,
) -> Result<Json<ApprovalDto>, AppError> {
    decide(
        &state,
        &user,
        &ClientIp(ip),
        approval_id,
        false,
        req.comment,
    )
    .await
}
