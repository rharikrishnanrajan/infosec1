use crate::domain::UserRole;
use crate::error::AppError;
use crate::security::auth::AuthUser;
use crate::state::AppState;
use crate::web::documents::DocumentSummary;
use axum::extract::State;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardResponse {
    pub active_cases: i64,
    pub documents: i64,
    pub pending_approvals: i64,
    pub integrity_status: String,
    pub recent_documents: Vec<DocumentSummary>,
    pub recent_activity: Vec<DashboardActivity>,
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct DashboardActivity {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub user_id: Option<Uuid>,
    pub user_name: Option<String>,
    pub user_email: Option<String>,
    pub action: String,
    pub entity_type: Option<String>,
    pub entity_id: Option<Uuid>,
    pub case_id: Option<Uuid>,
    pub case_number: Option<String>,
    pub document_id: Option<Uuid>,
    pub details: serde_json::Value,
}

const DOC_ACCESS_FILTER: &str = "($2 or c.lead_officer_id = $1 \
    or exists (select 1 from case_members cm where cm.case_id = d.case_id and cm.user_id = $1) \
    or exists (select 1 from document_shares s where s.document_id = d.id \
               and s.shared_with = $1 and s.revoked_at is null \
               and (s.expires_at is null or s.expires_at > now()))) \
    and (d.classification <> 'SECRET' or $3 \
         or c.lead_officer_id = $1 \
         or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                    and cm2.user_id = $1 and cm2.access = 'EDIT'))";

pub async fn dashboard(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<DashboardResponse>, AppError> {
    let see_all = state.policy.can_see_all_cases(user.role);
    let secret_cleared = matches!(user.role, UserRole::Admin | UserRole::Auditor);
    let admin = user.role == UserRole::Admin;
    let can_approve = state.policy.can_approve(user.role);

    let active_cases: i64 = sqlx::query_scalar(
        "select count(*)::bigint from cases c \
         where c.status <> 'CLOSED' \
           and ($2 or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm where cm.case_id = c.id and cm.user_id = $1))",
    )
    .bind(user.id)
    .bind(see_all)
    .fetch_one(&state.pool)
    .await?;

    let documents: i64 = sqlx::query_scalar(&format!(
        "select count(*)::bigint from documents d join cases c on c.id = d.case_id where {DOC_ACCESS_FILTER}"
    ))
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .fetch_one(&state.pool)
    .await?;

    let pending_approvals: i64 = sqlx::query_scalar(&format!(
        "select count(*)::bigint from approvals a \
         join documents d on d.id = a.document_id \
         join cases c on c.id = d.case_id \
         where a.status = 'PENDING' \
           and ($4 or a.requested_by = $1 or a.reviewer_id = $1 \
                or (a.reviewer_id is null and $5)) \
           and {DOC_ACCESS_FILTER}"
    ))
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .bind(admin)
    .bind(can_approve)
    .fetch_one(&state.pool)
    .await?;

    let integrity_status = match state.audit.verify_chain().await {
        Ok((true, _)) => "VERIFIED",
        Ok((false, _)) => "FAILED",
        Err(err) => {
            tracing::warn!(error = %err, "dashboard could not verify audit chain");
            "UNKNOWN"
        }
    }
    .to_string();

    let recent_documents = sqlx::query_as::<_, DocumentSummary>(&format!(
        "select d.id, d.case_id, c.case_number, d.title, d.doc_type, d.classification, \
           d.tags, d.approval_status, v.id as version_id, v.version_no, v.sha256, v.file_name, \
           v.size_bytes, v.mime_type, (v.signature is not null) as signed, v.signed_by, v.signed_at, \
           exists(select 1 from legal_holds lh where lh.document_id = d.id and lh.released_at is null) as has_active_hold, \
           d.retention_policy_id, d.created_by, d.created_at, d.updated_at \
         from documents d join cases c on c.id = d.case_id \
         left join document_versions v on v.id = d.current_version_id \
         where {DOC_ACCESS_FILTER} \
         order by d.updated_at desc limit 5"
    ))
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .fetch_all(&state.pool)
    .await?;

    let recent_activity = sqlx::query_as::<_, DashboardActivity>(
        "select a.id, a.occurred_at, a.user_id, u.full_name as user_name, a.user_email, a.action, \
           a.entity_type, a.entity_id, a.case_id, c.case_number, \
           case when a.details ? 'documentId' \
                     and (a.details->>'documentId') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
                then (a.details->>'documentId')::uuid \
                when a.entity_type in ('DOCUMENT','DOCUMENT_VERSION') then a.entity_id \
                else null end as document_id, \
           a.details \
         from audit_log a \
         left join users u on u.id = a.user_id \
         left join cases c on c.id = a.case_id \
         left join documents d on d.id = \
           case when a.details ? 'documentId' \
                     and (a.details->>'documentId') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
                then (a.details->>'documentId')::uuid \
                when a.entity_type in ('DOCUMENT','DOCUMENT_VERSION') then a.entity_id \
                else null end \
         where ($2 \
                or a.user_id = $1 \
                or (a.case_id is not null and (c.lead_officer_id = $1 \
                    or exists (select 1 from case_members cm where cm.case_id = a.case_id and cm.user_id = $1)))) \
           and (d.id is null or d.classification <> 'SECRET' or $3 \
                or c.lead_officer_id = $1 \
                or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                           and cm2.user_id = $1 and cm2.access = 'EDIT')) \
         order by a.id desc limit 8",
    )
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(DashboardResponse {
        active_cases,
        documents,
        pending_approvals,
        integrity_status,
        recent_documents,
        recent_activity,
    }))
}
