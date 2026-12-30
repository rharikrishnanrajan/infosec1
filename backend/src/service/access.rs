use crate::audit::NewAudit;
use crate::domain::{AccessLevel, CaseRow, DocumentRow, DocumentShare, UserRole};
use crate::error::AppError;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::state::AppState;
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct CaseAccessInfo {
    pub case: CaseRow,
    pub membership: Option<AccessLevel>,
    pub effective: Option<AccessLevel>,
    pub is_lead: bool,
}

impl CaseAccessInfo {
    pub fn is_auditor(&self, role: UserRole) -> bool {
        role == UserRole::Auditor
    }

    pub fn can_edit(&self) -> bool {
        matches!(self.effective, Some(level) if level.at_least(AccessLevel::Edit))
    }

    pub fn can_upload(&self) -> bool {
        matches!(self.effective, Some(level) if level.at_least(AccessLevel::Upload))
    }
}

pub async fn resolve_case_access(
    state: &AppState,
    user: &AuthUser,
    case: CaseRow,
) -> Result<CaseAccessInfo, AppError> {
    let membership = repository::find_membership(&state.pool, case.id, user.id).await?;
    let is_lead = case.lead_officer_id == user.id;
    let effective =
        state
            .policy
            .effective_case_access(user.role, user.id, case.lead_officer_id, membership);
    Ok(CaseAccessInfo {
        case,
        membership,
        effective,
        is_lead,
    })
}

/// Loads a case and enforces read access. Returns 404 if missing and 403 + audit entry
/// when the case exists but the caller is not allowed to know about it.
pub async fn load_case_for_user(
    state: &AppState,
    user: &AuthUser,
    ip: &ClientIp,
    case_id: Uuid,
) -> Result<CaseAccessInfo, AppError> {
    let case = repository::find_case(&state.pool, case_id)
        .await?
        .ok_or_else(|| AppError::not_found("Case not found"))?;
    let info = resolve_case_access(state, user, case).await?;
    if info.effective.is_none() {
        state
            .audit
            .log(
                NewAudit::action("ACCESS_DENIED")
                    .user(user.id, &user.email)
                    .entity("CASE", case_id)
                    .case(Some(case_id))
                    .details(json!({"resource": "CASE", "reason": "not a member"}))
                    .ip(ip.0.clone()),
            )
            .await?;
        return Err(AppError::forbidden("You do not have access to this case"));
    }
    Ok(info)
}

#[derive(Debug, Clone)]
pub struct DocumentContext {
    pub doc: DocumentRow,
    pub case_info: CaseAccessInfo,
    pub share: Option<DocumentShare>,
    pub share_access: Option<AccessLevel>,
    pub can_view: bool,
    pub can_comment: bool,
    pub can_upload: bool,
    pub can_edit: bool,
    pub can_share: bool,
    pub can_request_approval: bool,
    pub can_manage_hold: bool,
    pub can_approve: bool,
}

impl DocumentContext {
    pub fn case_id(&self) -> Uuid {
        self.doc.case_id
    }
}

pub async fn resolve_document_context(
    state: &AppState,
    user: &AuthUser,
    doc: DocumentRow,
) -> Result<DocumentContext, AppError> {
    let case = repository::find_case(&state.pool, doc.case_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document not found"))?;
    let case_info = resolve_case_access(state, user, case).await?;
    let now = Utc::now();
    let share = repository::find_active_share(&state.pool, doc.id, user.id, now).await?;
    let share_access = share.as_ref().and_then(|s| {
        state
            .policy
            .active_share_access(s.revoked_at, s.expires_at, s.access, now)
    });
    let can_view = state.policy.can_read_classification(
        user.role,
        case_info.effective,
        doc.classification,
        case_info.is_lead,
        share_access.is_some(),
    );
    let case_access = case_info.effective;
    let can_comment = can_view
        && state
            .policy
            .can_comment_document(user.role, case_access, share_access);
    let can_upload = can_view
        && state.policy.can_upload_version(
            user.role,
            case_access,
            doc.classification,
            case_info.is_lead,
        );
    let can_edit = can_view && state.policy.can_edit_document(user.role, case_access);
    let can_share = can_view && state.policy.can_share_document(user.role, case_access);
    let can_request_approval =
        can_view && state.policy.can_request_approval(user.role, case_access);
    let can_manage_hold = can_view && state.policy.can_manage_legal_hold(user.role, case_access);
    let can_approve = state.policy.can_approve(user.role);
    Ok(DocumentContext {
        doc,
        case_info,
        share,
        share_access,
        can_view,
        can_comment,
        can_upload,
        can_edit,
        can_share,
        can_request_approval,
        can_manage_hold,
        can_approve,
    })
}

/// Loads a document and enforces read access. Following the API contract, a document the
/// caller has no relationship with is reported as 404; a document in a case the caller can
/// access but whose classification/clearance check fails is 403 with an audit entry.
pub async fn load_document_for_user(
    state: &AppState,
    user: &AuthUser,
    ip: &ClientIp,
    document_id: Uuid,
) -> Result<DocumentContext, AppError> {
    let doc = repository::find_document(&state.pool, document_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document not found"))?;
    let ctx = resolve_document_context(state, user, doc).await?;
    if !ctx.can_view {
        if ctx.case_info.effective.is_none() && ctx.share.is_none() {
            return Err(AppError::not_found("Document not found"));
        }
        state
            .audit
            .log(NewAudit::action("ACCESS_DENIED")
                .user(user.id, &user.email)
                .entity("DOCUMENT", document_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({"resource": "DOCUMENT", "reason": "classification or access denied"}))
                .ip(ip.0.clone()))
            .await?;
        return Err(AppError::forbidden(
            "You do not have access to this document",
        ));
    }
    Ok(ctx)
}
