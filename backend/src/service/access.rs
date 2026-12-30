use crate::audit::NewAudit;
use crate::domain::{AccessLevel, CaseRow, DocumentRow, DocumentShare};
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

/// Outcome of a document read-access check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentAccessDecision {
    Allow,
    /// The caller has no relationship to the document: report 404 without revealing it.
    NotFound,
    /// The caller can see that the document exists but is not cleared for it: 403 + audit.
    ForbiddenAudited,
}

/// Pure access decision for a document, following the API contract: a document the caller
/// has no relationship with is reported as 404; a document in a case the caller can access
/// (or shared with the caller) whose classification/clearance check fails is 403 with an
/// audit entry.
pub fn document_access_decision(
    case_access: Option<AccessLevel>,
    has_active_share: bool,
    can_view: bool,
) -> DocumentAccessDecision {
    if can_view {
        DocumentAccessDecision::Allow
    } else if case_access.is_none() && !has_active_share {
        DocumentAccessDecision::NotFound
    } else {
        DocumentAccessDecision::ForbiddenAudited
    }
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
    match document_access_decision(ctx.case_info.effective, ctx.share.is_some(), ctx.can_view) {
        DocumentAccessDecision::Allow => Ok(ctx),
        DocumentAccessDecision::NotFound => Err(AppError::not_found("Document not found")),
        DocumentAccessDecision::ForbiddenAudited => {
            state
                .audit
                .log(
                    NewAudit::action("ACCESS_DENIED")
                        .user(user.id, &user.email)
                        .entity("DOCUMENT", document_id)
                        .case(Some(ctx.doc.case_id))
                        .details(
                            json!({"resource": "DOCUMENT", "reason": "classification or access denied"}),
                        )
                        .ip(ip.0.clone()),
                )
                .await?;
            Err(AppError::forbidden(
                "You do not have access to this document",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outsider_document_gets_404_and_known_but_denied_gets_403() {
        // No case membership and no share: do not reveal that the document exists.
        assert_eq!(
            document_access_decision(None, false, false),
            DocumentAccessDecision::NotFound
        );
        // Case member without SECRET clearance (VIEW/UPLOAD/COMMENT): 403 + audit.
        for level in [AccessLevel::View, AccessLevel::Comment, AccessLevel::Upload] {
            assert_eq!(
                document_access_decision(Some(level), false, false),
                DocumentAccessDecision::ForbiddenAudited
            );
        }
        // A share alone is not enough for SECRET, but the caller knows the document exists.
        assert_eq!(
            document_access_decision(None, true, false),
            DocumentAccessDecision::ForbiddenAudited
        );
        // Allowed reads pass through.
        assert_eq!(
            document_access_decision(Some(AccessLevel::View), false, true),
            DocumentAccessDecision::Allow
        );
        assert_eq!(
            document_access_decision(None, true, true),
            DocumentAccessDecision::Allow
        );
    }
}
