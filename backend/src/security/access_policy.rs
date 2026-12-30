use crate::domain::{AccessLevel, ClassificationLevel, UserRole};
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Central authorization policy. All role, case membership, classification, share and
/// approval rules live here so they can be reviewed and tested in one place.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccessPolicy;

impl AccessPolicy {
    pub fn new() -> Self {
        Self
    }

    pub fn can_manage_users(self, role: UserRole) -> bool {
        role == UserRole::Admin
    }

    pub fn can_manage_retention_policies(self, role: UserRole) -> bool {
        role == UserRole::Admin
    }

    pub fn can_view_audit(self, role: UserRole) -> bool {
        matches!(role, UserRole::Admin | UserRole::Auditor)
    }

    pub fn can_view_reports(self, role: UserRole) -> bool {
        matches!(role, UserRole::Admin | UserRole::Auditor)
    }

    pub fn can_create_case(self, role: UserRole) -> bool {
        matches!(
            role,
            UserRole::Admin | UserRole::InvestigatingOfficer | UserRole::Prosecutor
        )
    }

    pub fn can_see_all_cases(self, role: UserRole) -> bool {
        matches!(role, UserRole::Admin | UserRole::Auditor)
    }

    /// Effective access level for a case. AUDITOR is always read-only VIEW; ADMIN and the
    /// lead officer always have EDIT; otherwise the case_members row decides.
    pub fn effective_case_access(
        self,
        role: UserRole,
        user_id: Uuid,
        lead_officer_id: Uuid,
        membership: Option<AccessLevel>,
    ) -> Option<AccessLevel> {
        if role == UserRole::Auditor {
            return Some(AccessLevel::View);
        }
        if role == UserRole::Admin {
            return Some(AccessLevel::Edit);
        }
        if user_id == lead_officer_id {
            return Some(AccessLevel::Edit);
        }
        membership
    }

    pub fn can_read_case(
        self,
        role: UserRole,
        user_id: Uuid,
        lead_officer_id: Uuid,
        membership: Option<AccessLevel>,
    ) -> bool {
        self.effective_case_access(role, user_id, lead_officer_id, membership)
            .is_some()
    }

    pub fn can_comment_case(
        self,
        role: UserRole,
        user_id: Uuid,
        lead_officer_id: Uuid,
        membership: Option<AccessLevel>,
    ) -> bool {
        matches!(
            self.effective_case_access(role, user_id, lead_officer_id, membership),
            Some(level) if level.at_least(AccessLevel::Comment)
        )
    }

    pub fn can_upload_case(
        self,
        role: UserRole,
        user_id: Uuid,
        lead_officer_id: Uuid,
        membership: Option<AccessLevel>,
    ) -> bool {
        matches!(
            self.effective_case_access(role, user_id, lead_officer_id, membership),
            Some(level) if level.at_least(AccessLevel::Upload)
        )
    }

    pub fn can_edit_case(
        self,
        role: UserRole,
        user_id: Uuid,
        lead_officer_id: Uuid,
        membership: Option<AccessLevel>,
    ) -> bool {
        matches!(
            self.effective_case_access(role, user_id, lead_officer_id, membership),
            Some(level) if level.at_least(AccessLevel::Edit)
        )
    }

    pub fn can_manage_members(self, _role: UserRole, case_access: Option<AccessLevel>) -> bool {
        matches!(case_access, Some(level) if level.at_least(AccessLevel::Edit))
    }

    pub fn can_manage_legal_hold(self, role: UserRole, case_access: Option<AccessLevel>) -> bool {
        self.can_manage_members(role, case_access)
    }

    pub fn can_share_document(self, role: UserRole, case_access: Option<AccessLevel>) -> bool {
        self.can_manage_members(role, case_access)
    }

    pub fn can_edit_document(self, role: UserRole, case_access: Option<AccessLevel>) -> bool {
        self.can_manage_members(role, case_access)
    }

    pub fn can_request_approval(self, role: UserRole, case_access: Option<AccessLevel>) -> bool {
        self.can_manage_members(role, case_access)
    }

    /// Roles that are cleared for SECRET documents in every case they can access.
    /// Used by list/report queries that filter SECRET rows at the SQL level.
    pub fn has_global_secret_clearance(self, role: UserRole) -> bool {
        matches!(role, UserRole::Admin | UserRole::Auditor)
    }

    /// Whether the caller holds effective clearance for a document with the given
    /// classification, based on case access and/or an active share.
    pub fn can_read_classification(
        self,
        role: UserRole,
        case_access: Option<AccessLevel>,
        classification: ClassificationLevel,
        is_lead_officer: bool,
        has_active_share: bool,
    ) -> bool {
        if case_access.is_none() && !has_active_share {
            return false;
        }
        if classification != ClassificationLevel::Secret {
            return true;
        }
        if self.has_global_secret_clearance(role) {
            return true;
        }
        if is_lead_officer {
            return true;
        }
        matches!(case_access, Some(level) if level.at_least(AccessLevel::Edit))
    }

    pub fn can_create_document(
        self,
        role: UserRole,
        case_access: Option<AccessLevel>,
        classification: ClassificationLevel,
    ) -> bool {
        let Some(level) = case_access else {
            return false;
        };
        if !level.at_least(AccessLevel::Upload) {
            return false;
        }
        if classification == ClassificationLevel::Secret && !level.at_least(AccessLevel::Edit) {
            return false;
        }
        let _ = role;
        true
    }

    pub fn can_upload_version(
        self,
        role: UserRole,
        case_access: Option<AccessLevel>,
        classification: ClassificationLevel,
        is_lead_officer: bool,
    ) -> bool {
        if classification == ClassificationLevel::Secret {
            // SECRET requires lead officer, ADMIN, AUDITOR (read-only) or EDIT membership.
            let cleared = matches!(role, UserRole::Admin)
                || is_lead_officer
                || matches!(case_access, Some(level) if level.at_least(AccessLevel::Edit));
            if !cleared {
                return false;
            }
        }
        matches!(case_access, Some(level) if level.at_least(AccessLevel::Upload))
    }

    pub fn can_comment_document(
        self,
        role: UserRole,
        case_access: Option<AccessLevel>,
        share_access: Option<AccessLevel>,
    ) -> bool {
        if role == UserRole::Auditor {
            return false;
        }
        let case_ok = matches!(case_access, Some(level) if level.at_least(AccessLevel::Comment));
        let share_ok = matches!(share_access, Some(level) if level.at_least(AccessLevel::Comment));
        case_ok || share_ok
    }

    pub fn can_view_document_metadata(
        self,
        case_access: Option<AccessLevel>,
        share_access: Option<AccessLevel>,
    ) -> bool {
        case_access.is_some() || share_access.is_some()
    }

    /// Approvals may only be decided by PROSECUTOR, COURT_CLERK or ADMIN.
    pub fn can_approve(self, role: UserRole) -> bool {
        matches!(
            role,
            UserRole::Prosecutor | UserRole::CourtClerk | UserRole::Admin
        )
    }

    /// ADMIN can see and decide every approval, even one assigned to another reviewer.
    pub fn can_manage_all_approvals(self, role: UserRole) -> bool {
        role == UserRole::Admin
    }

    /// Whether the caller may decide this pending approval. If a reviewer was assigned,
    /// only that reviewer or an ADMIN may decide it; unassigned approvals may be decided
    /// by any role allowed by `can_approve`.
    pub fn can_decide_approval(
        self,
        role: UserRole,
        user_id: Uuid,
        reviewer_id: Option<Uuid>,
    ) -> bool {
        if !self.can_approve(role) {
            return false;
        }
        match reviewer_id {
            Some(rid) => rid == user_id || self.can_manage_all_approvals(role),
            None => true,
        }
    }

    /// Active share access at the given time. Revoked or expired shares grant nothing.
    pub fn active_share_access(
        self,
        revoked_at: Option<DateTime<Utc>>,
        expires_at: Option<DateTime<Utc>>,
        access: AccessLevel,
        now: DateTime<Utc>,
    ) -> Option<AccessLevel> {
        if revoked_at.is_some() {
            return None;
        }
        if let Some(exp) = expires_at {
            if exp <= now {
                return None;
            }
        }
        if access.at_least(AccessLevel::View) && !access.at_least(AccessLevel::Upload) {
            Some(access)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    const ROLES: [UserRole; 6] = UserRole::ALL;

    #[test]
    fn admin_and_auditor_see_all_cases() {
        let id = Uuid::new_v4();
        let lead = Uuid::new_v4();
        let p = AccessPolicy::new();
        for role in ROLES {
            let sees_all = matches!(role, UserRole::Admin | UserRole::Auditor);
            assert_eq!(p.can_see_all_cases(role), sees_all);
            assert_eq!(p.can_read_case(role, id, lead, None), sees_all);
        }
        // The lead officer always reads their own case regardless of role.
        assert!(p.can_read_case(UserRole::InvestigatingOfficer, lead, lead, None));
        assert_eq!(
            p.effective_case_access(UserRole::Admin, id, lead, None),
            Some(AccessLevel::Edit)
        );
        assert_eq!(
            p.effective_case_access(UserRole::Auditor, id, lead, Some(AccessLevel::Edit)),
            Some(AccessLevel::View)
        );
        assert!(!p.can_upload_case(UserRole::Auditor, id, lead, Some(AccessLevel::Edit)));
        assert!(!p.can_edit_case(UserRole::Auditor, id, lead, Some(AccessLevel::Edit)));
    }

    #[test]
    fn outsider_cannot_read_case() {
        let p = AccessPolicy::new();
        let id = Uuid::new_v4();
        let lead = Uuid::new_v4();
        for role in [
            UserRole::InvestigatingOfficer,
            UserRole::Prosecutor,
            UserRole::CourtClerk,
            UserRole::ForensicAnalyst,
        ] {
            assert!(!p.can_read_case(role, id, lead, None));
            assert!(!p.can_comment_case(role, id, lead, None));
            assert!(!p.can_upload_case(role, id, lead, None));
            assert!(!p.can_edit_case(role, id, lead, None));
        }
    }

    #[test]
    fn lead_officer_has_edit() {
        let p = AccessPolicy::new();
        let id = Uuid::new_v4();
        assert_eq!(
            p.effective_case_access(UserRole::InvestigatingOfficer, id, id, None),
            Some(AccessLevel::Edit)
        );
        assert!(p.can_edit_case(UserRole::InvestigatingOfficer, id, id, None));
    }

    #[test]
    fn membership_levels_are_ordered() {
        let p = AccessPolicy::new();
        let id = Uuid::new_v4();
        let lead = Uuid::new_v4();
        let role = UserRole::InvestigatingOfficer;
        assert!(!p.can_comment_case(role, id, lead, Some(AccessLevel::View)));
        assert!(p.can_comment_case(role, id, lead, Some(AccessLevel::Comment)));
        assert!(!p.can_upload_case(role, id, lead, Some(AccessLevel::Comment)));
        assert!(p.can_upload_case(role, id, lead, Some(AccessLevel::Upload)));
        assert!(!p.can_edit_case(role, id, lead, Some(AccessLevel::Upload)));
        assert!(p.can_edit_case(role, id, lead, Some(AccessLevel::Edit)));
    }

    #[test]
    fn classification_gate() {
        let p = AccessPolicy::new();
        // No access and no share.
        for role in ROLES {
            assert!(!p.can_read_classification(
                role,
                None,
                ClassificationLevel::Public,
                false,
                false
            ));
        }
        // Public / confidential need case access or active share.
        for role in ROLES {
            assert!(p.can_read_classification(
                role,
                Some(AccessLevel::View),
                ClassificationLevel::Public,
                false,
                false
            ));
            assert!(p.can_read_classification(
                role,
                None,
                ClassificationLevel::Confidential,
                false,
                true
            ));
        }
        // Secret needs lead, admin, auditor, or EDIT membership.
        assert!(!p.can_read_classification(
            UserRole::InvestigatingOfficer,
            Some(AccessLevel::Upload),
            ClassificationLevel::Secret,
            false,
            false
        ));
        assert!(p.can_read_classification(
            UserRole::InvestigatingOfficer,
            Some(AccessLevel::Edit),
            ClassificationLevel::Secret,
            false,
            false
        ));
        assert!(p.can_read_classification(
            UserRole::InvestigatingOfficer,
            Some(AccessLevel::Edit),
            ClassificationLevel::Secret,
            true,
            false
        ));
        assert!(p.can_read_classification(
            UserRole::Admin,
            Some(AccessLevel::Edit),
            ClassificationLevel::Secret,
            false,
            false
        ));
        assert!(p.can_read_classification(
            UserRole::Auditor,
            Some(AccessLevel::View),
            ClassificationLevel::Secret,
            false,
            false
        ));
        // A share alone does not grant secret access to a non-cleared user.
        assert!(!p.can_read_classification(
            UserRole::Prosecutor,
            None,
            ClassificationLevel::Secret,
            false,
            true
        ));
        assert!(!p.can_read_classification(
            UserRole::ForensicAnalyst,
            Some(AccessLevel::Upload),
            ClassificationLevel::Secret,
            false,
            true
        ));
    }

    #[test]
    fn secret_upload_requires_edit() {
        let p = AccessPolicy::new();
        assert!(!p.can_create_document(
            UserRole::InvestigatingOfficer,
            Some(AccessLevel::Upload),
            ClassificationLevel::Secret
        ));
        assert!(p.can_create_document(
            UserRole::InvestigatingOfficer,
            Some(AccessLevel::Edit),
            ClassificationLevel::Secret
        ));
        assert!(p.can_create_document(
            UserRole::ForensicAnalyst,
            Some(AccessLevel::Upload),
            ClassificationLevel::Confidential
        ));
        assert!(!p.can_create_document(
            UserRole::Auditor,
            Some(AccessLevel::View),
            ClassificationLevel::Public
        ));
    }

    #[test]
    fn approvals_only_for_three_roles() {
        let p = AccessPolicy::new();
        for role in ROLES {
            let expected = matches!(
                role,
                UserRole::Admin | UserRole::Prosecutor | UserRole::CourtClerk
            );
            assert_eq!(p.can_approve(role), expected, "{role:?}");
        }
    }

    #[test]
    fn shares_respect_revocation_expiry_and_level() {
        let p = AccessPolicy::new();
        let now = Utc::now();
        assert_eq!(
            p.active_share_access(None, None, AccessLevel::View, now),
            Some(AccessLevel::View)
        );
        assert_eq!(
            p.active_share_access(
                None,
                Some(now + Duration::hours(1)),
                AccessLevel::Comment,
                now
            ),
            Some(AccessLevel::Comment)
        );
        assert_eq!(
            p.active_share_access(Some(now), None, AccessLevel::View, now),
            None
        );
        assert_eq!(
            p.active_share_access(
                None,
                Some(now - Duration::seconds(1)),
                AccessLevel::View,
                now
            ),
            None
        );
        assert_eq!(
            p.active_share_access(None, None, AccessLevel::Edit, now),
            None
        );
        assert_eq!(
            p.active_share_access(None, None, AccessLevel::Upload, now),
            None
        );
    }

    #[test]
    fn comment_permissions() {
        let p = AccessPolicy::new();
        assert!(p.can_comment_document(
            UserRole::InvestigatingOfficer,
            Some(AccessLevel::Comment),
            None
        ));
        assert!(p.can_comment_document(UserRole::Prosecutor, None, Some(AccessLevel::Comment)));
        assert!(!p.can_comment_document(UserRole::Prosecutor, None, Some(AccessLevel::View)));
        assert!(!p.can_comment_document(
            UserRole::Auditor,
            Some(AccessLevel::Edit),
            Some(AccessLevel::Comment)
        ));
    }

    #[test]
    fn global_secret_clearance_and_approval_decision() {
        let p = AccessPolicy::new();
        for role in ROLES {
            assert_eq!(
                p.has_global_secret_clearance(role),
                matches!(role, UserRole::Admin | UserRole::Auditor),
                "{role:?}"
            );
            assert_eq!(
                p.can_manage_all_approvals(role),
                role == UserRole::Admin,
                "{role:?}"
            );
        }
        let user = Uuid::new_v4();
        let other = Uuid::new_v4();
        // Reviewer assignment: only the assigned reviewer or an admin may decide.
        assert!(p.can_decide_approval(UserRole::Prosecutor, user, Some(user)));
        assert!(!p.can_decide_approval(UserRole::Prosecutor, user, Some(other)));
        assert!(p.can_decide_approval(UserRole::Admin, user, Some(other)));
        assert!(p.can_decide_approval(UserRole::CourtClerk, user, None));
        assert!(!p.can_decide_approval(UserRole::InvestigatingOfficer, user, None));
        assert!(!p.can_decide_approval(UserRole::Auditor, user, Some(user)));
    }

    #[test]
    fn create_case_roles() {
        let p = AccessPolicy::new();
        assert!(p.can_create_case(UserRole::Admin));
        assert!(p.can_create_case(UserRole::InvestigatingOfficer));
        assert!(p.can_create_case(UserRole::Prosecutor));
        assert!(!p.can_create_case(UserRole::Auditor));
        assert!(!p.can_create_case(UserRole::CourtClerk));
        assert!(!p.can_create_case(UserRole::ForensicAnalyst));
    }
}
