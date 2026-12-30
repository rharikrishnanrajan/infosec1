use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgHasArrayType, PgTypeInfo};
use sqlx::Type;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[sqlx(type_name = "user_role", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserRole {
    Admin,
    InvestigatingOfficer,
    Prosecutor,
    CourtClerk,
    ForensicAnalyst,
    Auditor,
}

impl UserRole {
    pub const ALL: [UserRole; 6] = [
        UserRole::Admin,
        UserRole::InvestigatingOfficer,
        UserRole::Prosecutor,
        UserRole::CourtClerk,
        UserRole::ForensicAnalyst,
        UserRole::Auditor,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            UserRole::Admin => "ADMIN",
            UserRole::InvestigatingOfficer => "INVESTIGATING_OFFICER",
            UserRole::Prosecutor => "PROSECUTOR",
            UserRole::CourtClerk => "COURT_CLERK",
            UserRole::ForensicAnalyst => "FORENSIC_ANALYST",
            UserRole::Auditor => "AUDITOR",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ADMIN" => Some(UserRole::Admin),
            "INVESTIGATING_OFFICER" => Some(UserRole::InvestigatingOfficer),
            "PROSECUTOR" => Some(UserRole::Prosecutor),
            "COURT_CLERK" => Some(UserRole::CourtClerk),
            "FORENSIC_ANALYST" => Some(UserRole::ForensicAnalyst),
            "AUDITOR" => Some(UserRole::Auditor),
            _ => None,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            UserRole::Admin => "Manages users, departments, retention policies and can access every case.",
            UserRole::InvestigatingOfficer => "Investigates cases assigned to them or where they are a member.",
            UserRole::Prosecutor => "Reviews evidence and approves or rejects documents.",
            UserRole::CourtClerk => "Reviews court filings and approves or rejects documents.",
            UserRole::ForensicAnalyst => "Uploads and analyses forensic records for assigned cases.",
            UserRole::Auditor => "Read-only access to cases, documents, audit log and reports.",
        }
    }
}

impl std::fmt::Display for UserRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[sqlx(type_name = "user_status", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserStatus {
    Active,
    Invited,
    Disabled,
}

impl UserStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            UserStatus::Active => "ACTIVE",
            UserStatus::Invited => "INVITED",
            UserStatus::Disabled => "DISABLED",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ACTIVE" => Some(UserStatus::Active),
            "INVITED" => Some(UserStatus::Invited),
            "DISABLED" => Some(UserStatus::Disabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Type)]
#[sqlx(type_name = "classification_level", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClassificationLevel {
    Public,
    Confidential,
    Secret,
}

impl ClassificationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            ClassificationLevel::Public => "PUBLIC",
            ClassificationLevel::Confidential => "CONFIDENTIAL",
            ClassificationLevel::Secret => "SECRET",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "PUBLIC" => Some(ClassificationLevel::Public),
            "CONFIDENTIAL" => Some(ClassificationLevel::Confidential),
            "SECRET" => Some(ClassificationLevel::Secret),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[sqlx(type_name = "case_status", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaseStatus {
    UnderInvestigation,
    ChargeSheetFiled,
    InCourt,
    Closed,
}

impl CaseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CaseStatus::UnderInvestigation => "UNDER_INVESTIGATION",
            CaseStatus::ChargeSheetFiled => "CHARGE_SHEET_FILED",
            CaseStatus::InCourt => "IN_COURT",
            CaseStatus::Closed => "CLOSED",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "UNDER_INVESTIGATION" => Some(CaseStatus::UnderInvestigation),
            "CHARGE_SHEET_FILED" => Some(CaseStatus::ChargeSheetFiled),
            "IN_COURT" => Some(CaseStatus::InCourt),
            "CLOSED" => Some(CaseStatus::Closed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[sqlx(type_name = "document_type", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DocumentType {
    Fir,
    PoliceReport,
    InvestigationRecord,
    WitnessStatement,
    ChargeSheet,
    CourtFiling,
    EvidenceRecord,
    ForensicReport,
    LegalNotice,
    Judgment,
    Memo,
    Other,
}

impl DocumentType {
    pub const ALL: [DocumentType; 12] = [
        DocumentType::Fir,
        DocumentType::PoliceReport,
        DocumentType::InvestigationRecord,
        DocumentType::WitnessStatement,
        DocumentType::ChargeSheet,
        DocumentType::CourtFiling,
        DocumentType::EvidenceRecord,
        DocumentType::ForensicReport,
        DocumentType::LegalNotice,
        DocumentType::Judgment,
        DocumentType::Memo,
        DocumentType::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DocumentType::Fir => "FIR",
            DocumentType::PoliceReport => "POLICE_REPORT",
            DocumentType::InvestigationRecord => "INVESTIGATION_RECORD",
            DocumentType::WitnessStatement => "WITNESS_STATEMENT",
            DocumentType::ChargeSheet => "CHARGE_SHEET",
            DocumentType::CourtFiling => "COURT_FILING",
            DocumentType::EvidenceRecord => "EVIDENCE_RECORD",
            DocumentType::ForensicReport => "FORENSIC_REPORT",
            DocumentType::LegalNotice => "LEGAL_NOTICE",
            DocumentType::Judgment => "JUDGMENT",
            DocumentType::Memo => "MEMO",
            DocumentType::Other => "OTHER",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "FIR" => Some(DocumentType::Fir),
            "POLICE_REPORT" => Some(DocumentType::PoliceReport),
            "INVESTIGATION_RECORD" => Some(DocumentType::InvestigationRecord),
            "WITNESS_STATEMENT" => Some(DocumentType::WitnessStatement),
            "CHARGE_SHEET" => Some(DocumentType::ChargeSheet),
            "COURT_FILING" => Some(DocumentType::CourtFiling),
            "EVIDENCE_RECORD" => Some(DocumentType::EvidenceRecord),
            "FORENSIC_REPORT" => Some(DocumentType::ForensicReport),
            "LEGAL_NOTICE" => Some(DocumentType::LegalNotice),
            "JUDGMENT" => Some(DocumentType::Judgment),
            "MEMO" => Some(DocumentType::Memo),
            "OTHER" => Some(DocumentType::Other),
            _ => None,
        }
    }
}

impl PgHasArrayType for DocumentType {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("document_type")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[sqlx(type_name = "access_level", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccessLevel {
    View,
    Comment,
    Upload,
    Edit,
}

impl AccessLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            AccessLevel::View => "VIEW",
            AccessLevel::Comment => "COMMENT",
            AccessLevel::Upload => "UPLOAD",
            AccessLevel::Edit => "EDIT",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "VIEW" => Some(AccessLevel::View),
            "COMMENT" => Some(AccessLevel::Comment),
            "UPLOAD" => Some(AccessLevel::Upload),
            "EDIT" => Some(AccessLevel::Edit),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            AccessLevel::View => 0,
            AccessLevel::Comment => 1,
            AccessLevel::Upload => 2,
            AccessLevel::Edit => 3,
        }
    }

    pub fn at_least(self, other: AccessLevel) -> bool {
        self.rank() >= other.rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[sqlx(type_name = "approval_status", rename_all = "SCREAMING_SNAKE_CASE")]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalStatus {
    NotRequested,
    Pending,
    Approved,
    Rejected,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalStatus::NotRequested => "NOT_REQUESTED",
            ApprovalStatus::Pending => "PENDING",
            ApprovalStatus::Approved => "APPROVED",
            ApprovalStatus::Rejected => "REJECTED",
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Department {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub password_hash: Option<String>,
    pub full_name: String,
    pub badge_id: Option<String>,
    pub role: UserRole,
    pub department_id: Option<Uuid>,
    pub status: UserStatus,
    pub two_factor_enabled: bool,
    pub signing_public_key: Option<String>,
    pub key_fingerprint: Option<String>,
    pub failed_login_count: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RetentionPolicy {
    pub id: Uuid,
    pub name: String,
    pub applies_to: Vec<DocumentType>,
    pub retention_years: Option<i32>,
    pub keep_until_case_closed: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CaseRow {
    pub id: Uuid,
    pub case_number: String,
    pub title: String,
    pub description: Option<String>,
    pub classification: ClassificationLevel,
    pub status: CaseStatus,
    pub lead_officer_id: Uuid,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CaseMember {
    pub case_id: Uuid,
    pub user_id: Uuid,
    pub access: AccessLevel,
    pub added_by: Uuid,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocumentRow {
    pub id: Uuid,
    pub case_id: Uuid,
    pub doc_type: DocumentType,
    pub title: String,
    pub classification: ClassificationLevel,
    pub tags: Vec<String>,
    pub extracted_text: Option<String>,
    pub approval_status: ApprovalStatus,
    pub retention_policy_id: Option<Uuid>,
    pub current_version_id: Option<Uuid>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocumentVersion {
    pub id: Uuid,
    pub document_id: Uuid,
    pub version_no: i32,
    pub storage_path: String,
    pub file_name: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub signature: Option<String>,
    pub signed_by: Option<Uuid>,
    pub signed_at: Option<DateTime<Utc>>,
    pub uploaded_by: Uuid,
    pub uploaded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocumentShare {
    pub id: Uuid,
    pub document_id: Uuid,
    pub shared_with: Uuid,
    pub shared_by: Uuid,
    pub access: AccessLevel,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DocumentComment {
    pub id: Uuid,
    pub document_id: Uuid,
    pub user_id: Uuid,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Approval {
    pub id: Uuid,
    pub document_id: Uuid,
    pub version_id: Uuid,
    pub requested_by: Uuid,
    pub reviewer_id: Option<Uuid>,
    pub status: ApprovalStatus,
    pub comment: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LegalHold {
    pub id: Uuid,
    pub document_id: Uuid,
    pub reason: String,
    pub placed_by: Uuid,
    pub placed_at: DateTime<Utc>,
    pub released_by: Option<Uuid>,
    pub released_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Notification {
    pub id: Uuid,
    pub user_id: Uuid,
    pub r#type: String,
    pub message: String,
    pub document_id: Option<Uuid>,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PasswordResetToken {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditLogRow {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub user_id: Option<Uuid>,
    pub user_email: Option<String>,
    pub action: String,
    pub entity_type: Option<String>,
    pub entity_id: Option<Uuid>,
    pub case_id: Option<Uuid>,
    pub details: serde_json::Value,
    pub ip_address: Option<String>,
    pub prev_hash: String,
    pub row_hash: String,
}
