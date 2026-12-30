use serde_json::Value;
use std::collections::BTreeMap;
use utoipa::openapi::path::{HttpMethod, Operation, Parameter, ParameterIn, PathItem, Paths};
use utoipa::openapi::request_body::RequestBody;
use utoipa::openapi::response::{Response, Responses};
use utoipa::openapi::schema::{Object, ObjectBuilder, Type};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme};
use utoipa::openapi::{Content, RefOr, Required, Schema};
use utoipa::{Modify, OpenApi};

pub struct SecurityAddon;

enum BodyKind {
    None,
    Json(&'static str),
    Multipart(&'static str),
}

struct Endpoint {
    method: HttpMethod,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    operation_id: &'static str,
    public: bool,
    query: &'static [&'static str],
    body: BodyKind,
    success_code: &'static str,
    success_description: &'static str,
    response_content: &'static str,
}

const fn ep(
    method: HttpMethod,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    operation_id: &'static str,
) -> Endpoint {
    Endpoint {
        method,
        path,
        tag,
        summary,
        operation_id,
        public: false,
        query: &[],
        body: BodyKind::None,
        success_code: "200",
        success_description: "OK",
        response_content: "json",
    }
}

const fn public(mut e: Endpoint) -> Endpoint {
    e.public = true;
    e
}

const fn created(mut e: Endpoint) -> Endpoint {
    e.success_code = "201";
    e.success_description = "Created";
    e
}

const fn no_content(mut e: Endpoint) -> Endpoint {
    e.success_code = "204";
    e.success_description = "No Content";
    e.response_content = "none";
    e
}

const fn query(mut e: Endpoint, params: &'static [&'static str]) -> Endpoint {
    e.query = params;
    e
}

const fn json(mut e: Endpoint, example: &'static str) -> Endpoint {
    e.body = BodyKind::Json(example);
    e
}

const fn multipart(mut e: Endpoint, example: &'static str) -> Endpoint {
    e.body = BodyKind::Multipart(example);
    e
}

const fn content(mut e: Endpoint, content_type: &'static str) -> Endpoint {
    e.response_content = content_type;
    e
}

const LOGIN_EXAMPLE: &str = r#"{"identifier":"officer@example.com","password":"your-password"}"#;
const FORGOT_EXAMPLE: &str = r#"{"email":"officer@example.com"}"#;
const RESET_EXAMPLE: &str =
    r#"{"token":"token-from-email-link","newPassword":"a-long-unique-password"}"#;
const LEGAL_EXAMPLE: &str = r#"{"termsVersion":"1.0","privacyVersion":"1.0"}"#;
const PROFILE_EXAMPLE: &str = r#"{"fullName":"Officer Name"}"#;
const PASSWORD_EXAMPLE: &str =
    r#"{"currentPassword":"current-password","newPassword":"a-long-unique-password"}"#;
const SIGNING_KEY_EXAMPLE: &str =
    r#"{"publicKeyPem":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}"#;
const INVITE_EXAMPLE: &str = r#"{"email":"new.user@example.com","fullName":"New User","role":"INVESTIGATING_OFFICER","departmentId":null,"badgeId":"IO-1024"}"#;
const UPDATE_USER_EXAMPLE: &str = r#"{"role":"PROSECUTOR","status":"ACTIVE","departmentId":null}"#;
const DEPARTMENT_EXAMPLE: &str = r#"{"name":"Cyber Crime Unit"}"#;
const CREATE_CASE_EXAMPLE: &str = r#"{"caseNumber":"CR-2026-001","title":"Case title","description":"Short description","classification":"CONFIDENTIAL","leadOfficerId":"00000000-0000-0000-0000-000000000000"}"#;
const UPDATE_CASE_EXAMPLE: &str = r#"{"title":"Updated title","description":"Updated description","classification":"SECRET","status":"IN_COURT","leadOfficerId":"00000000-0000-0000-0000-000000000000"}"#;
const MEMBER_EXAMPLE: &str = r#"{"access":"COMMENT"}"#;
const UPLOAD_EXAMPLE: &str = r#"metadata (JSON part): {"caseId":"00000000-0000-0000-0000-000000000000","docType":"FIR","title":"FIR document","classification":"CONFIDENTIAL","tags":["fir"],"retentionPolicyId":null}\nfile (binary part): the PDF/JPEG/PNG/TXT/DOC/DOCX file"#;
const VERSION_EXAMPLE: &str = r#"file (binary part): the next version of the file"#;
const UPDATE_DOCUMENT_EXAMPLE: &str =
    r#"{"title":"Updated title","docType":"FIR","classification":"CONFIDENTIAL","tags":["fir"]}"#;
const SIGNATURE_EXAMPLE: &str =
    r#"{"signatureBase64":"base64-signature-over-sha256","algorithm":"RSA_PKCS1_SHA256"}"#;
const COMMENT_EXAMPLE: &str = r#"{"body":"Comment text"}"#;
const RETENTION_ASSIGN_EXAMPLE: &str = r#"{"policyId":"00000000-0000-0000-0000-000000000000"}"#;
const SHARE_EXAMPLE: &str =
    r#"{"userId":"00000000-0000-0000-0000-000000000000","access":"VIEW","expiresAt":null}"#;
const APPROVAL_EXAMPLE: &str = r#"{"reviewerId":null}"#;
const APPROVE_EXAMPLE: &str = r#"{"comment":"Approved"}"#;
const REJECT_EXAMPLE: &str = r#"{"comment":"Missing page 2"}"#;
const HOLD_EXAMPLE: &str = r#"{"reason":"Pending trial"}"#;
const RETENTION_POLICY_EXAMPLE: &str = r#"{"name":"Seven year retention","appliesTo":["FIR","COURT_FILING"],"retentionYears":7,"keepUntilCaseClosed":false}"#;

const ENDPOINTS: &[Endpoint] = &[
    // Auth
    public(query(
        json(
            ep(
                HttpMethod::Post,
                "/api/auth/login",
                "Auth",
                "Sign in with email or badge ID and password",
                "login",
            ),
            LOGIN_EXAMPLE,
        ),
        &[],
    )),
    ep(
        HttpMethod::Get,
        "/api/auth/me",
        "Auth",
        "Current signed-in user",
        "me",
    ),
    public(json(
        ep(
            HttpMethod::Post,
            "/api/auth/forgot-password",
            "Auth",
            "Request a password reset email (always 204)",
            "forgotPassword",
        ),
        FORGOT_EXAMPLE,
    ))
    .with_no_content(),
    public(json(
        ep(
            HttpMethod::Post,
            "/api/auth/reset-password",
            "Auth",
            "Set a new password from a reset or invite token",
            "resetPassword",
        ),
        RESET_EXAMPLE,
    ))
    .with_no_content(),
    // Legal
    ep(
        HttpMethod::Get,
        "/api/legal/status",
        "Legal",
        "Caller's acceptance of the current legal versions",
        "legalStatus",
    ),
    json(
        ep(
            HttpMethod::Post,
            "/api/legal/accept",
            "Legal",
            "Accept the current terms and privacy versions",
            "legalAccept",
        ),
        LEGAL_EXAMPLE,
    )
    .with_no_content(),
    // Profile
    json(
        ep(
            HttpMethod::Put,
            "/api/users/me",
            "Auth",
            "Update own profile",
            "updateMe",
        ),
        PROFILE_EXAMPLE,
    ),
    json(
        ep(
            HttpMethod::Put,
            "/api/users/me/password",
            "Auth",
            "Change own password",
            "changePassword",
        ),
        PASSWORD_EXAMPLE,
    )
    .with_no_content(),
    json(
        ep(
            HttpMethod::Put,
            "/api/users/me/signing-key",
            "Auth",
            "Store own signing public key and fingerprint",
            "updateSigningKey",
        ),
        SIGNING_KEY_EXAMPLE,
    ),
    // Users and departments
    query(
        ep(
            HttpMethod::Get,
            "/api/users",
            "Auth",
            "List users (ADMIN)",
            "listUsers",
        ),
        &["q", "role", "status", "page", "size", "sort"],
    ),
    created(json(
        ep(
            HttpMethod::Post,
            "/api/users/invite",
            "Auth",
            "Invite a user (ADMIN)",
            "inviteUser",
        ),
        INVITE_EXAMPLE,
    )),
    query(
        ep(
            HttpMethod::Get,
            "/api/users/lookup",
            "Auth",
            "Look up active users for pickers",
            "lookupUsers",
        ),
        &["q", "role"],
    ),
    json(
        ep(
            HttpMethod::Patch,
            "/api/users/{id}",
            "Auth",
            "Update a user's role, status or department (ADMIN)",
            "updateUser",
        ),
        UPDATE_USER_EXAMPLE,
    ),
    ep(
        HttpMethod::Get,
        "/api/departments",
        "Auth",
        "List departments",
        "listDepartments",
    ),
    created(json(
        ep(
            HttpMethod::Post,
            "/api/departments",
            "Auth",
            "Create a department (ADMIN)",
            "createDepartment",
        ),
        DEPARTMENT_EXAMPLE,
    )),
    // Cases
    query(
        ep(
            HttpMethod::Get,
            "/api/cases",
            "Cases",
            "List accessible cases",
            "listCases",
        ),
        &["q", "status", "page", "size", "sort"],
    ),
    created(json(
        ep(
            HttpMethod::Post,
            "/api/cases",
            "Cases",
            "Create a case",
            "createCase",
        ),
        CREATE_CASE_EXAMPLE,
    )),
    ep(
        HttpMethod::Get,
        "/api/cases/{id}",
        "Cases",
        "Get a case with access level, member count and document count",
        "getCase",
    ),
    json(
        ep(
            HttpMethod::Patch,
            "/api/cases/{id}",
            "Cases",
            "Update a case",
            "updateCase",
        ),
        UPDATE_CASE_EXAMPLE,
    ),
    ep(
        HttpMethod::Get,
        "/api/cases/{id}/members",
        "Cases",
        "List case members",
        "listCaseMembers",
    ),
    json(
        ep(
            HttpMethod::Put,
            "/api/cases/{id}/members/{user_id}",
            "Cases",
            "Add or change a case member",
            "putCaseMember",
        ),
        MEMBER_EXAMPLE,
    ),
    no_content(ep(
        HttpMethod::Delete,
        "/api/cases/{id}/members/{user_id}",
        "Cases",
        "Remove a case member",
        "deleteCaseMember",
    )),
    query(
        ep(
            HttpMethod::Get,
            "/api/cases/{id}/documents",
            "Cases",
            "List documents in a case",
            "listCaseDocuments",
        ),
        &["page", "size"],
    ),
    // Documents
    created(multipart(
        ep(
            HttpMethod::Post,
            "/api/documents",
            "Documents",
            "Upload a new document and create version 1",
            "uploadDocument",
        ),
        UPLOAD_EXAMPLE,
    )),
    created(multipart(
        ep(
            HttpMethod::Post,
            "/api/documents/{id}/versions",
            "Documents",
            "Upload the next version of a document",
            "uploadDocumentVersion",
        ),
        VERSION_EXAMPLE,
    )),
    ep(
        HttpMethod::Get,
        "/api/documents/{id}",
        "Documents",
        "Get document metadata, current version, hold and caller permissions",
        "getDocument",
    ),
    json(
        ep(
            HttpMethod::Patch,
            "/api/documents/{id}",
            "Documents",
            "Update document metadata",
            "updateDocument",
        ),
        UPDATE_DOCUMENT_EXAMPLE,
    ),
    query(
        ep(
            HttpMethod::Get,
            "/api/documents/{id}/versions",
            "Documents",
            "List document versions",
            "listDocumentVersions",
        ),
        &["page", "size"],
    ),
    content(
        ep(
            HttpMethod::Get,
            "/api/documents/{id}/versions/{version_id}/download",
            "Documents",
            "Decrypt and stream the original file",
            "downloadDocumentVersion",
        ),
        "application/octet-stream",
    ),
    ep(
        HttpMethod::Post,
        "/api/documents/{id}/versions/{version_id}/verify",
        "Documents",
        "Decrypt and verify the SHA-256 integrity of a version",
        "verifyDocumentVersion",
    ),
    json(
        ep(
            HttpMethod::Post,
            "/api/documents/{id}/versions/{version_id}/signature",
            "Documents",
            "Verify and store a signature over the version SHA-256",
            "signDocumentVersion",
        ),
        SIGNATURE_EXAMPLE,
    ),
    ep(
        HttpMethod::Get,
        "/api/documents/{id}/chain-of-custody",
        "Documents",
        "Timeline built from the audit log for a document",
        "getChainOfCustody",
    ),
    query(
        ep(
            HttpMethod::Get,
            "/api/documents/{id}/comments",
            "Documents",
            "List document comments",
            "listDocumentComments",
        ),
        &["page", "size"],
    ),
    created(json(
        ep(
            HttpMethod::Post,
            "/api/documents/{id}/comments",
            "Documents",
            "Add a comment to a document",
            "addDocumentComment",
        ),
        COMMENT_EXAMPLE,
    )),
    json(
        ep(
            HttpMethod::Put,
            "/api/documents/{id}/retention-policy",
            "Governance",
            "Assign or clear a document's retention policy",
            "setDocumentRetentionPolicy",
        ),
        RETENTION_ASSIGN_EXAMPLE,
    ),
    // Shares
    created(json(
        ep(
            HttpMethod::Post,
            "/api/documents/{id}/shares",
            "Shares",
            "Share a document with another user",
            "createShare",
        ),
        SHARE_EXAMPLE,
    )),
    query(
        ep(
            HttpMethod::Get,
            "/api/documents/{id}/shares",
            "Shares",
            "List active shares for a document",
            "listShares",
        ),
        &["page", "size"],
    ),
    no_content(ep(
        HttpMethod::Delete,
        "/api/documents/{id}/shares/{share_id}",
        "Shares",
        "Revoke a document share",
        "revokeShare",
    )),
    query(
        ep(
            HttpMethod::Get,
            "/api/shares/with-me",
            "Shares",
            "List documents shared with the caller",
            "sharesWithMe",
        ),
        &["page", "size"],
    ),
    // Approvals
    created(json(
        ep(
            HttpMethod::Post,
            "/api/documents/{id}/approvals",
            "Approvals",
            "Request approval for a document",
            "requestApproval",
        ),
        APPROVAL_EXAMPLE,
    )),
    query(
        ep(
            HttpMethod::Get,
            "/api/approvals/pending",
            "Approvals",
            "List approvals visible to the caller",
            "listApprovals",
        ),
        &["status", "page", "size"],
    ),
    json(
        ep(
            HttpMethod::Post,
            "/api/approvals/{id}/approve",
            "Approvals",
            "Approve a pending approval",
            "approveApproval",
        ),
        APPROVE_EXAMPLE,
    ),
    json(
        ep(
            HttpMethod::Post,
            "/api/approvals/{id}/reject",
            "Approvals",
            "Reject a pending approval (comment required)",
            "rejectApproval",
        ),
        REJECT_EXAMPLE,
    ),
    // Legal hold and retention
    created(json(
        ep(
            HttpMethod::Post,
            "/api/documents/{id}/legal-hold",
            "Governance",
            "Place a document on legal hold",
            "placeLegalHold",
        ),
        HOLD_EXAMPLE,
    )),
    no_content(ep(
        HttpMethod::Delete,
        "/api/documents/{id}/legal-hold",
        "Governance",
        "Release a document's active legal hold",
        "releaseLegalHold",
    )),
    query(
        ep(
            HttpMethod::Get,
            "/api/legal-holds",
            "Governance",
            "List active legal holds",
            "listLegalHolds",
        ),
        &["page", "size"],
    ),
    ep(
        HttpMethod::Get,
        "/api/retention-policies",
        "Governance",
        "List retention policies",
        "listRetentionPolicies",
    ),
    created(json(
        ep(
            HttpMethod::Post,
            "/api/retention-policies",
            "Governance",
            "Create a retention policy (ADMIN)",
            "createRetentionPolicy",
        ),
        RETENTION_POLICY_EXAMPLE,
    )),
    json(
        ep(
            HttpMethod::Put,
            "/api/retention-policies/{id}",
            "Governance",
            "Update a retention policy (ADMIN)",
            "updateRetentionPolicy",
        ),
        RETENTION_POLICY_EXAMPLE,
    ),
    // Search, audit and reports
    query(
        ep(
            HttpMethod::Get,
            "/api/search",
            "Search and reports",
            "Full-text search across accessible documents",
            "searchDocuments",
        ),
        &[
            "q",
            "caseId",
            "type",
            "classification",
            "from",
            "to",
            "page",
            "size",
        ],
    ),
    query(
        ep(
            HttpMethod::Get,
            "/api/audit",
            "Search and reports",
            "List audit log entries (ADMIN, AUDITOR)",
            "listAudit",
        ),
        &[
            "userId", "action", "caseId", "from", "to", "page", "size", "sort",
        ],
    ),
    ep(
        HttpMethod::Get,
        "/api/audit/verify",
        "Search and reports",
        "Verify the audit hash chain",
        "verifyAudit",
    ),
    content(
        query(
            ep(
                HttpMethod::Get,
                "/api/reports/audit.csv",
                "Search and reports",
                "Stream the audit log as CSV (ADMIN, AUDITOR)",
                "exportAuditCsv",
            ),
            &["from", "to"],
        ),
        "text/csv",
    ),
    // Notifications and dashboard
    query(
        ep(
            HttpMethod::Get,
            "/api/notifications",
            "Search and reports",
            "List the caller's notifications",
            "listNotifications",
        ),
        &["unread", "page", "size"],
    ),
    no_content(ep(
        HttpMethod::Post,
        "/api/notifications/{id}/read",
        "Search and reports",
        "Mark one notification as read",
        "markNotificationRead",
    )),
    no_content(ep(
        HttpMethod::Post,
        "/api/notifications/read-all",
        "Search and reports",
        "Mark all notifications as read",
        "markAllNotificationsRead",
    )),
    ep(
        HttpMethod::Get,
        "/api/dashboard",
        "Search and reports",
        "Dashboard summary for the caller",
        "dashboard",
    ),
    // Health and metrics
    public(ep(
        HttpMethod::Get,
        "/actuator/health",
        "Health",
        "Health status",
        "health",
    )),
    public(ep(
        HttpMethod::Get,
        "/actuator/health/liveness",
        "Health",
        "Liveness probe",
        "liveness",
    )),
    public(ep(
        HttpMethod::Get,
        "/actuator/health/readiness",
        "Health",
        "Readiness probe (checks the database)",
        "readiness",
    )),
    content(
        ep(
            HttpMethod::Get,
            "/actuator/prometheus",
            "Health",
            "Prometheus metrics (ADMIN, after legal acceptance)",
            "prometheus",
        ),
        "text/plain",
    ),
];

impl Endpoint {
    const fn with_no_content(mut self) -> Endpoint {
        self.success_code = "204";
        self.success_description = "No Content";
        self.response_content = "none";
        self
    }
}

fn generic_json_schema() -> RefOr<Schema> {
    RefOr::T(Schema::Object(Object::default()))
}

fn json_content() -> Content {
    Content::builder()
        .schema(Some(generic_json_schema()))
        .build()
}

fn string_schema() -> RefOr<Schema> {
    RefOr::T(Schema::Object(
        ObjectBuilder::new().schema_type(Type::String).build(),
    ))
}

fn path_parameters(path: &str) -> Vec<RefOr<Parameter>> {
    let mut params = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('}') else {
            break;
        };
        let name = &rest[..end];
        rest = &rest[end + 1..];
        params.push(RefOr::T(
            Parameter::builder()
                .name(name)
                .parameter_in(ParameterIn::Path)
                .required(Required::True)
                .schema(Some(string_schema()))
                .build(),
        ));
    }
    params
}

fn query_parameters(names: &[&str]) -> Vec<RefOr<Parameter>> {
    names
        .iter()
        .map(|name| {
            RefOr::T(
                Parameter::builder()
                    .name(*name)
                    .parameter_in(ParameterIn::Query)
                    .required(Required::False)
                    .schema(Some(string_schema()))
                    .build(),
            )
        })
        .collect()
}

fn error_response(description: &str) -> RefOr<Response> {
    RefOr::T(
        Response::builder()
            .description(description)
            .content("application/json", json_content())
            .build(),
    )
}

fn success_response(e: &Endpoint) -> RefOr<Response> {
    let mut builder = Response::builder().description(e.success_description);
    match e.response_content {
        "json" => {
            builder = builder.content("application/json", json_content());
        }
        other => {
            let content = Content::builder().schema(Some(string_schema())).build();
            builder = builder.content(other, content);
        }
    }
    RefOr::T(builder.build())
}

fn request_body(body: &BodyKind) -> Option<RefOr<RequestBody>> {
    match body {
        BodyKind::None => None,
        BodyKind::Json(example) => {
            let example: Value = serde_json::from_str(example).ok()?;
            let content = Content::builder()
                .schema(Some(generic_json_schema()))
                .example(Some(example))
                .build();
            Some(RefOr::T(
                RequestBody::builder()
                    .required(Some(Required::True))
                    .content("application/json", content)
                    .build(),
            ))
        }
        BodyKind::Multipart(description) => {
            let content = Content::builder()
                .schema(Some(generic_json_schema()))
                .description(Some(*description))
                .build();
            Some(RefOr::T(
                RequestBody::builder()
                    .required(Some(Required::True))
                    .content("multipart/form-data", content)
                    .build(),
            ))
        }
    }
}

fn build_operation(e: &Endpoint) -> Operation {
    let mut params = path_parameters(e.path);
    params.extend(query_parameters(e.query));

    let mut responses = Responses::new();
    responses
        .responses
        .insert(e.success_code.to_string(), success_response(e));
    if matches!(e.body, BodyKind::Json(_) | BodyKind::Multipart(_)) || !e.query.is_empty() {
        responses.responses.insert(
            "400".to_string(),
            error_response("Bad request or validation error"),
        );
    }
    if !e.public {
        responses
            .responses
            .insert("401".to_string(), error_response("Authentication required"));
        responses.responses.insert(
            "403".to_string(),
            error_response("Forbidden or legal acceptance required"),
        );
    }
    if e.path.contains('{') {
        responses
            .responses
            .insert("404".to_string(), error_response("Not found"));
    }

    let mut operation = Operation::new();
    operation.tags = Some(vec![e.tag.to_string()]);
    operation.summary = Some(e.summary.to_string());
    operation.operation_id = Some(e.operation_id.to_string());
    if !params.is_empty() {
        operation.parameters = Some(params);
    }
    operation.request_body = request_body(&e.body);
    operation.responses = responses;
    if !e.public {
        operation.security = Some(vec![SecurityRequirement::new(
            "bearerAuth",
            Vec::<String>::new(),
        )]);
    }
    operation
}

pub fn build_paths() -> Paths {
    let mut items: BTreeMap<String, PathItem> = BTreeMap::new();
    for e in ENDPOINTS {
        let item = PathItem::new(e.method.clone(), build_operation(e));
        match items.get_mut(e.path) {
            Some(existing) => existing.merge_operations(item),
            None => {
                items.insert(e.path.to_string(), item);
            }
        }
    }
    let mut paths = Paths::new();
    paths.paths.extend(items);
    paths
}

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi.paths = build_paths();
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearerAuth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "Paste the JWT returned by POST /api/auth/login (without the 'Bearer ' prefix).",
                    ))
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Infosec API",
        version = "1.0.0",
        description = "Secure legal and investigation document management backend. All endpoints except the public auth, legal and health endpoints require a bearer JWT, and most require the current Terms and Privacy versions to be accepted."
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "Auth", description = "Sign-in, password reset, current user, users and departments"),
        (name = "Legal", description = "Terms and privacy acceptance"),
        (name = "Cases", description = "Cases and case team"),
        (name = "Documents", description = "Encrypted documents, versions, signatures, comments"),
        (name = "Shares", description = "Document shares"),
        (name = "Approvals", description = "Document approvals"),
        (name = "Governance", description = "Legal holds and retention"),
        (name = "Search and reports", description = "Search, audit, notifications, dashboard"),
        (name = "Health", description = "Health probes and metrics")
    )
)]
pub struct ApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_lists_every_contract_area_and_has_no_duplicate_operation_ids() {
        let doc = ApiDoc::openapi();
        assert!(doc.paths.paths.len() >= 50, "expected all API paths");
        let mut ids = std::collections::BTreeSet::new();
        for (path, item) in &doc.paths.paths {
            let ops = [
                item.get.as_ref(),
                item.post.as_ref(),
                item.put.as_ref(),
                item.patch.as_ref(),
                item.delete.as_ref(),
            ];
            for op in ops.into_iter().flatten() {
                let id = op.operation_id.clone().unwrap_or_default();
                assert!(!id.is_empty(), "{path} has an operation without id");
                assert!(ids.insert(id.clone()), "duplicate operation id {id}");
                if path.starts_with("/api/")
                    && !path.starts_with("/api/auth/")
                    && path != "/api/legal/status"
                    && path != "/api/legal/accept"
                {
                    assert!(
                        op.security.is_some(),
                        "{path} operation should require bearer auth"
                    );
                }
            }
        }
        assert!(doc
            .components
            .unwrap()
            .security_schemes
            .contains_key("bearerAuth"));
    }
}
