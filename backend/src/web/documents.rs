use crate::audit::NewAudit;
use crate::crypto;
use crate::domain::{ClassificationLevel, DocumentType, DocumentVersion};
use crate::error::AppError;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::security::verify_signature;
use crate::service::access::{
    load_document_for_user, resolve_document_context, CaseAccessInfo, DocumentContext,
};
use crate::service::document_service::{
    encrypt_spool, extract_text_from_encrypted_version, fetch_encrypted_temp, insert_new_document,
    insert_new_version, spool_multipart_field, storage_path, validate_spool, verify_encrypted_file,
    NewDocumentInput, NewVersionInput, RawSpool,
};
use crate::state::AppState;
use crate::web::common::{Page, PageQuery};
use crate::web::extract::{ApiJson, ApiPath, ApiQuery};
use axum::body::Body;
use axum::extract::multipart::{Multipart, MultipartRejection};
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use std::io::Read;
use uuid::Uuid;
use validator::Validate;

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct DocumentSummary {
    pub id: Uuid,
    pub case_id: Uuid,
    pub case_number: String,
    pub title: String,
    pub doc_type: DocumentType,
    pub classification: ClassificationLevel,
    pub tags: Vec<String>,
    pub approval_status: crate::domain::ApprovalStatus,
    pub version_id: Option<Uuid>,
    pub version_no: Option<i32>,
    pub sha256: Option<String>,
    pub file_name: Option<String>,
    pub size_bytes: Option<i64>,
    pub mime_type: Option<String>,
    pub signed: bool,
    pub signed_by: Option<Uuid>,
    pub signed_at: Option<DateTime<Utc>>,
    pub has_active_hold: bool,
    pub retention_policy_id: Option<Uuid>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionDto {
    pub id: Uuid,
    pub document_id: Uuid,
    pub version_no: i32,
    pub file_name: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub signature: Option<String>,
    pub signed_by: Option<Uuid>,
    pub signed_by_name: Option<String>,
    pub signed_at: Option<DateTime<Utc>>,
    pub uploaded_by: Uuid,
    pub uploaded_by_name: Option<String>,
    pub uploaded_at: DateTime<Utc>,
    pub is_current: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionsDto {
    pub can_view: bool,
    pub can_comment: bool,
    pub can_upload: bool,
    pub can_edit: bool,
    pub can_share: bool,
    pub can_request_approval: bool,
    pub can_manage_hold: bool,
    pub can_approve: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentDetail {
    #[serde(flatten)]
    pub summary: DocumentSummary,
    pub permissions: PermissionsDto,
    pub active_legal_hold: Option<LegalHoldDto>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct LegalHoldDto {
    pub id: Uuid,
    pub document_id: Uuid,
    pub reason: String,
    pub placed_by: Uuid,
    pub placed_by_name: Option<String>,
    pub placed_at: DateTime<Utc>,
    pub released_by: Option<Uuid>,
    pub released_at: Option<DateTime<Utc>>,
}

const SUMMARY_SELECT: &str = "select d.id, d.case_id, c.case_number, d.title, d.doc_type, d.classification, \
    d.tags, d.approval_status, v.id as version_id, v.version_no, v.sha256, v.file_name, v.size_bytes, v.mime_type, \
    (v.signature is not null) as signed, v.signed_by, v.signed_at, \
    exists(select 1 from legal_holds lh where lh.document_id = d.id and lh.released_at is null) as has_active_hold, \
    d.retention_policy_id, d.created_by, d.created_at, d.updated_at \
    from documents d join cases c on c.id = d.case_id \
    left join document_versions v on v.id = d.current_version_id";

async fn fetch_version_dto(
    state: &AppState,
    version_id: Uuid,
    current_version_id: Option<Uuid>,
) -> Result<Option<VersionDto>, AppError> {
    let row = sqlx::query_as::<_, VersionJoinRow>(
        "select v.*, up.full_name as uploaded_by_name, sg.full_name as signed_by_name \
         from document_versions v \
         left join users up on up.id = v.uploaded_by \
         left join users sg on sg.id = v.signed_by \
         where v.id = $1",
    )
    .bind(version_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|r| r.into_dto(Some(version_id) == current_version_id)))
}

#[derive(Debug, FromRow)]
struct VersionJoinRow {
    #[sqlx(flatten)]
    version: DocumentVersion,
    uploaded_by_name: Option<String>,
    signed_by_name: Option<String>,
}

impl VersionJoinRow {
    fn into_dto(self, is_current: bool) -> VersionDto {
        VersionDto {
            id: self.version.id,
            document_id: self.version.document_id,
            version_no: self.version.version_no,
            file_name: self.version.file_name,
            mime_type: self.version.mime_type,
            size_bytes: self.version.size_bytes,
            sha256: self.version.sha256,
            signature: self.version.signature,
            signed_by: self.version.signed_by,
            signed_by_name: self.signed_by_name,
            signed_at: self.version.signed_at,
            uploaded_by: self.version.uploaded_by,
            uploaded_by_name: self.uploaded_by_name,
            uploaded_at: self.version.uploaded_at,
            is_current,
        }
    }
}

pub async fn fetch_document_summary(
    state: &AppState,
    document_id: Uuid,
) -> Result<Option<DocumentSummary>, AppError> {
    let sql = format!("{SUMMARY_SELECT} where d.id = $1");
    let row = sqlx::query_as::<_, DocumentSummary>(&sql)
        .bind(document_id)
        .fetch_optional(&state.pool)
        .await?;
    Ok(row)
}

async fn active_hold_dto(
    state: &AppState,
    document_id: Uuid,
) -> Result<Option<LegalHoldDto>, AppError> {
    let row = sqlx::query_as::<_, LegalHoldDto>(
        "select lh.id, lh.document_id, lh.reason, lh.placed_by, u.full_name as placed_by_name, \
           lh.placed_at, lh.released_by, lh.released_at \
         from legal_holds lh left join users u on u.id = lh.placed_by \
         where lh.document_id = $1 and lh.released_at is null limit 1",
    )
    .bind(document_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row)
}

async fn build_document_detail(
    state: &AppState,
    ctx: &DocumentContext,
) -> Result<DocumentDetail, AppError> {
    let summary = fetch_document_summary(state, ctx.doc.id)
        .await?
        .ok_or_else(|| AppError::not_found("Document not found"))?;
    let hold = active_hold_dto(state, ctx.doc.id).await?;
    Ok(DocumentDetail {
        summary,
        permissions: PermissionsDto {
            can_view: ctx.can_view,
            can_comment: ctx.can_comment,
            can_upload: ctx.can_upload,
            can_edit: ctx.can_edit,
            can_share: ctx.can_share,
            can_request_approval: ctx.can_request_approval,
            can_manage_hold: ctx.can_manage_hold,
            can_approve: ctx.can_approve,
        },
        active_legal_hold: hold,
    })
}

/// Shared by `GET /cases/{id}/documents`. Applies the classification gate so SECRET
/// documents are omitted for callers without clearance.
pub async fn query_case_documents(
    state: &AppState,
    user: &AuthUser,
    case_info: &CaseAccessInfo,
    page: i64,
    size: i64,
) -> Result<(Vec<DocumentSummary>, i64), AppError> {
    let can_see_secret = state.policy.can_read_classification(
        user.role,
        case_info.effective,
        ClassificationLevel::Secret,
        case_info.is_lead,
        false,
    );
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from documents d where d.case_id = $1 and ($2 or d.classification <> 'SECRET')",
    )
    .bind(case_info.case.id)
    .bind(can_see_secret)
    .fetch_one(&state.pool)
    .await?;
    let sql = format!(
        "{SUMMARY_SELECT} where d.case_id = $1 and ($2 or d.classification <> 'SECRET') \
         order by d.updated_at desc limit $3 offset $4"
    );
    let rows = sqlx::query_as::<_, DocumentSummary>(&sql)
        .bind(case_info.case.id)
        .bind(can_see_secret)
        .bind(size)
        .bind(page * size)
        .fetch_all(&state.pool)
        .await?;
    Ok((rows, total))
}

#[derive(Debug, Clone, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct UploadMetadata {
    pub case_id: Uuid,
    pub doc_type: DocumentType,
    #[validate(length(min = 1, max = 300, message = "Title is required"))]
    pub title: String,
    pub classification: ClassificationLevel,
    #[serde(default)]
    pub tags: Vec<String>,
    pub retention_policy_id: Option<Uuid>,
}

fn validate_metadata(meta: &mut UploadMetadata) -> Result<(), AppError> {
    meta.validate()?;
    meta.title = meta.title.trim().to_string();
    if meta.title.is_empty() || meta.title.chars().any(|c| c.is_control()) {
        return Err(AppError::validation("title", "Enter a valid title"));
    }
    if meta.tags.len() > 30 {
        return Err(AppError::validation("tags", "At most 30 tags are allowed"));
    }
    let mut tags = Vec::with_capacity(meta.tags.len());
    for tag in &meta.tags {
        let t = tag.trim().to_string();
        if t.is_empty() {
            continue;
        }
        if t.len() > 50 || t.chars().any(|c| c.is_control()) {
            return Err(AppError::validation(
                "tags",
                "Each tag must be 1 to 50 characters",
            ));
        }
        if !tags.contains(&t) {
            tags.push(t);
        }
    }
    meta.tags = tags;
    Ok(())
}

pub async fn upload_document(
    state: State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<(StatusCode, Json<DocumentDetail>), AppError> {
    let state = state.0;
    let mut multipart = multipart.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::PayloadTooLarge
        } else {
            AppError::bad_request("Malformed multipart upload")
        }
    })?;
    let mut metadata: Option<UploadMetadata> = None;
    let mut raw_spool: Option<RawSpool> = None;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|_| AppError::PayloadTooLarge)?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "metadata" => {
                if metadata.is_some() {
                    return Err(AppError::bad_request("Duplicate metadata part"));
                }
                let text = field.text().await.map_err(|_| {
                    AppError::bad_request("Metadata part is too large or malformed")
                })?;
                if text.len() > 64 * 1024 {
                    return Err(AppError::bad_request("Metadata part is too large"));
                }
                let parsed: UploadMetadata = serde_json::from_str(&text)
                    .map_err(|_| AppError::bad_request("Invalid metadata JSON"))?;
                metadata = Some(parsed);
            }
            "file" => {
                if raw_spool.is_some() {
                    return Err(AppError::bad_request("Only one file part is allowed"));
                }
                raw_spool = Some(spool_multipart_field(&mut field).await?);
            }
            _ => {}
        }
    }
    let mut metadata =
        metadata.ok_or_else(|| AppError::validation("metadata", "Metadata part is required"))?;
    let raw_spool =
        raw_spool.ok_or_else(|| AppError::validation("file", "File part is required"))?;
    validate_metadata(&mut metadata)?;

    let case = repository::find_case(&state.pool, metadata.case_id)
        .await?
        .ok_or_else(|| AppError::not_found("Case not found"))?;
    let case_info = crate::service::access::resolve_case_access(&state, &user, case).await?;
    if case_info.effective.is_none() {
        state
            .audit
            .log(
                NewAudit::action("ACCESS_DENIED")
                    .user(user.id, &user.email)
                    .entity("CASE", metadata.case_id)
                    .case(Some(metadata.case_id))
                    .details(json!({"resource": "CASE", "reason": "upload to inaccessible case"}))
                    .ip(ip.0.clone()),
            )
            .await?;
        return Err(AppError::forbidden("You do not have access to this case"));
    }
    if !state
        .policy
        .can_create_document(user.role, case_info.effective, metadata.classification)
    {
        state
            .audit
            .log(
                NewAudit::action("ACCESS_DENIED")
                    .user(user.id, &user.email)
                    .entity("CASE", metadata.case_id)
                    .case(Some(metadata.case_id))
                    .details(json!({
                        "resource": "CASE",
                        "reason": "upload classification denied",
                        "classification": metadata.classification.as_str()
                    }))
                    .ip(ip.0.clone()),
            )
            .await?;
        return Err(AppError::forbidden(
            "You do not have permission to upload a document with this classification",
        ));
    }
    if let Some(policy_id) = metadata.retention_policy_id {
        if repository::find_retention_policy(&state.pool, policy_id)
            .await?
            .is_none()
        {
            return Err(AppError::validation(
                "retentionPolicyId",
                "Retention policy not found",
            ));
        }
    }

    let classification = metadata.classification;
    let validated = tokio::task::spawn_blocking(move || validate_spool(raw_spool, classification))
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "file validation task failed");
            AppError::Internal
        })??;
    let document_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let path = storage_path(metadata.case_id, document_id, 1);
    let keys = state.keys.clone();
    let encrypt_path = path.clone();
    let prepared =
        tokio::task::spawn_blocking(move || encrypt_spool(validated, &encrypt_path, &*keys))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "file encryption task failed");
                AppError::Internal
            })??;

    if let Err(err) = state
        .storage
        .upload_file(&path, prepared.encrypted_temp.path())
        .await
    {
        tracing::error!(error = %err, "storage upload failed");
        return Err(AppError::Internal);
    }
    let db_result = insert_new_document(
        &state,
        NewDocumentInput {
            document_id,
            version_id,
            case_id: metadata.case_id,
            doc_type: metadata.doc_type,
            title: metadata.title.clone(),
            classification: metadata.classification,
            tags: metadata.tags.clone(),
            retention_policy_id: metadata.retention_policy_id,
            created_by: user.id,
            storage_path: path.clone(),
        },
        &prepared,
    )
    .await;
    if let Err(err) = db_result {
        if let Err(del_err) = state.storage.delete(&path).await {
            tracing::error!(error = %del_err, "failed to clean up uploaded object after database failure");
        }
        return Err(err);
    }

    state
        .audit
        .log(
            NewAudit::action("DOCUMENT_UPLOADED")
                .user(user.id, &user.email)
                .entity("DOCUMENT", document_id)
                .case(Some(metadata.case_id))
                .details(json!({
                    "documentId": document_id,
                    "versionId": version_id,
                    "versionNo": 1,
                    "sha256": prepared.sha256,
                    "sizeBytes": prepared.size_bytes,
                    "docType": metadata.doc_type.as_str(),
                    "classification": metadata.classification.as_str()
                }))
                .ip(ip.0.clone()),
        )
        .await?;

    let doc = repository::find_document(&state.pool, document_id)
        .await?
        .ok_or(AppError::Internal)?;
    let ctx = resolve_document_context(&state, &user, doc).await?;
    Ok((
        StatusCode::CREATED,
        Json(build_document_detail(&state, &ctx).await?),
    ))
}

pub async fn upload_version(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<(StatusCode, Json<VersionDto>), AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_upload {
        return Err(AppError::forbidden(
            "You do not have permission to upload a new version of this document",
        ));
    }
    let mut multipart = multipart.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::PayloadTooLarge
        } else {
            AppError::bad_request("Malformed multipart upload")
        }
    })?;
    let mut raw_spool: Option<RawSpool> = None;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|_| AppError::PayloadTooLarge)?
    {
        if field.name().unwrap_or("") == "file" {
            if raw_spool.is_some() {
                return Err(AppError::bad_request("Only one file part is allowed"));
            }
            raw_spool = Some(spool_multipart_field(&mut field).await?);
        }
    }
    let raw_spool =
        raw_spool.ok_or_else(|| AppError::validation("file", "File part is required"))?;
    let classification = ctx.doc.classification;
    let validated = tokio::task::spawn_blocking(move || validate_spool(raw_spool, classification))
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "file validation task failed");
            AppError::Internal
        })??;
    // Serialize version numbers and storage paths across concurrent uploads (including
    // multiple backend replicas) by locking the parent document row for the whole
    // allocate-encrypt-upload-insert sequence.
    let mut tx = state.pool.begin().await?;
    let locked = sqlx::query("select id from documents where id = $1 for update")
        .bind(document_id)
        .fetch_optional(&mut *tx)
        .await?;
    if locked.is_none() {
        return Err(AppError::not_found("Document not found"));
    }
    let next_version_no: i32 = sqlx::query_scalar(
        "select coalesce(max(version_no), 0) + 1 from document_versions where document_id = $1",
    )
    .bind(document_id)
    .fetch_one(&mut *tx)
    .await?;
    let version_id = Uuid::new_v4();
    let path = storage_path(ctx.doc.case_id, document_id, next_version_no);
    let keys = state.keys.clone();
    let encrypt_path = path.clone();
    let prepared =
        tokio::task::spawn_blocking(move || encrypt_spool(validated, &encrypt_path, &*keys))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "file encryption task failed");
                AppError::Internal
            })??;
    if let Err(err) = state
        .storage
        .upload_file(&path, prepared.encrypted_temp.path())
        .await
    {
        tracing::error!(error = %err, "storage upload failed");
        return Err(AppError::Internal);
    }
    if let Err(err) = insert_new_version(
        &mut tx,
        NewVersionInput {
            document_id,
            version_id,
            version_no: next_version_no,
            storage_path: path.clone(),
            uploaded_by: user.id,
        },
        &prepared,
    )
    .await
    {
        // Clean up before the row lock is released on rollback, so no concurrent upload
        // can claim this same object path while we are deleting it.
        if let Err(del_err) = state.storage.delete(&path).await {
            tracing::error!(error = %del_err, "failed to clean up uploaded object after database failure");
        }
        return Err(err);
    }
    if let Err(err) = tx.commit().await {
        if let Err(del_err) = state.storage.delete(&path).await {
            tracing::error!(error = %del_err, "failed to clean up uploaded object after commit failure");
        }
        return Err(err.into());
    }
    state
        .audit
        .log(
            NewAudit::action("DOCUMENT_VERSION_UPLOADED")
                .user(user.id, &user.email)
                .entity("DOCUMENT_VERSION", version_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "versionId": version_id,
                    "versionNo": next_version_no,
                    "sha256": prepared.sha256,
                    "sizeBytes": prepared.size_bytes
                }))
                .ip(ip),
        )
        .await?;
    let version = fetch_version_dto(&state, version_id, Some(version_id))
        .await?
        .ok_or(AppError::Internal)?;
    Ok((StatusCode::CREATED, Json(version)))
}

pub async fn get_document(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
) -> Result<Json<DocumentDetail>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    Ok(Json(build_document_detail(&state, &ctx).await?))
}

#[derive(Debug, Deserialize, Default, Validate)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDocumentRequest {
    pub title: Option<String>,
    pub doc_type: Option<DocumentType>,
    pub classification: Option<ClassificationLevel>,
    pub tags: Option<Vec<String>>,
}

pub async fn update_document(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateDocumentRequest>,
) -> Result<Json<DocumentDetail>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_edit {
        return Err(AppError::forbidden(
            "You do not have permission to edit this document",
        ));
    }
    let new_title = match req.title {
        Some(t) => {
            let t = t.trim().to_string();
            if t.is_empty() || t.len() > 300 || t.chars().any(|c| c.is_control()) {
                return Err(AppError::validation("title", "Enter a valid title"));
            }
            t
        }
        None => ctx.doc.title.clone(),
    };
    let new_doc_type = req.doc_type.unwrap_or(ctx.doc.doc_type);
    let new_classification = req.classification.unwrap_or(ctx.doc.classification);
    if new_classification != ctx.doc.classification
        && !state.policy.can_read_classification(
            user.role,
            ctx.case_info.effective,
            new_classification,
            ctx.case_info.is_lead,
            ctx.share_access.is_some(),
        )
    {
        return Err(AppError::forbidden(
            "You do not have permission to set this classification",
        ));
    }
    let new_tags = match req.tags {
        Some(tags) => {
            if tags.len() > 30 {
                return Err(AppError::validation("tags", "At most 30 tags are allowed"));
            }
            let mut out = Vec::new();
            for tag in tags {
                let t = tag.trim().to_string();
                if t.is_empty() {
                    continue;
                }
                if t.len() > 50 || t.chars().any(|c| c.is_control()) {
                    return Err(AppError::validation(
                        "tags",
                        "Each tag must be 1 to 50 characters",
                    ));
                }
                if !out.contains(&t) {
                    out.push(t);
                }
            }
            out
        }
        None => ctx.doc.tags.clone(),
    };
    let new_extracted_text = if new_classification == ClassificationLevel::Secret {
        None
    } else if ctx.doc.classification == ClassificationLevel::Secret {
        match ctx.doc.current_version_id {
            Some(version_id) => match repository::find_version(&state.pool, version_id).await? {
                Some(version) => {
                    extract_text_from_encrypted_version(
                        &state,
                        &version.storage_path,
                        &version.mime_type,
                    )
                    .await?
                }
                None => None,
            },
            None => None,
        }
    } else {
        ctx.doc.extracted_text.clone()
    };
    sqlx::query(
        "update documents set title = $1, doc_type = $2, classification = $3, tags = $4, \
           extracted_text = $5 where id = $6",
    )
    .bind(&new_title)
    .bind(new_doc_type)
    .bind(new_classification)
    .bind(&new_tags)
    .bind(&new_extracted_text)
    .bind(document_id)
    .execute(&state.pool)
    .await?;
    state
        .audit
        .log(
            NewAudit::action("DOCUMENT_UPDATED")
                .user(user.id, &user.email)
                .entity("DOCUMENT", document_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "title": new_title,
                    "docType": new_doc_type.as_str(),
                    "classification": new_classification.as_str()
                }))
                .ip(ip.clone()),
        )
        .await?;
    let updated_doc = repository::find_document(&state.pool, document_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document not found"))?;
    let updated_ctx = resolve_document_context(&state, &user, updated_doc).await?;
    Ok(Json(build_document_detail(&state, &updated_ctx).await?))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VersionsQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
}

pub async fn list_versions(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<VersionsQuery>,
) -> Result<Json<Page<VersionDto>>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 =
        sqlx::query_scalar("select count(*)::bigint from document_versions where document_id = $1")
            .bind(document_id)
            .fetch_one(&state.pool)
            .await?;
    let rows = sqlx::query_as::<_, VersionJoinRow>(
        "select v.*, up.full_name as uploaded_by_name, sg.full_name as signed_by_name \
         from document_versions v \
         left join users up on up.id = v.uploaded_by \
         left join users sg on sg.id = v.signed_by \
         where v.document_id = $1 order by v.version_no desc limit $2 offset $3",
    )
    .bind(document_id)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    let current = ctx.doc.current_version_id;
    let content = rows
        .into_iter()
        .map(|r| {
            let is_current = Some(r.version.id) == current;
            r.into_dto(is_current)
        })
        .collect();
    Ok(Json(Page::new(content, page, size, total)))
}

pub fn content_disposition(file_name: &str) -> String {
    let ascii: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ' | '(' | ')') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for b in file_name.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(*b as char)
            }
            _ => encoded.push_str(&format!("%{:02X}", b)),
        }
    }
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii, encoded
    )
}

pub async fn download_version(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath((document_id, version_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Response, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    let version = repository::find_version_for_document(&state.pool, document_id, version_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document version not found"))?;
    let temp = fetch_encrypted_temp(&state, &version.storage_path).await?;
    let temp_path = temp.path().to_path_buf();
    let file = match std::fs::File::open(&temp_path) {
        Ok(f) => f,
        Err(err) => {
            tracing::error!(error = %err, "failed to open encrypted file for download");
            return Err(AppError::Internal);
        }
    };
    // Parse and authenticate the IVE1 header (key id, wrapped DEK bound to the storage
    // path, header hash) before committing to a 200 streaming response. Per-chunk tag
    // failures are detected later while streaming and abort the body.
    let reader = match crypto::decrypt_reader(file, &version.storage_path, &*state.keys) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(error = %err, "download decryption header validation failed");
            state
                .audit
                .log_best_effort(
                    NewAudit::action("DECRYPTION_FAILED")
                        .actor(Some(user.id), Some(&user.email))
                        .entity("DOCUMENT_VERSION", version_id)
                        .case(Some(ctx.doc.case_id))
                        .details(json!({"documentId": document_id, "versionId": version_id}))
                        .ip(ip.clone()),
                )
                .await;
            return Err(AppError::Internal);
        }
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    let handle = tokio::runtime::Handle::current();
    let audit_state = state.clone();
    let audit_ip = ip.clone();
    let actor_id = user.id;
    let actor_email = user.email.clone();
    let case_id = ctx.doc.case_id;
    let version_sha = version.sha256.clone();
    std::thread::spawn(move || {
        let _keep_temp = temp;
        let mut reader = reader;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .blocking_send(Ok(bytes::Bytes::copy_from_slice(&buf[..n])))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(_) => {
                    let _ = tx.blocking_send(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "decryption failed",
                    )));
                    handle.spawn(async move {
                        audit_state
                            .audit
                            .log_best_effort(
                                NewAudit::action("DECRYPTION_FAILED")
                                    .actor(Some(actor_id), Some(&actor_email))
                                    .entity("DOCUMENT_VERSION", version_id)
                                    .case(Some(case_id))
                                    .details(
                                        json!({"documentId": document_id, "versionId": version_id}),
                                    )
                                    .ip(audit_ip),
                            )
                            .await;
                    });
                    return;
                }
            }
        }
        drop(tx);
        handle.spawn(async move {
            audit_state
                .audit
                .log_best_effort(
                    NewAudit::action("DOCUMENT_DOWNLOADED")
                        .actor(Some(actor_id), Some(&actor_email))
                        .entity("DOCUMENT_VERSION", version_id)
                        .case(Some(case_id))
                        .details(json!({
                            "documentId": document_id,
                            "versionId": version_id,
                            "sha256": version_sha
                        }))
                        .ip(audit_ip),
                )
                .await;
        });
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let body = Body::from_stream(stream);
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&version.mime_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    if let Ok(cd) = HeaderValue::from_str(&content_disposition(&version.file_name)) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    if let Ok(len) = HeaderValue::from_str(&version.size_bytes.max(0).to_string()) {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

pub async fn verify_version(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath((document_id, version_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<crate::service::document_service::VerifyResult>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    let version = repository::find_version_for_document(&state.pool, document_id, version_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document version not found"))?;
    let temp = fetch_encrypted_temp(&state, &version.storage_path).await?;
    let result = verify_encrypted_file(
        temp.path(),
        &version.storage_path,
        &version.sha256,
        &*state.keys,
    );
    state
        .audit
        .log(
            NewAudit::action("INTEGRITY_VERIFIED")
                .user(user.id, &user.email)
                .entity("DOCUMENT_VERSION", version_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "versionId": version_id,
                    "valid": result.valid,
                    "encryptionValid": result.encryption_valid,
                    "expectedSha256": result.expected_sha256,
                    "actualSha256": result.actual_sha256
                }))
                .ip(ip),
        )
        .await?;
    Ok(Json(result))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct SignatureRequest {
    #[validate(length(min = 1, max = 4096, message = "Signature is required"))]
    pub signature_base64: String,
    #[validate(length(min = 1, max = 100, message = "Algorithm is required"))]
    pub algorithm: String,
}

pub async fn sign_version(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath((document_id, version_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<SignatureRequest>,
) -> Result<Json<VersionDto>, AppError> {
    req.validate()?;
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_upload && !ctx.can_edit {
        return Err(AppError::forbidden(
            "You do not have permission to sign a version of this document",
        ));
    }
    let version = repository::find_version_for_document(&state.pool, document_id, version_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document version not found"))?;
    if version.signature.is_some() {
        return Err(AppError::conflict("This version is already signed"));
    }
    let db_user = repository::find_user_by_id(&state.pool, user.id)
        .await?
        .ok_or_else(|| AppError::unauthorized("Authentication required"))?;
    let public_key = db_user.signing_public_key.as_deref().ok_or_else(|| {
        AppError::bad_request_code(
            "No signing key is configured for your account",
            "SIGNING_KEY_MISSING",
        )
    })?;
    verify_signature(
        public_key,
        &version.sha256,
        &req.signature_base64,
        &req.algorithm,
    )?;
    let signature = req.signature_base64.trim().to_string();
    sqlx::query(
        "update document_versions set signature = $1, signed_by = $2, signed_at = now() where id = $3",
    )
    .bind(&signature)
    .bind(user.id)
    .bind(version_id)
    .execute(&state.pool)
    .await?;
    state
        .audit
        .log(
            NewAudit::action("DOCUMENT_SIGNED")
                .user(user.id, &user.email)
                .entity("DOCUMENT_VERSION", version_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({
                    "documentId": document_id,
                    "versionId": version_id,
                    "sha256": version.sha256,
                    "algorithm": req.algorithm
                }))
                .ip(ip),
        )
        .await?;
    let dto = fetch_version_dto(&state, version_id, ctx.doc.current_version_id)
        .await?
        .ok_or(AppError::Internal)?;
    Ok(Json(dto))
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct CustodyEntry {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub user_name: Option<String>,
    pub user_email: Option<String>,
    pub action: String,
    pub details: serde_json::Value,
    pub row_hash: String,
}

pub async fn chain_of_custody(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
) -> Result<Json<Vec<CustodyEntry>>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    let rows = sqlx::query_as::<_, CustodyEntry>(
        "select a.id, a.occurred_at, u.full_name as user_name, a.user_email, a.action, a.details, a.row_hash \
         from audit_log a left join users u on u.id = a.user_id \
         where a.case_id = $2 \
           and (a.entity_id = $1 or a.details->>'documentId' = $1::text \
                or (a.entity_type = 'DOCUMENT' and a.entity_id = $1)) \
         order by a.id asc limit 1000",
    )
    .bind(document_id)
    .bind(ctx.doc.case_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct CommentDto {
    pub id: Uuid,
    pub document_id: Uuid,
    pub user_id: Uuid,
    pub user_name: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CommentsQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
}

pub async fn list_comments(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<CommentsQuery>,
) -> Result<Json<Page<CommentDto>>, AppError> {
    load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 =
        sqlx::query_scalar("select count(*)::bigint from document_comments where document_id = $1")
            .bind(document_id)
            .fetch_one(&state.pool)
            .await?;
    let rows = sqlx::query_as::<_, CommentDto>(
        "select c.id, c.document_id, c.user_id, u.full_name as user_name, c.body, c.created_at \
         from document_comments c join users u on u.id = c.user_id \
         where c.document_id = $1 order by c.created_at asc limit $2 offset $3",
    )
    .bind(document_id)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(Page::new(rows, page, size, total)))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct CommentRequest {
    #[validate(length(min = 1, max = 5000, message = "Comment is required"))]
    pub body: String,
}

pub async fn add_comment(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CommentRequest>,
) -> Result<(StatusCode, Json<CommentDto>), AppError> {
    req.validate()?;
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_comment {
        return Err(AppError::forbidden(
            "You do not have permission to comment on this document",
        ));
    }
    let body = req.body.trim();
    if body.is_empty() || body.contains('\0') {
        return Err(AppError::validation("body", "Comment cannot be empty"));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into document_comments (id, document_id, user_id, body) values ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(document_id)
    .bind(user.id)
    .bind(body)
    .execute(&state.pool)
    .await?;
    state
        .audit
        .log(
            NewAudit::action("COMMENT_ADDED")
                .user(user.id, &user.email)
                .entity("DOCUMENT", document_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({"documentId": document_id, "commentId": id}))
                .ip(ip),
        )
        .await?;
    let row = sqlx::query_as::<_, CommentDto>(
        "select c.id, c.document_id, c.user_id, u.full_name as user_name, c.body, c.created_at \
         from document_comments c join users u on u.id = c.user_id where c.id = $1",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(row)))
}

pub async fn document_retention_policy(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(document_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RetentionAssignRequest>,
) -> Result<Json<DocumentDetail>, AppError> {
    let ctx = load_document_for_user(&state, &user, &ClientIp(ip.clone()), document_id).await?;
    if !ctx.can_edit {
        return Err(AppError::forbidden(
            "You do not have permission to change retention for this document",
        ));
    }
    if let Some(policy_id) = req.policy_id {
        if repository::find_retention_policy(&state.pool, policy_id)
            .await?
            .is_none()
        {
            return Err(AppError::validation(
                "policyId",
                "Retention policy not found",
            ));
        }
    }
    sqlx::query("update documents set retention_policy_id = $1 where id = $2")
        .bind(req.policy_id)
        .bind(document_id)
        .execute(&state.pool)
        .await?;
    state
        .audit
        .log(
            NewAudit::action("DOCUMENT_RETENTION_CHANGED")
                .user(user.id, &user.email)
                .entity("DOCUMENT", document_id)
                .case(Some(ctx.doc.case_id))
                .details(json!({"documentId": document_id, "policyId": req.policy_id}))
                .ip(ip),
        )
        .await?;
    let updated_doc = repository::find_document(&state.pool, document_id)
        .await?
        .ok_or_else(|| AppError::not_found("Document not found"))?;
    let updated_ctx = resolve_document_context(&state, &user, updated_doc).await?;
    Ok(Json(build_document_detail(&state, &updated_ctx).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionAssignRequest {
    pub policy_id: Option<Uuid>,
}
