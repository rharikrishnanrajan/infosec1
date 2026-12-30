use crate::audit::NewAudit;
use crate::domain::{AccessLevel, CaseRow, CaseStatus, ClassificationLevel, UserRole, UserStatus};
use crate::error::AppError;
use crate::repository;
use crate::security::auth::{AuthUser, ClientIp};
use crate::service::access::load_case_for_user;
use crate::state::AppState;
use crate::web::common::{parse_sort, Page, PageQuery};
use crate::web::documents::query_case_documents;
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

#[derive(Debug, FromRow)]
struct CaseJoinRow {
    #[sqlx(flatten)]
    case: CaseRow,
    lead_officer_name: String,
    member_count: i64,
    document_count: i64,
    membership_access: Option<AccessLevel>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseDto {
    pub id: Uuid,
    pub case_number: String,
    pub title: String,
    pub description: Option<String>,
    pub classification: ClassificationLevel,
    pub status: CaseStatus,
    pub lead_officer_id: Uuid,
    pub lead_officer_name: String,
    pub created_by: Uuid,
    pub access_level: Option<AccessLevel>,
    pub member_count: i64,
    pub document_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

fn to_case_dto(state: &AppState, user: &AuthUser, row: CaseJoinRow) -> CaseDto {
    let effective = state.policy.effective_case_access(
        user.role,
        user.id,
        row.case.lead_officer_id,
        row.membership_access,
    );
    CaseDto {
        id: row.case.id,
        case_number: row.case.case_number,
        title: row.case.title,
        description: row.case.description,
        classification: row.case.classification,
        status: row.case.status,
        lead_officer_id: row.case.lead_officer_id,
        lead_officer_name: row.lead_officer_name,
        created_by: row.case.created_by,
        access_level: effective,
        member_count: row.member_count,
        document_count: row.document_count,
        created_at: row.case.created_at,
        updated_at: row.case.updated_at,
        closed_at: row.case.closed_at,
    }
}

async fn load_case_dto(
    state: &AppState,
    user: &AuthUser,
    case_id: Uuid,
) -> Result<CaseDto, AppError> {
    let row = sqlx::query_as::<_, CaseJoinRow>(
        "select c.*, u.full_name as lead_officer_name, \
           (select count(*) from case_members cm where cm.case_id = c.id)::bigint as member_count, \
           (select count(*) from documents d where d.case_id = c.id \
              and (d.classification <> 'SECRET' or $3 \
                   or c.lead_officer_id = $2 \
                   or exists (select 1 from case_members cm3 where cm3.case_id = c.id \
                              and cm3.user_id = $2 and cm3.access = 'EDIT')))::bigint as document_count, \
           (select cm2.access from case_members cm2 where cm2.case_id = c.id and cm2.user_id = $2) as membership_access \
         from cases c join users u on u.id = c.lead_officer_id where c.id = $1",
    )
    .bind(case_id)
    .bind(user.id)
    .bind(state.policy.has_global_secret_clearance(user.role))
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("Case not found"))?;
    Ok(to_case_dto(state, user, row))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseListQuery {
    pub q: Option<String>,
    pub status: Option<CaseStatus>,
    pub page: Option<i64>,
    pub size: Option<i64>,
    pub sort: Option<String>,
}

pub async fn list_cases(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<CaseListQuery>,
) -> Result<Json<Page<CaseDto>>, AppError> {
    let page_query = PageQuery {
        page: query.page,
        size: query.size,
        sort: query.sort.clone(),
    };
    let (page, size) = page_query.page_and_size()?;
    let order = parse_sort(
        query.sort.as_deref(),
        &[
            ("caseNumber", "c.case_number"),
            ("title", "c.title"),
            ("status", "c.status"),
            ("classification", "c.classification"),
            ("createdAt", "c.created_at"),
            ("updatedAt", "c.updated_at"),
        ],
        "c.updated_at desc",
    )?;
    let q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let see_all = state.policy.can_see_all_cases(user.role);
    let filter = "where ($1::text is null or c.case_number ilike '%' || $1 || '%' or c.title ilike '%' || $1 || '%') \
                  and ($2::case_status is null or c.status = $2) \
                  and ($3 or c.lead_officer_id = $4 or exists (select 1 from case_members cm where cm.case_id = c.id and cm.user_id = $4))";
    let total: i64 = sqlx::query_scalar(&format!("select count(*)::bigint from cases c {filter}"))
        .bind(q)
        .bind(query.status)
        .bind(see_all)
        .bind(user.id)
        .fetch_one(&state.pool)
        .await?;
    let sql = format!(
        "select c.*, u.full_name as lead_officer_name, \
           (select count(*) from case_members cm where cm.case_id = c.id)::bigint as member_count, \
           (select count(*) from documents d where d.case_id = c.id \
              and (d.classification <> 'SECRET' or $3 \
                   or c.lead_officer_id = $4 \
                   or exists (select 1 from case_members cm3 where cm3.case_id = c.id \
                              and cm3.user_id = $4 and cm3.access = 'EDIT')))::bigint as document_count, \
           (select cm2.access from case_members cm2 where cm2.case_id = c.id and cm2.user_id = $4) as membership_access \
         from cases c join users u on u.id = c.lead_officer_id {filter} \
         order by {order} limit $5 offset $6"
    );
    let rows = sqlx::query_as::<_, CaseJoinRow>(&sql)
        .bind(q)
        .bind(query.status)
        .bind(see_all)
        .bind(user.id)
        .bind(size)
        .bind(page * size)
        .fetch_all(&state.pool)
        .await?;
    let content = rows
        .into_iter()
        .map(|r| to_case_dto(&state, &user, r))
        .collect();
    Ok(Json(Page::new(content, page, size, total)))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct CreateCaseRequest {
    #[validate(length(min = 1, max = 64, message = "Case number is required"))]
    pub case_number: String,
    #[validate(length(min = 1, max = 300, message = "Title is required"))]
    pub title: String,
    #[validate(length(max = 5000, message = "Description is too long"))]
    pub description: Option<String>,
    pub classification: ClassificationLevel,
    pub lead_officer_id: Uuid,
}

pub async fn create_case(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<CreateCaseRequest>,
) -> Result<(StatusCode, Json<CaseDto>), AppError> {
    if !state.policy.can_create_case(user.role) {
        return Err(AppError::forbidden(
            "You do not have permission to create cases",
        ));
    }
    req.validate()?;
    let case_number = req.case_number.trim();
    if case_number.is_empty() || case_number.chars().any(|c| c.is_control() || c == '/') {
        return Err(AppError::validation(
            "caseNumber",
            "Enter a valid case number",
        ));
    }
    let title = req.title.trim();
    if title.is_empty() || title.chars().any(|c| c.is_control()) {
        return Err(AppError::validation("title", "Enter a valid title"));
    }
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    if let Some(desc) = &description {
        if desc.contains('\0') {
            return Err(AppError::validation(
                "description",
                "Description contains invalid characters",
            ));
        }
    }
    let lead = repository::find_user_by_id(&state.pool, req.lead_officer_id)
        .await?
        .ok_or_else(|| AppError::validation("leadOfficerId", "Lead officer not found"))?;
    if lead.status != UserStatus::Active {
        return Err(AppError::validation(
            "leadOfficerId",
            "Lead officer must be an active user",
        ));
    }
    let existing: Option<Uuid> = sqlx::query_scalar("select id from cases where case_number = $1")
        .bind(case_number)
        .fetch_optional(&state.pool)
        .await?;
    if existing.is_some() {
        return Err(AppError::Conflict {
            message: "A case with this case number already exists".to_string(),
            code: Some("DUPLICATE_CASE_NUMBER".to_string()),
        });
    }
    let mut tx = state.pool.begin().await?;
    let created = sqlx::query_as::<_, CaseRow>(
        "insert into cases (case_number, title, description, classification, lead_officer_id, created_by) \
         values ($1, $2, $3, $4, $5, $6) returning *",
    )
    .bind(case_number)
    .bind(title)
    .bind(&description)
    .bind(req.classification)
    .bind(lead.id)
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.code().as_deref() == Some("23505") {
                return AppError::conflict_code(
                    "A case with this case number already exists",
                    "DUPLICATE_CASE_NUMBER",
                );
            }
        }
        AppError::from(e)
    })?;
    sqlx::query(
        "insert into case_members (case_id, user_id, access, added_by) values ($1, $2, 'EDIT', $3) \
         on conflict (case_id, user_id) do nothing",
    )
    .bind(created.id)
    .bind(lead.id)
    .bind(user.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .audit
        .log(
            NewAudit::action("CASE_CREATED")
                .user(user.id, &user.email)
                .entity("CASE", created.id)
                .case(Some(created.id))
                .details(json!({"caseNumber": created.case_number, "classification": created.classification.as_str()}))
                .ip(ip),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(load_case_dto(&state, &user, created.id).await?),
    ))
}

pub async fn get_case(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(case_id): ApiPath<Uuid>,
) -> Result<Json<CaseDto>, AppError> {
    let info = load_case_for_user(&state, &user, &ClientIp(ip.clone()), case_id).await?;
    let _ = info;
    Ok(Json(load_case_dto(&state, &user, case_id).await?))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCaseRequest {
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<Option<String>>,
    pub classification: Option<ClassificationLevel>,
    pub status: Option<CaseStatus>,
    pub lead_officer_id: Option<Uuid>,
}

pub async fn update_case(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateCaseRequest>,
) -> Result<Json<CaseDto>, AppError> {
    let info = load_case_for_user(&state, &user, &ClientIp(ip.clone()), case_id).await?;
    if !state.policy.can_edit_case(
        user.role,
        user.id,
        info.case.lead_officer_id,
        info.membership,
    ) {
        return Err(AppError::forbidden(
            "You do not have permission to edit this case",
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
        None => info.case.title.clone(),
    };
    let new_description = match req.description {
        Some(Some(d)) => {
            let d = d.trim().to_string();
            if d.len() > 5000 || d.contains('\0') {
                return Err(AppError::validation(
                    "description",
                    "Description contains invalid characters",
                ));
            }
            if d.is_empty() {
                None
            } else {
                Some(d)
            }
        }
        Some(None) => None,
        None => info.case.description.clone(),
    };
    let new_classification = req.classification.unwrap_or(info.case.classification);
    let new_status = req.status.unwrap_or(info.case.status);
    let new_lead = match req.lead_officer_id {
        Some(id) => {
            let lead = repository::find_user_by_id(&state.pool, id)
                .await?
                .ok_or_else(|| AppError::validation("leadOfficerId", "Lead officer not found"))?;
            if lead.status != UserStatus::Active {
                return Err(AppError::validation(
                    "leadOfficerId",
                    "Lead officer must be an active user",
                ));
            }
            id
        }
        None => info.case.lead_officer_id,
    };
    let closed_at = if new_status == CaseStatus::Closed {
        info.case.closed_at.or(Some(Utc::now()))
    } else {
        None
    };
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "update cases set title = $1, description = $2, classification = $3, status = $4, \
           lead_officer_id = $5, closed_at = $6 where id = $7",
    )
    .bind(&new_title)
    .bind(&new_description)
    .bind(new_classification)
    .bind(new_status)
    .bind(new_lead)
    .bind(closed_at)
    .bind(case_id)
    .execute(&mut *tx)
    .await?;
    if new_lead != info.case.lead_officer_id {
        sqlx::query(
            "insert into case_members (case_id, user_id, access, added_by) values ($1, $2, 'EDIT', $3) \
             on conflict (case_id, user_id) do nothing",
        )
        .bind(case_id)
        .bind(new_lead)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    state
        .audit
        .log(
            NewAudit::action("CASE_UPDATED")
                .user(user.id, &user.email)
                .entity("CASE", case_id)
                .case(Some(case_id))
                .details(json!({
                    "title": new_title,
                    "classification": new_classification.as_str(),
                    "status": new_status.as_str(),
                    "leadOfficerId": new_lead
                }))
                .ip(ip),
        )
        .await?;
    Ok(Json(load_case_dto(&state, &user, case_id).await?))
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct MemberDto {
    pub user_id: Uuid,
    pub full_name: String,
    pub email: String,
    pub role: UserRole,
    pub access: AccessLevel,
    pub added_by: Uuid,
    pub added_at: DateTime<Utc>,
}

const MEMBER_SELECT: &str =
    "select cm.user_id, u.full_name, u.email, u.role, cm.access, cm.added_by, cm.added_at \
     from case_members cm join users u on u.id = cm.user_id";

pub async fn list_members(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(case_id): ApiPath<Uuid>,
) -> Result<Json<Vec<MemberDto>>, AppError> {
    load_case_for_user(&state, &user, &ClientIp(ip.clone()), case_id).await?;
    let sql = format!("{MEMBER_SELECT} where cm.case_id = $1 order by u.full_name asc");
    let rows = sqlx::query_as::<_, MemberDto>(&sql)
        .bind(case_id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(rename_all = "camelCase")]
pub struct AddMemberRequest {
    pub access: AccessLevel,
}

pub async fn put_member(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath((case_id, target_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<AddMemberRequest>,
) -> Result<Json<MemberDto>, AppError> {
    let info = load_case_for_user(&state, &user, &ClientIp(ip.clone()), case_id).await?;
    if !state.policy.can_manage_members(user.role, info.effective) {
        return Err(AppError::forbidden(
            "You do not have permission to manage this case team",
        ));
    }
    let target = repository::find_user_by_id(&state.pool, target_id)
        .await?
        .ok_or_else(|| AppError::validation("userId", "User not found"))?;
    if target.status != UserStatus::Active {
        return Err(AppError::validation("userId", "User is not active"));
    }
    let existing: Option<Uuid> =
        sqlx::query_scalar("select user_id from case_members where case_id = $1 and user_id = $2")
            .bind(case_id)
            .bind(target_id)
            .fetch_optional(&state.pool)
            .await?;
    sqlx::query(
        "insert into case_members (case_id, user_id, access, added_by) values ($1, $2, $3, $4) \
         on conflict (case_id, user_id) do update set access = excluded.access, added_by = excluded.added_by, added_at = now()",
    )
    .bind(case_id)
    .bind(target_id)
    .bind(req.access)
    .bind(user.id)
    .execute(&state.pool)
    .await?;
    let action = if existing.is_some() {
        "MEMBER_UPDATED"
    } else {
        "MEMBER_ADDED"
    };
    state
        .audit
        .log(
            NewAudit::action(action)
                .user(user.id, &user.email)
                .entity("CASE_MEMBER", target_id)
                .case(Some(case_id))
                .details(json!({"userId": target_id, "access": req.access.as_str()}))
                .ip(ip),
        )
        .await?;
    let sql = format!("{MEMBER_SELECT} where cm.case_id = $1 and cm.user_id = $2");
    let member = sqlx::query_as::<_, MemberDto>(&sql)
        .bind(case_id)
        .bind(target_id)
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(member))
}

pub async fn delete_member(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath((case_id, target_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    let info = load_case_for_user(&state, &user, &ClientIp(ip.clone()), case_id).await?;
    if !state.policy.can_manage_members(user.role, info.effective) {
        return Err(AppError::forbidden(
            "You do not have permission to manage this case team",
        ));
    }
    if target_id == info.case.lead_officer_id {
        return Err(AppError::conflict(
            "The lead officer cannot be removed from the case team",
        ));
    }
    let result = sqlx::query("delete from case_members where case_id = $1 and user_id = $2")
        .bind(case_id)
        .bind(target_id)
        .execute(&state.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::not_found("Case member not found"));
    }
    state
        .audit
        .log(
            NewAudit::action("MEMBER_REMOVED")
                .user(user.id, &user.email)
                .entity("CASE_MEMBER", target_id)
                .case(Some(case_id))
                .details(json!({"userId": target_id}))
                .ip(ip),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseDocumentsQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
}

pub async fn case_documents(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<CaseDocumentsQuery>,
) -> Result<Json<Page<crate::web::documents::DocumentSummary>>, AppError> {
    let info = load_case_for_user(&state, &user, &ClientIp(ip.clone()), case_id).await?;
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let (content, total) = query_case_documents(&state, &user, &info, page, size).await?;
    Ok(Json(Page::new(content, page, size, total)))
}
