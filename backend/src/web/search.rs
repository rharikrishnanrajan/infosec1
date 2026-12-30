use crate::domain::{ClassificationLevel, DocumentType};
use crate::error::AppError;
use crate::security::auth::AuthUser;
use crate::state::AppState;
use crate::web::common::{parse_date_range, Page, PageQuery};
use crate::web::extract::ApiQuery;
use axum::extract::State;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    pub q: Option<String>,
    pub case_id: Option<Uuid>,
    #[serde(rename = "type")]
    pub doc_type: Option<DocumentType>,
    pub classification: Option<ClassificationLevel>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub page: Option<i64>,
    pub size: Option<i64>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub id: Uuid,
    pub title: String,
    pub doc_type: DocumentType,
    pub classification: ClassificationLevel,
    pub case_id: Uuid,
    pub case_number: String,
    pub tags: Vec<String>,
    pub current_version_id: Option<Uuid>,
    pub snippet: String,
    pub rank: f32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn search_documents(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<SearchQuery>,
) -> Result<Json<Page<SearchHit>>, AppError> {
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let term = query.q.as_deref().map(str::trim).unwrap_or("");
    if term.is_empty() {
        return Err(AppError::validation("q", "Enter a search term"));
    }
    if term.chars().count() > 200 {
        return Err(AppError::validation("q", "Search term is too long"));
    }
    let (from, to) = parse_date_range(query.from.as_deref(), query.to.as_deref())?;
    let see_all = state.policy.can_see_all_cases(user.role);
    let secret_cleared = matches!(
        user.role,
        crate::domain::UserRole::Admin | crate::domain::UserRole::Auditor
    );
    let case_id = query.case_id;
    let doc_type = query.doc_type;
    let classification = query.classification;

    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from documents d join cases c on c.id = d.case_id \
         where d.search_vector @@ websearch_to_tsquery('english', $1) \
           and ($3 or c.lead_officer_id = $2 \
                or exists (select 1 from case_members cm where cm.case_id = d.case_id and cm.user_id = $2) \
                or exists (select 1 from document_shares s where s.document_id = d.id \
                           and s.shared_with = $2 and s.revoked_at is null \
                           and (s.expires_at is null or s.expires_at > now()))) \
           and (d.classification <> 'SECRET' or $4 \
                or c.lead_officer_id = $2 \
                or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                           and cm2.user_id = $2 and cm2.access = 'EDIT')) \
           and ($5::uuid is null or d.case_id = $5) \
           and ($6::document_type is null or d.doc_type = $6) \
           and ($7::classification_level is null or d.classification = $7) \
           and ($8::timestamptz is null or d.created_at >= $8) \
           and ($9::timestamptz is null or d.created_at <= $9)",
    )
    .bind(term)
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .bind(case_id)
    .bind(doc_type)
    .bind(classification)
    .bind(from)
    .bind(to)
    .fetch_one(&state.pool)
    .await?;

    let rows = sqlx::query_as::<_, SearchHit>(
        "select d.id, d.title, d.doc_type, d.classification, d.case_id, c.case_number, \
           d.tags, d.current_version_id, d.created_at, d.updated_at, \
           ts_rank_cd(d.search_vector, websearch_to_tsquery('english', $1))::real as rank, \
           ts_headline('english', \
             concat_ws(' ', d.title, array_to_string(d.tags, ' '), coalesce(d.extracted_text, '')), \
             websearch_to_tsquery('english', $1), \
             'StartSel=<mark>, StopSel=</mark>, MaxFragments=2, MaxWords=30, MinWords=8') as snippet \
         from documents d join cases c on c.id = d.case_id \
         where d.search_vector @@ websearch_to_tsquery('english', $1) \
           and ($3 or c.lead_officer_id = $2 \
                or exists (select 1 from case_members cm where cm.case_id = d.case_id and cm.user_id = $2) \
                or exists (select 1 from document_shares s where s.document_id = d.id \
                           and s.shared_with = $2 and s.revoked_at is null \
                           and (s.expires_at is null or s.expires_at > now()))) \
           and (d.classification <> 'SECRET' or $4 \
                or c.lead_officer_id = $2 \
                or exists (select 1 from case_members cm2 where cm2.case_id = d.case_id \
                           and cm2.user_id = $2 and cm2.access = 'EDIT')) \
           and ($5::uuid is null or d.case_id = $5) \
           and ($6::document_type is null or d.doc_type = $6) \
           and ($7::classification_level is null or d.classification = $7) \
           and ($8::timestamptz is null or d.created_at >= $8) \
           and ($9::timestamptz is null or d.created_at <= $9) \
         order by rank desc, d.updated_at desc, d.id asc limit $10 offset $11",
    )
    .bind(term)
    .bind(user.id)
    .bind(see_all)
    .bind(secret_cleared)
    .bind(case_id)
    .bind(doc_type)
    .bind(classification)
    .bind(from)
    .bind(to)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(Page::new(rows, page, size, total)))
}
