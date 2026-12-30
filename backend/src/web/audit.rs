use crate::audit::NewAudit;
use crate::error::AppError;
use crate::security::auth::{AuthUser, ClientIp};
use crate::state::AppState;
use crate::web::common::{parse_date_range, parse_sort, Page, PageQuery};
use crate::web::extract::ApiQuery;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderValue};
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row};
use uuid::Uuid;

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntryDto {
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
    pub ip_address: Option<String>,
    pub prev_hash: String,
    pub row_hash: String,
}

const AUDIT_SELECT: &str = "select a.id, a.occurred_at, a.user_id, u.full_name as user_name, \
    a.user_email, a.action, a.entity_type, a.entity_id, a.case_id, c.case_number, \
    case when a.details ? 'documentId' \
              and (a.details->>'documentId') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
         then (a.details->>'documentId')::uuid \
         when a.entity_type in ('DOCUMENT','DOCUMENT_VERSION') then a.entity_id \
         else null end as document_id, \
    a.details, host(a.ip_address) as ip_address, a.prev_hash, a.row_hash \
    from audit_log a \
    left join users u on u.id = a.user_id \
    left join cases c on c.id = a.case_id";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQuery {
    pub user_id: Option<Uuid>,
    pub action: Option<String>,
    pub case_id: Option<Uuid>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub page: Option<i64>,
    pub size: Option<i64>,
    pub sort: Option<String>,
}

fn require_audit_reader(state: &AppState, user: &AuthUser) -> Result<(), AppError> {
    if !state.policy.can_view_audit(user.role) {
        return Err(AppError::forbidden(
            "You do not have permission to view the audit log",
        ));
    }
    Ok(())
}

pub async fn list_audit(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> Result<Json<Page<AuditEntryDto>>, AppError> {
    require_audit_reader(&state, &user)?;
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: query.sort.clone(),
    };
    let (page, size) = page_q.page_and_size()?;
    let order = parse_sort(
        query.sort.as_deref(),
        &[
            ("occurredAt", "a.occurred_at"),
            ("action", "a.action"),
            ("id", "a.id"),
        ],
        "a.id desc",
    )?;
    let (from, to) = parse_date_range(query.from.as_deref(), query.to.as_deref())?;
    let action = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from audit_log a \
         where ($1::uuid is null or a.user_id = $1) \
           and ($2::text is null or a.action = $2) \
           and ($3::uuid is null or a.case_id = $3) \
           and ($4::timestamptz is null or a.occurred_at >= $4) \
           and ($5::timestamptz is null or a.occurred_at <= $5)",
    )
    .bind(query.user_id)
    .bind(action)
    .bind(query.case_id)
    .bind(from)
    .bind(to)
    .fetch_one(&state.pool)
    .await?;
    let sql = format!(
        "{AUDIT_SELECT} \
         where ($1::uuid is null or a.user_id = $1) \
           and ($2::text is null or a.action = $2) \
           and ($3::uuid is null or a.case_id = $3) \
           and ($4::timestamptz is null or a.occurred_at >= $4) \
           and ($5::timestamptz is null or a.occurred_at <= $5) \
         order by {order} limit $6 offset $7"
    );
    let rows = sqlx::query_as::<_, AuditEntryDto>(&sql)
        .bind(query.user_id)
        .bind(action)
        .bind(query.case_id)
        .bind(from)
        .bind(to)
        .bind(size)
        .bind(page * size)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(Page::new(rows, page, size, total)))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditVerifyResponse {
    pub is_valid: bool,
    pub first_broken_id: Option<i64>,
}

pub async fn verify_audit(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<AuditVerifyResponse>, AppError> {
    require_audit_reader(&state, &user)?;
    let (is_valid, first_broken_id) = state.audit.verify_chain().await?;
    Ok(Json(AuditVerifyResponse {
        is_valid,
        first_broken_id,
    }))
}

fn csv_field(value: &str) -> String {
    // Prevent spreadsheet formula injection for user-controlled cells, then quote.
    let guarded = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

fn csv_line(fields: &[String]) -> String {
    let mut line = fields
        .iter()
        .map(|f| csv_field(f))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

async fn csv_row_to_line(row: &sqlx::postgres::PgRow) -> Result<String, sqlx::Error> {
    let id: i64 = row.try_get("id")?;
    let occurred_at: DateTime<Utc> = row.try_get("occurred_at")?;
    let user_email: Option<String> = row.try_get("user_email")?;
    let action: String = row.try_get("action")?;
    let entity_type: Option<String> = row.try_get("entity_type")?;
    let entity_id: Option<Uuid> = row.try_get("entity_id")?;
    let case_id: Option<Uuid> = row.try_get("case_id")?;
    let details: serde_json::Value = row.try_get("details")?;
    let ip_address: Option<String> = row.try_get("ip_address")?;
    let prev_hash: String = row.try_get("prev_hash")?;
    let row_hash: String = row.try_get("row_hash")?;
    Ok(csv_line(&[
        id.to_string(),
        occurred_at.to_rfc3339(),
        user_email.unwrap_or_default(),
        action,
        entity_type.unwrap_or_default(),
        entity_id.map(|v| v.to_string()).unwrap_or_default(),
        case_id.map(|v| v.to_string()).unwrap_or_default(),
        details.to_string(),
        ip_address.unwrap_or_default(),
        prev_hash,
        row_hash,
    ]))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditCsvQuery {
    pub from: Option<String>,
    pub to: Option<String>,
}

pub async fn audit_csv(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    ApiQuery(query): ApiQuery<AuditCsvQuery>,
) -> Result<Response, AppError> {
    if !state.policy.can_view_reports(user.role) {
        return Err(AppError::forbidden(
            "You do not have permission to export audit reports",
        ));
    }
    let (from, to) = parse_date_range(query.from.as_deref(), query.to.as_deref())?;
    state
        .audit
        .log_best_effort(
            NewAudit::action("AUDIT_REPORT_EXPORTED")
                .user(user.id, &user.email)
                .details(serde_json::json!({"format": "csv", "from": from, "to": to}))
                .ip(ip),
        )
        .await;
    let header = csv_line(&[
        "id".into(),
        "occurred_at".into(),
        "user_email".into(),
        "action".into(),
        "entity_type".into(),
        "entity_id".into(),
        "case_id".into(),
        "details".into(),
        "ip_address".into(),
        "prev_hash".into(),
        "row_hash".into(),
    ]);
    let query_stream = sqlx::query(
        "select a.id, a.occurred_at, a.user_email, a.action, a.entity_type, a.entity_id, \
           a.case_id, a.details, host(a.ip_address) as ip_address, a.prev_hash, a.row_hash \
         from audit_log a \
         where ($1::timestamptz is null or a.occurred_at >= $1) \
           and ($2::timestamptz is null or a.occurred_at <= $2) \
         order by a.id asc",
    )
    .bind(from)
    .bind(to)
    .fetch(&state.pool)
    .then(|res| async move {
        match res {
            Ok(row) => csv_row_to_line(&row).await,
            Err(err) => Err(err),
        }
    });
    let header_stream = stream::once(async move { Ok::<String, sqlx::Error>(header) });
    let body_stream = header_stream.chain(query_stream).map(|res| {
        res.map(bytes::Bytes::from)
            .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
    });
    let mut response = Response::new(Body::from_stream(body_stream));
    let filename = format!("infosec-audit-{}.csv", Utc::now().format("%Y%m%d-%H%M%S"));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}
