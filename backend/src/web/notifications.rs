use crate::domain::Notification;
use crate::error::AppError;
use crate::security::auth::AuthUser;
use crate::state::AppState;
use crate::web::common::{Page, PageQuery};
use crate::web::extract::{ApiPath, ApiQuery};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NotificationQuery {
    pub unread: Option<bool>,
    pub page: Option<i64>,
    pub size: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationDto {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub notification_type: String,
    pub message: String,
    pub document_id: Option<Uuid>,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<Notification> for NotificationDto {
    fn from(n: Notification) -> Self {
        Self {
            id: n.id,
            notification_type: n.r#type,
            message: n.message,
            document_id: n.document_id,
            read_at: n.read_at,
            created_at: n.created_at,
        }
    }
}

pub async fn list_notifications(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<NotificationQuery>,
) -> Result<Json<Page<NotificationDto>>, AppError> {
    let unread_only = query.unread.unwrap_or(false);
    let page_q = PageQuery {
        page: query.page,
        size: query.size,
        sort: None,
    };
    let (page, size) = page_q.page_and_size()?;
    let total: i64 = sqlx::query_scalar(
        "select count(*)::bigint from notifications where user_id = $1 and (not $2 or read_at is null)",
    )
    .bind(user.id)
    .bind(unread_only)
    .fetch_one(&state.pool)
    .await?;
    let rows = sqlx::query_as::<_, Notification>(
        "select * from notifications where user_id = $1 \
           and (not $2 or read_at is null) \
         order by created_at desc limit $3 offset $4",
    )
    .bind(user.id)
    .bind(unread_only)
    .bind(size)
    .bind(page * size)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(Page::new(
        rows.into_iter().map(NotificationDto::from).collect(),
        page,
        size,
        total,
    )))
}

pub async fn mark_notification_read(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(notification_id): ApiPath<Uuid>,
) -> Result<StatusCode, AppError> {
    let updated = sqlx::query(
        "update notifications set read_at = coalesce(read_at, now()) \
         where id = $1 and user_id = $2",
    )
    .bind(notification_id)
    .bind(user.id)
    .execute(&state.pool)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(AppError::not_found("Notification not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn mark_all_notifications_read(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<StatusCode, AppError> {
    sqlx::query("update notifications set read_at = now() where user_id = $1 and read_at is null")
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
