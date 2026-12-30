use crate::domain::*;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub async fn find_user_by_id(pool: &PgPool, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as::<_, User>("select * from users where id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub async fn find_user_by_identifier(
    pool: &PgPool,
    identifier: &str,
) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as::<_, User>(
        "select * from users where lower(email) = lower($1) or badge_id = $1 order by case when lower(email)=lower($1) then 0 else 1 end limit 1",
    )
    .bind(identifier)
    .fetch_optional(pool)
    .await
}

pub async fn find_case(pool: &PgPool, id: Uuid) -> Result<Option<CaseRow>, sqlx::Error> {
    sqlx::query_as::<_, CaseRow>("select * from cases where id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub async fn find_membership(
    pool: &PgPool,
    case_id: Uuid,
    user_id: Uuid,
) -> Result<Option<AccessLevel>, sqlx::Error> {
    let row = sqlx::query("select access from case_members where case_id = $1 and user_id = $2")
        .bind(case_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    match row {
        Some(row) => Ok(Some(row.try_get::<AccessLevel, _>("access")?)),
        None => Ok(None),
    }
}

pub async fn find_document(pool: &PgPool, id: Uuid) -> Result<Option<DocumentRow>, sqlx::Error> {
    sqlx::query_as::<_, DocumentRow>(
        "select id, case_id, doc_type, title, classification, tags, extracted_text, approval_status, \
         retention_policy_id, current_version_id, created_by, created_at, updated_at \
         from documents where id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn find_version(pool: &PgPool, id: Uuid) -> Result<Option<DocumentVersion>, sqlx::Error> {
    sqlx::query_as::<_, DocumentVersion>("select * from document_versions where id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub async fn find_version_for_document(
    pool: &PgPool,
    document_id: Uuid,
    version_id: Uuid,
) -> Result<Option<DocumentVersion>, sqlx::Error> {
    sqlx::query_as::<_, DocumentVersion>(
        "select * from document_versions where id = $1 and document_id = $2",
    )
    .bind(version_id)
    .bind(document_id)
    .fetch_optional(pool)
    .await
}

pub async fn find_active_share(
    pool: &PgPool,
    document_id: Uuid,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<DocumentShare>, sqlx::Error> {
    sqlx::query_as::<_, DocumentShare>(
        "select * from document_shares \
         where document_id = $1 and shared_with = $2 and revoked_at is null \
           and (expires_at is null or expires_at > $3) \
         order by created_at desc limit 1",
    )
    .bind(document_id)
    .bind(user_id)
    .bind(now)
    .fetch_optional(pool)
    .await
}

pub async fn find_active_legal_hold(
    pool: &PgPool,
    document_id: Uuid,
) -> Result<Option<LegalHold>, sqlx::Error> {
    sqlx::query_as::<_, LegalHold>(
        "select * from legal_holds where document_id = $1 and released_at is null limit 1",
    )
    .bind(document_id)
    .fetch_optional(pool)
    .await
}

pub async fn find_retention_policy(
    pool: &PgPool,
    id: Uuid,
) -> Result<Option<RetentionPolicy>, sqlx::Error> {
    sqlx::query_as::<_, RetentionPolicy>("select * from retention_policies where id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub async fn active_share_access(
    pool: &PgPool,
    document_id: Uuid,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<(AccessLevel, Option<DateTime<Utc>>)>, sqlx::Error> {
    let share = find_active_share(pool, document_id, user_id, now).await?;
    Ok(share.map(|s| (s.access, s.expires_at)))
}

pub async fn count_unread_notifications(pool: &PgPool, user_id: Uuid) -> Result<i64, sqlx::Error> {
    let row = sqlx::query(
        "select count(*)::bigint as c from notifications where user_id = $1 and read_at is null",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    row.try_get("c")
}
