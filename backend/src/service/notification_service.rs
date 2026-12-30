use sqlx::PgPool;
use uuid::Uuid;

/// Creates an in-app notification. Message text only contains non-confidential context.
pub async fn notify(
    pool: &PgPool,
    user_id: Uuid,
    notification_type: &str,
    message: &str,
    document_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "insert into notifications (user_id, type, message, document_id) values ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(notification_type)
    .bind(message)
    .bind(document_id)
    .execute(pool)
    .await?;
    Ok(())
}
