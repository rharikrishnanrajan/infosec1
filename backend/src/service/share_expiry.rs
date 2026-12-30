use crate::state::AppState;
use sqlx::PgPool;
use std::time::Duration;

/// Creates reminders for active shares that expire within the next 24 hours. A given user
/// and document receive at most one reminder per 24 hours, so the periodic job is idempotent.
/// Returns the number of notifications created.
pub async fn scan_expiring_shares(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "insert into notifications (user_id, type, message, document_id) \
         select s.shared_with, 'SHARE_EXPIRING', \
                'A document shared with you expires in less than 24 hours.', s.document_id \
         from document_shares s \
         where s.revoked_at is null \
           and s.expires_at is not null \
           and s.expires_at > now() \
           and s.expires_at <= now() + interval '24 hours' \
           and not exists ( \
             select 1 from notifications n \
             where n.user_id = s.shared_with and n.document_id = s.document_id \
               and n.type = 'SHARE_EXPIRING' \
               and n.created_at > now() - interval '24 hours')",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Background loop for share-expiry notices. Runs one scan shortly after startup and then
/// every 15 minutes. Errors are logged and the loop continues.
pub fn spawn_share_expiry_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15 * 60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The first tick completes immediately; wait briefly so startup logs stay clean.
        interval.tick().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            match scan_expiring_shares(&state.pool).await {
                Ok(count) if count > 0 => {
                    tracing::info!(created = count, "share-expiry notifications created");
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::error!(error = %err, "share-expiry scan failed");
                }
            }
            interval.tick().await;
        }
    });
}
