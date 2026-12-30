use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct NewAudit<'a> {
    pub user_id: Option<Uuid>,
    pub user_email: Option<&'a str>,
    pub action: &'a str,
    pub entity_type: Option<&'a str>,
    pub entity_id: Option<Uuid>,
    pub case_id: Option<Uuid>,
    pub details: Value,
    pub ip_address: Option<String>,
}

impl<'a> NewAudit<'a> {
    pub fn action(action: &'a str) -> Self {
        Self {
            user_id: None,
            user_email: None,
            action,
            entity_type: None,
            entity_id: None,
            case_id: None,
            details: json!({}),
            ip_address: None,
        }
    }

    pub fn user(mut self, id: Uuid, email: &'a str) -> Self {
        self.user_id = Some(id);
        self.user_email = Some(email);
        self
    }

    pub fn actor(mut self, id: Option<Uuid>, email: Option<&'a str>) -> Self {
        self.user_id = id;
        self.user_email = email;
        self
    }

    pub fn entity(mut self, entity_type: &'a str, id: Uuid) -> Self {
        self.entity_type = Some(entity_type);
        self.entity_id = Some(id);
        self
    }

    pub fn case(mut self, case_id: Option<Uuid>) -> Self {
        self.case_id = case_id;
        self
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn ip(mut self, ip: Option<String>) -> Self {
        self.ip_address = ip;
        self
    }
}

pub fn valid_ip(ip: Option<String>) -> Option<String> {
    ip.and_then(|raw| {
        raw.parse::<std::net::IpAddr>()
            .ok()
            .map(|parsed| parsed.to_string())
    })
}

#[derive(Debug, Clone)]
pub struct AuditService {
    pool: PgPool,
}

impl AuditService {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Appends an audit entry through the database trigger. The trigger fills id,
    /// occurred_at, prev_hash and row_hash; this service never updates or deletes rows.
    pub async fn log(&self, entry: NewAudit<'_>) -> Result<(), sqlx::Error> {
        let ip = valid_ip(entry.ip_address);
        sqlx::query(
            "insert into audit_log (user_id, user_email, action, entity_type, entity_id, case_id, details, ip_address) \
             values ($1, $2, $3, $4, $5, $6, $7, $8::inet)",
        )
        .bind(entry.user_id)
        .bind(entry.user_email)
        .bind(entry.action)
        .bind(entry.entity_type)
        .bind(entry.entity_id)
        .bind(entry.case_id)
        .bind(entry.details)
        .bind(ip)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Best-effort audit write for failure paths where we must not mask the original error.
    pub async fn log_best_effort(&self, entry: NewAudit<'_>) {
        if let Err(err) = self.log(entry).await {
            tracing::error!(error = %err, "failed to write audit entry");
        }
    }

    pub async fn verify_chain(&self) -> Result<(bool, Option<i64>), sqlx::Error> {
        let row = sqlx::query("select is_valid, first_broken_id from public.verify_audit_chain()")
            .fetch_one(&self.pool)
            .await?;
        let is_valid: bool = row.try_get("is_valid")?;
        let first_broken_id: Option<i64> = row.try_get("first_broken_id")?;
        Ok((is_valid, first_broken_id))
    }

    /// Returns the timestamp of the caller's latest acceptance of the current legal versions.
    pub async fn latest_legal_acceptance(
        &self,
        user_id: Uuid,
        terms_version: &str,
        privacy_version: &str,
    ) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
        let row = sqlx::query(
            "select occurred_at from audit_log \
             where user_id = $1 and action = 'TERMS_ACCEPTED' \
               and details->>'termsVersion' = $2 and details->>'privacyVersion' = $3 \
             order by id desc limit 1",
        )
        .bind(user_id)
        .bind(terms_version)
        .bind(privacy_version)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(row) => Ok(Some(row.try_get::<DateTime<Utc>, _>("occurred_at")?)),
            None => Ok(None),
        }
    }
}
