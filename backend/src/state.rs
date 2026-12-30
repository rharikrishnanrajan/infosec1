use crate::audit::AuditService;
use crate::config::Config;
use crate::crypto::KeyProvider;
use crate::mail::MailService;
use crate::security::{AccessPolicy, RateLimiter};
use crate::storage::Storage;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: sqlx::PgPool,
    pub storage: Arc<dyn Storage>,
    pub mail: Arc<dyn MailService>,
    pub audit: AuditService,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub keys: Arc<dyn KeyProvider>,
    pub policy: AccessPolicy,
    pub prometheus: Option<metrics_exporter_prometheus::PrometheusHandle>,
}

impl AppState {
    pub fn new(
        config: Config,
        pool: sqlx::PgPool,
        storage: Arc<dyn Storage>,
        mail: Arc<dyn MailService>,
        rate_limiter: Arc<dyn RateLimiter>,
        keys: Arc<dyn KeyProvider>,
        prometheus: Option<metrics_exporter_prometheus::PrometheusHandle>,
    ) -> Self {
        let audit = AuditService::new(pool.clone());
        Self {
            config: Arc::new(config),
            pool,
            storage,
            mail,
            audit,
            rate_limiter,
            keys,
            policy: AccessPolicy::new(),
            prometheus,
        }
    }
}
