use infosec_backend::config::Config;
use infosec_backend::crypto::EnvKeyProvider;
use infosec_backend::mail::build_mail_service;
use infosec_backend::security::rate_limit::InMemoryRateLimiter;
use infosec_backend::service::{auth_service, schema, share_expiry};
use infosec_backend::state::AppState;
use infosec_backend::storage::SupabaseStorage;
use infosec_backend::web::build_router;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
const HEALTHCHECK_ADDR: &str = "127.0.0.1:8080";

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn,lettre=warn,hyper=warn,h2=warn"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(true)
        .try_init();
}

/// Minimal dependency-free HTTP probe used by the container HEALTHCHECK.
fn run_healthcheck() -> i32 {
    let addr: SocketAddr = match HEALTHCHECK_ADDR.parse() {
        Ok(addr) => addr,
        Err(_) => return 1,
    };
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(stream) => stream,
        Err(_) => return 1,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let request = format!(
        "GET /actuator/health HTTP/1.1\r\nHost: {HEALTHCHECK_ADDR}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return 1;
    }
    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return 1;
    }
    let status_ok = response
        .lines()
        .next()
        .map(|line| line.starts_with("HTTP/1.1 200") || line.starts_with("HTTP/1.0 200"))
        .unwrap_or(false);
    if status_ok && response.contains("\"status\":\"UP\"") {
        0
    } else {
        1
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

async fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    tracing::info!(
        app_env = %config.app_env,
        swagger_enabled = config.swagger_enabled,
        mail_mode = ?config.mail_mode,
        "starting Infosec backend"
    );

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(15))
        .idle_timeout(Duration::from_secs(300))
        .connect(&config.database_url)
        .await?;
    schema::verify_database_schema(&pool).await?;
    tracing::info!("database connection and schema probe succeeded");

    let keys = Arc::new(EnvKeyProvider::new(
        config.active_key_id.clone(),
        config.encryption_keys.clone(),
    ));
    let storage = Arc::new(SupabaseStorage::new(
        config.supabase_url.clone(),
        config.supabase_secret_key.clone(),
        config.supabase_bucket.clone(),
    ));
    let mail: Arc<dyn infosec_backend::mail::MailService> = Arc::from(build_mail_service(&config)?);
    let rate_limiter = Arc::new(InMemoryRateLimiter::new());

    let prometheus = PrometheusBuilder::new()
        .install_recorder()
        .map_err(|err| format!("failed to install Prometheus recorder: {err}"))?;

    let state = AppState::new(
        config,
        pool,
        storage,
        mail,
        rate_limiter,
        keys,
        Some(prometheus),
    );

    match auth_service::bootstrap_admin(&state).await {
        Ok(true) => tracing::info!("bootstrap administrator created"),
        Ok(false) => {}
        Err(err) => tracing::error!(error = %err, "bootstrap administrator check failed"),
    }

    share_expiry::spawn_share_expiry_scheduler(state.clone());

    let listener = TcpListener::bind(DEFAULT_BIND_ADDR).await?;
    tracing::info!(address = DEFAULT_BIND_ADDR, "listening");
    let app = build_router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("healthcheck") {
        std::process::exit(run_healthcheck());
    }
    init_tracing();
    if let Err(err) = run_server().await {
        tracing::error!(error = %err, "startup failed");
        eprintln!("infosec-backend failed to start: {err}");
        std::process::exit(1);
    }
}
