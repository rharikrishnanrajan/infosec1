pub mod actuator;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod cases;
pub mod common;
pub mod dashboard;
pub mod doc;
pub mod documents;
pub mod extract;
pub mod notifications;
pub mod retention;
pub mod search;
pub mod shares;
pub mod users;

use crate::config::{Config, MAX_BODY_BYTES};
use crate::error::{normalize_error_response, AppError};
use crate::security::auth::{require_auth, require_auth_legal, require_auth_legal_admin, ClientIp};
use axum::extract::ConnectInfo;
use std::net::{IpAddr, SocketAddr};
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use std::time::Instant;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::Instrument;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;
use uuid::Uuid;

const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");
const REQUEST_ID: &str = "x-request-id";

fn valid_request_id(value: &str) -> bool {
    let len = value.len();
    (1..=128).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

async fn request_id_middleware(req: Request, next: Next) -> Response {
    let incoming = req
        .headers()
        .get(REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| valid_request_id(v))
        .map(str::to_string);
    let request_id = incoming.unwrap_or_else(|| Uuid::new_v4().to_string());
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let span = tracing::info_span!("http_request", request_id = %request_id, method = %method, path = %path);
    let started = Instant::now();
    let mut response = next.run(req).instrument(span).await;
    let status = response.status();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    tracing::info!(
        request_id = %request_id,
        method = %method,
        path = %path,
        status = status.as_u16(),
        duration_ms = started.elapsed().as_millis() as u64,
        "request completed"
    );
    response
}

async fn metrics_middleware(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_string();
    let started = Instant::now();
    let response = next.run(req).await;
    let status = response.status().as_u16().to_string();
    metrics::counter!("infosec_http_requests_total", "method" => method.clone(), "status" => status.clone())
        .increment(1);
    metrics::histogram!(
        "infosec_http_request_duration_seconds",
        "method" => method,
        "status" => status
    )
    .record(started.elapsed().as_secs_f64());
    response
}

async fn security_headers_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    let csp = if path.starts_with("/swagger-ui") || path.starts_with("/api-docs") {
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    } else {
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    };
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    if state.config.is_prod {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}

fn build_cors(config: &Config) -> CorsLayer {
    let origins: Vec<HeaderValue> = config
        .cors_allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();
    let allow_headers = [
        header::AUTHORIZATION,
        header::CONTENT_TYPE,
        header::ACCEPT,
        REQUEST_ID_HEADER,
    ];
    let expose_headers = [
        header::CONTENT_DISPOSITION,
        header::RETRY_AFTER,
        REQUEST_ID_HEADER,
    ];
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(allow_headers)
        .expose_headers(expose_headers)
        .max_age(std::time::Duration::from_secs(600))
}

/// Resolves the caller IP for rate limiting and audit: the right-most valid address in
/// `X-Forwarded-For` (the address appended by the trusted reverse proxy) or the socket peer.
async fn client_ip_middleware(mut req: Request, next: Next) -> Response {
    let forwarded = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .map(str::trim)
        .and_then(|value| value.parse::<IpAddr>().ok());
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    let ip = forwarded.or(peer).map(|addr| addr.to_string());
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}

async fn fallback_not_found() -> AppError {
    AppError::not_found("Endpoint not found")
}

pub fn build_router(state: AppState) -> Router {
    let public = Router::new()
        .route("/auth/login", post(auth::login))
        .route("/auth/forgot-password", post(auth::forgot_password))
        .route("/auth/reset-password", post(auth::reset_password));

    let auth_only = Router::new()
        .route("/auth/me", get(auth::me))
        .route("/legal/status", get(auth::legal_status))
        .route("/legal/accept", post(auth::legal_accept))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    let protected = Router::new()
        // Profile
        .route("/users/me", put(auth::update_me))
        .route("/users/me/password", put(auth::change_password))
        .route("/users/me/signing-key", put(auth::update_signing_key))
        // Users and departments
        .route("/users", get(users::list_users))
        .route("/users/invite", post(users::invite_user))
        .route("/users/lookup", get(users::lookup_users))
        .route("/users/{id}", patch(users::update_user))
        .route(
            "/departments",
            get(users::list_departments).post(users::create_department),
        )
        // Cases
        .route("/cases", get(cases::list_cases).post(cases::create_case))
        .route(
            "/cases/{id}",
            get(cases::get_case).patch(cases::update_case),
        )
        .route("/cases/{id}/members", get(cases::list_members))
        .route(
            "/cases/{id}/members/{user_id}",
            put(cases::put_member).delete(cases::delete_member),
        )
        .route("/cases/{id}/documents", get(cases::case_documents))
        // Documents
        .route("/documents", post(documents::upload_document))
        .route(
            "/documents/{id}",
            get(documents::get_document).patch(documents::update_document),
        )
        .route("/documents/{id}/versions", post(documents::upload_version).get(documents::list_versions))
        .route(
            "/documents/{id}/versions/{version_id}/download",
            get(documents::download_version),
        )
        .route(
            "/documents/{id}/versions/{version_id}/verify",
            post(documents::verify_version),
        )
        .route(
            "/documents/{id}/versions/{version_id}/signature",
            post(documents::sign_version),
        )
        .route(
            "/documents/{id}/chain-of-custody",
            get(documents::chain_of_custody),
        )
        .route(
            "/documents/{id}/comments",
            get(documents::list_comments).post(documents::add_comment),
        )
        .route(
            "/documents/{id}/retention-policy",
            put(documents::document_retention_policy),
        )
        // Shares
        .route(
            "/documents/{id}/shares",
            post(shares::create_share).get(shares::list_shares),
        )
        .route(
            "/documents/{id}/shares/{share_id}",
            delete(shares::revoke_share),
        )
        .route("/shares/with-me", get(shares::shares_with_me))
        // Approvals
        .route(
            "/documents/{id}/approvals",
            post(approvals::request_approval),
        )
        .route("/approvals/pending", get(approvals::list_approvals))
        .route(
            "/approvals/{id}/approve",
            post(approvals::approve_approval),
        )
        .route("/approvals/{id}/reject", post(approvals::reject_approval))
        // Legal hold and retention
        .route(
            "/documents/{id}/legal-hold",
            post(retention::place_legal_hold).delete(retention::release_legal_hold),
        )
        .route("/legal-holds", get(retention::list_legal_holds))
        .route(
            "/retention-policies",
            get(retention::list_retention_policies).post(retention::create_retention_policy),
        )
        .route(
            "/retention-policies/{id}",
            put(retention::update_retention_policy),
        )
        // Search, audit and reports
        .route("/search", get(search::search_documents))
        .route("/audit", get(audit::list_audit))
        .route("/audit/verify", get(audit::verify_audit))
        .route("/reports/audit.csv", get(audit::audit_csv))
        // Notifications and dashboard
        .route("/notifications", get(notifications::list_notifications))
        .route(
            "/notifications/{id}/read",
            post(notifications::mark_notification_read),
        )
        .route(
            "/notifications/read-all",
            post(notifications::mark_all_notifications_read),
        )
        .route("/dashboard", get(dashboard::dashboard))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_legal,
        ));

    let api = Router::new()
        .merge(public)
        .merge(auth_only)
        .merge(protected);

    let actuator_public = Router::new()
        .route("/actuator/health", get(actuator::health))
        .route("/actuator/health/liveness", get(actuator::liveness))
        .route("/actuator/health/readiness", get(actuator::readiness));
    let actuator_admin = Router::new()
        .route("/actuator/prometheus", get(actuator::prometheus))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_legal_admin,
        ));

    let mut app = Router::new()
        .nest("/api", api)
        .merge(actuator_public)
        .merge(actuator_admin);

    if state.config.swagger_enabled {
        let swagger: Router<AppState> = SwaggerUi::new("/swagger-ui.html")
            .url("/api-docs/openapi.json", doc::ApiDoc::openapi())
            .into();
        let swagger = swagger.route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_legal_admin,
        ));
        app = app.merge(swagger);
    }

    app.fallback(fallback_not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(normalize_error_response))
        .layer(middleware::from_fn(client_ip_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .layer(middleware::from_fn(request_id_middleware))
        .layer(middleware::from_fn(metrics_middleware))
        .layer(build_cors(&state.config))
        .with_state(state)
}

#[allow(dead_code)]
fn _response_hint(r: Response) -> Response {
    r.into_response()
}
