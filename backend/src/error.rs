use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{message}")]
    BadRequest {
        message: String,
        field_errors: Vec<FieldError>,
        code: Option<String>,
    },
    #[error("{message}")]
    Unauthorized {
        message: String,
        code: Option<String>,
    },
    #[error("{message}")]
    Forbidden {
        message: String,
        code: Option<String>,
    },
    #[error("{message}")]
    NotFound { message: String },
    #[error("{message}")]
    Conflict {
        message: String,
        code: Option<String>,
    },
    #[error("File too large")]
    PayloadTooLarge,
    #[error("{message}")]
    TooManyRequests { message: String, retry_after: u64 },
    #[error("Internal server error")]
    Internal,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    timestamp: String,
    status: u16,
    error: String,
    message: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(rename = "fieldErrors", skip_serializing_if = "Option::is_none")]
    field_errors: Option<Vec<FieldError>>,
}

impl AppError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        AppError::BadRequest {
            message: message.into(),
            field_errors: Vec::new(),
            code: None,
        }
    }

    pub fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        AppError::BadRequest {
            message: "Validation failed".to_string(),
            field_errors: vec![FieldError {
                field: field.into(),
                message: message.into(),
            }],
            code: None,
        }
    }

    pub fn bad_request_code(message: impl Into<String>, code: impl Into<String>) -> Self {
        AppError::BadRequest {
            message: message.into(),
            field_errors: Vec::new(),
            code: Some(code.into()),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        AppError::Unauthorized {
            message: message.into(),
            code: None,
        }
    }

    pub fn unauthorized_code(message: impl Into<String>, code: impl Into<String>) -> Self {
        AppError::Unauthorized {
            message: message.into(),
            code: Some(code.into()),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        AppError::Forbidden {
            message: message.into(),
            code: None,
        }
    }

    pub fn forbidden_code(message: impl Into<String>, code: impl Into<String>) -> Self {
        AppError::Forbidden {
            message: message.into(),
            code: Some(code.into()),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        AppError::NotFound {
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        AppError::Conflict {
            message: message.into(),
            code: None,
        }
    }

    pub fn conflict_code(message: impl Into<String>, code: impl Into<String>) -> Self {
        AppError::Conflict {
            message: message.into(),
            code: Some(code.into()),
        }
    }

    pub fn too_many_requests(retry_after: u64) -> Self {
        AppError::TooManyRequests {
            message: "Too many requests. Please try again later.".to_string(),
            retry_after,
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            AppError::BadRequest { .. } => StatusCode::BAD_REQUEST,
            AppError::Unauthorized { .. } => StatusCode::UNAUTHORIZED,
            AppError::Forbidden { .. } => StatusCode::FORBIDDEN,
            AppError::NotFound { .. } => StatusCode::NOT_FOUND,
            AppError::Conflict { .. } => StatusCode::CONFLICT,
            AppError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            AppError::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            AppError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn body(&self) -> ErrorBody {
        let status = self.status();
        let error = status.canonical_reason().unwrap_or("Error").to_string();
        let (message, code, field_errors) = match self {
            AppError::BadRequest {
                message,
                field_errors,
                code,
            } => (
                message.clone(),
                code.clone(),
                if field_errors.is_empty() {
                    None
                } else {
                    Some(field_errors.clone())
                },
            ),
            AppError::Unauthorized { message, code } => (message.clone(), code.clone(), None),
            AppError::Forbidden { message, code } => (message.clone(), code.clone(), None),
            AppError::NotFound { message } => (message.clone(), None, None),
            AppError::Conflict { message, code } => (message.clone(), code.clone(), None),
            AppError::PayloadTooLarge => (
                "File too large. Maximum size is 50 MB.".to_string(),
                Some("FILE_TOO_LARGE".to_string()),
                None,
            ),
            AppError::TooManyRequests { message, .. } => (message.clone(), None, None),
            AppError::Internal => (
                "An unexpected error occurred. Please try again.".to_string(),
                None,
                None,
            ),
        };
        ErrorBody {
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            status: status.as_u16(),
            error,
            message,
            path: String::new(),
            code,
            field_errors,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if matches!(self, AppError::Internal) {
            tracing::error!("internal server error");
        }
        let status = self.status();
        let mut body = self.body();
        // The path is filled in by the request middleware when known.
        body.path = String::new();
        let mut response = (status, Json(body)).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let AppError::TooManyRequests { retry_after, .. } = self {
            if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        tracing::error!(error = %err, "io error");
        AppError::Internal
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(error = %err, "database error");
        AppError::Internal
    }
}

impl From<reqwest::Error> for AppError {
    fn from(err: reqwest::Error) -> Self {
        tracing::error!(error = %err, "http client error");
        AppError::Internal
    }
}

impl From<validator::ValidationErrors> for AppError {
    fn from(err: validator::ValidationErrors) -> Self {
        let mut map: HashMap<String, String> = HashMap::new();
        for (field, errors) in err.field_errors() {
            let msg = errors
                .first()
                .map(|e| {
                    e.message
                        .clone()
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| e.code.to_string())
                })
                .unwrap_or_else(|| "is invalid".to_string());
            map.insert(field.to_string(), msg);
        }
        let mut field_errors: Vec<FieldError> = map
            .into_iter()
            .map(|(field, message)| FieldError { field, message })
            .collect();
        field_errors.sort_by(|a, b| a.field.cmp(&b.field));
        AppError::BadRequest {
            message: "Validation failed".to_string(),
            field_errors,
            code: None,
        }
    }
}

/// Fills `path` into JSON error responses and makes sure no-store is set.
pub async fn normalize_error_response(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path().to_string();
    let mut response = next.run(req).await;
    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let is_json = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with("application/json"))
            .unwrap_or(false);
        if is_json {
            let (mut parts, body) = response.into_parts();
            match axum::body::to_bytes(body, 256 * 1024).await {
                Ok(bytes) => {
                    let output = match serde_json::from_slice::<serde_json::Value>(&bytes) {
                        Ok(mut value) => {
                            if let Some(obj) = value.as_object_mut() {
                                let needs_path = match obj.get("path") {
                                    Some(serde_json::Value::String(s)) => s.is_empty(),
                                    None => true,
                                    _ => false,
                                };
                                if needs_path {
                                    obj.insert("path".to_string(), serde_json::Value::String(path));
                                }
                            }
                            serde_json::to_vec(&value).unwrap_or_else(|_| bytes.to_vec())
                        }
                        Err(_) => bytes.to_vec(),
                    };
                    parts.headers.insert(
                        header::CONTENT_LENGTH,
                        HeaderValue::from_str(&output.len().to_string())
                            .unwrap_or(HeaderValue::from_static("0")),
                    );
                    return Response::from_parts(parts, axum::body::Body::from(output));
                }
                Err(_) => return Response::from_parts(parts, axum::body::Body::empty()),
            }
        }
    }
    response
}
