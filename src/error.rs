use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    InvalidClientMetadata(String),

    #[error("{0}")]
    InvalidUpstreamMetadata(String),

    #[error("{0}")]
    UpstreamUnreachable(String),

    #[error("{0}")]
    InvalidConfig(String),

    #[error("{0}")]
    InvalidRequest(String),
}

#[derive(Debug, Clone, Serialize)]
struct ErrorPayload {
    error: &'static str,
    error_description: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, error, error_description) = match self {
            Self::InvalidClientMetadata(description) => (
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                description,
            ),
            Self::InvalidUpstreamMetadata(description) => (
                StatusCode::BAD_GATEWAY,
                "invalid_upstream_metadata",
                description,
            ),
            Self::UpstreamUnreachable(description) => {
                (StatusCode::BAD_GATEWAY, "upstream_unreachable", description)
            }
            Self::InvalidConfig(description) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_config",
                description,
            ),
            Self::InvalidRequest(description) => {
                (StatusCode::BAD_REQUEST, "invalid_request", description)
            }
        };

        (
            status,
            Json(ErrorPayload {
                error,
                error_description,
            }),
        )
            .into_response()
    }
}
