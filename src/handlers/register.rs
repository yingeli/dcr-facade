use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::Map;
use serde_json::Value;

use super::MAX_CONTROL_PLANE_BODY_BYTES;
use crate::error::AppError;
use crate::state::AppState;

const SERVER_GENERATED_METADATA_FIELDS: &[&str] = &[
    "client_secret",
    "client_secret_expires_at",
    "client_id_issued_at",
    "registration_access_token",
    "registration_client_uri",
];

pub async fn register(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AppError> {
    let (_, body) = request.into_parts();
    let body = to_bytes(body, MAX_CONTROL_PLANE_BODY_BYTES)
        .await
        .map_err(|error| {
            AppError::InvalidClientMetadata(format!(
                "request body must be valid JSON client metadata: {error}"
            ))
        })?;
    let payload = build_registration_payload(
        &body,
        &state.config.client_id,
        state
            .config
            .redirect_uri_override
            .as_ref()
            .map(url::Url::as_str),
    )?;

    let mut response = Json(payload).into_response();
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

fn build_registration_payload(
    body: &[u8],
    client_id: &str,
    redirect_uri_override: Option<&str>,
) -> Result<Value, AppError> {
    let mut metadata = parse_client_metadata(body)?;

    for field in SERVER_GENERATED_METADATA_FIELDS {
        metadata.remove(*field);
    }

    metadata.insert("client_id".to_owned(), Value::String(client_id.to_owned()));

    if let Some(redirect_uri) = redirect_uri_override {
        metadata.insert(
            "redirect_uris".to_owned(),
            Value::Array(vec![Value::String(redirect_uri.to_owned())]),
        );
    }

    Ok(Value::Object(metadata))
}

fn parse_client_metadata(body: &[u8]) -> Result<Map<String, Value>, AppError> {
    let value: Value = serde_json::from_slice(body).map_err(|error| {
        AppError::InvalidClientMetadata(format!(
            "request body must be valid JSON client metadata: {error}"
        ))
    })?;
    let object = value.as_object().cloned().ok_or_else(|| {
        AppError::InvalidClientMetadata(
            "request body must be a JSON object containing client metadata".to_owned(),
        )
    })?;

    Ok(object)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::build_registration_payload;

    #[test]
    fn preserves_client_supplied_token_endpoint_auth_method() {
        let payload = build_registration_payload(
            json!({
                "token_endpoint_auth_method": "client_secret_post"
            })
            .to_string()
            .as_bytes(),
            "client-id",
            None,
        )
        .unwrap();

        assert_eq!(payload["client_id"], "client-id");
        assert_eq!(payload["token_endpoint_auth_method"], "client_secret_post");
    }

    #[test]
    fn does_not_inject_token_endpoint_auth_method_when_missing() {
        let payload = build_registration_payload(
            json!({
                "grant_types": ["authorization_code"]
            })
            .to_string()
            .as_bytes(),
            "client-id",
            None,
        )
        .unwrap();

        assert_eq!(payload["client_id"], "client-id");
        assert!(payload.get("token_endpoint_auth_method").is_none());
    }
}
