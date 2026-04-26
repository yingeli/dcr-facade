use axum::body::{Body, HttpBody};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::response::Response;

use crate::discovery::build_upstream_resource_url;
use crate::error::AppError;
use crate::origin::resolve_public_origin;
use crate::path::PublicResourcePath;
use crate::proxy::append_response_headers;
use crate::proxy::copy_request_headers;
use crate::proxy::extract_bearer_token;
use crate::proxy::rewrite_www_authenticate_headers;
use crate::state::AppState;

pub async fn proxy(State(state): State<AppState>, request: Request) -> Result<Response, AppError> {
    let public_path = PublicResourcePath::from_request_path(request.uri().path(), "")?;
    let public_origin = resolve_public_origin(request.headers(), &state.config)?;
    let resource_metadata_url = format!(
        "{public_origin}/.well-known/oauth-protected-resource{}",
        public_path.as_str()
    );
    let upstream_resource_url = build_upstream_resource_url(&state.config, &public_path);
    let (parts, body) = request.into_parts();
    let bearer_token = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(extract_bearer_token);

    let mut target_url = upstream_resource_url;
    if let Some(query) = parts.uri.query()
        && !query.is_empty()
    {
        target_url.push('?');
        target_url.push_str(query);
    }

    let mut headers = copy_request_headers(&parts.headers, bearer_token.is_some());
    if let Some(bearer_token) = bearer_token {
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!("Bearer {bearer_token}")).map_err(
                |error| {
                    AppError::InvalidConfig(format!(
                        "failed to build upstream authorization header: {error}"
                    ))
                },
            )?,
        );
    }

    let body_size_hint = body.size_hint();
    let request_builder = state
        .upstream_client
        .request(parts.method.clone(), target_url)
        .headers(headers);
    let request_builder = if parts.method == axum::http::Method::GET
        || parts.method == axum::http::Method::HEAD
        || body_size_hint.exact() == Some(0)
    {
        request_builder
    } else {
        request_builder.body(reqwest::Body::wrap_stream(body.into_data_stream()))
    };

    let upstream_response = request_builder
        .send()
        .await
        .map_err(|error| AppError::UpstreamUnreachable(error.to_string()))?;

    let status = upstream_response.status();
    let headers = upstream_response.headers().clone();

    if status == StatusCode::UNAUTHORIZED {
        let mut response = Response::new(Body::from_stream(upstream_response.bytes_stream()));
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        let www_authenticate = rewrite_www_authenticate_headers(&headers, &resource_metadata_url);
        append_response_headers(response.headers_mut(), &headers, Some(&www_authenticate));
        return Ok(response);
    }

    let mut response = Response::new(Body::from_stream(upstream_response.bytes_stream()));
    *response.status_mut() = status;
    append_response_headers(response.headers_mut(), &headers, None);
    Ok(response)
}
