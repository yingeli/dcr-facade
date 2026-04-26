use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{HeaderValue, LOCATION};
use axum::response::Response;
use url::Url;

use crate::discovery::discover_public_path;
use crate::error::AppError;
use crate::oauth::merge_query_items_into_url;
use crate::oauth::parse_urlencoded_items;
use crate::oauth::rewrite_authorize_items;
use crate::path::PublicResourcePath;
use crate::state::AppState;

const AUTHORIZE_ROUTE_PREFIX: &str = "/oauth/authorize";

pub async fn authorize(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AppError> {
    let public_path =
        PublicResourcePath::from_request_path(request.uri().path(), AUTHORIZE_ROUTE_PREFIX)?;
    let discovery =
        discover_public_path(&state.discovery_client, &state.config, &public_path).await?;
    let query_items = parse_urlencoded_items(request.uri().query());
    let rewritten = rewrite_authorize_items(
        query_items,
        state.config.redirect_uri_override.as_ref().map(Url::as_str),
        discovery.default_scope.as_deref(),
        state.config.resource_scope_compat,
    );
    let location = build_redirect_location(&discovery.authorization_endpoint, &rewritten)?;

    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    response.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(&location).map_err(|error| {
            AppError::InvalidUpstreamMetadata(format!(
                "invalid upstream authorization endpoint redirect URL: {error}"
            ))
        })?,
    );
    Ok(response)
}

fn build_redirect_location(
    authorization_endpoint: &str,
    query_items: &[(String, String)],
) -> Result<String, AppError> {
    merge_query_items_into_url(authorization_endpoint, query_items).map_err(|error| {
        AppError::InvalidUpstreamMetadata(format!(
            "invalid upstream authorization endpoint URL: {error}"
        ))
    })
}
