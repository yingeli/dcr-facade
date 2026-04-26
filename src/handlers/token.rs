use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::response::Response;

use super::MAX_CONTROL_PLANE_BODY_BYTES;
use crate::discovery::discover_public_path;
use crate::error::AppError;
use crate::oauth::merge_query_items_into_url;
use crate::oauth::parse_urlencoded_items;
use crate::oauth::rewrite_token_items;
use crate::path::PublicResourcePath;
use crate::proxy::append_response_headers;
use crate::proxy::copy_request_headers;
use crate::state::AppState;

const TOKEN_ROUTE_PREFIX: &str = "/oauth/token";

pub async fn token(State(state): State<AppState>, request: Request) -> Result<Response, AppError> {
    let public_path =
        PublicResourcePath::from_request_path(request.uri().path(), TOKEN_ROUTE_PREFIX)?;
    let discovery =
        discover_public_path(&state.discovery_client, &state.config, &public_path).await?;
    let redirect_uri_override = state
        .config
        .redirect_uri_override
        .as_ref()
        .map(url::Url::as_str);
    let default_scope = discovery.default_scope.as_deref();
    let resource_scope_compat = state.config.resource_scope_compat;
    let (parts, body) = request.into_parts();

    let content_type = parts
        .headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let query_items = rewrite_query_items_if_needed(
        parse_urlencoded_items(parts.uri.query()),
        redirect_uri_override,
        resource_scope_compat,
    );
    let target_url =
        merge_query_items_into_url(&discovery.token_endpoint, &query_items).map_err(|error| {
            AppError::InvalidUpstreamMetadata(format!(
                "invalid upstream token endpoint URL: {error}"
            ))
        })?;

    let headers = copy_request_headers(&parts.headers, false);
    let request_builder = state
        .upstream_client
        .post(target_url)
        .headers(headers)
        .timeout(state.config.auth_timeout);
    let request_builder = if content_type.starts_with("application/x-www-form-urlencoded")
        && form_body_rewrite_maybe_needed(redirect_uri_override, resource_scope_compat)
    {
        let body = match to_bytes(body, MAX_CONTROL_PLANE_BODY_BYTES).await {
            Ok(body) => body,
            Err(error) => {
                return Err(AppError::InvalidRequest(format!(
                    "failed to read token request body: {error}"
                )));
            }
        };
        let outbound_body = rewrite_form_body_if_needed(
            &body,
            redirect_uri_override,
            default_scope,
            resource_scope_compat,
        );
        match outbound_body {
            Some(outbound_body) => request_builder.body(outbound_body),
            None => request_builder.body(body),
        }
    } else {
        request_builder.body(reqwest::Body::wrap_stream(body.into_data_stream()))
    };

    let upstream_response = request_builder
        .send()
        .await
        .map_err(|error| AppError::UpstreamUnreachable(error.to_string()))?;

    let status = upstream_response.status();
    let headers = upstream_response.headers().clone();
    let mut response = Response::new(Body::from_stream(upstream_response.bytes_stream()));
    *response.status_mut() = status;
    append_response_headers(response.headers_mut(), &headers, None);
    Ok(response)
}

fn form_body_rewrite_maybe_needed(
    redirect_uri_override: Option<&str>,
    resource_scope_compat: bool,
) -> bool {
    redirect_uri_override.is_some() || resource_scope_compat
}

fn rewrite_form_body_if_needed(
    body: &[u8],
    redirect_uri_override: Option<&str>,
    default_scope: Option<&str>,
    resource_scope_compat: bool,
) -> Option<Vec<u8>> {
    let items = url::form_urlencoded::parse(body)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    let rewritten = rewrite_token_items(
        items.clone(),
        redirect_uri_override,
        default_scope,
        resource_scope_compat,
    );
    if rewritten == items {
        return None;
    }

    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in rewritten {
        serializer.append_pair(&key, &value);
    }
    Some(serializer.finish().into_bytes())
}

fn rewrite_query_items_if_needed(
    items: Vec<(String, String)>,
    redirect_uri_override: Option<&str>,
    resource_scope_compat: bool,
) -> Vec<(String, String)> {
    let mut rewritten = Vec::with_capacity(items.len());
    let mut redirect_uri_replaced = false;

    for (key, value) in items {
        if key == "resource" && resource_scope_compat {
            continue;
        }

        if key == "redirect_uri"
            && let Some(override_uri) = redirect_uri_override
        {
            if !redirect_uri_replaced {
                rewritten.push((key, override_uri.to_owned()));
                redirect_uri_replaced = true;
            }
            continue;
        }

        rewritten.push((key, value));
    }

    rewritten
}

#[cfg(test)]
mod tests {
    use super::form_body_rewrite_maybe_needed;
    use super::rewrite_form_body_if_needed;
    use super::rewrite_query_items_if_needed;

    #[test]
    fn skips_form_buffering_when_no_rewrite_is_possible() {
        assert!(!form_body_rewrite_maybe_needed(None, false));
    }

    #[test]
    fn preserves_original_form_body_when_override_would_not_change_it() {
        assert_eq!(
            rewrite_form_body_if_needed(
                b"grant_type=authorization_code&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2F",
                Some("http://localhost:33418/"),
                None,
                false,
            ),
            None
        );
    }

    #[test]
    fn rewrites_form_body_when_redirect_uri_override_is_present() {
        assert_eq!(
            rewrite_form_body_if_needed(
                b"grant_type=authorization_code&redirect_uri=http%3A%2F%2Fold.example.com",
                Some("http://localhost:33418/"),
                None,
                false,
            ),
            Some(
                b"grant_type=authorization_code&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2F"
                    .to_vec()
            )
        );
    }

    #[test]
    fn does_not_inject_redirect_uri_into_token_forms_that_lack_it() {
        assert_eq!(
            rewrite_form_body_if_needed(
                b"grant_type=client_credentials&scope=api%3A%2F%2Fresource%2F.default",
                Some("http://localhost:33418/"),
                None,
                false,
            ),
            None
        );
    }

    #[test]
    fn resource_scope_compat_strips_resource_and_adds_default_scope() {
        assert_eq!(
            rewrite_form_body_if_needed(
                b"grant_type=authorization_code&resource=https%3A%2F%2Fupstream.example.com",
                None,
                Some("scope-a openid"),
                true,
            ),
            Some(b"grant_type=authorization_code&scope=scope-a+openid".to_vec())
        );
    }

    #[test]
    fn query_rewrite_replaces_existing_redirect_uri() {
        assert_eq!(
            rewrite_query_items_if_needed(
                vec![
                    ("grant_type".to_owned(), "authorization_code".to_owned()),
                    (
                        "redirect_uri".to_owned(),
                        "http://old.example.com".to_owned()
                    ),
                ],
                Some("http://localhost:33418/"),
                false,
            ),
            vec![
                ("grant_type".to_owned(), "authorization_code".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://localhost:33418/".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn query_rewrite_strips_resource_without_injecting_scope() {
        assert_eq!(
            rewrite_query_items_if_needed(
                vec![
                    ("grant_type".to_owned(), "authorization_code".to_owned()),
                    (
                        "resource".to_owned(),
                        "https://upstream.example.com".to_owned()
                    ),
                ],
                None,
                true,
            ),
            vec![("grant_type".to_owned(), "authorization_code".to_owned())]
        );
    }
}
