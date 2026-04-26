use std::time::Duration;

use reqwest::header::ACCEPT;
use reqwest::header::WWW_AUTHENTICATE;
use serde_json::{Map, Value};
use url::Url;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::path::PublicResourcePath;

const DISCOVERY_ACCEPT: &str = "application/json, text/plain;q=0.8, */*;q=0.1";

#[derive(Debug, Clone)]
pub struct UpstreamDiscovery {
    pub resource_metadata: Map<String, Value>,
    pub authorization_server_metadata: Map<String, Value>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub default_scope: Option<String>,
}

pub async fn discover_upstream(
    client: &reqwest::Client,
    upstream_resource_url: &str,
    oidc_config_uri_override: Option<&Url>,
    timeout: Duration,
) -> Result<UpstreamDiscovery, AppError> {
    let initial = client
        .get(upstream_resource_url)
        .header(ACCEPT, DISCOVERY_ACCEPT)
        .timeout(timeout)
        .send()
        .await
        .map_err(upstream_unreachable)?;

    let resource_metadata_url = extract_resource_metadata_from_headers(initial.headers())
        .unwrap_or(default_resource_metadata_url(upstream_resource_url)?);
    let resource_metadata =
        fetch_json_object(client, &resource_metadata_url, "resource metadata", timeout).await?;
    let default_scope = space_joined_string_array_field(&resource_metadata, "scopes_supported");
    let authorization_server_url =
        first_string_array_item(&resource_metadata, "authorization_servers").ok_or_else(|| {
            AppError::InvalidUpstreamMetadata(
                "upstream resource metadata does not advertise authorization_servers".to_owned(),
            )
        })?;
    let authorization_server_metadata = discover_authorization_server_metadata(
        client,
        authorization_server_url,
        oidc_config_uri_override,
        timeout,
    )
    .await?;
    let authorization_endpoint =
        required_string_field(&authorization_server_metadata, "authorization_endpoint")?;
    let token_endpoint = required_string_field(&authorization_server_metadata, "token_endpoint")?;

    Ok(UpstreamDiscovery {
        resource_metadata,
        authorization_server_metadata,
        authorization_endpoint,
        token_endpoint,
        default_scope,
    })
}

pub async fn discover_public_path(
    client: &reqwest::Client,
    config: &AppConfig,
    public_path: &PublicResourcePath,
) -> Result<UpstreamDiscovery, AppError> {
    let upstream_resource_url = build_upstream_resource_url(config, public_path);
    discover_upstream(
        client,
        &upstream_resource_url,
        config.oidc_config_uri_override.as_ref(),
        config.auth_timeout,
    )
    .await
}

pub fn build_upstream_resource_url(config: &AppConfig, public_path: &PublicResourcePath) -> String {
    format!(
        "{}{}",
        config.upstream_origin_string(),
        public_path.as_str()
    )
}

pub fn extract_resource_metadata_from_headers(
    headers: &reqwest::header::HeaderMap,
) -> Option<String> {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(split_www_authenticate_challenges)
        .find_map(|challenge| {
            is_bearer_challenge(challenge)
                .then(|| extract_resource_metadata_param(challenge))
                .flatten()
        })
}

pub fn extract_resource_metadata_param(www_authenticate: &str) -> Option<String> {
    auth_param_segments(www_authenticate)
        .into_iter()
        .find(|segment| segment.name.eq_ignore_ascii_case("resource_metadata"))
        .map(|segment| decode_auth_param_value(segment.value))
}

pub fn replace_or_append_resource_metadata_param(
    challenge: &str,
    resource_metadata_url: &str,
) -> String {
    let segments = auth_param_segments(challenge);

    for segment in &segments {
        if segment.name.eq_ignore_ascii_case("resource_metadata") {
            let mut rewritten =
                String::with_capacity(challenge.len() + resource_metadata_url.len());
            rewritten.push_str(&challenge[..segment.span.start]);
            rewritten.push_str(&format!("resource_metadata=\"{resource_metadata_url}\""));
            rewritten.push_str(&challenge[segment.span.end..]);
            return rewritten;
        }
    }

    let (scheme, rest) = challenge_scheme_and_rest(challenge);
    if rest.is_empty() {
        return format!("{scheme} resource_metadata=\"{resource_metadata_url}\"");
    }

    if segments.is_empty() {
        return format!("{scheme} resource_metadata=\"{resource_metadata_url}\"");
    }

    format!("{challenge}, resource_metadata=\"{resource_metadata_url}\"")
}

pub fn split_www_authenticate_challenges(header_value: &str) -> Vec<&str> {
    let bytes = header_value.as_bytes();
    let mut challenges = Vec::new();
    let mut start = first_non_whitespace(bytes, 0);
    if start >= bytes.len() {
        return challenges;
    }

    let mut index = start;
    let mut in_quotes = false;
    let mut escaped = false;

    while index < bytes.len() {
        let current = bytes[index];

        if in_quotes {
            if escaped {
                escaped = false;
            } else if current == b'\\' {
                escaped = true;
            } else if current == b'"' {
                in_quotes = false;
            }
            index += 1;
            continue;
        }

        match current {
            b'"' => {
                in_quotes = true;
                index += 1;
            }
            b',' => {
                let next = first_non_whitespace(bytes, index + 1);
                if next >= bytes.len() {
                    break;
                }

                if starts_new_challenge(bytes, next) {
                    let challenge = header_value[start..index].trim();
                    if !challenge.is_empty() {
                        challenges.push(challenge);
                    }
                    start = next;
                    index = next;
                } else {
                    index += 1;
                }
            }
            _ => index += 1,
        }
    }

    let challenge = header_value[start..].trim();
    if !challenge.is_empty() {
        challenges.push(challenge);
    }

    challenges
}

pub fn is_bearer_challenge(challenge: &str) -> bool {
    challenge
        .split_once(char::is_whitespace)
        .map(|(scheme, _)| scheme)
        .unwrap_or(challenge)
        .eq_ignore_ascii_case("bearer")
}

fn first_non_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    index
}

fn starts_new_challenge(bytes: &[u8], index: usize) -> bool {
    let token_end = next_token_end(bytes, index);
    if token_end == index {
        return false;
    }

    let after_token = first_non_whitespace(bytes, token_end);
    after_token >= bytes.len() || bytes[after_token] != b'='
}

fn next_token_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() {
        let current = bytes[index];
        if current.is_ascii_whitespace() || current == b',' || current == b'=' {
            break;
        }
        index += 1;
    }
    index
}

#[derive(Debug)]
struct AuthParamSegment<'a> {
    span: std::ops::Range<usize>,
    name: &'a str,
    value: &'a str,
}

fn auth_param_segments(challenge: &str) -> Vec<AuthParamSegment<'_>> {
    let (_, rest) = challenge_scheme_and_rest(challenge);
    if rest.is_empty() {
        return Vec::new();
    }

    let rest_start = challenge.len() - rest.len();
    let bytes = challenge.as_bytes();
    let mut segments = Vec::new();
    let mut start = rest_start;
    let mut index = rest_start;
    let mut in_quotes = false;
    let mut escaped = false;

    while index < bytes.len() {
        let current = bytes[index];

        if in_quotes {
            if escaped {
                escaped = false;
            } else if current == b'\\' {
                escaped = true;
            } else if current == b'"' {
                in_quotes = false;
            }
            index += 1;
            continue;
        }

        match current {
            b'"' => {
                in_quotes = true;
                index += 1;
            }
            b',' => {
                push_auth_param_segment(challenge, start, index, &mut segments);
                start = index + 1;
                index += 1;
            }
            _ => index += 1,
        }
    }

    push_auth_param_segment(challenge, start, challenge.len(), &mut segments);
    segments
}

fn challenge_scheme_and_rest(challenge: &str) -> (&str, &str) {
    let bytes = challenge.as_bytes();
    let scheme_end = next_token_end(bytes, 0);
    let rest_start = first_non_whitespace(bytes, scheme_end);

    (
        &challenge[..scheme_end],
        challenge.get(rest_start..).unwrap_or_default(),
    )
}

fn push_auth_param_segment<'a>(
    challenge: &'a str,
    start: usize,
    end: usize,
    segments: &mut Vec<AuthParamSegment<'a>>,
) {
    let segment = &challenge[start..end];
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return;
    }

    let Some((name, value)) = parse_auth_param(trimmed) else {
        return;
    };

    let leading_whitespace = segment.len() - segment.trim_start().len();
    let span_start = start + leading_whitespace;
    let span_end = span_start + trimmed.len();
    segments.push(AuthParamSegment {
        span: span_start..span_end,
        name,
        value,
    });
}

fn parse_auth_param(segment: &str) -> Option<(&str, &str)> {
    let (name, value) = segment.split_once('=')?;
    let name = name.trim();
    let value = value.trim();

    if name.is_empty() || value.is_empty() {
        None
    } else {
        Some((name, value))
    }
}

fn decode_auth_param_value(value: &str) -> String {
    let Some(inner) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    else {
        return value.to_owned();
    };

    let mut decoded = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            decoded.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            decoded.push(ch);
        }
    }

    if escaped {
        decoded.push('\\');
    }

    decoded
}

pub fn default_resource_metadata_url(resource_url: &str) -> Result<String, AppError> {
    let parsed = Url::parse(resource_url).map_err(|error| {
        AppError::InvalidUpstreamMetadata(format!("invalid upstream resource URL: {error}"))
    })?;

    let origin = parsed.origin().ascii_serialization();
    let path = parsed.path().trim_end_matches('/');
    if path.is_empty() {
        Ok(format!("{origin}/.well-known/oauth-protected-resource"))
    } else {
        Ok(format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        ))
    }
}

pub fn derive_authorization_server_metadata_urls(
    authorization_server_url: &str,
) -> Result<Vec<String>, AppError> {
    let trimmed = authorization_server_url.trim_end_matches('/');
    if trimmed.contains("/.well-known/") {
        return Ok(vec![trimmed.to_owned()]);
    }

    Ok(vec![
        derive_oauth_authorization_server_metadata_uri(trimmed)?,
        derive_oidc_config_uri(trimmed),
    ])
}

pub fn derive_oauth_authorization_server_metadata_uri(
    authorization_server_url: &str,
) -> Result<String, AppError> {
    let parsed = Url::parse(authorization_server_url).map_err(|error| {
        AppError::InvalidUpstreamMetadata(format!(
            "invalid upstream authorization server URL: {error}"
        ))
    })?;

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::InvalidUpstreamMetadata(
            "upstream authorization server URL must not contain query or fragment".to_owned(),
        ));
    }

    let origin = parsed.origin().ascii_serialization();
    let path = parsed.path().trim_matches('/');
    if path.is_empty() {
        Ok(format!("{origin}/.well-known/oauth-authorization-server"))
    } else {
        Ok(format!(
            "{origin}/.well-known/oauth-authorization-server/{path}"
        ))
    }
}

pub fn derive_oidc_config_uri(authorization_server_url: &str) -> String {
    let trimmed = authorization_server_url.trim_end_matches('/');
    if trimmed.contains("/.well-known/") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/.well-known/openid-configuration")
    }
}

async fn discover_authorization_server_metadata(
    client: &reqwest::Client,
    authorization_server_url: &str,
    oidc_config_uri_override: Option<&Url>,
    timeout: Duration,
) -> Result<Map<String, Value>, AppError> {
    let candidates = if let Some(override_uri) = oidc_config_uri_override {
        vec![override_uri.to_string()]
    } else {
        derive_authorization_server_metadata_urls(authorization_server_url)?
    };
    let mut last_error = None;

    for candidate in candidates {
        match fetch_json_object(client, &candidate, "authorization server metadata", timeout).await
        {
            Ok(metadata) => return Ok(metadata),
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        AppError::InvalidUpstreamMetadata(
            "failed to discover upstream authorization server metadata".to_owned(),
        )
    }))
}

fn upstream_unreachable(error: reqwest::Error) -> AppError {
    AppError::UpstreamUnreachable(error.to_string())
}

async fn fetch_json_object(
    client: &reqwest::Client,
    url: &str,
    document_name: &str,
    timeout: Duration,
) -> Result<Map<String, Value>, AppError> {
    let response = client
        .get(url)
        .header(ACCEPT, DISCOVERY_ACCEPT)
        .timeout(timeout)
        .send()
        .await
        .map_err(upstream_unreachable)?
        .error_for_status()
        .map_err(upstream_unreachable)?;

    parse_json_object(response, document_name).await
}

async fn parse_json_object(
    response: reqwest::Response,
    document_name: &str,
) -> Result<Map<String, Value>, AppError> {
    let payload: Value = response.json().await.map_err(|error| {
        AppError::InvalidUpstreamMetadata(format!(
            "failed to parse upstream {document_name} JSON: {error}"
        ))
    })?;

    payload.as_object().cloned().ok_or_else(|| {
        AppError::InvalidUpstreamMetadata(format!("upstream {document_name} must be a JSON object"))
    })
}

fn first_string_array_item<'a>(
    document: &'a Map<String, Value>,
    field_name: &str,
) -> Option<&'a str> {
    let Value::Array(values) = document.get(field_name)? else {
        return None;
    };

    values.iter().find_map(|value| {
        value
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    })
}

fn space_joined_string_array_field(
    document: &Map<String, Value>,
    field_name: &str,
) -> Option<String> {
    let Value::Array(values) = document.get(field_name)? else {
        return None;
    };

    let values = values
        .iter()
        .filter_map(|value| value.as_str().map(str::trim))
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();

    (!values.is_empty()).then(|| values.join(" "))
}

fn required_string_field(
    document: &Map<String, Value>,
    field_name: &str,
) -> Result<String, AppError> {
    let value = document
        .get(field_name)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidUpstreamMetadata(format!(
            "upstream OIDC configuration is missing {field_name}"
        )));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use reqwest::header::WWW_AUTHENTICATE;

    use super::default_resource_metadata_url;
    use super::derive_authorization_server_metadata_urls;
    use super::derive_oauth_authorization_server_metadata_uri;
    use super::derive_oidc_config_uri;
    use super::extract_resource_metadata_param;
    use super::replace_or_append_resource_metadata_param;
    use super::space_joined_string_array_field;
    use super::split_www_authenticate_challenges;
    use axum::http::HeaderValue;
    use serde_json::json;

    use super::extract_resource_metadata_from_headers;

    #[test]
    fn finds_resource_metadata_in_second_bearer_challenge() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"upstream\""),
        );
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(
                "Bearer error=\"invalid_token\", resource_metadata=\"https://example.com/meta\"",
            ),
        );

        assert_eq!(
            extract_resource_metadata_from_headers(&headers),
            Some("https://example.com/meta".to_owned())
        );
    }

    #[test]
    fn ignores_non_bearer_challenges() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"resource_metadata=ignored\""),
        );

        assert_eq!(extract_resource_metadata_from_headers(&headers), None);
    }

    #[test]
    fn finds_resource_metadata_in_single_header_with_multiple_challenges() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(
                "Basic realm=\"upstream\", Bearer error=\"invalid_token\", resource_metadata=\"https://example.com/meta\"",
            ),
        );

        assert_eq!(
            extract_resource_metadata_from_headers(&headers),
            Some("https://example.com/meta".to_owned())
        );
    }

    #[test]
    fn splits_www_authenticate_header_into_challenges() {
        let challenges = split_www_authenticate_challenges(
            "Basic realm=\"upstream\", Bearer error=\"invalid_token\", resource_metadata=\"https://example.com/meta\"",
        );

        assert_eq!(
            challenges,
            vec![
                "Basic realm=\"upstream\"",
                "Bearer error=\"invalid_token\", resource_metadata=\"https://example.com/meta\""
            ]
        );
    }

    #[test]
    fn extracts_resource_metadata_parameter() {
        let header = "Bearer resource_metadata=\"https://upstream.example.com/.well-known/oauth-protected-resource/demo\"";
        assert_eq!(
            extract_resource_metadata_param(header),
            Some(
                "https://upstream.example.com/.well-known/oauth-protected-resource/demo".to_owned()
            )
        );
    }

    #[test]
    fn extracts_resource_metadata_parameter_case_insensitively() {
        let header = "Bearer error=\"invalid_token\", Resource_Metadata = \"https://upstream.example.com/meta\"";
        assert_eq!(
            extract_resource_metadata_param(header),
            Some("https://upstream.example.com/meta".to_owned())
        );
    }

    #[test]
    fn replaces_existing_resource_metadata_parameter_case_insensitively() {
        let rewritten = replace_or_append_resource_metadata_param(
            "Bearer error=\"invalid_token\", Resource_Metadata=\"https://upstream.example.com/meta\"",
            "https://proxy.example.com/meta",
        );

        assert_eq!(
            rewritten,
            "Bearer error=\"invalid_token\", resource_metadata=\"https://proxy.example.com/meta\""
        );
    }

    #[test]
    fn appends_resource_metadata_parameter_to_bare_bearer_challenge() {
        let rewritten =
            replace_or_append_resource_metadata_param("Bearer", "https://proxy.example.com/meta");

        assert_eq!(
            rewritten,
            "Bearer resource_metadata=\"https://proxy.example.com/meta\""
        );
    }

    #[test]
    fn builds_default_scope_from_scopes_supported() {
        let metadata = json!({
            "scopes_supported": ["scope-a", "openid", "profile"]
        })
        .as_object()
        .unwrap()
        .clone();

        assert_eq!(
            space_joined_string_array_field(&metadata, "scopes_supported"),
            Some("scope-a openid profile".to_owned())
        );
    }

    #[test]
    fn builds_default_metadata_url() {
        assert_eq!(
            default_resource_metadata_url("https://upstream.example.com/mcp").unwrap(),
            "https://upstream.example.com/.well-known/oauth-protected-resource/mcp"
        );
    }

    #[test]
    fn builds_default_metadata_url_for_ipv6_origin() {
        assert_eq!(
            default_resource_metadata_url("http://[::1]:8080/mcp").unwrap(),
            "http://[::1]:8080/.well-known/oauth-protected-resource/mcp"
        );
    }

    #[test]
    fn derives_oidc_configuration_uri() {
        assert_eq!(
            derive_oidc_config_uri("https://issuer.example.com/oauth2"),
            "https://issuer.example.com/oauth2/.well-known/openid-configuration"
        );
    }

    #[test]
    fn derives_oauth_authorization_server_metadata_uri() {
        assert_eq!(
            derive_oauth_authorization_server_metadata_uri("https://issuer.example.com/oauth2")
                .unwrap(),
            "https://issuer.example.com/.well-known/oauth-authorization-server/oauth2"
        );
    }

    #[test]
    fn derives_authorization_server_metadata_urls_prioritizing_oauth_then_oidc() {
        assert_eq!(
            derive_authorization_server_metadata_urls("https://issuer.example.com/oauth2").unwrap(),
            vec![
                "https://issuer.example.com/.well-known/oauth-authorization-server/oauth2"
                    .to_owned(),
                "https://issuer.example.com/oauth2/.well-known/openid-configuration".to_owned(),
            ]
        );
    }

    #[test]
    fn preserves_explicit_well_known_authorization_server_metadata_url() {
        assert_eq!(
            derive_authorization_server_metadata_urls(
                "https://issuer.example.com/.well-known/oauth-authorization-server"
            )
            .unwrap(),
            vec!["https://issuer.example.com/.well-known/oauth-authorization-server".to_owned()]
        );
    }
}
