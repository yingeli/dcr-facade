use std::collections::HashSet;

use axum::http::HeaderMap;
use axum::http::HeaderValue;

use crate::discovery::is_bearer_challenge;
use crate::discovery::replace_or_append_resource_metadata_param;
use crate::discovery::split_www_authenticate_challenges;

pub const REQUEST_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub const RESPONSE_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn copy_request_headers(
    source: &HeaderMap,
    strip_authorization: bool,
) -> reqwest::header::HeaderMap {
    let mut target = reqwest::header::HeaderMap::new();
    let hop_by_hop_headers = hop_by_hop_header_names(source, REQUEST_HOP_BY_HOP_HEADERS);

    for (name, value) in source {
        let lower = name.as_str().to_ascii_lowercase();
        if hop_by_hop_headers.contains(lower.as_str()) {
            continue;
        }
        if strip_authorization && lower == "authorization" {
            continue;
        }
        target.append(name.clone(), value.clone());
    }

    target
}

pub fn extract_bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

pub fn build_proxy_www_authenticate(
    resource_metadata_url: &str,
    upstream_value: Option<&str>,
) -> String {
    let challenge = format!("Bearer resource_metadata=\"{resource_metadata_url}\"");
    let Some(upstream) = upstream_value else {
        return challenge;
    };

    if !is_bearer_challenge(upstream) {
        return challenge;
    }

    replace_or_append_resource_metadata_param(upstream, resource_metadata_url)
}

pub fn rewrite_www_authenticate_headers(
    source: &reqwest::header::HeaderMap,
    resource_metadata_url: &str,
) -> Vec<HeaderValue> {
    let mut rewritten = Vec::new();
    let mut saw_bearer = false;

    for value in &source.get_all(reqwest::header::WWW_AUTHENTICATE) {
        if let Ok(text) = value.to_str() {
            let challenges = split_www_authenticate_challenges(text);
            if !challenges.is_empty() {
                let mut changed = false;
                let mut rewritten_challenges = Vec::with_capacity(challenges.len());

                for challenge in challenges {
                    if is_bearer_challenge(challenge) {
                        saw_bearer = true;
                        changed = true;
                        rewritten_challenges.push(build_proxy_www_authenticate(
                            resource_metadata_url,
                            Some(challenge),
                        ));
                    } else {
                        rewritten_challenges.push(challenge.to_owned());
                    }
                }

                if changed
                    && let Ok(rewritten_value) =
                        HeaderValue::from_str(&rewritten_challenges.join(", "))
                {
                    rewritten.push(rewritten_value);
                    continue;
                }
            }
        }

        rewritten.push(value.clone());
    }

    if !saw_bearer {
        rewritten.push(
            HeaderValue::from_str(&build_proxy_www_authenticate(resource_metadata_url, None))
                .expect("proxy bearer challenge is always a valid header"),
        );
    }

    rewritten
}

pub fn append_response_headers(
    target: &mut HeaderMap,
    source: &reqwest::header::HeaderMap,
    www_authenticate_overrides: Option<&[HeaderValue]>,
) {
    let hop_by_hop_headers = hop_by_hop_header_names(source, RESPONSE_HOP_BY_HOP_HEADERS);

    for (name, value) in source {
        let lower = name.as_str().to_ascii_lowercase();
        if hop_by_hop_headers.contains(lower.as_str()) {
            continue;
        }
        if lower == "www-authenticate" && www_authenticate_overrides.is_some() {
            continue;
        }
        target.append(name.clone(), value.clone());
    }

    if let Some(overrides) = www_authenticate_overrides {
        for value in overrides {
            target.append(reqwest::header::WWW_AUTHENTICATE, value.clone());
        }
    }
}

fn hop_by_hop_header_names(headers: &HeaderMap, default_names: &[&str]) -> HashSet<String> {
    let mut names = default_names
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<HashSet<_>>();

    for value in headers.get_all("connection") {
        let Ok(text) = value.to_str() else {
            continue;
        };

        for token in text
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            names.insert(token.to_ascii_lowercase());
        }
    }

    names
}

#[cfg(test)]
mod tests {
    use super::append_response_headers;
    use super::build_proxy_www_authenticate;
    use super::copy_request_headers;
    use super::extract_bearer_token;
    use super::rewrite_www_authenticate_headers;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn extracts_bearer_token() {
        assert_eq!(
            extract_bearer_token("Bearer token-value"),
            Some("token-value")
        );
        assert_eq!(extract_bearer_token("Basic token-value"), None);
    }

    #[test]
    fn rewrites_resource_metadata_in_challenge() {
        let challenge = build_proxy_www_authenticate(
            "https://proxy.example.com/.well-known/oauth-protected-resource/mcp",
            Some(
                "Bearer error=\"invalid_token\", resource_metadata=\"https://upstream.example.com/.well-known/oauth-protected-resource/mcp\"",
            ),
        );

        assert!(challenge.contains("error=\"invalid_token\""));
        assert!(
            challenge
                .contains("https://proxy.example.com/.well-known/oauth-protected-resource/mcp")
        );
        assert!(
            !challenge
                .contains("https://upstream.example.com/.well-known/oauth-protected-resource/mcp")
        );
    }

    #[test]
    fn rewrites_mixed_case_resource_metadata_in_challenge() {
        let challenge = build_proxy_www_authenticate(
            "https://proxy.example.com/meta",
            Some(
                "Bearer error=\"invalid_token\", Resource_Metadata = \"https://upstream.example.com/meta\"",
            ),
        );

        assert_eq!(
            challenge,
            "Bearer error=\"invalid_token\", resource_metadata=\"https://proxy.example.com/meta\""
        );
    }

    #[test]
    fn appends_resource_metadata_to_bare_bearer_challenge() {
        let challenge =
            build_proxy_www_authenticate("https://proxy.example.com/meta", Some("Bearer"));

        assert_eq!(
            challenge,
            "Bearer resource_metadata=\"https://proxy.example.com/meta\""
        );
    }

    #[test]
    fn strips_authorization_only_when_requested() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer token"));
        headers.insert("x-test", HeaderValue::from_static("value"));

        let kept = copy_request_headers(&headers, false);
        let stripped = copy_request_headers(&headers, true);

        assert!(kept.contains_key("authorization"));
        assert!(!stripped.contains_key("authorization"));
        assert!(stripped.contains_key("x-test"));
    }

    #[test]
    fn strips_request_headers_named_by_connection() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("x-remove"));
        headers.insert("x-remove", HeaderValue::from_static("secret"));
        headers.insert("x-keep", HeaderValue::from_static("value"));

        let copied = copy_request_headers(&headers, false);

        assert!(!copied.contains_key("connection"));
        assert!(!copied.contains_key("x-remove"));
        assert!(copied.contains_key("x-keep"));
    }

    #[test]
    fn preserves_non_bearer_www_authenticate_and_rewrites_bearer() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"upstream\""),
        );
        headers.append(
            reqwest::header::WWW_AUTHENTICATE,
            HeaderValue::from_static(
                "Bearer error=\"invalid_token\", resource_metadata=\"https://upstream.example.com/meta\"",
            ),
        );

        let rewritten =
            rewrite_www_authenticate_headers(&headers, "https://proxy.example.com/meta");

        assert_eq!(rewritten.len(), 2);
        assert_eq!(
            rewritten[0],
            HeaderValue::from_static("Basic realm=\"upstream\"")
        );
        assert_eq!(
            rewritten[1],
            HeaderValue::from_static(
                "Bearer error=\"invalid_token\", resource_metadata=\"https://proxy.example.com/meta\""
            )
        );
    }

    #[test]
    fn appends_bearer_challenge_when_upstream_has_none() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"upstream\""),
        );

        let rewritten =
            rewrite_www_authenticate_headers(&headers, "https://proxy.example.com/meta");

        assert_eq!(rewritten.len(), 2);
        assert_eq!(
            rewritten[0],
            HeaderValue::from_static("Basic realm=\"upstream\"")
        );
        assert_eq!(
            rewritten[1],
            HeaderValue::from_static("Bearer resource_metadata=\"https://proxy.example.com/meta\"")
        );
    }

    #[test]
    fn rewrites_bearer_inside_single_header_with_multiple_challenges() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::WWW_AUTHENTICATE,
            HeaderValue::from_static(
                "Basic realm=\"upstream\", Bearer error=\"invalid_token\", resource_metadata=\"https://upstream.example.com/meta\"",
            ),
        );

        let rewritten =
            rewrite_www_authenticate_headers(&headers, "https://proxy.example.com/meta");

        assert_eq!(rewritten.len(), 1);
        let text = rewritten[0].to_str().unwrap();
        assert!(text.contains("Basic realm=\"upstream\""));
        assert!(text.contains("Bearer error=\"invalid_token\""));
        assert!(text.contains("resource_metadata=\"https://proxy.example.com/meta\""));
    }

    #[test]
    fn strips_response_headers_named_by_connection() {
        let mut source = reqwest::header::HeaderMap::new();
        source.append("connection", HeaderValue::from_static("x-remove"));
        source.append("x-remove", HeaderValue::from_static("secret"));
        source.append("x-keep", HeaderValue::from_static("value"));

        let mut target = HeaderMap::new();
        append_response_headers(&mut target, &source, None);

        assert!(!target.contains_key("connection"));
        assert!(!target.contains_key("x-remove"));
        assert_eq!(target.get("x-keep").unwrap(), "value");
    }

    #[test]
    fn preserves_response_content_length() {
        let mut source = reqwest::header::HeaderMap::new();
        source.append("content-length", HeaderValue::from_static("21"));
        source.append("content-type", HeaderValue::from_static("text/plain"));

        let mut target = HeaderMap::new();
        append_response_headers(&mut target, &source, None);

        assert_eq!(target.get("content-length").unwrap(), "21");
        assert_eq!(target.get("content-type").unwrap(), "text/plain");
    }
}
