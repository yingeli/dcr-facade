use axum::Json;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use crate::config::AppConfig;
use crate::discovery::discover_public_path;
use crate::error::AppError;
use crate::origin::resolve_public_origin;
use crate::path::PublicResourcePath;
use crate::state::AppState;

const PROTECTED_RESOURCE_METADATA_ROUTE_PREFIX: &str = "/.well-known/oauth-protected-resource";
const AUTHORIZATION_SERVER_METADATA_ROUTE_PREFIX: &str =
    "/.well-known/oauth-authorization-server/oauth";

pub async fn protected_resource_metadata(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AppError> {
    let public_path = PublicResourcePath::from_request_path(
        request.uri().path(),
        PROTECTED_RESOURCE_METADATA_ROUTE_PREFIX,
    )?;
    let public_origin = resolve_public_origin(request.headers(), &state.config)?;
    let mut payload = discover_public_path(&state.discovery_client, &state.config, &public_path)
        .await?
        .resource_metadata;

    payload.insert(
        "resource".to_owned(),
        Value::String(format!("{public_origin}{}", public_path.as_str())),
    );
    payload.insert(
        "authorization_servers".to_owned(),
        Value::Array(vec![Value::String(format!(
            "{public_origin}/oauth{}",
            public_path.as_str()
        ))]),
    );

    Ok(Json(Value::Object(payload)).into_response())
}

pub async fn authorization_server_metadata(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AppError> {
    let public_path = PublicResourcePath::from_request_path(
        request.uri().path(),
        AUTHORIZATION_SERVER_METADATA_ROUTE_PREFIX,
    )?;
    let public_origin = resolve_public_origin(request.headers(), &state.config)?;
    let discovery =
        discover_public_path(&state.discovery_client, &state.config, &public_path).await?;
    let mut payload = discovery.authorization_server_metadata;

    payload.insert(
        "authorization_endpoint".to_owned(),
        Value::String(
            if should_advertise_facade_authorization_endpoint(&state.config) {
                format!("{public_origin}/oauth/authorize{}", public_path.as_str())
            } else {
                discovery.authorization_endpoint
            },
        ),
    );
    payload.insert(
        "token_endpoint".to_owned(),
        Value::String(if should_advertise_facade_token_endpoint(&state.config) {
            format!("{public_origin}/oauth/token{}", public_path.as_str())
        } else {
            discovery.token_endpoint
        }),
    );
    payload.insert(
        "registration_endpoint".to_owned(),
        Value::String(format!(
            "{public_origin}/oauth/register{}",
            public_path.as_str()
        )),
    );

    Ok(Json(Value::Object(payload)).into_response())
}

fn should_advertise_facade_authorization_endpoint(config: &AppConfig) -> bool {
    oauth_request_rewrite_needed(config)
}

fn should_advertise_facade_token_endpoint(config: &AppConfig) -> bool {
    oauth_request_rewrite_needed(config)
}

fn oauth_request_rewrite_needed(config: &AppConfig) -> bool {
    config.redirect_uri_override.is_some() || config.resource_scope_compat
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use url::Url;

    use crate::config::AppConfig;

    use super::should_advertise_facade_authorization_endpoint;
    use super::should_advertise_facade_token_endpoint;

    fn config() -> AppConfig {
        AppConfig {
            upstream_origin: Url::parse("https://upstream.example.com").unwrap(),
            public_origin_override: None,
            trust_forwarded_headers: false,
            client_id: "client-id".to_owned(),
            redirect_uri_override: None,
            resource_scope_compat: false,
            oidc_config_uri_override: None,
            listen_host: "127.0.0.1".parse().unwrap(),
            listen_port: 8080,
            auth_timeout: Duration::from_secs(10),
            verify_tls: true,
            log_level: "INFO".to_owned(),
        }
    }

    #[test]
    fn preserves_upstream_authorization_endpoint_when_no_authorize_rewrite_is_needed() {
        assert!(!should_advertise_facade_authorization_endpoint(&config()));
    }

    #[test]
    fn preserves_upstream_token_endpoint_when_no_token_rewrite_is_needed() {
        assert!(!should_advertise_facade_token_endpoint(&config()));
    }

    #[test]
    fn advertises_facade_authorization_endpoint_when_redirect_uri_override_is_present() {
        let mut config = config();
        config.redirect_uri_override = Some(Url::parse("http://localhost:33418/").unwrap());

        assert!(should_advertise_facade_authorization_endpoint(&config));
    }

    #[test]
    fn advertises_facade_authorization_endpoint_when_resource_scope_compat_is_enabled() {
        let mut config = config();
        config.resource_scope_compat = true;

        assert!(should_advertise_facade_authorization_endpoint(&config));
    }

    #[test]
    fn advertises_facade_token_endpoint_when_redirect_uri_override_is_present() {
        let mut config = config();
        config.redirect_uri_override = Some(Url::parse("http://localhost:33418/").unwrap());

        assert!(should_advertise_facade_token_endpoint(&config));
    }

    #[test]
    fn advertises_facade_token_endpoint_when_resource_scope_compat_is_enabled() {
        let mut config = config();
        config.resource_scope_compat = true;

        assert!(should_advertise_facade_token_endpoint(&config));
    }
}
