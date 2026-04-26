use reqwest::redirect::Policy;

use crate::config::AppConfig;
use crate::error::AppError;

#[derive(Clone)]
pub struct AppState {
    pub config: AppConfig,
    pub discovery_client: reqwest::Client,
    pub upstream_client: reqwest::Client,
}

impl AppState {
    pub fn new(config: AppConfig) -> Result<Self, AppError> {
        let discovery_client = build_http_client(config.verify_tls, None, "discovery")?;
        let upstream_client =
            build_http_client(config.verify_tls, Some(Policy::none()), "upstream")?;

        Ok(Self {
            config,
            discovery_client,
            upstream_client,
        })
    }
}

fn build_http_client(
    verify_tls: bool,
    redirect_policy: Option<Policy>,
    client_name: &str,
) -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder().danger_accept_invalid_certs(!verify_tls);
    if let Some(redirect_policy) = redirect_policy {
        builder = builder.redirect(redirect_policy);
    }

    builder.build().map_err(|error| {
        AppError::InvalidConfig(format!(
            "failed to build {client_name} HTTP client: {error}"
        ))
    })
}
