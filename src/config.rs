use std::net::IpAddr;
use std::time::Duration;

use url::Url;

use crate::cli::CliArgs;
use crate::error::AppError;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub upstream_origin: Url,
    pub public_origin_override: Option<Url>,
    pub trust_forwarded_headers: bool,
    pub client_id: String,
    pub redirect_uri_override: Option<Url>,
    pub resource_scope_compat: bool,
    pub oidc_config_uri_override: Option<Url>,
    pub listen_host: IpAddr,
    pub listen_port: u16,
    pub auth_timeout: Duration,
    pub verify_tls: bool,
    pub log_level: String,
}

impl AppConfig {
    pub fn from_cli(args: CliArgs) -> Result<Self, AppError> {
        let upstream_origin = normalize_origin_url(&args.upstream_origin, "upstream-origin")?;
        let public_origin_override = args
            .public_origin
            .as_deref()
            .map(|value| normalize_origin_url(value, "--public-origin"))
            .transpose()?;
        let redirect_uri_override = args
            .redirect_uri
            .as_deref()
            .map(|value| validate_absolute_uri(value, "--redirect-uri"))
            .transpose()?;
        let oidc_config_uri_override = args
            .oidc_config_url
            .as_deref()
            .map(|value| validate_absolute_uri(value, "--oidc-config-url"))
            .transpose()?;
        let auth_timeout = validate_timeout_seconds(args.auth_timeout)?;

        Ok(Self {
            upstream_origin,
            public_origin_override,
            trust_forwarded_headers: args.trust_forwarded_headers,
            client_id: args.client_id,
            redirect_uri_override,
            resource_scope_compat: args.resource_scope_compat,
            oidc_config_uri_override,
            listen_host: args.listen_host,
            listen_port: args.listen_port,
            auth_timeout,
            verify_tls: !args.insecure,
            log_level: args.log_level,
        })
    }

    pub fn upstream_origin_string(&self) -> String {
        origin_to_string(&self.upstream_origin)
    }

    pub fn public_origin_override_string(&self) -> Option<String> {
        self.public_origin_override.as_ref().map(origin_to_string)
    }
}

pub fn origin_to_string(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn normalize_origin_url(value: &str, flag_name: &str) -> Result<Url, AppError> {
    let mut url = Url::parse(value)
        .map_err(|_| AppError::InvalidConfig(format!("{flag_name} must be an absolute origin")))?;

    if url.fragment().is_some() || url.query().is_some() {
        return Err(AppError::InvalidConfig(format!(
            "{flag_name} must not contain query or fragment"
        )));
    }

    if url.host_str().is_none() {
        return Err(AppError::InvalidConfig(format!(
            "{flag_name} must include a host"
        )));
    }

    if url.path() != "/" && !url.path().is_empty() {
        return Err(AppError::InvalidConfig(format!(
            "{flag_name} must be an origin like https://example.com"
        )));
    }

    url.set_path("");
    Ok(url)
}

fn validate_absolute_uri(value: &str, flag_name: &str) -> Result<Url, AppError> {
    let url = Url::parse(value)
        .map_err(|_| AppError::InvalidConfig(format!("{flag_name} must be an absolute URI")))?;

    if url.fragment().is_some() {
        return Err(AppError::InvalidConfig(format!(
            "{flag_name} must not contain a fragment"
        )));
    }

    Ok(url)
}

fn validate_timeout_seconds(value: f64) -> Result<Duration, AppError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AppError::InvalidConfig(
            "--auth-timeout must be a finite number greater than or equal to 0".to_owned(),
        ));
    }

    Ok(Duration::from_secs_f64(value))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::cli::CliArgs;
    use url::Url;

    use super::{AppConfig, origin_to_string};

    fn base_args() -> CliArgs {
        CliArgs {
            upstream_origin: "https://upstream.example.com".to_owned(),
            public_origin: None,
            trust_forwarded_headers: false,
            client_id: "client-id".to_owned(),
            oidc_config_url: None,
            redirect_uri: None,
            resource_scope_compat: false,
            listen_host: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            listen_port: 80,
            auth_timeout: 10.0,
            insecure: false,
            log_level: "INFO".to_owned(),
        }
    }

    #[test]
    fn accepts_custom_scheme_redirect_uri_override() {
        let mut args = base_args();
        args.redirect_uri = Some("com.example.app:/oauth2redirect".to_owned());

        let config = AppConfig::from_cli(args).unwrap();
        assert_eq!(
            config.redirect_uri_override.unwrap().as_str(),
            "com.example.app:/oauth2redirect"
        );
    }

    #[test]
    fn rejects_redirect_uri_override_with_fragment() {
        let mut args = base_args();
        args.redirect_uri = Some("com.example.app:/oauth2redirect#fragment".to_owned());

        let error = AppConfig::from_cli(args).unwrap_err();
        assert_eq!(
            error.to_string(),
            "--redirect-uri must not contain a fragment"
        );
    }

    #[test]
    fn rejects_negative_auth_timeout() {
        let mut args = base_args();
        args.auth_timeout = -1.0;

        let error = AppConfig::from_cli(args).unwrap_err();
        assert_eq!(
            error.to_string(),
            "--auth-timeout must be a finite number greater than or equal to 0"
        );
    }

    #[test]
    fn rejects_non_finite_auth_timeout() {
        let mut args = base_args();
        args.auth_timeout = f64::NAN;

        let error = AppConfig::from_cli(args).unwrap_err();
        assert_eq!(
            error.to_string(),
            "--auth-timeout must be a finite number greater than or equal to 0"
        );
    }

    #[test]
    fn origin_to_string_preserves_ipv6_brackets() {
        assert_eq!(
            origin_to_string(&Url::parse("http://[::1]:8080").unwrap()),
            "http://[::1]:8080"
        );
    }
}
