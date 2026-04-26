use axum::http::HeaderMap;

use crate::config::AppConfig;
use crate::error::AppError;

pub fn resolve_public_origin(headers: &HeaderMap, config: &AppConfig) -> Result<String, AppError> {
    if let Some(override_origin) = config.public_origin_override_string() {
        return Ok(override_origin);
    }

    let forwarded = first_forwarded_origin_hint(headers);
    let has_forwarded_headers = has_forwarded_origin_headers(headers, &forwarded);

    if !config.trust_forwarded_headers {
        if has_forwarded_headers {
            return Err(AppError::InvalidRequest(
                "forwarded origin headers are not trusted; set --public-origin or --trust-forwarded-headers".to_owned(),
            ));
        }

        let host = first_header_value(headers, "host").ok_or_else(|| {
            AppError::InvalidRequest(
                "could not determine public origin host from request headers; set --public-origin or send Host".to_owned(),
            )
        })?;

        return Ok(format!("http://{host}"));
    }

    let scheme = forwarded
        .proto
        .or_else(|| first_header_value(headers, "x-forwarded-proto"))
        .or_else(|| (!has_forwarded_headers).then(|| "http".to_owned()))
        .ok_or_else(|| {
            AppError::InvalidRequest(
                "could not determine public origin scheme from request headers; set --public-origin or send Forwarded proto= / X-Forwarded-Proto".to_owned(),
            )
        })?;
    let mut host = forwarded
        .host
        .or_else(|| first_header_value(headers, "x-forwarded-host"))
        .or_else(|| first_header_value(headers, "host"))
        .ok_or_else(|| {
            AppError::InvalidRequest(
                "could not determine public origin host from request headers; set --public-origin or send Forwarded host= / Host / X-Forwarded-Host".to_owned(),
            )
        })?;
    let port = first_header_value(headers, "x-forwarded-port");

    if let Some(port) = port
        && !host_has_explicit_port(&host)
        && !is_default_port(&scheme, &port)
    {
        host = format!("{host}:{port}");
    }

    Ok(format!("{scheme}://{host}"))
}

fn has_forwarded_origin_headers(headers: &HeaderMap, forwarded: &ForwardedOriginHint) -> bool {
    forwarded.host.is_some()
        || forwarded.proto.is_some()
        || first_header_value(headers, "x-forwarded-host").is_some()
        || first_header_value(headers, "x-forwarded-proto").is_some()
        || first_header_value(headers, "x-forwarded-port").is_some()
}

#[derive(Debug, Default)]
struct ForwardedOriginHint {
    proto: Option<String>,
    host: Option<String>,
}

fn first_header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    value
        .split(',')
        .map(str::trim)
        .find(|part| !part.is_empty())
        .map(ToOwned::to_owned)
}

fn first_forwarded_origin_hint(headers: &HeaderMap) -> ForwardedOriginHint {
    for value in headers.get_all("forwarded") {
        let Ok(text) = value.to_str() else {
            continue;
        };

        for element in text
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            let hint = parse_forwarded_element(element);
            if hint.proto.is_some() || hint.host.is_some() {
                return hint;
            }
        }
    }

    ForwardedOriginHint::default()
}

fn parse_forwarded_element(element: &str) -> ForwardedOriginHint {
    let mut hint = ForwardedOriginHint::default();

    for parameter in element
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        let value = unquote_forwarded_value(value.trim());
        if value.is_empty() {
            continue;
        }

        match name.trim().to_ascii_lowercase().as_str() {
            "proto" if hint.proto.is_none() => hint.proto = Some(value),
            "host" if hint.host.is_none() => hint.host = Some(value),
            _ => {}
        }
    }

    hint
}

fn unquote_forwarded_value(value: &str) -> String {
    if let Some(stripped) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    {
        stripped.replace("\\\"", "\"")
    } else {
        value.to_owned()
    }
}

fn host_has_explicit_port(host: &str) -> bool {
    if host.starts_with('[') {
        host.contains("]:")
    } else {
        host.matches(':').count() == 1
    }
}

fn is_default_port(scheme: &str, port: &str) -> bool {
    (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue};

    use crate::config::AppConfig;
    use crate::config::origin_to_string;

    use super::resolve_public_origin;

    fn config() -> AppConfig {
        AppConfig {
            upstream_origin: url::Url::parse("https://upstream.example.com").unwrap(),
            public_origin_override: None,
            trust_forwarded_headers: true,
            client_id: "client-id".to_owned(),
            redirect_uri_override: None,
            resource_scope_compat: false,
            oidc_config_uri_override: None,
            listen_host: "0.0.0.0".parse().unwrap(),
            listen_port: 8080,
            auth_timeout: std::time::Duration::from_secs(10),
            verify_tls: true,
            log_level: "INFO".to_owned(),
        }
    }

    #[test]
    fn derives_origin_from_forwarded_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert(
            "x-forwarded-host",
            HeaderValue::from_static("agent365.svc.yglabs.eu.org"),
        );
        headers.insert("x-forwarded-port", HeaderValue::from_static("443"));

        assert_eq!(
            resolve_public_origin(&headers, &config()).unwrap(),
            "https://agent365.svc.yglabs.eu.org"
        );
    }

    #[test]
    fn derives_origin_from_standard_forwarded_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "forwarded",
            HeaderValue::from_static("for=192.0.2.60;proto=https;host=agent365.svc.yglabs.eu.org"),
        );

        assert_eq!(
            resolve_public_origin(&headers, &config()).unwrap(),
            "https://agent365.svc.yglabs.eu.org"
        );
    }

    #[test]
    fn derives_origin_from_quoted_forwarded_host() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "forwarded",
            HeaderValue::from_static(
                "for=192.0.2.60;proto=https;host=\"agent365.svc.yglabs.eu.org:8443\"",
            ),
        );

        assert_eq!(
            resolve_public_origin(&headers, &config()).unwrap(),
            "https://agent365.svc.yglabs.eu.org:8443"
        );
    }

    #[test]
    fn falls_back_to_http_for_direct_host_requests() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:8080"));

        let mut config = config();
        config.trust_forwarded_headers = false;

        assert_eq!(
            resolve_public_origin(&headers, &config).unwrap(),
            "http://localhost:8080"
        );
    }

    #[test]
    fn rejects_forwarded_headers_unless_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:8080"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        let mut config = config();
        config.trust_forwarded_headers = false;

        let error = resolve_public_origin(&headers, &config).unwrap_err();
        assert_eq!(
            error.to_string(),
            "forwarded origin headers are not trusted; set --public-origin or --trust-forwarded-headers"
        );
    }

    #[test]
    fn uses_override_when_present() {
        let mut config = config();
        config.public_origin_override =
            Some(url::Url::parse("https://override.example.com").unwrap());

        assert_eq!(
            resolve_public_origin(&HeaderMap::new(), &config).unwrap(),
            origin_to_string(config.public_origin_override.as_ref().unwrap())
        );
    }

    #[test]
    fn errors_when_forwarded_host_has_no_scheme_hint() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "forwarded",
            HeaderValue::from_static("for=192.0.2.60;host=agent365.svc.yglabs.eu.org"),
        );

        let error = resolve_public_origin(&headers, &config()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "could not determine public origin scheme from request headers; set --public-origin or send Forwarded proto= / X-Forwarded-Proto"
        );
    }
}
