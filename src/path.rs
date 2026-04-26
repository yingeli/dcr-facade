use crate::error::AppError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicResourcePath(String);

impl PublicResourcePath {
    pub fn root() -> Self {
        Self(String::new())
    }

    pub fn from_request_path(request_path: &str, route_prefix: &str) -> Result<Self, AppError> {
        let suffix = if route_prefix.is_empty() {
            request_path
        } else if request_path == route_prefix {
            ""
        } else {
            request_path
                .strip_prefix(route_prefix)
                .ok_or_else(|| invalid_request_path(request_path, route_prefix))?
        };

        if !suffix.is_empty() && !suffix.starts_with('/') {
            return Err(invalid_request_path(request_path, route_prefix));
        }

        Ok(Self::from_raw(suffix))
    }

    pub fn from_raw(raw: &str) -> Self {
        if raw.is_empty() || raw.chars().all(|c| c == '/') {
            return Self::root();
        }

        Self(normalize(raw))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn normalize(value: &str) -> String {
    if value.starts_with('/') {
        value.to_owned()
    } else {
        format!("/{value}")
    }
}

fn invalid_request_path(request_path: &str, route_prefix: &str) -> AppError {
    AppError::InvalidRequest(format!(
        "request path {request_path:?} does not match route prefix {route_prefix:?}"
    ))
}

#[cfg(test)]
mod tests {
    use super::PublicResourcePath;

    #[test]
    fn from_raw_normalizes_missing_leading_slash() {
        let path = PublicResourcePath::from_raw("agents/demo");
        assert_eq!(path.as_str(), "/agents/demo");
    }

    #[test]
    fn from_raw_maps_empty_to_root() {
        let path = PublicResourcePath::from_raw("");
        assert_eq!(path.as_str(), "");
    }

    #[test]
    fn from_raw_maps_slash_to_root() {
        let path = PublicResourcePath::from_raw("/");
        assert_eq!(path.as_str(), "");
    }

    #[test]
    fn from_raw_preserves_whitespace() {
        let path = PublicResourcePath::from_raw(" agents/demo ");
        assert_eq!(path.as_str(), "/ agents/demo ");
    }

    #[test]
    fn from_request_path_extracts_root_from_exact_prefix() {
        let path = PublicResourcePath::from_request_path("/oauth/token", "/oauth/token").unwrap();
        assert_eq!(path.as_str(), "");
    }

    #[test]
    fn from_request_path_preserves_percent_encoding() {
        let path =
            PublicResourcePath::from_request_path("/oauth/token/agents/a%20b", "/oauth/token")
                .unwrap();
        assert_eq!(path.as_str(), "/agents/a%20b");
    }

    #[test]
    fn from_raw_preserves_existing_leading_slashes() {
        let path = PublicResourcePath::from_raw("//agents/demo");
        assert_eq!(path.as_str(), "//agents/demo");
    }
}
