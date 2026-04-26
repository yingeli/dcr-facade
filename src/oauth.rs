use url::Url;

pub fn rewrite_authorize_items(
    items: Vec<(String, String)>,
    redirect_uri_override: Option<&str>,
    default_scope: Option<&str>,
    resource_scope_compat: bool,
) -> Vec<(String, String)> {
    rewrite_oauth_items(
        items,
        redirect_uri_override,
        default_scope,
        resource_scope_compat,
        true,
    )
}

pub fn rewrite_token_items(
    items: Vec<(String, String)>,
    redirect_uri_override: Option<&str>,
    default_scope: Option<&str>,
    resource_scope_compat: bool,
) -> Vec<(String, String)> {
    rewrite_oauth_items(
        items,
        redirect_uri_override,
        default_scope,
        resource_scope_compat,
        false,
    )
}

fn rewrite_oauth_items(
    items: Vec<(String, String)>,
    redirect_uri_override: Option<&str>,
    default_scope: Option<&str>,
    resource_scope_compat: bool,
    append_redirect_uri_if_missing: bool,
) -> Vec<(String, String)> {
    let mut rewritten = Vec::with_capacity(
        items.len()
            + usize::from(redirect_uri_override.is_some())
            + usize::from(resource_scope_compat && default_scope.is_some()),
    );
    let mut redirect_uri_replaced = false;
    let mut scope_present = false;

    for (key, value) in items {
        if key == "resource" && resource_scope_compat {
            continue;
        }

        if key == "scope" {
            scope_present = true;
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

    if let Some(override_uri) = redirect_uri_override
        && append_redirect_uri_if_missing
        && !redirect_uri_replaced
    {
        rewritten.push(("redirect_uri".to_owned(), override_uri.to_owned()));
    }

    if let Some(default_scope) = default_scope
        && resource_scope_compat
        && !scope_present
    {
        rewritten.push(("scope".to_owned(), default_scope.to_owned()));
    }

    rewritten
}

pub fn parse_urlencoded_items(input: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(input.unwrap_or_default().as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

pub fn merge_query_items_into_url(
    url: &str,
    additional_items: &[(String, String)],
) -> Result<String, url::ParseError> {
    let mut parsed = Url::parse(url)?;
    if !additional_items.is_empty() {
        let mut serializer = parsed.query_pairs_mut();
        for (key, value) in additional_items {
            serializer.append_pair(key, value);
        }
    }

    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::merge_query_items_into_url;
    use super::parse_urlencoded_items;
    use super::rewrite_authorize_items;
    use super::rewrite_token_items;

    #[test]
    fn authorize_overrides_existing_redirect_uri_without_injecting_scope() {
        let result = rewrite_authorize_items(
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("response_type".to_owned(), "code".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://old.example.com".to_owned(),
                ),
            ],
            Some("http://127.0.0.1:33418/"),
            None,
            false,
        );

        assert_eq!(
            result,
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("response_type".to_owned(), "code".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://127.0.0.1:33418/".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn authorize_injects_redirect_uri_when_missing() {
        let result = rewrite_authorize_items(
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("response_type".to_owned(), "code".to_owned()),
            ],
            Some("http://127.0.0.1:33418/"),
            None,
            false,
        );

        assert_eq!(
            result,
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("response_type".to_owned(), "code".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://127.0.0.1:33418/".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn token_does_not_inject_redirect_uri_when_missing() {
        let result = rewrite_token_items(
            vec![
                ("grant_type".to_owned(), "client_credentials".to_owned()),
                ("scope".to_owned(), "api://resource/.default".to_owned()),
            ],
            Some("http://127.0.0.1:33418/"),
            None,
            false,
        );

        assert_eq!(
            result,
            vec![
                ("grant_type".to_owned(), "client_credentials".to_owned()),
                ("scope".to_owned(), "api://resource/.default".to_owned()),
            ]
        );
    }

    #[test]
    fn token_rewrites_existing_redirect_uri() {
        let result = rewrite_token_items(
            vec![
                ("grant_type".to_owned(), "authorization_code".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://old.example.com".to_owned(),
                ),
            ],
            Some("http://127.0.0.1:33418/"),
            None,
            false,
        );

        assert_eq!(
            result,
            vec![
                ("grant_type".to_owned(), "authorization_code".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://127.0.0.1:33418/".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn preserves_resource_by_default() {
        let result = rewrite_authorize_items(
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                (
                    "resource".to_owned(),
                    "https://upstream.example.com".to_owned(),
                ),
            ],
            None,
            None,
            false,
        );

        assert_eq!(
            result,
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                (
                    "resource".to_owned(),
                    "https://upstream.example.com".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn resource_scope_compat_strips_resource_and_adds_default_scope() {
        let result = rewrite_authorize_items(
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                (
                    "resource".to_owned(),
                    "https://upstream.example.com".to_owned(),
                ),
            ],
            None,
            Some("scope-a openid"),
            true,
        );

        assert_eq!(
            result,
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("scope".to_owned(), "scope-a openid".to_owned()),
            ]
        );
    }

    #[test]
    fn resource_scope_compat_does_not_duplicate_scope() {
        let result = rewrite_authorize_items(
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("scope".to_owned(), "openid profile".to_owned()),
                (
                    "resource".to_owned(),
                    "https://upstream.example.com".to_owned(),
                ),
            ],
            None,
            Some("scope-a openid"),
            true,
        );

        assert_eq!(
            result,
            vec![
                ("client_id".to_owned(), "client-id".to_owned()),
                ("scope".to_owned(), "openid profile".to_owned()),
            ]
        );
    }

    #[test]
    fn parses_urlencoded_items_preserving_order() {
        assert_eq!(
            parse_urlencoded_items(Some("a=1&b=2&a=3")),
            vec![
                ("a".to_owned(), "1".to_owned()),
                ("b".to_owned(), "2".to_owned()),
                ("a".to_owned(), "3".to_owned()),
            ]
        );
    }

    #[test]
    fn merges_query_items_onto_existing_url_query() {
        let url = merge_query_items_into_url(
            "https://example.com/authorize?prompt=login",
            &[
                ("client_id".to_owned(), "abc".to_owned()),
                ("scope".to_owned(), "openid".to_owned()),
            ],
        )
        .unwrap();

        assert_eq!(
            url,
            "https://example.com/authorize?prompt=login&client_id=abc&scope=openid"
        );
    }
}
