use std::net::IpAddr;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::{Request as AxumRequest, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, SET_COOKIE, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use dcr_facade::{AppConfig, AppState, build_router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tower::util::ServiceExt;
use url::Url;

#[derive(Clone)]
struct MockUpstreamState {
    origin: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

struct MockUpstream {
    origin: String,
    task: JoinHandle<()>,
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn protected_resource_metadata_is_path_scoped() {
    let upstream = spawn_mock_upstream(
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize".to_owned(),
    )
    .await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/agents/demo")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(payload["resource"], "http://facade.example.com/agents/demo");
    assert_eq!(
        payload["authorization_servers"][0],
        "http://facade.example.com/oauth/agents/demo"
    );
    assert_eq!(payload["scopes_supported"], json!(["scope-a", "openid"]));
    assert_eq!(
        payload["resource_documentation"],
        "https://docs.example.com/resource"
    );
}

#[tokio::test]
async fn protected_resource_metadata_preserves_percent_encoded_path() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/agents/a%20b")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(
        payload["resource"],
        "http://facade.example.com/agents/a%20b"
    );
    assert_eq!(
        payload["authorization_servers"][0],
        "http://facade.example.com/oauth/agents/a%20b"
    );
}

#[tokio::test]
async fn protected_resource_metadata_supports_root_path() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(payload["resource"], "http://facade.example.com");
    assert_eq!(
        payload["authorization_servers"][0],
        "http://facade.example.com/oauth"
    );
}

#[tokio::test]
async fn control_plane_root_trailing_slashes_are_handled() {
    let upstream = spawn_mock_upstream_with_token_endpoint(
        "https://upstream.example.com/oauth2/authorize?prompt=login".to_owned(),
        None,
        Some("/oauth2/token?upstream=1"),
    )
    .await;
    let app = facade_app(&upstream.origin, None);

    let protected_resource = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(protected_resource.status(), StatusCode::OK);

    let authorization_server = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/oauth/")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorization_server.status(), StatusCode::OK);

    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/authorize/?client_id=client-id&response_type=code")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::FOUND);

    let token = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token/?client=2")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=authorization_code"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token.status(), StatusCode::OK);

    let register = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register/")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"redirect_uris":["http://localhost:33418/"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(register.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn authorization_server_metadata_preserves_upstream_authorization_endpoint_by_default() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/oauth/agents/demo")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(payload["issuer"], format!("{}/issuer", upstream.origin));
    assert_eq!(
        payload["authorization_endpoint"],
        "https://upstream.example.com/oauth2/authorize"
    );
    assert_eq!(
        payload["token_endpoint"],
        format!("{}/oauth2/token", upstream.origin)
    );
    assert_eq!(
        payload["registration_endpoint"],
        "http://facade.example.com/oauth/register/agents/demo"
    );
    assert_eq!(
        payload["token_endpoint_auth_methods_supported"],
        json!(["client_secret_basic"])
    );
    assert_eq!(payload["scopes_supported"], json!(["auth-scope"]));
    assert_eq!(payload["response_modes_supported"], json!(["query"]));
}

#[tokio::test]
async fn authorization_server_metadata_supports_root_path() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/oauth")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(
        payload["authorization_endpoint"],
        "https://upstream.example.com/oauth2/authorize"
    );
    assert_eq!(
        payload["token_endpoint"],
        format!("{}/oauth2/token", upstream.origin)
    );
    assert_eq!(
        payload["registration_endpoint"],
        "http://facade.example.com/oauth/register"
    );
}

#[tokio::test]
async fn authorization_server_metadata_uses_facade_authorization_and_token_endpoints_when_rewrite_is_needed()
 {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app_with_options(&upstream.origin, Some("http://localhost:33418/"), false);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/oauth/agents/demo")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(
        payload["authorization_endpoint"],
        "http://facade.example.com/oauth/authorize/agents/demo"
    );
    assert_eq!(
        payload["token_endpoint"],
        "http://facade.example.com/oauth/token/agents/demo"
    );
    assert_eq!(
        payload["registration_endpoint"],
        "http://facade.example.com/oauth/register/agents/demo"
    );
    assert_eq!(
        payload["token_endpoint_auth_methods_supported"],
        json!(["client_secret_basic"])
    );
}

#[tokio::test]
async fn registration_returns_fixed_client_id_and_strips_server_fields() {
    let app = facade_app("http://127.0.0.1:9", None);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register/agents/demo")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "redirect_uris": ["http://localhost:33418/"],
                        "grant_types": ["authorization_code"],
                        "token_endpoint_auth_method": "client_secret_post",
                        "client_secret": "secret",
                        "client_id_issued_at": 123
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let payload = json_body(response).await;
    assert_eq!(payload["client_id"], "client-id");
    assert_eq!(payload["token_endpoint_auth_method"], "client_secret_post");
    assert_eq!(payload["redirect_uris"], json!(["http://localhost:33418/"]));
    assert!(payload.get("client_secret").is_none());
    assert!(payload.get("client_id_issued_at").is_none());
}

#[tokio::test]
async fn authorize_redirect_preserves_query_and_resource_by_default() {
    let upstream = spawn_mock_upstream(
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?prompt=login"
            .to_owned(),
    )
    .await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/oauth/authorize/agents/demo?client_id=client-id&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2F&resource=https%3A%2F%2Fupstream.example.com")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let url = Url::parse(location).unwrap();
    let params: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();

    assert_eq!(
        url.as_str().split('?').next().unwrap(),
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
    );
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "prompt" && value == "login" })
    );
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "resource" && value == "https://upstream.example.com" })
    );
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "redirect_uri" && value == "http://localhost:33418/" })
    );
}

#[tokio::test]
async fn authorize_redirect_resource_scope_compat_strips_resource_and_adds_default_scope() {
    let upstream = spawn_mock_upstream(
        "https://upstream.example.com/oauth2/authorize?prompt=login".to_owned(),
    )
    .await;
    let app = facade_app_with_options(&upstream.origin, None, true);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/oauth/authorize/agents/demo?client_id=client-id&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2F&resource=https%3A%2F%2Fupstream.example.com")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let url = Url::parse(location).unwrap();
    let params: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();

    assert!(params.iter().all(|(key, _)| key != "resource"));
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "scope" && value == "scope-a openid" })
    );
}

#[tokio::test]
async fn token_endpoint_passthroughs_form_body_when_no_rewrite_is_needed() {
    let upstream = spawn_mock_upstream_with_token_endpoint(
        "https://upstream.example.com/oauth2/authorize".to_owned(),
        None,
        Some("/oauth2/token?upstream=1"),
    )
    .await;
    let app = facade_app(&upstream.origin, None);
    let request_body = "grant_type=authorization_code&client_id=client-id&code=abc&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2F&resource=https%3A%2F%2Fupstream.example.com";

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token/agents/demo?client=2")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(request_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie_values: Vec<_> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(set_cookie_values.len(), 2);
    assert_eq!(
        response
            .headers()
            .get("x-upstream-query")
            .unwrap()
            .to_str()
            .unwrap(),
        "upstream=1&client=2"
    );
    assert_eq!(
        response
            .headers()
            .get(CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        request_body.len().to_string()
    );

    let body = text_body(response).await;
    let params: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    assert!(params.iter().all(|(key, _)| key != "scope"));
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "resource" && value == "https://upstream.example.com" })
    );
}

#[tokio::test]
async fn token_endpoint_resource_scope_compat_strips_resource_and_adds_default_scope() {
    let upstream = spawn_mock_upstream_with_token_endpoint(
        "https://upstream.example.com/oauth2/authorize".to_owned(),
        None,
        Some("/oauth2/token"),
    )
    .await;
    let app = facade_app_with_options(&upstream.origin, None, true);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token/agents/demo")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=authorization_code&client_id=client-id&resource=https%3A%2F%2Fupstream.example.com",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = text_body(response).await;
    let params: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    assert!(params.iter().all(|(key, _)| key != "resource"));
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "scope" && value == "scope-a openid" })
    );
}

#[tokio::test]
async fn token_endpoint_passthroughs_non_form_body_and_query() {
    let upstream = spawn_mock_upstream_with_token_endpoint(
        "https://upstream.example.com/oauth2/authorize".to_owned(),
        None,
        Some("/oauth2/token?upstream=1"),
    )
    .await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token/agents/demo?client=2")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"grant_type":"client_credentials","extra":"x"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("x-upstream-query")
            .unwrap()
            .to_str()
            .unwrap(),
        "upstream=1&client=2"
    );
    assert_eq!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "text/plain; charset=utf-8"
    );
    let body = text_body(response).await;
    assert_eq!(body, r#"{"grant_type":"client_credentials","extra":"x"}"#);
}

#[tokio::test]
async fn token_endpoint_does_not_inject_redirect_uri_when_missing() {
    let upstream = spawn_mock_upstream_with_token_endpoint(
        "https://upstream.example.com/oauth2/authorize".to_owned(),
        None,
        Some("/oauth2/token"),
    )
    .await;
    let app = facade_app(&upstream.origin, Some("http://localhost:33418/"));

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token/agents/demo")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=client_credentials&scope=api%3A%2F%2Fresource%2F.default",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = text_body(response).await;
    let params: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    assert!(params.iter().all(|(key, _)| key != "redirect_uri"));
    assert!(
        params
            .iter()
            .any(|(key, value)| { key == "grant_type" && value == "client_credentials" })
    );
}

#[tokio::test]
async fn proxy_rewrites_upstream_bearer_challenge() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);
    let expected_body = "upstream unauthorized";

    let response = app
        .oneshot(
            Request::builder()
                .uri("/agents/demo")
                .header("host", "facade.example.com")
                .header("authorization", "Bearer fake-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let www_authenticate: Vec<_> = response
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(www_authenticate.len(), 2);
    assert!(
        www_authenticate
            .iter()
            .any(|value| value == "Basic realm=\"upstream\"")
    );
    assert!(www_authenticate.iter().any(|value| {
        value.contains("error=\"invalid_token\"")
            && value.contains(
                "resource_metadata=\"http://facade.example.com/.well-known/oauth-protected-resource/agents/demo\""
            )
    }));
    assert_eq!(
        response
            .headers()
            .get(CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        expected_body.len().to_string()
    );

    let body = text_body(response).await;
    assert_eq!(body, expected_body);
}

#[tokio::test]
async fn proxy_without_authorization_passthroughs_upstream_401() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/agents/demo")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get("x-upstream-path")
            .unwrap()
            .to_str()
            .unwrap(),
        "/agents/demo"
    );

    let www_authenticate: Vec<_> = response
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(www_authenticate.len(), 2);
    assert!(
        www_authenticate
            .iter()
            .any(|value| value == "Basic realm=\"upstream\"")
    );
    assert!(www_authenticate.iter().any(|value| {
        value.contains(
            "resource_metadata=\"http://facade.example.com/.well-known/oauth-protected-resource/agents/demo\""
        )
    }));

    let body = text_body(response).await;
    assert_eq!(body, "");
}

#[tokio::test]
async fn proxy_preserves_percent_encoded_path() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/agents/a%20b")
                .header("host", "facade.example.com")
                .header("authorization", "Bearer fake-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get("x-upstream-path")
            .unwrap()
            .to_str()
            .unwrap(),
        "/agents/a%20b"
    );
    assert!(response
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.contains(
            "resource_metadata=\"http://facade.example.com/.well-known/oauth-protected-resource/agents/a%20b\""
        )));
}

#[tokio::test]
async fn discovery_follows_upstream_redirects() {
    let upstream = spawn_redirecting_discovery_upstream().await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/oauth")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(payload["issuer"], format!("{}/issuer", upstream.origin));
    assert_eq!(
        payload["authorization_endpoint"],
        format!("{}/oauth2/authorize", upstream.origin)
    );
    assert_eq!(
        payload["token_endpoint"],
        format!("{}/oauth2/token", upstream.origin)
    );
}

#[tokio::test]
async fn discovery_falls_back_to_oauth_authorization_server_metadata() {
    let upstream = spawn_oauth_authorization_server_metadata_only_upstream().await;
    let app = facade_app(&upstream.origin, None);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/oauth")
                .header("host", "facade.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let payload = json_body(response).await;
    assert_eq!(payload["issuer"], format!("{}/issuer", upstream.origin));
    assert_eq!(
        payload["authorization_endpoint"],
        format!("{}/oauth2/authorize", upstream.origin)
    );
    assert_eq!(
        payload["token_endpoint"],
        format!("{}/oauth2/token", upstream.origin)
    );
}

#[tokio::test]
async fn register_rejects_oversized_body() {
    let app = facade_app("http://127.0.0.1:9", None);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(vec![b'a'; 1024 * 1024 + 1]))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let payload = json_body(response).await;
    assert_eq!(payload["error"], "invalid_client_metadata");
}

#[tokio::test]
async fn token_rejects_oversized_form_body_when_rewrite_is_enabled() {
    let upstream =
        spawn_mock_upstream("https://upstream.example.com/oauth2/authorize".to_owned()).await;
    let app = facade_app_with_options(&upstream.origin, None, true);
    let mut oversized_body = b"grant_type=authorization_code&resource=".to_vec();
    oversized_body.extend(vec![b'a'; 1024 * 1024 + 1]);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(oversized_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let payload = json_body(response).await;
    assert_eq!(payload["error"], "invalid_request");
}

fn facade_app(upstream_origin: &str, redirect_uri_override: Option<&str>) -> Router {
    facade_app_with_options(upstream_origin, redirect_uri_override, false)
}

fn facade_app_with_options(
    upstream_origin: &str,
    redirect_uri_override: Option<&str>,
    resource_scope_compat: bool,
) -> Router {
    let config = AppConfig {
        upstream_origin: Url::parse(upstream_origin).unwrap(),
        public_origin_override: None,
        trust_forwarded_headers: false,
        client_id: "client-id".to_owned(),
        redirect_uri_override: redirect_uri_override.map(|value| Url::parse(value).unwrap()),
        resource_scope_compat,
        oidc_config_uri_override: None,
        listen_host: "127.0.0.1".parse::<IpAddr>().unwrap(),
        listen_port: 8080,
        auth_timeout: Duration::from_secs(5),
        verify_tls: true,
        log_level: "INFO".to_owned(),
    };
    let state = AppState::new(config).unwrap();
    build_router(state)
}

async fn spawn_mock_upstream(authorization_endpoint: String) -> MockUpstream {
    spawn_mock_upstream_with_token_endpoint(authorization_endpoint, None, None).await
}

async fn spawn_mock_upstream_with_token_endpoint(
    authorization_endpoint: String,
    issuer_path: Option<&str>,
    token_endpoint_path_and_query: Option<&str>,
) -> MockUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let issuer_path = issuer_path.unwrap_or("/issuer");
    let token_endpoint_path_and_query = token_endpoint_path_and_query.unwrap_or("/oauth2/token");
    let state = MockUpstreamState {
        origin: origin.clone(),
        authorization_endpoint,
        token_endpoint: format!("{origin}{token_endpoint_path_and_query}"),
    };
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(mock_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*public_path}",
            get(mock_resource_metadata),
        )
        .route(
            &format!("{issuer_path}/.well-known/openid-configuration"),
            get(mock_oidc),
        )
        .route("/oauth2/token", post(mock_token))
        .route("/", get(mock_resource))
        .route("/{*public_path}", get(mock_resource))
        .with_state(state);

    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    MockUpstream { origin, task }
}

async fn spawn_redirecting_discovery_upstream() -> MockUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = MockUpstreamState {
        origin: origin.clone(),
        authorization_endpoint: format!("{origin}/oauth2/authorize"),
        token_endpoint: format!("{origin}/oauth2/token"),
    };
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(|| async {
                Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header("location", "/discovery/resource")
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .route("/discovery/resource", get(mock_resource_metadata))
        .route(
            "/issuer/.well-known/openid-configuration",
            get(|| async {
                Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header("location", "/discovery/openid-configuration")
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .route("/discovery/openid-configuration", get(mock_oidc))
        .with_state(state);

    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    MockUpstream { origin, task }
}

async fn spawn_oauth_authorization_server_metadata_only_upstream() -> MockUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = MockUpstreamState {
        origin: origin.clone(),
        authorization_endpoint: format!("{origin}/oauth2/authorize"),
        token_endpoint: format!("{origin}/oauth2/token"),
    };
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(mock_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*public_path}",
            get(mock_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/issuer",
            get(mock_oidc),
        )
        .with_state(state);

    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    MockUpstream { origin, task }
}

async fn mock_resource(
    State(state): State<MockUpstreamState>,
    request: AxumRequest,
) -> Response<Body> {
    let public_path = match request.uri().path() {
        "/" => "",
        path => path,
    };
    let bearer_challenge = format!(
        "Bearer error=\"invalid_token\", resource_metadata=\"{}/.well-known/oauth-protected-resource{}\"",
        state.origin, public_path
    );
    let body = if request.headers().contains_key("authorization") {
        Body::from("upstream unauthorized")
    } else {
        Body::empty()
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response.headers_mut().insert(
        "x-upstream-path",
        HeaderValue::from_str(request.uri().path()).unwrap(),
    );
    response.headers_mut().append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"upstream\""),
    );
    response.headers_mut().append(
        WWW_AUTHENTICATE,
        HeaderValue::from_str(&bearer_challenge).unwrap(),
    );
    response
}

async fn mock_resource_metadata(State(state): State<MockUpstreamState>) -> Json<Value> {
    mock_resource_metadata_response(state).await
}

async fn mock_resource_metadata_response(state: MockUpstreamState) -> Json<Value> {
    Json(json!({
        "authorization_servers": [format!("{}/issuer", state.origin)],
        "scopes_supported": ["scope-a", "openid"],
        "resource_documentation": "https://docs.example.com/resource"
    }))
}

async fn mock_oidc(State(state): State<MockUpstreamState>) -> Json<Value> {
    Json(json!({
        "issuer": format!("{}/issuer", state.origin),
        "authorization_endpoint": state.authorization_endpoint,
        "token_endpoint": state.token_endpoint,
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "scopes_supported": ["auth-scope"]
    }))
}

async fn mock_token(request: AxumRequest) -> Response<Body> {
    let query = request.uri().query().unwrap_or_default().to_owned();
    let body = String::from_utf8(
        to_bytes(request.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert("x-upstream-query", HeaderValue::from_str(&query).unwrap());
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static("a=1; Path=/"));
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static("b=2; Path=/"));
    response
}

async fn json_body(response: Response<Body>) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
}

async fn text_body(response: Response<Body>) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}
