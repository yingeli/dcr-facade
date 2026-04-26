use axum::Router;
use axum::routing::{any, get, post};

use crate::handlers;
use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(handlers::metadata::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/",
            get(handlers::metadata::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*public_path}",
            get(handlers::metadata::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/oauth",
            get(handlers::metadata::authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/oauth/",
            get(handlers::metadata::authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/oauth/{*public_path}",
            get(handlers::metadata::authorization_server_metadata),
        )
        .route("/oauth/authorize", get(handlers::authorize::authorize))
        .route("/oauth/authorize/", get(handlers::authorize::authorize))
        .route(
            "/oauth/authorize/{*public_path}",
            get(handlers::authorize::authorize),
        )
        .route("/oauth/token", post(handlers::token::token))
        .route("/oauth/token/", post(handlers::token::token))
        .route("/oauth/token/{*public_path}", post(handlers::token::token))
        .route("/oauth/register", post(handlers::register::register))
        .route("/oauth/register/", post(handlers::register::register))
        .route(
            "/oauth/register/{*public_path}",
            post(handlers::register::register),
        )
        .route("/", any(handlers::resource::proxy))
        .route("/{*public_path}", any(handlers::resource::proxy))
        .with_state(state)
}
