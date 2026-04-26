use std::net::IpAddr;

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "dcr-facade",
    about = "Expose a DCR-capable facade in front of an OAuth-protected HTTP resource."
)]
pub struct CliArgs {
    #[arg(
        value_name = "upstream-origin",
        help = "Upstream origin like https://upstream.example.com. The upstream resource path is always taken from the client request."
    )]
    pub upstream_origin: String,

    #[arg(
        long,
        help = "Optional public origin override, e.g. https://thisserver.example.com. By default, dcr-facade derives the public origin from the incoming request."
    )]
    pub public_origin: Option<String>,

    #[arg(
        long,
        default_value_t = false,
        help = "Trust Forwarded and X-Forwarded-* headers when deriving the public origin. Prefer --public-origin in production unless these headers are sanitized by a trusted proxy."
    )]
    pub trust_forwarded_headers: bool,

    #[arg(
        long,
        required = true,
        help = "Pre-authorized public OAuth / OIDC client_id to hand back from DCR."
    )]
    pub client_id: String,

    #[arg(
        long,
        help = "Override the discovered upstream OIDC configuration URL."
    )]
    pub oidc_config_url: Option<String>,

    #[arg(
        long,
        help = "Override the redirect_uri / redirect_uris provided by the client for /register, /authorize, and /token."
    )]
    pub redirect_uri: Option<String>,

    #[arg(
        long = "strip-resource",
        default_value_t = false,
        help = "Enable OAuth resource/scope compatibility rewriting: remove the resource parameter and, when scope is absent, default scope from upstream resource metadata scopes_supported. Disabled by default."
    )]
    pub resource_scope_compat: bool,

    #[arg(long, default_value = "0.0.0.0", help = "Bind host. Default: 0.0.0.0")]
    pub listen_host: IpAddr,

    #[arg(long, default_value_t = 80, help = "Bind port. Default: 80")]
    pub listen_port: u16,

    #[arg(
        long,
        default_value_t = 10.0,
        help = "Timeout for upstream auth-side requests such as metadata discovery and token exchange. Default: 10"
    )]
    pub auth_timeout: f64,

    #[arg(
        long,
        default_value_t = false,
        help = "Disable TLS verification for upstream discovery and upstream proxying."
    )]
    pub insecure: bool,

    #[arg(
        long,
        default_value = "INFO",
        value_parser = ["DEBUG", "INFO", "WARNING", "ERROR"],
        help = "Application log level. Default: INFO"
    )]
    pub log_level: String,
}
