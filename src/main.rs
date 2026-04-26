use std::error::Error;

use clap::Parser;
use dcr_facade::AppState;
use dcr_facade::build_router;
use dcr_facade::cli::CliArgs;
use dcr_facade::config::AppConfig;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = CliArgs::parse();
    let config = AppConfig::from_cli(args)?;
    init_tracing(&config.log_level);

    let bind_host = config.listen_host;
    let bind_port = config.listen_port;
    let state = AppState::new(config)?;
    let upstream_origin = state.config.upstream_origin_string();
    let app = build_router(state);
    let listener = TcpListener::bind((bind_host, bind_port)).await?;

    tracing::info!(
        listen_host = %bind_host,
        listen_port = bind_port,
        upstream_origin = %upstream_origin,
        "starting dcr-facade"
    );

    axum::serve(listener, app).await?;
    Ok(())
}

fn init_tracing(log_level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}
