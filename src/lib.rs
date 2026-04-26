#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod discovery;
pub mod error;
pub mod handlers;
pub mod oauth;
pub mod origin;
pub mod path;
pub mod proxy;
pub mod router;
pub mod state;

pub use config::AppConfig;
pub use router::build_router;
pub use state::AppState;
