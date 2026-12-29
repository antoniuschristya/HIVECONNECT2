use hive_relay::{RelayState, build_router};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let bind_addr =
        std::env::var("HIVE_RELAY_ADDR").unwrap_or_else(|_| "0.0.0.0:21117".to_string());
    info!("HIVE-Relay listening on ws://{bind_addr}/relay");

    let app = build_router(RelayState::default());
    let listener = TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
