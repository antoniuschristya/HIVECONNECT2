use hive_core::NodeIdentity;
use hive_signal::{SignalState, build_router};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let bind_addr =
        std::env::var("HIVE_SIGNAL_ADDR").unwrap_or_else(|_| "0.0.0.0:21116".to_string());
    let relay_ws_url = std::env::var("HIVE_RELAY_PUBLIC_URL")
        .unwrap_or_else(|_| "ws://127.0.0.1:21117/relay".to_string());

    let identity = if let Ok(seed_hex) = std::env::var("HIVE_SIGNAL_SEED_HEX") {
        let raw = hex::decode(seed_hex.trim())?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("HIVE_SIGNAL_SEED_HEX must be 32 bytes (64 hex chars)"))?;
        NodeIdentity::from_secret_bytes(&arr)
    } else {
        NodeIdentity::generate()
    };

    info!("HIVE-Signal listening on ws://{bind_addr}/ws");
    info!("HIVE-Signal Public Key Pin: {}", identity.pinned_public_key());
    info!("Advertising HIVE-Relay URL: {relay_ws_url}");

    let state = SignalState::new(identity, relay_ws_url);
    let app = build_router(state);
    let listener = TcpListener::bind(&bind_addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
