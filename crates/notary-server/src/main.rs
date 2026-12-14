use notary_server::api::build_app;
use notary_server::config::ServerConfig;
use notary_server::init_state;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let config = ServerConfig::from_env();
    let bind_addr = config.bind_addr.clone();
    let state = init_state(config).await.map_err(|e| e.message)?;
    let app = build_app(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(%bind_addr, "notary-server listening");
    axum::serve(listener, app).await?;
    Ok(())
}
