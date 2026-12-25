//! Binary entrypoint: resolve the configuration, build the state, serve.

use libid_bridge_rs::{
    config::Cli,
    serve,
    signals::StopSignals,
    Bridge,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::resolve()?;
    // No network request happens here: a Distribution that is unreachable
    // delays the callback document and stops nothing.
    let bridge = Bridge::start(&cli.settings()?)?;

    // Caught before the address is announced, so none is missed after it.
    let signals = StopSignals::new()?;
    let listener =
        tokio::net::TcpListener::bind(format!("{}:{}", cli.host, cli.port)).await?;
    tracing::info!("libid-bridge-rs listening on {}", listener.local_addr()?);

    serve(bridge, listener, async {
        let signal = signals.received().await;
        tracing::info!(signal, "shutting down");
    })
    .await?;
    Ok(())
}
