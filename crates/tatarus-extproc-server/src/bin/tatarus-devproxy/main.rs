//! Per-workspace devcontainer proxy for the stock Envoy read pilot.

mod relay;
use std::sync::Arc;

use anyhow::{Result, ensure};
use clap::Parser;
use http::StatusCode;
use relay::{Options, Relay};
use tatarus_net::{
    PeerCredPolicy, ServerLimits, SocketMode, UdsListener, empty_response, serve_uds,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let options = Options::parse();
    ensure!(options.socket.is_absolute(), "socket path must be absolute");
    let relay = Arc::new(Relay::open(&options)?);
    let listener = UdsListener::bind(&options.socket, SocketMode::OwnerOnly)?;
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    serve_uds(
        listener,
        PeerCredPolicy::current_process()?,
        ServerLimits {
            max_connections: 16,
            max_connections_per_peer: 8,
            ..ServerLimits::default()
        },
        move |request, _| {
            let relay = Arc::clone(&relay);
            async move {
                relay
                    .handle(request)
                    .await
                    .unwrap_or_else(|_| empty_response(StatusCode::SERVICE_UNAVAILABLE))
            }
        },
        async {
            stop.recv().await;
        },
    )
    .await?;
    Ok(())
}
