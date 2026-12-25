//! Linux browser process for the Elysium OS sidecar, using inherited private descriptors.
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), String> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--browser-worker"] {
        return Err("Expected a browser worker invocation".into());
    }
    let mut terminate = signal(SignalKind::terminate()).map_err(|error| error.to_string())?;
    let stop = CancellationToken::new();
    let closing = stop.clone();
    let listener = tokio::spawn(async move {
        terminate.recv().await;
        closing.cancel();
    });
    let result = elysium_chat_core::browser_service::serve_inherited_browser(&stop).await;
    listener.abort();
    result
}
