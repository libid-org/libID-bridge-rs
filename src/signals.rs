//! The signals that stop the process.

#[cfg(unix)]
use tokio::signal::unix::{
    signal,
    Signal,
    SignalKind,
};

/// SIGINT and SIGTERM, caught from [`StopSignals::new`] on. A container's
/// first process ignores a signal it does not catch, so SIGTERM has to be.
pub struct StopSignals {
    #[cfg(unix)]
    interrupt: Signal,
    #[cfg(unix)]
    terminate: Signal,
}

impl StopSignals {
    /// Start catching them.
    pub fn new() -> std::io::Result<StopSignals> {
        Ok(StopSignals {
            #[cfg(unix)]
            interrupt: signal(SignalKind::interrupt())?,
            #[cfg(unix)]
            terminate: signal(SignalKind::terminate())?,
        })
    }

    /// Resolves on the first of them, with its name.
    #[cfg(unix)]
    pub async fn received(mut self) -> &'static str {
        tokio::select! {
            Some(()) = self.interrupt.recv() => "SIGINT",
            Some(()) = self.terminate.recv() => "SIGTERM",
            else => std::future::pending().await,
        }
    }

    /// Resolves on Ctrl-C, the one stop signal here.
    #[cfg(not(unix))]
    pub async fn received(self) -> &'static str {
        let _ = tokio::signal::ctrl_c().await;
        "Ctrl-C"
    }
}
