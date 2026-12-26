//! The OAuth Bridge of a libID ceremony. The contract is `specs/oauth-bridge.md`
//! in the libid repository.
//!
//! It publishes the configuration an application starts from and serves the
//! one callback document the OAuth platforms redirect back to. `/health` is a
//! liveness probe for the container healthcheck and `/metrics` is what this
//! deployment counts.
//!
//! The callback document is the CCDP Distribution's artifact with this
//! deployment's data inserted into its one slot; everything the browser runs
//! after the callback is served by that Distribution. Where Telegram is
//! enabled, it swaps the browser's code with Telegram's client secret, the one
//! secret it holds, and passes Telegram's key list through. It performs no
//! other token exchange, opens no notary connection, verifies no proof, holds
//! no key of its own, keeps no ceremony state, and talks to no chain.
//!
//! The Distribution is a separate deployment and this one starts without it.
//! The callback route says it has no document until a retrieval produces one,
//! and keeps serving the last one it has when a later retrieval does not.

#![warn(missing_docs)]

pub mod artifact;
pub mod config;
pub mod deployment;
pub mod error;
pub mod metrics;
pub mod origin;
mod outbound;
pub mod routes;
pub mod signals;
pub mod state;
pub mod telegram;

use std::{
    future::Future,
    io,
    sync::Arc,
};

use tokio::{
    net::TcpListener,
    sync::watch,
};

use artifact::upstream::{
    Refresher,
    Schedule,
    Upstream,
};
use config::Settings;
use deployment::Deployment;
use error::Result;
use metrics::Metrics;
use state::AppState;
use telegram::Telegram;

/// A deployment that has started: the state its routes read, Telegram where
/// it is enabled, and the refresher that keeps the callback document current.
pub struct Bridge {
    /// What the routes read.
    pub state: Arc<AppState>,
    /// Telegram's code swap and key list, exactly where Telegram is enabled.
    pub telegram: Option<Arc<Telegram>>,
    /// What keeps the callback document current.
    pub refresher: Refresher,
}

impl Bridge {
    /// Check the deployment written in `settings` and build what the routes
    /// read. Everything that must be well-formed for a request to succeed is
    /// checked here, at startup; the error is the first thing that was not.
    ///
    /// No network request is made. The callback artifact is retrieved by the
    /// refresher, so a Distribution that is unreachable delays the callback
    /// document and stops nothing.
    pub fn start(settings: &Settings) -> Result<Bridge> {
        Bridge::started(Deployment::checked(settings)?)
    }

    /// Test-only: as [`Bridge::start`], Telegram's client calling `origin`'s
    /// `/token` and `/jwks`.
    #[cfg(feature = "test-helpers")]
    #[doc(hidden)]
    pub fn start_for_tests_with_telegram_at(
        settings: &Settings,
        origin: &str,
    ) -> Result<Bridge> {
        let mut deployment = Deployment::checked(settings)?;
        deployment.telegram = deployment.telegram.map(|client| client.at(origin));
        Bridge::started(deployment)
    }

    /// What the routes read for `deployment`, and its refresher.
    fn started(deployment: Deployment) -> Result<Bridge> {
        let upstream = Upstream::new(&deployment.ccdp_origin)?;
        let (sender, callback) = watch::channel(None);
        let (failed, failure) = watch::channel(None);
        let metrics = Arc::new(Metrics::new());
        let state = Arc::new(AppState {
            callback,
            allowed_origins: deployment.allowed_origins.clone(),
            ceremony_config: deployment.ceremony_config(),
            failure,
            metrics: metrics.clone(),
        });
        let telegram = deployment
            .telegram
            .map(|client| Arc::new(Telegram::new(client)));
        let refresher = Refresher::new(
            upstream,
            deployment.allowed_origins,
            sender,
            failed,
            metrics,
        );
        Ok(Bridge {
            state,
            telegram,
            refresher,
        })
    }

    /// Serve this deployment on `listener` until `shutdown` resolves;
    /// in-flight requests finish first. The callback artifact is revalidated
    /// for as long as this runs.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        let app = routes::build_router(self.state, self.telegram);
        let refreshing = tokio::spawn(self.refresher.run(Schedule::DEPLOYED));
        let served = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await;
        refreshing.abort();
        served
    }
}
