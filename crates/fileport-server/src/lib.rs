//! fileport: share files and folders from a filesystem through links.
//!
//! The server runs three independent listeners:
//!
//! * **public** – share pages, downloads, archives, uploads ([`public`])
//! * **admin** – OIDC login, API and web interface ([`admin`])
//! * **ops** – health probes and metrics ([`ops`])
//!
//! They share state but not routes, so the admin functionality can be
//! exposed separately (or not at all) and wrapped in additional
//! authentication at the ingress.

pub mod admin;
pub mod checksums;
pub mod config;
pub mod db;
pub mod ops;
pub mod public;
pub mod security;
pub mod state;
pub mod util;
pub mod web;

use std::time::Duration;

use anyhow::{Context, Result};
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use config::Config;
use state::AppState;

/// Runs the server until `shutdown` is cancelled.
pub async fn run(
    config: Config,
    metrics: Option<PrometheusHandle>,
    shutdown: CancellationToken,
) -> Result<()> {
    let bind = |addr| async move {
        TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr}"))
    };
    let public = bind(config.server.public_listen).await?;
    let admin = bind(config.server.admin_listen).await?;
    let ops = bind(config.server.ops_listen).await?;
    let max_connections = config.limits.max_connections;

    let state = AppState::new(config, metrics).await?;
    for mount in state.mounts.iter() {
        tracing::info!(name = %mount.name, kind = %mount.kind, writable = mount.writable, "mount");
    }
    if state.mounts.is_empty() {
        tracing::warn!("no mounts configured, nothing can be shared");
    }
    tracing::info!(
        public = %public.local_addr()?,
        admin = %admin.local_addr()?,
        ops = %ops.local_addr()?,
        database = ?state.db.backend(),
        "fileport {} listening",
        env!("CARGO_PKG_VERSION")
    );

    let housekeeping = {
        let state = state.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tick.tick() => state.housekeeping().await,
                }
            }
        })
    };

    let result = tokio::try_join!(
        web::serve(
            public,
            public::router(state.clone()),
            max_connections,
            shutdown.clone()
        ),
        web::serve(
            admin,
            admin::router(state.clone()),
            max_connections,
            shutdown.clone()
        ),
        web::serve(ops, ops::router(state.clone()), 256, shutdown.clone()),
    );
    shutdown.cancel();
    let _ = housekeeping.await;
    result.map(|_| ())
}
