//! fileport: share files and folders from a filesystem through links.
//!
//! The server runs three independent listeners:
//!
//! * **public** – what visitors of a share reach ([`public`])
//! * **admin** – login, API and web interface ([`admin`])
//! * **ops** – health probes and metrics ([`ops`])
//!
//! They share state but not routes, so the admin functionality can be
//! exposed separately (or not at all) and wrapped in additional
//! authentication at the ingress.
//!
//! Two kinds of plugins are compiled in: storage providers, where shared
//! files come from (`fileport_core::StorageProvider`), and deliveries, how
//! they get to the visitor ([`delivery`]). Between them sits [`access`],
//! which decides what a link gives access to.

pub mod access;
pub mod admin;
pub mod checksums;
pub mod config;
pub mod db;
pub mod delivery;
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
    for warning in &state.config.warnings {
        tracing::warn!("configuration: {warning}");
    }
    tracing::info!(
        oidc = state.oidc.is_some(),
        local_users = state.config.auth.local.users.len(),
        "login"
    );
    for mount in state.mounts.iter() {
        tracing::info!(name = %mount.name, kind = %mount.kind, writable = mount.writable, "mount");
    }
    for delivery in &state.deliveries {
        tracing::info!(kind = delivery.kind(), "delivery");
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

    // Checksums reach the database shortly after they were computed, so
    // that a download interrupted by a restart finds them there.
    let checksums = {
        let state = state.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tick.tick() => state.checksums.save(&state.db).await,
                }
            }
        })
    };

    // What deliveries run besides the public HTTP listener.
    let deliveries = futures_util::future::try_join_all(state.deliveries.iter().map(|delivery| {
        let (delivery, state, shutdown) = (delivery.clone(), state.clone(), shutdown.clone());
        async move {
            delivery
                .run(state, shutdown)
                .await
                .with_context(|| format!("delivery {} failed", delivery.kind()))
        }
    }));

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
        deliveries,
    );
    shutdown.cancel();
    let _ = housekeeping.await;
    let _ = checksums.await;
    // Of the downloads that ended with the listeners.
    state.checksums.save(&state.db).await;
    result.map(|_| ())
}
