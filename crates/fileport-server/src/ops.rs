//! The operations listener: health probes and metrics. Cluster-internal.
//!
//! The metrics themselves are recorded where things happen; this module
//! sets up the recorder, describes every metric and serves them.

use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use metrics::{Gauge, Unit, describe_counter, describe_gauge, describe_histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};

use crate::db::{ShareKind, ShareStatus};
use crate::state::AppState;

/// Upper bounds, in seconds, of the buckets request durations are counted
/// in. Real buckets instead of quantiles computed in the process, so that
/// the durations of several replicas can be added up.
const DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// How long a scrape waits for the database before it goes on without
/// fresh share counts.
const SHARE_COUNT_TIMEOUT: Duration = Duration::from_secs(3);

/// Installs the process-wide metrics recorder. The returned handle renders
/// what was recorded and goes into [`crate::run`].
pub fn install_metrics() -> Result<PrometheusHandle> {
    let recorder = PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("fileport_http_request_duration_seconds".to_owned()),
            DURATION_BUCKETS,
        )?
        .build_recorder();
    let handle = recorder.handle();
    metrics::set_global_recorder(recorder)
        .map_err(|_| anyhow::anyhow!("a metrics recorder is already installed"))?;
    describe();
    Ok(handle)
}

/// The help texts of all metrics, and the ones that never change.
fn describe() {
    describe_gauge!(
        "fileport_build_info",
        "Always 1. The label carries the running version."
    );
    metrics::gauge!("fileport_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);

    describe_counter!(
        "fileport_http_requests_total",
        "Requests answered, by listener and status code."
    );
    describe_histogram!(
        "fileport_http_request_duration_seconds",
        Unit::Seconds,
        "Time until the response headers of a request were ready, by listener. \
         Sending the body of a download is not included."
    );
    describe_gauge!(
        "fileport_http_requests_in_flight",
        "Requests whose response headers are not ready yet, by listener."
    );
    describe_counter!(
        "fileport_rate_limited_total",
        "Requests of visitors refused by the rate limit."
    );

    describe_gauge!(
        "fileport_shares",
        "Shares in the database, by kind and status."
    );
    describe_counter!("fileport_shares_created_total", "Shares created, by kind.");

    describe_counter!(
        "fileport_downloads_total",
        "Downloads counted against the limit of a share, by what was fetched."
    );
    describe_gauge!(
        "fileport_downloads_active",
        "Downloads being sent right now, by what is fetched."
    );
    describe_counter!(
        "fileport_sent_bytes_total",
        Unit::Bytes,
        "Bytes of shared files sent to visitors, by what was fetched."
    );
    describe_counter!(
        "fileport_uploads_total",
        "Files received through drop shares."
    );
    describe_counter!(
        "fileport_uploads_rejected_total",
        "Uploads refused or failed, by reason."
    );
    describe_counter!(
        "fileport_received_bytes_total",
        Unit::Bytes,
        "Bytes of files received through drop shares."
    );

    describe_counter!(
        "fileport_unlock_failed_total",
        "Wrong passwords entered for protected shares."
    );
    describe_counter!(
        "fileport_unlock_blocked_total",
        "Password attempts refused because there were too many wrong ones."
    );
    describe_counter!("fileport_admin_logins_total", "Administrators signed in.");
    describe_counter!(
        "fileport_admin_login_failed_total",
        "Sign-ins of administrators that failed or were not permitted."
    );
    describe_counter!(
        "fileport_admin_login_blocked_total",
        "Sign-ins with a password refused because there were too many failed ones."
    );

    metrics_process::Collector::default().describe();

    // Counters are there from the start, at zero. One that only appears
    // with its first event has no earlier value to be compared with, and
    // that event is then missing from every rate.
    for name in [
        "fileport_rate_limited_total",
        "fileport_uploads_total",
        "fileport_received_bytes_total",
        "fileport_unlock_failed_total",
        "fileport_unlock_blocked_total",
        "fileport_admin_logins_total",
        "fileport_admin_login_failed_total",
        "fileport_admin_login_blocked_total",
    ] {
        metrics::counter!(name).increment(0);
    }
    for kind in ShareKind::ALL {
        metrics::counter!("fileport_shares_created_total", "kind" => kind.as_str()).increment(0);
    }
    for kind in ["file", "archive"] {
        metrics::counter!("fileport_downloads_total", "kind" => kind).increment(0);
        metrics::counter!("fileport_sent_bytes_total", "kind" => kind).increment(0);
    }
}

/// Counts something that is going on right now: the gauge goes up when this
/// is created and down again when it is dropped, however that comes about.
pub struct Active(Gauge);

impl Active {
    pub fn new(gauge: Gauge) -> Active {
        gauge.increment(1.0);
        Active(gauge)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.decrement(1.0);
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .with_state(state)
}

/// Ready as soon as the database answers. The identity provider is
/// deliberately not part of readiness: shares must keep working while it is
/// down.
async fn ready(State(state): State<AppState>) -> Response {
    match state.db.ping().await {
        Ok(()) => "ready".into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "readiness check failed");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
        }
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    let Some(handle) = &state.metrics else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // What is measured rather than counted is brought up to date for each
    // scrape.
    metrics_process::Collector::default().collect();
    count_shares(&state).await;
    handle.render().into_response()
}

/// Sets `fileport_shares` from the database. Every replica reports the same
/// numbers, so they are to be read with `max`, not `sum`. If the database
/// does not answer, the previous numbers stay.
async fn count_shares(state: &AppState) {
    let counted = tokio::time::timeout(
        SHARE_COUNT_TIMEOUT,
        state.db.count_shares(crate::util::now()),
    )
    .await;
    let counts = match counted {
        Ok(Ok(counts)) => counts,
        Ok(Err(e)) => return tracing::warn!(error = %e, "cannot count shares for the metrics"),
        Err(_) => return tracing::warn!("counting shares for the metrics timed out"),
    };
    // Every combination is set, also to zero: a gauge that is not set keeps
    // its last value.
    for kind in ShareKind::ALL {
        for status in ShareStatus::ALL {
            // Only downloads are limited in number.
            if (kind, status) == (ShareKind::Drop, ShareStatus::Exhausted) {
                continue;
            }
            let shares = counts
                .iter()
                .find(|(k, s, _)| (*k, *s) == (kind, status))
                .map_or(0, |(_, _, n)| *n);
            metrics::gauge!(
                "fileport_shares",
                "kind" => kind.as_str(),
                "status" => status.as_str()
            )
            .set(shares as f64);
        }
    }
}
