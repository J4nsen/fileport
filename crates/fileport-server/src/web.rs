//! HTTP plumbing shared by all listeners: the connection loop, client
//! address resolution, common response headers and request metrics.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::Router;
use axum::body::Body;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::ops::Active;
use crate::security::client_ip::client_ip;
use crate::security::limit::ClientKey;
use crate::state::{AppState, Client, PeerAddr};

/// How long a client may take to send its request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// How long in-flight requests get to finish on shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(25);

/// Serves `router` on `listener` until `shutdown` fires, then drains.
///
/// Unlike `axum::serve` this bounds the number of connections and applies a
/// header read timeout, so idle or slow clients cannot pile up.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    max_connections: usize,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(64)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let graceful = GracefulShutdown::new();
    let permits = Arc::new(Semaphore::new(max_connections));

    loop {
        let permit = tokio::select! {
            _ = shutdown.cancelled() => break,
            permit = permits.clone().acquire_owned() => permit?,
        };
        let (stream, peer) = tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    // Typically EMFILE; back off instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let router = router.clone();
        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
            req.extensions_mut().insert(PeerAddr(peer));
            router.clone().oneshot(req.map(Body::new))
        });
        let conn = builder
            .serve_connection(TokioIo::new(stream), service)
            .into_owned();
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            // Errors here are client disconnects and protocol violations.
            let _ = conn.await;
            drop(permit);
        });
    }

    tokio::select! {
        _ = graceful.shutdown() => {}
        _ = tokio::time::sleep(SHUTDOWN_GRACE) => {
            tracing::warn!("shutdown grace period elapsed, closing remaining connections");
        }
    }
    Ok(())
}

/// Middleware: resolves the client address and stores it as [`Client`].
pub async fn client_info(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<PeerAddr>()
        .map(|p| p.0)
        .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let ip = client_ip(
        peer.ip(),
        req.headers(),
        &state.config.server.trusted_proxies,
    );
    req.extensions_mut().insert(Client {
        ip,
        key: ClientKey::new(ip),
    });
    next.run(req).await
}

type BoxedResponse = Pin<Box<dyn Future<Output = Response> + Send>>;

/// Middleware: request counter, latency histogram, the number of requests
/// in flight and the access log.
///
/// Only the route template is recorded, never the request path: share URLs
/// contain the secret token and must not end up in logs or metrics.
pub fn track(
    listener: &'static str,
) -> impl Fn(Request, Next) -> BoxedResponse + Clone + Send + Sync + 'static {
    move |req: Request, next: Next| {
        Box::pin(async move {
            let started = Instant::now();
            let _in_flight = Active::new(metrics::gauge!(
                "fileport_http_requests_in_flight",
                "listener" => listener
            ));
            let method = req.method().clone();
            let route = req
                .extensions()
                .get::<MatchedPath>()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_else(|| "(unmatched)".to_owned());
            let res = next.run(req).await;
            let status = res.status().as_u16();
            let elapsed = started.elapsed();
            metrics::counter!(
                "fileport_http_requests_total",
                "listener" => listener,
                "status" => status.to_string()
            )
            .increment(1);
            metrics::histogram!("fileport_http_request_duration_seconds", "listener" => listener)
                .record(elapsed.as_secs_f64());
            tracing::info!(
                listener,
                %method,
                route,
                status,
                ms = elapsed.as_millis() as u64,
                "request"
            );
            res
        })
    }
}

/// Headers every response of every listener gets.
pub fn common_security_headers(h: &mut HeaderMap, https: bool) {
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
}
