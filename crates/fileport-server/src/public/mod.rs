//! The public listener: everything visitors of a share can reach.
//!
//! Its routes come from the [deliveries](crate::delivery) that are switched
//! on. This module adds what they have in common (rate limit, client
//! address, security headers, error pages) and holds the handlers of the
//! web pages: share pages, downloads, archives and uploads.
//!
//! Nothing here requires or accepts admin credentials, and no admin
//! functionality is reachable through this router.

pub(crate) mod archive;
pub mod assets;
pub(crate) mod download;
mod pages;
pub(crate) mod share;
pub mod texts;
pub(crate) mod upload;

use askama::Template;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use fileport_core::StorageError;

use crate::access::AccessError;
use crate::state::{AppState, Client};
use crate::util::format_size;
use crate::web;
use texts::Lang;

pub fn router(state: AppState) -> Router {
    let mut router = Router::new().route("/assets/{file}", get(assets::serve));
    for delivery in &state.deliveries {
        router = router.merge(delivery.public_routes());
    }
    router
        .fallback(|| async { PublicError::NotFound })
        // Small default for the few handlers that buffer a body (the unlock
        // form); uploads are streamed and enforce their own limits.
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(state.clone(), error_pages))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            web::client_info,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn(web::track("public")))
        .with_state(state)
}

/// Errors of the public listener. Deliberately coarse: a visitor learns
/// nothing about why a link does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicError {
    NotFound,
    RateLimited,
    Busy,
    TooLarge,
    Quota,
    BadName,
    /// The folder exceeds the size limit for one archive.
    ArchiveTooLarge,
    /// The folder has too many entries for one archive.
    ArchiveTooManyFiles,
    LengthRequired,
    BadRequest,
    Internal,
}

impl PublicError {
    fn status(self) -> StatusCode {
        match self {
            PublicError::NotFound => StatusCode::NOT_FOUND,
            PublicError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            PublicError::Busy => StatusCode::SERVICE_UNAVAILABLE,
            PublicError::TooLarge | PublicError::Quota => StatusCode::PAYLOAD_TOO_LARGE,
            // Not 413: that is about the size of the request, and here the
            // request is fine. The server understands it and refuses.
            PublicError::ArchiveTooLarge | PublicError::ArchiveTooManyFiles => {
                StatusCode::FORBIDDEN
            }
            PublicError::LengthRequired => StatusCode::LENGTH_REQUIRED,
            PublicError::BadName | PublicError::BadRequest => StatusCode::BAD_REQUEST,
            PublicError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Machine readable code, sent as `X-Fileport-Error` for the upload script.
    fn code(self) -> &'static str {
        match self {
            PublicError::NotFound => "not_found",
            PublicError::RateLimited => "rate_limited",
            PublicError::Busy => "busy",
            PublicError::TooLarge => "too_large",
            PublicError::Quota => "quota",
            PublicError::BadName => "bad_name",
            PublicError::ArchiveTooLarge => "archive_too_large",
            PublicError::ArchiveTooManyFiles => "archive_too_many_files",
            PublicError::LengthRequired => "length_required",
            PublicError::BadRequest => "bad_request",
            PublicError::Internal => "internal",
        }
    }
}

impl IntoResponse for PublicError {
    fn into_response(self) -> Response {
        let mut res = (self.status(), self.code()).into_response();
        res.headers_mut()
            .insert("x-fileport-error", HeaderValue::from_static(self.code()));
        if matches!(self, PublicError::RateLimited | PublicError::Busy) {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
        }
        // Picked up by `error_pages`, which knows the visitor's language.
        res.extensions_mut().insert(self);
        res
    }
}

impl From<AccessError> for PublicError {
    fn from(e: AccessError) -> Self {
        match e {
            AccessError::NotFound => PublicError::NotFound,
            AccessError::RateLimited => PublicError::RateLimited,
            // Handlers that ask for a password answer this themselves.
            AccessError::WrongPassword => PublicError::BadRequest,
            AccessError::Internal => PublicError::Internal,
        }
    }
}

impl From<anyhow::Error> for PublicError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %e, "internal error on public listener");
        PublicError::Internal
    }
}

impl From<StorageError> for PublicError {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::NotFound
            | StorageError::NotADirectory
            | StorageError::NotAFile
            | StorageError::PermissionDenied
            | StorageError::ReadOnly
            | StorageError::Unsupported
            | StorageError::InvalidPath(_) => PublicError::NotFound,
            StorageError::LimitExceeded(_) => PublicError::BadRequest,
            StorageError::Io(e) => {
                tracing::error!(error = %e, "storage error");
                PublicError::Internal
            }
        }
    }
}

/// Renders a template with the given status.
fn page(status: StatusCode, template: &impl Template) -> Response {
    match template.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template rendering failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Turns [`PublicError`] responses into HTML pages in the visitor's language.
async fn error_pages(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let lang = Lang::from_headers(req.headers());
    let res = next.run(req).await;
    let Some(error) = res.extensions().get::<PublicError>().copied() else {
        return res;
    };
    let t = lang.texts();
    let limits = &state.config.limits;
    let (title, message) = match error {
        PublicError::NotFound => (t.err_not_found_title, t.err_not_found),
        PublicError::RateLimited => (t.err_rate_title, t.err_rate),
        PublicError::Busy => (t.err_busy_title, t.err_busy),
        PublicError::TooLarge | PublicError::Quota => (t.err_too_large_title, t.err_too_large),
        PublicError::ArchiveTooLarge => (t.err_archive_title, t.err_archive_size),
        PublicError::ArchiveTooManyFiles => (t.err_archive_title, t.err_archive_entries),
        PublicError::BadName | PublicError::BadRequest | PublicError::LengthRequired => {
            (t.err_bad_request_title, t.err_bad_request)
        }
        PublicError::Internal => (t.err_internal_title, t.err_internal),
    };
    let limit = match error {
        PublicError::ArchiveTooLarge => format_size(limits.archive_max_bytes, t.decimal_point),
        PublicError::ArchiveTooManyFiles => limits.archive_max_entries.to_string(),
        _ => String::new(),
    };
    let mut html = page(
        res.status(),
        &pages::ErrorPage {
            t,
            v: &state.asset_version,
            title,
            message: &message.replace("{limit}", &limit),
        },
    );
    for name in [
        header::RETRY_AFTER,
        header::HeaderName::from_static("x-fileport-error"),
    ] {
        if let Some(value) = res.headers().get(&name) {
            html.headers_mut().insert(name, value.clone());
        }
    }
    html
}

/// Per-client request rate limit for the whole public listener.
async fn rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let allowed = match req.extensions().get::<Client>() {
        Some(client) => state.requests.check(client.key),
        None => true,
    };
    if !allowed {
        metrics::counter!("fileport_rate_limited_total").increment(1);
        return PublicError::RateLimited.into_response();
    }
    next.run(req).await
}

/// The public pages load only their own stylesheet and script; shared files
/// are never rendered in this origin (see `download`), so the policy can be
/// very strict.
const CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; \
    connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

async fn security_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    web::common_security_headers(h, state.public_secure());
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow"),
    );
    res
}
