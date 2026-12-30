//! The admin listener: login, the JSON API and the web interface.
//!
//! Everything under `/api` requires a valid session. State-changing requests
//! additionally have to pass the CSRF guard.

mod api;
mod auth;
pub mod local;
pub mod oidc;
mod spa;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::db::LoginMethod;
use crate::security::crypto::{looks_like_token, sha256_hex};
use crate::state::{AppState, Client};
use crate::util;
use crate::web;

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/me", get(api::me))
        .route("/mounts", get(api::mounts))
        .route("/fs/{mount}", get(api::list_dir))
        .route("/shares", get(api::list_shares).post(api::create_share))
        .route(
            "/shares/{id}",
            get(api::get_share)
                .patch(api::update_share)
                .delete(api::delete_share),
        )
        .route("/shares/{id}/link", get(api::share_link))
        .route("/shares/{id}/revoke", post(api::revoke_share))
        .route("/shares/{id}/rotate", post(api::rotate_share))
        .route("/audit", get(api::audit))
        .fallback(|| async { ApiError::not_found() })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    Router::new()
        .nest("/api", api)
        .route("/auth/methods", get(auth::methods))
        .route("/auth/password", post(auth::password))
        .route("/auth/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .route("/auth/logout", post(auth::logout))
        .fallback(spa::serve)
        .layer(middleware::from_fn_with_state(state.clone(), csrf_guard))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            web::client_info,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn(web::track("admin")))
        .with_state(state)
}

/// The logged-in administrator, available to API handlers.
#[derive(Debug, Clone)]
pub struct AdminUser {
    pub subject: String,
    pub name: String,
    pub email: String,
    /// Hash of the session cookie, identifying the session in the database.
    pub session_hash: String,
}

impl AdminUser {
    /// How the user appears in the audit log.
    pub fn actor(&self) -> String {
        if self.name.is_empty() || self.name == self.subject {
            self.subject.clone()
        } else {
            format!("{} ({})", self.name, self.subject)
        }
    }
}

/// JSON error response of the admin API.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError {
            status,
            code,
            message: message.into(),
        }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid", message)
    }
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "not found")
    }
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "login required")
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "error": self.code, "message": self.message })),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %e, "internal error on admin listener");
        ApiError::internal()
    }
}

/// `__Host-` cookies are only accepted over HTTPS, are bound to this exact
/// host and cannot be set from subdomains. Plain names are the fallback for
/// local development over HTTP.
pub fn session_cookie_name(state: &AppState) -> &'static str {
    if state.admin_secure() {
        "__Host-fileport_session"
    } else {
        "fileport_session"
    }
}

pub fn login_cookie_name(state: &AppState) -> &'static str {
    if state.admin_secure() {
        "__Host-fileport_login"
    } else {
        "fileport_login"
    }
}

/// Middleware: loads the session and rejects the request if there is none.
async fn require_session(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(value) =
        util::cookie(req.headers(), session_cookie_name(&state)).filter(|v| looks_like_token(v))
    else {
        return ApiError::unauthorized().into_response();
    };
    let hash = sha256_hex(value);
    let session = match state.db.session(&hash).await {
        Ok(Some(session)) => session,
        Ok(None) => return ApiError::unauthorized().into_response(),
        Err(e) => return ApiError::from(e).into_response(),
    };
    let now = util::now();
    let idle_limit = state.config.auth.session_idle().as_secs() as i64;
    // A session lasts no longer than what it was started with: it ends when
    // its way to log in is removed from the configuration, and for a local
    // user also when the user is removed or gets another password.
    let still_valid = match session.method {
        LoginMethod::Oidc => state.oidc.is_some(),
        LoginMethod::Local => state
            .local_users
            .by_subject(&session.subject)
            .is_some_and(|user| user.credential == session.credential),
    };
    if !still_valid || session.expires_at <= now || now - session.last_seen_at >= idle_limit {
        let _ = state.db.delete_session(&hash).await;
        return ApiError::unauthorized().into_response();
    }
    // Avoid a database write on every request.
    if now - session.last_seen_at >= 60
        && let Err(e) = state.db.touch_session(&hash, now).await
    {
        tracing::warn!(error = %e, "cannot update session");
    }
    req.extensions_mut().insert(AdminUser {
        subject: session.subject,
        name: session.name,
        email: session.email,
        session_hash: hash,
    });
    next.run(req).await
}

/// Middleware: cross-site request forgery protection for anything that is
/// not a safe method.
///
/// The request must originate from the admin origin itself (`Origin`, or
/// `Sec-Fetch-Site` where the browser omits it) and carry a custom header,
/// which cross-origin pages cannot send without a CORS preflight that this
/// server never answers. This is in addition to `SameSite=Lax` cookies.
async fn csrf_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return next.run(req).await;
    }
    let headers = req.headers();
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let same_origin = match text("origin") {
        Some(origin) => origin.eq_ignore_ascii_case(&state.config.server.admin_url),
        None => text("sec-fetch-site") == Some("same-origin"),
    };
    if !same_origin || text("x-fileport-csrf").is_none() {
        return ApiError::forbidden("cross-site request rejected").into_response();
    }
    next.run(req).await
}

async fn rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let allowed = match req.extensions().get::<Client>() {
        Some(client) => state.requests.check(client.key),
        None => true,
    };
    if !allowed {
        return ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests",
        )
        .into_response();
    }
    next.run(req).await
}

/// Svelte applies some styles through `style` attributes, hence
/// `'unsafe-inline'` for styles only; scripts are restricted to our own.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
    form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

async fn security_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    web::common_security_headers(h, state.admin_secure());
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
