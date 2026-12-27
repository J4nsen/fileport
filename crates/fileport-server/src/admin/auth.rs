//! Login, callback and logout.

use std::time::Duration;

use axum::Extension;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::{ApiError, login_cookie_name, session_cookie_name};
use crate::db::Session;
use crate::security::crypto::{looks_like_token, random_token, sha256_hex};
use crate::state::{AppState, Client};
use crate::util;

/// A login has to be completed within this time.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(600);

/// `GET /auth/login`: sends the browser to the identity provider.
pub async fn login(State(state): State<AppState>) -> Result<Response, ApiError> {
    let (url, oauth_state, flow) = state.oidc.begin().await.map_err(|e| {
        tracing::error!(error = %e, "cannot start OIDC login");
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "idp_unavailable",
            "identity provider is not reachable",
        )
    })?;
    state
        .db
        .insert_oidc_flow(&sha256_hex(&oauth_state), &flow)
        .await?;
    // Binds the login attempt to this browser. Without it an attacker could
    // make a victim complete the attacker's login ("login CSRF").
    let cookie = util::set_cookie(
        login_cookie_name(&state),
        &oauth_state,
        "/",
        state.admin_secure(),
        Some(LOGIN_TIMEOUT),
    );
    let mut res = Redirect::to(&url).into_response();
    res.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(res)
}

#[derive(Deserialize)]
pub struct Callback {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn failure(status: StatusCode) -> Response {
    const PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
        <title>fileport</title>\
        <h1>Anmeldung fehlgeschlagen · Login failed</h1>\
        <p>Die Anmeldung konnte nicht abgeschlossen werden oder dieses Konto ist nicht berechtigt.<br>\
        The login could not be completed or this account is not authorised.</p>\
        <p><a href=\"/auth/login\">Erneut versuchen · Try again</a></p></html>";
    (status, Html(PAGE)).into_response()
}

/// `GET /auth/callback`: the identity provider redirects back here.
pub async fn callback(
    State(state): State<AppState>,
    Query(query): Query<Callback>,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
) -> Response {
    let denied = |reason: String| {
        let state = state.clone();
        async move {
            tracing::warn!(reason, "login failed");
            metrics::counter!("fileport_admin_login_failed_total").increment(1);
            state
                .audit("-", "admin.login_failed", None, client.ip, &reason)
                .await;
        }
    };

    if let Some(error) = query.error {
        denied(format!("provider returned error: {error}")).await;
        return failure(StatusCode::UNAUTHORIZED);
    }
    let (Some(code), Some(oauth_state)) = (query.code, query.state) else {
        return failure(StatusCode::BAD_REQUEST);
    };
    let bound = util::cookie(&headers, login_cookie_name(&state)).unwrap_or("");
    if bound.is_empty() || !bool::from(bound.as_bytes().ct_eq(oauth_state.as_bytes())) {
        denied("state does not match this browser".into()).await;
        return failure(StatusCode::BAD_REQUEST);
    }
    let flow = match state.db.take_oidc_flow(&sha256_hex(&oauth_state)).await {
        Ok(Some(flow)) => flow,
        Ok(None) => {
            denied("unknown or reused state".into()).await;
            return failure(StatusCode::BAD_REQUEST);
        }
        Err(e) => return ApiError::from(e).into_response(),
    };
    let now = util::now();
    if now - flow.created_at > LOGIN_TIMEOUT.as_secs() as i64 {
        denied("login took too long".into()).await;
        return failure(StatusCode::BAD_REQUEST);
    }

    let identity = match state.oidc.finish(code, flow).await {
        Ok(identity) => identity,
        Err(e) => {
            denied(format!("{e:#}")).await;
            return failure(StatusCode::UNAUTHORIZED);
        }
    };
    if !state.oidc.is_allowed(&identity) {
        denied(format!("{} is not authorised", identity.subject)).await;
        return failure(StatusCode::FORBIDDEN);
    }

    let token = random_token();
    let lifetime = Duration::from_secs(state.config.oidc.session_max_hours * 3600);
    let session = Session {
        id_hash: sha256_hex(&token),
        subject: identity.subject.clone(),
        name: identity.name.clone(),
        email: identity.email,
        created_at: now,
        last_seen_at: now,
        expires_at: now + lifetime.as_secs() as i64,
    };
    if let Err(e) = state.db.insert_session(&session).await {
        return ApiError::from(e).into_response();
    }
    metrics::counter!("fileport_admin_logins_total").increment(1);
    let actor = format!("{} ({})", identity.name, identity.subject);
    state
        .audit(&actor, "admin.login", None, client.ip, "")
        .await;

    let secure = state.admin_secure();
    let mut res = Redirect::to("/").into_response();
    let h = res.headers_mut();
    h.append(
        header::SET_COOKIE,
        util::set_cookie(
            session_cookie_name(&state),
            &token,
            "/",
            secure,
            Some(lifetime),
        ),
    );
    h.append(
        header::SET_COOKIE,
        util::set_cookie(
            login_cookie_name(&state),
            "",
            "/",
            secure,
            Some(Duration::ZERO),
        ),
    );
    res
}

/// `POST /auth/logout`: ends the session. Works without a valid session, so
/// that a stale cookie can always be removed.
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
) -> Result<Response, ApiError> {
    if let Some(value) =
        util::cookie(&headers, session_cookie_name(&state)).filter(|v| looks_like_token(v))
    {
        let hash = sha256_hex(value);
        if let Some(session) = state.db.session(&hash).await? {
            state.db.delete_session(&hash).await?;
            let actor = format!("{} ({})", session.name, session.subject);
            state
                .audit(&actor, "admin.logout", None, client.ip, "")
                .await;
        }
    }
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        util::set_cookie(
            session_cookie_name(&state),
            "",
            "/",
            state.admin_secure(),
            Some(Duration::ZERO),
        ),
    );
    Ok(res)
}
