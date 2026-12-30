//! Login, through the identity provider or with a password, and logout.

use std::net::IpAddr;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;

use super::{ApiError, local, login_cookie_name, session_cookie_name};
use crate::db::{LoginMethod, Session};
use crate::security::crypto::{looks_like_token, random_token, sha256_hex};
use crate::state::{AppState, Client};
use crate::util;

/// A login has to be completed within this time.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(600);

/// `GET /auth/methods`: the ways to log in that this server offers, for
/// the login page.
pub async fn methods(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "oidc": state.oidc.is_some(),
        "password": state.local_users.enabled(),
    }))
}

/// Who a session is started for.
struct Login {
    method: LoginMethod,
    credential: String,
    subject: String,
    name: String,
    email: String,
}

/// Starts the session of someone who has just proven who they are, and
/// returns the cookie that carries it.
async fn start_session(
    state: &AppState,
    login: Login,
    ip: IpAddr,
) -> Result<HeaderValue, ApiError> {
    let now = util::now();
    let token = random_token();
    let lifetime = state.config.auth.session_max();
    let actor = format!("{} ({})", login.name, login.subject);
    state
        .db
        .insert_session(&Session {
            id_hash: sha256_hex(&token),
            method: login.method,
            credential: login.credential,
            subject: login.subject,
            name: login.name,
            email: login.email,
            created_at: now,
            last_seen_at: now,
            expires_at: now + lifetime.as_secs() as i64,
        })
        .await?;
    metrics::counter!("fileport_admin_logins_total").increment(1);
    state.audit(&actor, "admin.login", None, ip, "").await;
    Ok(util::set_cookie(
        session_cookie_name(state),
        &token,
        "/",
        state.admin_secure(),
        Some(lifetime),
    ))
}

#[derive(Deserialize)]
pub struct PasswordLogin {
    username: String,
    password: String,
}

/// `POST /auth/password`: login of a user from the configuration. Like
/// every state-changing request it has to pass the CSRF guard, which also
/// keeps other sites from logging a browser in to an account of theirs.
pub async fn password(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    Json(req): Json<PasswordLogin>,
) -> Result<Response, ApiError> {
    if !state.local_users.enabled() {
        return Err(ApiError::not_found());
    }
    // Attempts are counted before the password is looked at and taken back
    // if it was right, so that a burst of guesses cannot slip through
    // between check and count. The answer is the same whether the user
    // exists or not.
    let limits = &state.config.limits;
    let attempt = local::attempt_key(&req.username);
    if !state
        .login_by_client
        .try_hit(client.key, limits.login_attempts_per_client)
    {
        metrics::counter!("fileport_admin_login_blocked_total").increment(1);
        return Err(too_many_logins());
    }
    if !state
        .login_by_user
        .try_hit(attempt.clone(), limits.login_attempts_per_user)
    {
        metrics::counter!("fileport_admin_login_blocked_total").increment(1);
        return Err(too_many_logins());
    }

    let user = state.local_users.find(&req.username);
    let hash = state.local_users.hash_to_check(user);
    let correct = state.passwords.verify(&req.password, hash).await;
    let Some(user) = user.filter(|_| correct) else {
        tracing::warn!("password login failed");
        metrics::counter!("fileport_admin_login_failed_total").increment(1);
        // What was entered as user name is not recorded unless it is one:
        // people type passwords into the wrong field.
        let detail = match user {
            Some(user) => format!("wrong password for {}", user.subject()),
            None => "unknown user name".to_owned(),
        };
        state
            .audit("-", "admin.login_failed", None, client.ip, &detail)
            .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "wrong user name or password",
        ));
    };
    state.login_by_client.undo(&client.key);
    state.login_by_user.undo(&attempt);

    let login = Login {
        method: LoginMethod::Local,
        credential: user.credential.clone(),
        subject: user.subject(),
        name: user.name.clone(),
        email: String::new(),
    };
    let cookie = start_session(&state, login, client.ip).await?;
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(res)
}

fn too_many_logins() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "too many failed logins, try again later",
    )
}

/// `GET /auth/login`: sends the browser to the identity provider.
pub async fn login(State(state): State<AppState>) -> Result<Response, ApiError> {
    let Some(oidc) = &state.oidc else {
        return Err(ApiError::not_found());
    };
    let (url, oauth_state, flow) = oidc.begin().await.map_err(|e| {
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
    let Some(oidc) = &state.oidc else {
        return ApiError::not_found().into_response();
    };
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

    let identity = match oidc.finish(code, flow).await {
        Ok(identity) => identity,
        Err(e) => {
            denied(format!("{e:#}")).await;
            return failure(StatusCode::UNAUTHORIZED);
        }
    };
    if !oidc.is_allowed(&identity) {
        denied(format!("{} is not authorised", identity.subject)).await;
        return failure(StatusCode::FORBIDDEN);
    }

    let login = Login {
        method: LoginMethod::Oidc,
        credential: String::new(),
        subject: identity.subject,
        name: identity.name,
        email: identity.email,
    };
    let cookie = match start_session(&state, login, client.ip).await {
        Ok(cookie) => cookie,
        Err(e) => return e.into_response(),
    };

    let secure = state.admin_secure();
    let mut res = Redirect::to("/").into_response();
    let h = res.headers_mut();
    h.append(header::SET_COOKIE, cookie);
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
