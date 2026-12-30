//! Behaviour of the admin listener.

mod common;

use axum::http::{Method, StatusCode};
use common::{ADMIN_URL, LOCAL_PASSWORD, LOCAL_USER, PUBLIC_URL, Req, TestApp, get, req};
use fileport_server::db::ShareKind;
use fileport_server::security::crypto::{TokenVault, random_token};
use fileport_server::util::now;
use serde_json::json;

#[tokio::test]
async fn api_requires_a_session() {
    let app = TestApp::new().await;
    for uri in [
        "/api/me",
        "/api/mounts",
        "/api/shares",
        "/api/fs/files",
        "/api/audit",
        "/api/unknown",
    ] {
        let res = get(uri).send(&app.admin).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(res.json()["error"], "unauthorized");
    }
    let res = req(Method::POST, "/api/shares")
        .json(json!({"kind": "download", "mount": "files", "path": "hello.txt"}))
        .send(&app.admin)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    for cookie in [
        "__Host-fileport_session=garbage",
        // Well-formed but unknown.
        "__Host-fileport_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        // Wrong cookie name for an HTTPS deployment.
        &app.login().await.replace("__Host-", ""),
    ] {
        assert_eq!(
            get("/api/me").cookie(cookie).send(&app.admin).await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    let session = app.login().await;
    let me = get("/api/me").cookie(&session).send(&app.admin).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["name"], "Ada Admin");
    assert_eq!(me.json()["public_url"], PUBLIC_URL);
    assert!(
        me.header("content-security-policy")
            .contains("script-src 'self'")
    );
}

#[tokio::test]
async fn sessions_expire() {
    let app = TestApp::new().await;
    let t = now();
    let expired = app.session(t - 7200, t - 10, t - 1).await;
    let idle = app.session(t - 3 * 3600, t - 3 * 3600, t + 3600).await;
    let fresh = app.session(t - 3600, t - 600, t + 3600).await;
    assert_eq!(
        get("/api/me")
            .cookie(&expired)
            .send(&app.admin)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get("/api/me").cookie(&idle).send(&app.admin).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get("/api/me").cookie(&fresh).send(&app.admin).await.status,
        StatusCode::OK
    );

    // Logging out ends the session on the server, not just in the browser.
    let res = req(Method::POST, "/auth/logout")
        .cookie(&fresh)
        .header("origin", ADMIN_URL)
        .header("x-fileport-csrf", "1")
        .send(&app.admin)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert!(res.header("set-cookie").contains("Max-Age=0"));
    assert_eq!(
        get("/api/me").cookie(&fresh).send(&app.admin).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn state_changes_are_protected_against_csrf() {
    let app = TestApp::new().await;
    let session = app.login().await;
    let body = json!({"kind": "download", "mount": "files", "path": "hello.txt"}).to_string();
    let post = || {
        req(Method::POST, "/api/shares")
            .cookie(&session)
            .header("content-type", "application/json")
            .body(body.clone())
    };
    let cases = [
        // No origin information at all.
        post().header("x-fileport-csrf", "1"),
        // Another site.
        post()
            .header("origin", "https://evil.example")
            .header("x-fileport-csrf", "1"),
        post()
            .header("origin", PUBLIC_URL)
            .header("x-fileport-csrf", "1"),
        post()
            .header("origin", "null")
            .header("x-fileport-csrf", "1"),
        post()
            .header("sec-fetch-site", "cross-site")
            .header("x-fileport-csrf", "1"),
        post()
            .header("sec-fetch-site", "same-site")
            .header("x-fileport-csrf", "1"),
        // Right origin but a plain form post without the custom header.
        post().header("origin", ADMIN_URL),
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let res = case.send(&app.admin).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "case {i}");
    }
    assert!(
        get("/api/shares")
            .cookie(&session)
            .send(&app.admin)
            .await
            .json()
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["created_by"] != "user-1")
    );

    let ok = post()
        .header("origin", ADMIN_URL)
        .header("x-fileport-csrf", "1")
        .send(&app.admin)
        .await;
    assert_eq!(ok.status, StatusCode::CREATED);
    let ok = post()
        .header("sec-fetch-site", "same-origin")
        .header("x-fileport-csrf", "1")
        .send(&app.admin)
        .await;
    assert_eq!(ok.status, StatusCode::CREATED);
}

#[tokio::test]
async fn browsing_mounts() {
    let app = TestApp::new().await;
    let session = app.login().await;
    let mounts = get("/api/mounts")
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    assert_eq!(
        mounts,
        json!([
            {"name": "files", "kind": "local", "writable": false},
            {"name": "inbox", "kind": "local", "writable": true},
        ])
    );

    let root = get("/api/fs/files")
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    let names: Vec<&str> = root["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["docs", "empty", "hello.txt"], "folders first");
    assert_eq!(root["entries"][2]["size"], 11);
    assert_eq!(root["entries"][0]["kind"], "dir");

    let deep = get("/api/fs/files?path=docs/deep")
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    assert_eq!(deep["entries"][0]["name"], "b.bin");
    assert_eq!(deep["path"], "docs/deep");

    for (uri, status) in [
        ("/api/fs/nope", StatusCode::NOT_FOUND),
        ("/api/fs/files?path=missing", StatusCode::NOT_FOUND),
        ("/api/fs/files?path=hello.txt", StatusCode::NOT_FOUND),
        ("/api/fs/files?path=..", StatusCode::BAD_REQUEST),
        ("/api/fs/files?path=docs/../..", StatusCode::BAD_REQUEST),
        ("/api/fs/files?path=docs/.secret", StatusCode::NOT_FOUND),
    ] {
        let res = get(uri).cookie(&session).send(&app.admin).await;
        assert_eq!(res.status, status, "{uri}");
        assert!(!res.text().contains("outside"));
    }
}

#[tokio::test]
async fn share_lifecycle() {
    let app = TestApp::new().await;
    let session = app.login().await;
    let send = |method: Method, uri: &str, body: serde_json::Value| {
        let (router, session, uri) = (app.admin.clone(), session.clone(), uri.to_owned());
        async move {
            req(method, &uri)
                .cookie(&session)
                .json(body)
                .send(&router)
                .await
        }
    };

    let created = send(
        Method::POST,
        "/api/shares",
        json!({"kind": "download", "mount": "files", "path": "/docs/", "label": " Unterlagen ", "max_downloads": 5}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let body = created.json();
    let id = body["share"]["id"].as_str().unwrap().to_owned();
    let url = body["url"].as_str().unwrap().to_owned();
    assert!(url.starts_with(&format!("{PUBLIC_URL}/s/")));
    let link = url.strip_prefix(PUBLIC_URL).unwrap().to_owned();
    assert_eq!(body["share"]["path"], "docs");
    assert_eq!(body["share"]["is_dir"], true);
    assert_eq!(body["share"]["label"], "Unterlagen");
    assert_eq!(body["share"]["status"], "active");
    assert_eq!(body["share"]["has_password"], false);
    assert_eq!(body["share"]["created_by_name"], "Ada Admin");
    // The share itself never contains the token or its hash; the link has
    // an endpoint of its own.
    let fetched = get(&format!("/api/shares/{id}"))
        .cookie(&session)
        .send(&app.admin)
        .await;
    assert!(!fetched.text().contains(&link[3..]) && !fetched.text().contains("token"));

    let page = get(&link).send(&app.public).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("Unterlagen"));

    // Add a password and an expiry, remove the download limit.
    let expiry = now() + 3600;
    let patched = send(
        Method::PATCH,
        &format!("/api/shares/{id}"),
        json!({"password": "correct horse", "expires_at": expiry, "max_downloads": null}),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(patched.json()["has_password"], true);
    assert_eq!(patched.json()["expires_at"], expiry);
    assert_eq!(patched.json()["max_downloads"], json!(null));
    assert_eq!(
        patched.json()["label"],
        "Unterlagen",
        "untouched fields are kept"
    );
    assert_eq!(
        get(&link).send(&app.public).await.status,
        StatusCode::UNAUTHORIZED
    );

    let patched = send(
        Method::PATCH,
        &format!("/api/shares/{id}"),
        json!({"password": null}),
    )
    .await;
    assert_eq!(patched.json()["has_password"], false);
    assert_eq!(patched.json()["expires_at"], expiry);
    assert_eq!(get(&link).send(&app.public).await.status, StatusCode::OK);

    // A renewed link replaces the old one.
    let rotated = send(Method::POST, &format!("/api/shares/{id}/rotate"), json!({})).await;
    let new_link = rotated.json()["url"]
        .as_str()
        .unwrap()
        .strip_prefix(PUBLIC_URL)
        .unwrap()
        .to_owned();
    assert_ne!(new_link, link);
    assert_eq!(
        get(&link).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&new_link).send(&app.public).await.status,
        StatusCode::OK
    );

    let revoked = send(Method::POST, &format!("/api/shares/{id}/revoke"), json!({})).await;
    assert_eq!(revoked.json()["status"], "revoked");
    assert_eq!(
        get(&new_link).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );

    let list = get("/api/shares")
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == id.as_str())
    );

    let audit = get(&format!("/api/audit?share_id={id}"))
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    let actions: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        [
            "share.revoked",
            "share.link_renewed",
            "share.updated",
            "share.updated",
            "share.created"
        ]
    );
    assert_eq!(audit[0]["actor"], "Ada Admin (user-1)");
    assert_eq!(audit[0]["ip"], "198.51.100.7");

    let deleted = send(Method::DELETE, &format!("/api/shares/{id}"), json!({})).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(
        get(&format!("/api/shares/{id}"))
            .cookie(&session)
            .send(&app.admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    for (method, uri) in [
        (Method::PATCH, format!("/api/shares/{id}")),
        (Method::DELETE, format!("/api/shares/{id}")),
        (Method::POST, format!("/api/shares/{id}/revoke")),
        (Method::POST, format!("/api/shares/{id}/rotate")),
    ] {
        assert_eq!(
            send(method, &uri, json!({})).await.status,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
}

/// Deliveries besides the web page are switched on share by share.
#[cfg(feature = "delivery-webdav")]
#[tokio::test]
async fn deliveries_are_chosen_per_share() {
    let app = TestApp::new().await;
    let session = app.login().await;
    let create = |body: serde_json::Value| {
        let (router, session) = (app.admin.clone(), session.clone());
        async move {
            req(Method::POST, "/api/shares")
                .cookie(&session)
                .json(body)
                .send(&router)
                .await
        }
    };
    let update = |id: &str, body: serde_json::Value| {
        let (router, session, uri) = (
            app.admin.clone(),
            session.clone(),
            format!("/api/shares/{id}"),
        );
        async move {
            req(Method::PATCH, &uri)
                .cookie(&session)
                .json(body)
                .send(&router)
                .await
        }
    };
    let propfind = |token: &str| {
        let (router, uri) = (app.public.clone(), format!("/dav/{token}/"));
        async move {
            req(Method::from_bytes(b"PROPFIND").unwrap(), &uri)
                .header("depth", "1")
                .send(&router)
                .await
                .status
        }
    };
    let page = |token: &str| {
        let (router, uri) = (app.public.clone(), format!("/s/{token}"));
        async move { get(&uri).send(&router).await.text() }
    };

    // The interface learns what it can offer.
    let me = get("/api/me")
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    assert_eq!(
        me["deliveries"],
        json!([{"kind": "webdav", "share_kinds": ["download"]}])
    );

    // Nothing but the web page unless asked for.
    let plain = create(json!({"kind": "download", "mount": "files", "path": "docs"}))
        .await
        .json();
    assert_eq!(plain["share"]["deliveries"], json!([]));
    let plain_id = plain["share"]["id"].as_str().unwrap();
    let plain_token = plain["url"].as_str().unwrap().rsplit('/').next().unwrap();
    assert_eq!(propfind(plain_token).await, StatusCode::NOT_FOUND);
    assert!(!page(plain_token).await.contains("/dav/"));

    let created = create(json!({
        "kind": "download", "mount": "files", "path": "docs", "deliveries": ["webdav"],
    }))
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let created = created.json();
    assert_eq!(created["share"]["deliveries"], json!(["webdav"]));
    let token = created["url"].as_str().unwrap().rsplit('/').next().unwrap();
    assert_eq!(propfind(token).await, StatusCode::MULTI_STATUS);
    // The share page tells visitors the address.
    let address = format!("{PUBLIC_URL}/dav/{token}/");
    assert!(page(token).await.contains(&address));

    // It can be switched on and off later; other changes leave it alone.
    let on = update(plain_id, json!({"deliveries": ["webdav"]})).await;
    assert_eq!(on.status, StatusCode::OK);
    assert_eq!(on.json()["deliveries"], json!(["webdav"]));
    assert_eq!(propfind(plain_token).await, StatusCode::MULTI_STATUS);
    assert!(page(plain_token).await.contains("/dav/"));
    let renamed = update(plain_id, json!({"label": "Papers"})).await.json();
    assert_eq!(renamed["deliveries"], json!(["webdav"]));
    let off = update(plain_id, json!({"deliveries": []})).await.json();
    assert_eq!(off["deliveries"], json!([]));
    assert_eq!(propfind(plain_token).await, StatusCode::NOT_FOUND);
    assert!(!page(plain_token).await.contains("/dav/"));

    // A new link moves the address along.
    let id = created["share"]["id"].as_str().unwrap();
    let rotated = req(Method::POST, &format!("/api/shares/{id}/rotate"))
        .cookie(&session)
        .json(json!({}))
        .send(&app.admin)
        .await
        .json();
    let new_token = rotated["url"].as_str().unwrap().rsplit('/').next().unwrap();
    assert_eq!(propfind(new_token).await, StatusCode::MULTI_STATUS);
    assert_eq!(propfind(token).await, StatusCode::NOT_FOUND);

    // Unknown deliveries, the web page itself and upload shares are refused.
    for body in [
        json!({"kind": "download", "mount": "files", "path": "docs", "deliveries": ["gopher"]}),
        json!({"kind": "download", "mount": "files", "path": "docs", "deliveries": ["web"]}),
        json!({"kind": "drop", "mount": "inbox", "path": "team", "deliveries": ["webdav"]}),
    ] {
        let res = create(body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let res = update(plain_id, json!({"deliveries": ["gopher"]})).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // The change is in the audit log.
    let events = app.state.db.list_audit(None, None, 100).await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == "share.updated" && e.detail == "deliveries")
    );
}

/// A server that does not offer WebDAV has nothing to switch on.
#[cfg(feature = "delivery-webdav")]
#[tokio::test]
async fn deliveries_the_server_does_not_offer_cannot_be_chosen() {
    let app = TestApp::without_webdav().await;
    let session = app.login().await;
    let me = get("/api/me")
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    assert_eq!(me["deliveries"], json!([]));
    let res = req(Method::POST, "/api/shares")
        .cookie(&session)
        .json(json!({
            "kind": "download", "mount": "files", "path": "docs", "deliveries": ["webdav"],
        }))
        .send(&app.admin)
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn share_links_can_be_retrieved_later() {
    let app = TestApp::new().await;
    let session = app.login().await;
    let link_of = |id: &str| {
        let (router, session, uri) = (
            app.admin.clone(),
            session.clone(),
            format!("/api/shares/{id}/link"),
        );
        async move { get(&uri).cookie(&session).send(&router).await }
    };

    let created = req(Method::POST, "/api/shares")
        .cookie(&session)
        .json(json!({"kind": "download", "mount": "files", "path": "hello.txt"}))
        .send(&app.admin)
        .await
        .json();
    let id = created["share"]["id"].as_str().unwrap().to_owned();
    let url = created["url"].as_str().unwrap().to_owned();
    assert_eq!(created["share"]["link_available"], true);

    // Only for administrators, and never on the public listener.
    let uri = format!("/api/shares/{id}/link");
    assert_eq!(
        get(&uri).send(&app.admin).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&uri).cookie(&session).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );

    let res = link_of(&id).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["url"], url);
    assert_eq!(res.header("cache-control"), "no-store");
    let audit = get(&format!("/api/audit?share_id={id}"))
        .cookie(&session)
        .send(&app.admin)
        .await
        .json();
    assert!(
        audit
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "share.link_viewed"),
        "retrieving a link is audited"
    );

    // After a renewal the stored link is the new one.
    let rotated = req(Method::POST, &format!("/api/shares/{id}/rotate"))
        .cookie(&session)
        .json(json!({}))
        .send(&app.admin)
        .await
        .json();
    assert_ne!(rotated["url"], url);
    assert_eq!(link_of(&id).await.json()["url"], rotated["url"]);
    let link = rotated["url"]
        .as_str()
        .unwrap()
        .strip_prefix(PUBLIC_URL)
        .unwrap()
        .to_owned();
    assert_eq!(get(&link).send(&app.public).await.status, StatusCode::OK);

    // Shares from before links were stored, and links sealed with another
    // secret key or copied from another share, are reported as unavailable.
    let (_, legacy) = app.file_share("hello.txt").await;
    let other_key = TokenVault::new("another-secret-key-0123456789abcdef-0123456789");
    let (_, foreign) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.token_sealed = Some(other_key.seal(&s.id, &random_token()));
        })
        .await;
    let (_, copied) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.token_sealed = Some(app.state.vault.seal(&id, &random_token()));
        })
        .await;
    for other in [&legacy, &foreign, &copied] {
        let res = link_of(other).await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert_eq!(res.json()["error"], "link_unavailable");
        let view = get(&format!("/api/shares/{other}"))
            .cookie(&session)
            .send(&app.admin)
            .await
            .json();
        assert_eq!(view["link_available"], false);
    }
    assert_eq!(link_of("nope").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn share_creation_is_validated() {
    let app = TestApp::new().await;
    let session = app.login().await;
    let create = |body: serde_json::Value| {
        let (router, session) = (app.admin.clone(), session.clone());
        async move {
            req(Method::POST, "/api/shares")
                .cookie(&session)
                .json(body)
                .send(&router)
                .await
        }
    };
    let base = json!({"kind": "download", "mount": "files", "path": "hello.txt"});
    let with = |extra: serde_json::Value| {
        let mut body = base.clone();
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    for (body, status) in [
        (with(json!({"mount": "nope"})), StatusCode::BAD_REQUEST),
        (
            with(json!({"path": "../outside.txt"})),
            StatusCode::BAD_REQUEST,
        ),
        (with(json!({"path": "/etc/passwd"})), StatusCode::NOT_FOUND),
        (with(json!({"path": "missing.txt"})), StatusCode::NOT_FOUND),
        (with(json!({"path": "docs/.secret"})), StatusCode::NOT_FOUND),
        (with(json!({"password": "short"})), StatusCode::BAD_REQUEST),
        (
            with(json!({"expires_at": now() - 5})),
            StatusCode::BAD_REQUEST,
        ),
        (with(json!({"max_downloads": 0})), StatusCode::BAD_REQUEST),
        (
            with(json!({"label": "x".repeat(201)})),
            StatusCode::BAD_REQUEST,
        ),
        (
            with(json!({"label": "line\nbreak"})),
            StatusCode::BAD_REQUEST,
        ),
        (
            with(json!({"unknown_field": 1})),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            with(json!({"kind": "admin"})),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // Uploads need a folder on a writable mount.
        (
            json!({"kind": "drop", "mount": "files", "path": "docs"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"kind": "drop", "mount": "inbox", "path": "missing"}),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({"kind": "drop", "mount": "inbox", "path": "team", "drop_max_files": -1}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let res = create(body.clone()).await;
        assert_eq!(res.status, status, "{body}");
    }

    let drop = create(json!({"kind": "drop", "mount": "inbox", "path": "team", "drop_max_files": 2, "max_downloads": 9})).await;
    assert_eq!(drop.status, StatusCode::CREATED);
    assert_eq!(drop.json()["share"]["drop_max_files"], 2);
    assert_eq!(
        drop.json()["share"]["max_downloads"],
        json!(null),
        "limits of the other kind are dropped"
    );

    let protected = create(with(json!({"password": "long enough"}))).await;
    assert_eq!(protected.json()["share"]["has_password"], true);
    assert!(
        !protected.text().contains("argon2"),
        "password hashes never leave the server"
    );
}

#[tokio::test]
async fn login_flow_is_bound_to_the_browser() {
    let app = TestApp::new().await;
    // The identity provider of the test setup is unreachable.
    let res = get("/auth/login").send(&app.admin).await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.json()["error"], "idp_unavailable");

    // A callback without the cookie that started the login is rejected
    // before anything is sent to the provider.
    for uri in [
        "/auth/callback",
        "/auth/callback?code=abc",
        "/auth/callback?code=abc&state=xyz",
        "/auth/callback?error=access_denied",
    ] {
        let res = get(uri).send(&app.admin).await;
        assert!(res.status.is_client_error(), "{uri}: {}", res.status);
        assert!(res.cookies().is_empty(), "{uri}");
    }
    let res = get("/auth/callback?code=abc&state=xyz")
        .cookie("__Host-fileport_login=other")
        .send(&app.admin)
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    // Matching cookie, but a state this server never issued.
    let res = get("/auth/callback?code=abc&state=xyz")
        .cookie("__Host-fileport_login=xyz")
        .send(&app.admin)
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

fn log_in(username: &str, password: &str) -> Req {
    req(Method::POST, "/auth/password").json(json!({ "username": username, "password": password }))
}

#[tokio::test]
async fn password_login() {
    let app = TestApp::with_local_user("", true).await;
    let methods = get("/auth/methods").send(&app.admin).await;
    assert_eq!(methods.json(), json!({ "oidc": true, "password": true }));

    // Like every state change, a login must come from the admin interface.
    let foreign = req(Method::POST, "/auth/password")
        .header("content-type", "application/json")
        .header("origin", "https://evil.test")
        .header("x-fileport-csrf", "1")
        .body(json!({ "username": LOCAL_USER, "password": LOCAL_PASSWORD }).to_string())
        .send(&app.admin)
        .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    assert!(foreign.cookies().is_empty());

    // A wrong password and a user that does not exist look the same.
    let wrong = log_in(LOCAL_USER, "wrong horse battery")
        .send(&app.admin)
        .await;
    let unknown = log_in("nobody", LOCAL_PASSWORD).send(&app.admin).await;
    for res in [&wrong, &unknown] {
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        assert_eq!(res.json()["error"], "invalid_credentials");
        assert!(res.cookies().is_empty());
    }
    assert_eq!(wrong.text(), unknown.text());
    assert_eq!(
        log_in(LOCAL_USER, "").send(&app.admin).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Upper and lower case of the user name do not matter.
    let res = log_in("ADA", LOCAL_PASSWORD).send(&app.admin).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let cookie = res.cookies();
    assert!(cookie.starts_with("__Host-fileport_session="), "{cookie}");
    let set_cookie = res.header("set-cookie");
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("Secure"));
    assert!(!res.text().contains("argon2"));

    let me = get("/api/me").cookie(&cookie).send(&app.admin).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["subject"], "local:ada");
    assert_eq!(me.json()["name"], "Ada Admin");

    let audit = get("/api/audit").cookie(&cookie).send(&app.admin).await;
    let entries = audit.json();
    let entries = entries.as_array().unwrap();
    let details = |action: &str| -> Vec<(String, String)> {
        entries
            .iter()
            .filter(|e| e["action"] == action)
            .map(|e| {
                let text = |key: &str| e[key].as_str().unwrap().to_owned();
                (text("actor"), text("detail"))
            })
            .collect()
    };
    assert_eq!(
        details("admin.login"),
        [("Ada Admin (local:ada)".to_owned(), String::new())]
    );
    let failed = details("admin.login_failed");
    assert_eq!(failed.len(), 3);
    assert!(failed.contains(&("-".into(), "wrong password for local:ada".into())));
    // What was typed into the user name field is not recorded.
    assert!(failed.contains(&("-".into(), "unknown user name".into())));
    assert!(!audit.text().contains("nobody"));

    let out = req(Method::POST, "/auth/logout")
        .json(json!({}))
        .cookie(&cookie)
        .send(&app.admin)
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert_eq!(
        get("/api/me").cookie(&cookie).send(&app.admin).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn password_logins_are_limited() {
    let limits = "login_attempts_per_client = 3\nlogin_attempts_per_user = 5";
    let app = TestApp::with_local_user(limits, true).await;
    let from = |n: u8, password: &'static str| {
        let router = app.admin.clone();
        async move {
            log_in(LOCAL_USER, password)
                .peer(&format!("203.0.113.{n}:4000"))
                .send(&router)
                .await
                .status
        }
    };

    // Logins that succeed are not counted.
    for _ in 0..4 {
        assert_eq!(from(1, LOCAL_PASSWORD).await, StatusCode::NO_CONTENT);
    }
    // After three wrong passwords the address is refused, also with the
    // right one. Other addresses are not affected.
    for _ in 0..3 {
        assert_eq!(from(1, "wrong").await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(from(1, LOCAL_PASSWORD).await, StatusCode::TOO_MANY_REQUESTS);
    let other_user = log_in("someone-else", "wrong")
        .peer("203.0.113.1:4000")
        .send(&app.admin)
        .await;
    assert_eq!(other_user.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(other_user.json()["error"], "rate_limited");
    assert_eq!(from(2, LOCAL_PASSWORD).await, StatusCode::NO_CONTENT);

    // Guesses spread over many addresses are limited per user name.
    assert_eq!(from(2, "wrong").await, StatusCode::UNAUTHORIZED);
    assert_eq!(from(3, "wrong").await, StatusCode::UNAUTHORIZED);
    assert_eq!(from(4, LOCAL_PASSWORD).await, StatusCode::TOO_MANY_REQUESTS);
    // Refused attempts are not recorded as failed ones.
    let cookie = app.login().await;
    let audit = get("/api/audit").cookie(&cookie).send(&app.admin).await;
    let failed = audit
        .json()
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "admin.login_failed")
        .count();
    assert_eq!(failed, 5);
}

#[tokio::test]
async fn sessions_end_with_what_they_were_started_with() {
    let app = TestApp::with_local_user("", false).await;
    let methods = get("/auth/methods").send(&app.admin).await;
    assert_eq!(methods.json(), json!({ "oidc": false, "password": true }));
    assert_eq!(
        get("/auth/login").send(&app.admin).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get("/auth/callback?code=abc&state=xyz")
            .cookie("__Host-fileport_login=xyz")
            .send(&app.admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let status = |cookie: String| {
        let router = app.admin.clone();
        async move { get("/api/me").cookie(&cookie).send(&router).await.status }
    };

    let res = log_in(LOCAL_USER, LOCAL_PASSWORD).send(&app.admin).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(status(res.cookies()).await, StatusCode::OK);

    let credential = app
        .state
        .local_users
        .find(LOCAL_USER)
        .unwrap()
        .credential
        .clone();
    let current = app.local_session("local:ada", &credential).await;
    assert_eq!(status(current).await, StatusCode::OK);
    // Started with a password that has been changed since.
    let outdated = app.local_session("local:ada", "another-fingerprint").await;
    assert_eq!(status(outdated).await, StatusCode::UNAUTHORIZED);
    // Of a user that was removed from the configuration.
    let removed = app.local_session("local:bob", &credential).await;
    assert_eq!(status(removed).await, StatusCode::UNAUTHORIZED);
    // From the identity provider, which is no longer configured. Its
    // subjects are never taken for local users either.
    assert_eq!(status(app.login().await).await, StatusCode::UNAUTHORIZED);

    // Without local users there is no password login.
    let app = TestApp::new().await;
    let methods = get("/auth/methods").send(&app.admin).await;
    assert_eq!(methods.json(), json!({ "oidc": true, "password": false }));
    let res = log_in(LOCAL_USER, LOCAL_PASSWORD).send(&app.admin).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let stray = app.local_session("local:ada", &credential).await;
    assert_eq!(status(stray).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ops_endpoints_and_separation() {
    let app = TestApp::new().await;
    assert_eq!(get("/healthz").send(&app.ops).await.text(), "ok");
    assert_eq!(get("/readyz").send(&app.ops).await.status, StatusCode::OK);
    // Share links are not served by the admin listener.
    let (token, _) = app.file_share("hello.txt").await;
    let res = get(&format!("/s/{token}/dl/hello.txt"))
        .send(&app.admin)
        .await;
    assert_ne!(res.text(), "hello world");
    // Unknown asset paths are not answered with the application shell.
    assert_eq!(
        get("/assets/missing.js").send(&app.admin).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        req(Method::POST, "/whatever")
            .header("origin", ADMIN_URL)
            .header("x-fileport-csrf", "1")
            .send(&app.admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}
