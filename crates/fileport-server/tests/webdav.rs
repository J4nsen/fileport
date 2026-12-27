//! The WebDAV delivery as seen by a client such as rclone.
#![cfg(feature = "delivery-webdav")]

mod common;

use axum::http::{Method, StatusCode};
use common::{PUBLIC_URL, Req, TestApp, get, req};
use fileport_server::db::ShareSettings;
use fileport_server::util::now;

fn propfind(uri: &str, depth: &str) -> Req {
    req(Method::from_bytes(b"PROPFIND").unwrap(), uri).header("depth", depth)
}

/// The `<D:href>` values of a multistatus response, in order.
fn hrefs(xml: &str) -> Vec<String> {
    xml.split("<D:href>")
        .skip(1)
        .map(|part| part.split("</D:href>").next().unwrap().to_owned())
        .collect()
}

/// The `<D:response>` element for `href`.
fn resource<'a>(xml: &'a str, href: &str) -> &'a str {
    let start = xml
        .find(&format!("<D:href>{href}</D:href>"))
        .unwrap_or_else(|| panic!("{href} not in {xml}"));
    let end = xml[start..].find("</D:response>").unwrap();
    &xml[start..start + end]
}

async fn download_count(app: &TestApp, id: &str) -> i64 {
    app.state
        .db
        .share_by_id(id)
        .await
        .unwrap()
        .unwrap()
        .download_count
}

/// The settings of a share as they are stored.
async fn settings_of(app: &TestApp, id: &str) -> ShareSettings {
    let share = app.state.db.share_by_id(id).await.unwrap().unwrap();
    ShareSettings {
        label: share.label,
        password_hash: share.password_hash,
        expires_at: share.expires_at,
        max_downloads: share.max_downloads,
        drop_max_file_bytes: share.drop_max_file_bytes,
        drop_max_total_bytes: share.drop_max_total_bytes,
        drop_max_files: share.drop_max_files,
        deliveries: share.deliveries,
    }
}

/// WebDAV is switched on share by share.
#[tokio::test]
async fn only_shares_with_webdav_switched_on_are_served() {
    let app = TestApp::new().await;
    let kinds: Vec<_> = app.state.deliveries.iter().map(|d| d.kind()).collect();
    assert_eq!(kinds, ["web", "webdav"]);

    let (plain, plain_id) = app.dir_share("docs").await;
    let (dav, _) = app.dav_share("docs", true, |_| {}).await;
    for request in [
        propfind(&format!("/dav/{plain}/"), "1"),
        propfind(&format!("/dav/{plain}"), "0"),
        get(&format!("/dav/{plain}/a.txt")),
        get(&format!("/dav/{plain}/")),
    ] {
        let res = request.send(&app.public).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
    }
    let list = propfind(&format!("/dav/{dav}/"), "1")
        .send(&app.public)
        .await;
    assert_eq!(list.status, StatusCode::MULTI_STATUS);
    // Both have their web page.
    for token in [&plain, &dav] {
        let page = get(&format!("/s/{token}")).send(&app.public).await;
        assert_eq!(page.status, StatusCode::OK);
    }

    // Switching it on and off takes effect at once.
    let mut settings = settings_of(&app, &plain_id).await;
    settings.deliveries = vec!["webdav".into()];
    assert!(
        app.state
            .db
            .update_share(&plain_id, &settings)
            .await
            .unwrap()
    );
    let list = propfind(&format!("/dav/{plain}/"), "1")
        .send(&app.public)
        .await;
    assert_eq!(list.status, StatusCode::MULTI_STATUS);
    settings.deliveries.clear();
    assert!(
        app.state
            .db
            .update_share(&plain_id, &settings)
            .await
            .unwrap()
    );
    let list = propfind(&format!("/dav/{plain}/"), "1")
        .send(&app.public)
        .await;
    assert_eq!(list.status, StatusCode::NOT_FOUND);
}

/// A server can do without WebDAV altogether; then it does not matter what
/// is stored for a share.
#[tokio::test]
async fn the_server_can_do_without_webdav() {
    let app = TestApp::without_webdav().await;
    let kinds: Vec<_> = app.state.deliveries.iter().map(|d| d.kind()).collect();
    assert_eq!(kinds, ["web"]);
    let (token, _) = app.dav_share("docs", true, |_| {}).await;
    for request in [
        propfind(&format!("/dav/{token}/"), "1"),
        get(&format!("/dav/{token}/a.txt")),
        req(Method::OPTIONS, &format!("/dav/{token}/")),
    ] {
        assert_eq!(
            request.send(&app.public).await.status,
            StatusCode::NOT_FOUND
        );
    }
    // The web page is unaffected and does not mention WebDAV.
    let page = get(&format!("/s/{token}")).send(&app.public).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.text().contains("/dav/"));
}

#[tokio::test]
async fn folders_are_listed() {
    let app = TestApp::new().await;
    let (token, id) = app.dav_share("docs", true, |_| {}).await;
    let base = format!("/dav/{token}");

    let res = propfind(&format!("{base}/"), "1").send(&app.public).await;
    assert_eq!(res.status, StatusCode::MULTI_STATUS);
    assert_eq!(res.header("dav"), "1");
    assert!(res.header("content-type").starts_with("application/xml"));
    let xml = res.text();
    assert_eq!(
        hrefs(&xml),
        [
            format!("{base}/"),
            format!("{base}/a.txt"),
            format!("{base}/deep/"),
            // "Ünï cödé & <b>.txt": percent-encoded, nothing left to escape.
            format!("{base}/%C3%9Cn%C3%AF%20c%C3%B6d%C3%A9%20%26%20%3Cb%3E.txt"),
        ]
    );
    // Hidden files stay hidden.
    assert!(!xml.contains("secret"));

    let folder = resource(&xml, &format!("{base}/"));
    assert!(folder.contains("<D:displayname>docs</D:displayname>"));
    assert!(folder.contains("<D:resourcetype><D:collection/></D:resourcetype>"));
    assert!(!folder.contains("getcontentlength"));
    let file = resource(&xml, &format!("{base}/a.txt"));
    assert!(file.contains("<D:resourcetype/>"));
    assert!(file.contains("<D:getcontentlength>5</D:getcontentlength>"));
    assert!(file.contains("<D:getlastmodified>") && file.contains(" GMT</D:getlastmodified>"));
    assert!(file.contains("<D:getetag>W/&quot;5-"));
    let odd = resource(&xml, &hrefs(&xml)[3]);
    assert!(odd.contains("<D:displayname>Ünï cödé &amp; &lt;b&gt;.txt</D:displayname>"));
    assert!(resource(&xml, &format!("{base}/deep/")).contains("<D:collection/>"));

    // Only the folder itself; also without the trailing slash.
    for uri in [format!("{base}/"), base.clone()] {
        let res = propfind(&uri, "0").send(&app.public).await;
        assert_eq!(res.status, StatusCode::MULTI_STATUS);
        assert_eq!(hrefs(&res.text()), [format!("{base}/")]);
    }
    // Sub-folders and single files.
    for uri in [format!("{base}/deep/"), format!("{base}/deep")] {
        let res = propfind(&uri, "1").send(&app.public).await;
        assert_eq!(
            hrefs(&res.text()),
            [format!("{base}/deep/"), format!("{base}/deep/b.bin")]
        );
    }
    let res = propfind(&format!("{base}/deep/b.bin"), "1")
        .send(&app.public)
        .await;
    let xml = res.text();
    assert_eq!(hrefs(&xml), [format!("{base}/deep/b.bin")]);
    assert!(xml.contains("<D:getcontentlength>100000</D:getcontentlength>"));

    // The whole tree at once is not offered.
    for request in [
        propfind(&format!("{base}/"), "infinity"),
        req(
            Method::from_bytes(b"PROPFIND").unwrap(),
            &format!("{base}/"),
        ),
    ] {
        let res = request.send(&app.public).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert!(res.text().contains("propfind-finite-depth"));
    }
    assert_eq!(
        propfind(&format!("{base}/nope"), "0")
            .send(&app.public)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // Looking around is not a download.
    assert_eq!(download_count(&app, &id).await, 0);
}

#[tokio::test]
async fn files_are_served_with_resume() {
    let app = TestApp::new().await;
    let (token, _) = app.dav_share("docs", true, |_| {}).await;
    let base = format!("/dav/{token}");

    let res = get(&format!("{base}/a.txt")).send(&app.public).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), "alpha");
    assert_eq!(res.header("accept-ranges"), "bytes");
    // Never rendered by a browser, whatever the file is.
    assert_eq!(res.header("content-type"), "application/octet-stream");
    assert!(res.header("content-disposition").starts_with("attachment"));
    assert_eq!(res.header("x-content-type-options"), "nosniff");
    let etag = res.header("etag").to_owned();

    let odd = get(&format!(
        "{base}/%C3%9Cn%C3%AF%20c%C3%B6d%C3%A9%20%26%20%3Cb%3E.txt"
    ))
    .send(&app.public)
    .await;
    assert_eq!(odd.text(), "unicode");

    let part = get(&format!("{base}/deep/b.bin"))
        .header("range", "bytes=99990-")
        .send(&app.public)
        .await;
    assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.header("content-range"), "bytes 99990-99999/100000");
    assert_eq!(part.bytes(), [7u8; 10]);
    let res = get(&format!("{base}/a.txt"))
        .header("range", "bytes=2-")
        .header("if-range", &etag)
        .send(&app.public)
        .await;
    assert_eq!(res.text(), "pha");
    let res = get(&format!("{base}/a.txt"))
        .header("range", "bytes=9-")
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::RANGE_NOT_SATISFIABLE);

    let head = req(Method::HEAD, &format!("{base}/deep/b.bin"))
        .send(&app.public)
        .await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("content-length"), "100000");
    assert!(head.bytes().is_empty());

    // A browser that opens a folder lands on the share page.
    for (uri, to) in [
        (format!("{base}/"), format!("/s/{token}")),
        (format!("{base}/deep/"), format!("/s/{token}?p=deep")),
    ] {
        let res = get(&uri).send(&app.public).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER);
        assert_eq!(res.header("location"), to);
    }

    for uri in [
        format!("{base}/missing.txt"),
        format!("{base}/.secret"),
        format!("{base}/../hello.txt"),
        format!("{base}/%2e%2e/hello.txt"),
        format!("{base}/deep/../../hello.txt"),
        format!("{base}/deep//b.bin"),
    ] {
        let res = get(&uri).send(&app.public).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{uri}");
        assert!(!res.text().contains("hello world"), "{uri}");
    }
}

#[tokio::test]
async fn a_file_share_is_a_folder_with_one_file() {
    let app = TestApp::new().await;
    let (token, _) = app.dav_share("hello.txt", false, |_| {}).await;
    let base = format!("/dav/{token}");

    let res = propfind(&format!("{base}/"), "1").send(&app.public).await;
    assert_eq!(res.status, StatusCode::MULTI_STATUS);
    let xml = res.text();
    assert_eq!(
        hrefs(&xml),
        [format!("{base}/"), format!("{base}/hello.txt")]
    );
    assert!(xml.contains("<D:getcontentlength>11</D:getcontentlength>"));

    let res = get(&format!("{base}/hello.txt")).send(&app.public).await;
    assert_eq!(res.text(), "hello world");
    // Nothing next to the shared file is reachable.
    for other in ["docs/a.txt", "docs", "outside.txt", "hello.txt/x"] {
        for request in [
            get(&format!("{base}/{other}")),
            propfind(&format!("{base}/{other}"), "1"),
        ] {
            assert_eq!(
                request.send(&app.public).await.status,
                StatusCode::NOT_FOUND,
                "{other}"
            );
        }
    }

    // A share of a whole mount is named after the mount.
    let (token, _) = app.dav_share("", true, |_| {}).await;
    let res = propfind(&format!("/dav/{token}/"), "1")
        .send(&app.public)
        .await;
    let xml = res.text();
    assert!(xml.contains("<D:displayname>files</D:displayname>"));
    assert!(hrefs(&xml).contains(&format!("/dav/{token}/hello.txt")));
    assert!(hrefs(&xml).contains(&format!("/dav/{token}/docs/")));
}

#[tokio::test]
async fn nothing_can_be_changed() {
    let app = TestApp::new().await;
    let (token, _) = app.dav_share("docs", true, |_| {}).await;
    for method in [
        "PUT",
        "DELETE",
        "MKCOL",
        "PROPPATCH",
        "MOVE",
        "COPY",
        "LOCK",
        "POST",
    ] {
        for path in ["", "a.txt", "new.txt"] {
            let res = req(
                Method::from_bytes(method.as_bytes()).unwrap(),
                &format!("/dav/{token}/{path}"),
            )
            .header("destination", &format!("/dav/{token}/moved.txt"))
            .body("changed")
            .send(&app.public)
            .await;
            assert_eq!(
                res.status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
            assert_eq!(res.header("allow"), "OPTIONS, GET, HEAD, PROPFIND");
        }
    }
    assert_eq!(
        std::fs::read_to_string(app.path("files/docs/a.txt")).unwrap(),
        "alpha"
    );
    assert!(!app.path("files/docs/new.txt").exists());

    let options = req(Method::OPTIONS, &format!("/dav/{token}/"))
        .send(&app.public)
        .await;
    assert_eq!(options.status, StatusCode::OK);
    assert_eq!(options.header("dav"), "1");
    assert_eq!(options.header("allow"), "OPTIONS, GET, HEAD, PROPFIND");

    // Upload shares are not reachable through WebDAV at all, even though
    // their mount is writable, and whatever is stored for them.
    let (drop, _) = app
        .drop_share("team", |s| s.deliveries = vec!["webdav".into()])
        .await;
    for request in [
        propfind(&format!("/dav/{drop}/"), "1"),
        get(&format!("/dav/{drop}/x.txt")),
    ] {
        assert_eq!(
            request.send(&app.public).await.status,
            StatusCode::NOT_FOUND
        );
    }
    let put = req(Method::PUT, &format!("/dav/{drop}/x.txt"))
        .body("data")
        .send(&app.public)
        .await;
    assert_eq!(put.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(!app.path("inbox/team/x.txt").exists());
}

#[tokio::test]
async fn dead_links_are_dead_here_too() {
    let app = TestApp::new().await;
    let unknown = fileport_server::security::crypto::random_token();
    let (revoked, _) = app
        .dav_share("docs", true, |s| s.revoked_at = Some(now() - 1))
        .await;
    let (expired, _) = app
        .dav_share("docs", true, |s| s.expires_at = Some(now() - 1))
        .await;
    let (used_up, _) = app
        .dav_share("docs", true, |s| {
            s.max_downloads = Some(2);
            s.download_count = 2;
        })
        .await;
    for token in [unknown.as_str(), "short", &revoked, &expired, &used_up] {
        for request in [
            propfind(&format!("/dav/{token}/"), "1"),
            get(&format!("/dav/{token}/a.txt")),
            req(Method::HEAD, &format!("/dav/{token}/a.txt")),
        ] {
            let res = request.send(&app.public).await;
            assert_eq!(res.status, StatusCode::NOT_FOUND, "{token}");
        }
    }
}

#[tokio::test]
async fn the_password_is_asked_for_with_basic_auth() {
    use base64::Engine;
    let basic = |user: &str, password: &str| {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        format!("Basic {encoded}")
    };

    let app = TestApp::with_config(
        "unlock_attempts_per_client = 3",
        "[delivery.webdav]\nenabled = true",
    )
    .await;
    let hash = app.state.passwords.hash("open sesame").await.unwrap();
    let (token, id) = app
        .dav_share("docs", true, |s| s.password_hash = Some(hash.clone()))
        .await;
    let base = format!("/dav/{token}");
    let actions = || async {
        let mut actions: Vec<String> = app
            .state
            .db
            .list_audit(Some(&id), None, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|e| format!("{} {}", e.action, e.detail))
            .collect();
        actions.sort();
        actions
    };

    // Without a password nothing is revealed.
    for request in [
        propfind(&format!("{base}/"), "1"),
        get(&format!("{base}/a.txt")),
    ] {
        let res = request.send(&app.public).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        assert!(res.header("www-authenticate").starts_with("Basic realm="));
        assert!(!res.text().contains("a.txt") && !res.text().contains("alpha"));
    }
    assert!(actions().await.is_empty());

    let wrong = propfind(&format!("{base}/"), "1")
        .header("authorization", &basic("x", "nope"))
        .send(&app.public)
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(actions().await, ["share.unlock_failed webdav"]);

    // The user name does not matter.
    for user in ["", "anyone"] {
        let auth = basic(user, "open sesame");
        let list = propfind(&format!("{base}/"), "1")
            .header("authorization", &auth)
            .send(&app.public)
            .await;
        assert_eq!(list.status, StatusCode::MULTI_STATUS);
        let file = get(&format!("{base}/a.txt"))
            .header("authorization", &auth)
            .send(&app.public)
            .await;
        assert_eq!(file.text(), "alpha");
    }
    // The password was checked (and logged) once, not for every request.
    assert_eq!(
        actions().await,
        [
            "share.download webdav",
            "share.unlock_failed webdav",
            "share.unlocked webdav"
        ]
    );

    // Guessing is limited like on the web page; the right password still
    // works for those who already used it.
    for _ in 0..2 {
        let res = propfind(&format!("{base}/"), "1")
            .header("authorization", &basic("x", "guess"))
            .send(&app.public)
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let blocked = propfind(&format!("{base}/"), "1")
        .header("authorization", &basic("x", "another guess"))
        .send(&app.public)
        .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    let known = propfind(&format!("{base}/"), "1")
        .header("authorization", &basic("x", "open sesame"))
        .send(&app.public)
        .await;
    assert_eq!(known.status, StatusCode::MULTI_STATUS);

    // Changing the password locks everyone out again.
    let new_hash = app.state.passwords.hash("new password").await.unwrap();
    let mut settings = settings_of(&app, &id).await;
    settings.password_hash = Some(new_hash);
    assert!(app.state.db.update_share(&id, &settings).await.unwrap());
    let old = propfind(&format!("{base}/"), "1")
        .header("authorization", &basic("x", "open sesame"))
        .peer("203.0.113.77:1")
        .send(&app.public)
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn one_client_is_one_download() {
    let app = TestApp::new().await;
    let (token, id) = app
        .dav_share("docs", true, |s| s.max_downloads = Some(2))
        .await;
    let base = format!("/dav/{token}");
    let first = "198.51.100.10:1";
    let second = "198.51.100.20:1";
    let third = "198.51.100.30:1";

    // A whole folder, fetched file by file (also in parallel), counts once.
    let (a, b, c) = tokio::join!(
        get(&format!("{base}/a.txt")).peer(first).send(&app.public),
        get(&format!("{base}/deep/b.bin"))
            .peer(first)
            .send(&app.public),
        get(&format!("{base}/a.txt"))
            .header("range", "bytes=1-")
            .peer(first)
            .send(&app.public),
    );
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(b.status, StatusCode::OK);
    assert_eq!(c.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(download_count(&app, &id).await, 1);

    let res = get(&format!("{base}/a.txt"))
        .peer(second)
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(download_count(&app, &id).await, 2);

    // Used up: a new client gets nothing ...
    for request in [
        propfind(&format!("{base}/"), "1").peer(third),
        get(&format!("{base}/a.txt")).peer(third),
    ] {
        assert_eq!(
            request.send(&app.public).await.status,
            StatusCode::NOT_FOUND
        );
    }
    // ... while those that were counted can finish.
    for peer in [first, second] {
        let list = propfind(&format!("{base}/"), "1")
            .peer(peer)
            .send(&app.public)
            .await;
        assert_eq!(list.status, StatusCode::MULTI_STATUS);
        let file = get(&format!("{base}/deep/b.bin"))
            .peer(peer)
            .send(&app.public)
            .await;
        assert_eq!(file.status, StatusCode::OK);
    }
    assert_eq!(download_count(&app, &id).await, 2);
    // The web page is closed as well.
    assert_eq!(
        get(&format!("/s/{token}")).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );

    let audit = app.state.db.list_audit(Some(&id), None, 100).await.unwrap();
    let downloads: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "share.download")
        .map(|e| (e.ip.as_str(), e.detail.as_str()))
        .collect();
    assert_eq!(downloads.len(), 2);
    assert!(downloads.contains(&("198.51.100.10", "webdav")));
    assert!(downloads.contains(&("198.51.100.20", "webdav")));
}

/// The share page tells visitors how to use the share through WebDAV, and
/// only those who may see the share.
#[tokio::test]
async fn the_share_page_tells_visitors_the_address() {
    let app = TestApp::new().await;
    let address = |token: &str| format!("{PUBLIC_URL}/dav/{token}/");

    // Folder and file pages, in the visitor's language.
    let (folder, _) = app.dav_share("docs", true, |_| {}).await;
    let page = get(&format!("/s/{folder}")).send(&app.public).await.text();
    assert!(page.contains(&format!("value=\"{}\"", address(&folder))));
    assert!(page.contains(&format!(
        "rclone sync :webdav: ./target --webdav-url {}",
        address(&folder)
    )));
    assert!(!page.contains("--webdav-user"));
    // The address is that of the share, also on the page of a subfolder.
    let deep = get(&format!("/s/{folder}?path=deep"))
        .send(&app.public)
        .await
        .text();
    assert!(deep.contains(&format!("value=\"{}\"", address(&folder))));
    let german = get(&format!("/s/{folder}"))
        .header("accept-language", "de")
        .send(&app.public)
        .await
        .text();
    assert!(german.contains("WebDAV-Adresse") && german.contains("./ziel"));
    let (file, _) = app.dav_share("hello.txt", false, |_| {}).await;
    let page = get(&format!("/s/{file}")).send(&app.public).await.text();
    assert!(page.contains(&address(&file)));

    // A protected share shows it after the password, with the sign-in hint.
    let hash = app.state.passwords.hash("open sesame").await.unwrap();
    let (locked, _) = app
        .dav_share("docs", true, |s| s.password_hash = Some(hash))
        .await;
    let before = get(&format!("/s/{locked}")).send(&app.public).await;
    assert!(!before.text().contains("/dav/"));
    let unlocked = req(Method::POST, &format!("/s/{locked}/unlock"))
        .form("password=open+sesame")
        .send(&app.public)
        .await;
    let cookie = unlocked.cookies();
    let page = get(&format!("/s/{locked}"))
        .cookie(&cookie)
        .send(&app.public)
        .await
        .text();
    assert!(page.contains(&address(&locked)) && page.contains("--webdav-user"));
}
