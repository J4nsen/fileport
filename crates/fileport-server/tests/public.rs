//! Behaviour of the public listener as seen by a visitor.

mod common;

use std::fs;
use std::io::{Cursor, Read};

use axum::http::{Method, StatusCode};
use common::{TestApp, get, req};
use fileport_server::db::ShareKind;
use fileport_server::state::AppState;
use fileport_server::util::now;

#[tokio::test]
async fn unknown_links_and_foreign_routes_are_not_found() {
    let app = TestApp::new().await;
    let unknown = fileport_server::security::crypto::random_token();
    for uri in [
        "/".to_owned(),
        "/s/short".to_owned(),
        format!("/s/{unknown}"),
        format!("/s/{unknown}/dl/hello.txt"),
        format!("/s/{unknown}/zip"),
        // Admin functionality does not exist on this listener.
        "/api/me".to_owned(),
        "/api/shares".to_owned(),
        "/auth/login".to_owned(),
        "/healthz".to_owned(),
        "/metrics".to_owned(),
    ] {
        let res = get(&uri).send(&app.public).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{uri}");
        assert!(res.text().contains("Link not available"), "{uri}");
    }
    let res = get(&format!("/s/{unknown}"))
        .header("accept-language", "de-DE,de;q=0.9")
        .send(&app.public)
        .await;
    assert!(res.text().contains("Link nicht verfügbar"));
}

#[tokio::test]
async fn security_headers_are_always_present() {
    let app = TestApp::new().await;
    let (token, _) = app.file_share("hello.txt").await;
    for uri in [
        "/nope".to_owned(),
        format!("/s/{token}"),
        format!("/s/{token}/dl/hello.txt"),
    ] {
        let res = get(&uri).send(&app.public).await;
        assert!(
            res.header("content-security-policy")
                .starts_with("default-src 'none'"),
            "{uri}"
        );
        assert_eq!(res.header("x-content-type-options"), "nosniff", "{uri}");
        assert_eq!(res.header("referrer-policy"), "no-referrer", "{uri}");
        assert_eq!(res.header("x-frame-options"), "DENY", "{uri}");
        assert_eq!(res.header("cache-control"), "no-store", "{uri}");
        assert!(
            res.header("strict-transport-security").contains("max-age"),
            "{uri}"
        );
    }
    let css = get("/assets/share.css").send(&app.public).await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.header("cache-control").contains("immutable"));
    assert_eq!(
        get("/assets/other").send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn file_share_downloads_with_ranges() {
    let app = TestApp::new().await;
    let (token, id) = app.file_share("hello.txt").await;

    let page = get(&format!("/s/{token}")).send(&app.public).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("hello.txt"));
    assert!(page.text().contains(&format!("/s/{token}/dl/hello.txt")));

    let url = format!("/s/{token}/dl/hello.txt");
    let res = get(&url).send(&app.public).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.bytes(), b"hello world");
    // Content is never rendered in the share origin.
    assert_eq!(res.header("content-type"), "application/octet-stream");
    assert!(
        res.header("content-disposition")
            .starts_with("attachment; filename=\"hello.txt\"")
    );
    assert_eq!(res.header("content-length"), "11");
    assert_eq!(res.header("accept-ranges"), "bytes");
    let etag = res.header("etag").to_owned();

    let part = get(&url)
        .header("range", "bytes=6-")
        .send(&app.public)
        .await;
    assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.bytes(), b"world");
    assert_eq!(part.header("content-range"), "bytes 6-10/11");

    let part = get(&url)
        .header("range", "bytes=0-4")
        .header("if-range", &etag)
        .send(&app.public)
        .await;
    assert_eq!(part.bytes(), b"hello");
    // The file changed since the client saw it: send everything.
    let full = get(&url)
        .header("range", "bytes=6-")
        .header("if-range", "W/\"other\"")
        .send(&app.public)
        .await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(full.bytes(), b"hello world");

    let bad = get(&url)
        .header("range", "bytes=50-")
        .send(&app.public)
        .await;
    assert_eq!(bad.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(bad.header("content-range"), "bytes */11");

    let before = app
        .state
        .db
        .share_by_id(&id)
        .await
        .unwrap()
        .unwrap()
        .download_count;
    let head = req(Method::HEAD, &url).send(&app.public).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("content-length"), "11");
    assert!(head.bytes().is_empty());
    let after = app
        .state
        .db
        .share_by_id(&id)
        .await
        .unwrap()
        .unwrap()
        .download_count;
    assert_eq!(before, after, "HEAD must not count as a download");

    // A file share exposes exactly one name.
    for other in ["docs/a.txt", "other.txt", "hello.txt/x", "..%2Fhello.txt"] {
        let res = get(&format!("/s/{token}/dl/{other}"))
            .send(&app.public)
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{other}");
    }
    assert_eq!(
        get(&format!("/s/{token}/zip"))
            .send(&app.public)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&format!("/s/{token}?p=docs"))
            .send(&app.public)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn folder_share_lists_and_confines() {
    let app = TestApp::new().await;
    let (token, _) = app.dir_share("docs").await;

    let page = get(&format!("/s/{token}")).send(&app.public).await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("a.txt") && html.contains("deep"));
    assert!(!html.contains(".secret"), "hidden files are not listed");
    // Names are escaped in HTML and encoded in URLs.
    assert!(
        html.contains("Ünï cödé &#38; &#60;b&#62;.txt")
            || html.contains("Ünï cödé &amp; &lt;b&gt;.txt")
    );
    assert!(!html.contains("<b>.txt"));
    assert!(html.contains("dl/%C3%9Cn%C3%AF%20c%C3%B6d%C3%A9%20%26%20%3Cb%3E.txt"));

    let sub = get(&format!("/s/{token}?p=deep")).send(&app.public).await;
    assert!(sub.text().contains("b.bin"));

    let res = get(&format!("/s/{token}/dl/a.txt")).send(&app.public).await;
    assert_eq!(res.bytes(), b"alpha");
    let res = get(&format!("/s/{token}/dl/deep/b.bin"))
        .send(&app.public)
        .await;
    assert_eq!(res.bytes().len(), 100_000);
    let res = get(&format!(
        "/s/{token}/dl/%C3%9Cn%C3%AF%20c%C3%B6d%C3%A9%20%26%20%3Cb%3E.txt"
    ))
    .send(&app.public)
    .await;
    assert_eq!(res.bytes(), b"unicode");
    assert!(
        res.header("content-disposition")
            .contains("filename*=UTF-8''%C3%9Cn")
    );

    // Nothing outside the shared folder is reachable.
    for path in [
        "dl/..%2Fhello.txt",
        "dl/%2E%2E/hello.txt",
        "dl/deep/..%2F..%2F..%2Foutside.txt",
        "dl/%2Fetc%2Fpasswd",
        "dl/.secret",
        "dl/deep",
        "dl/missing.txt",
        "?p=..",
        "?p=..%2F",
        "?p=%2Fetc",
        "?p=deep%2F..%2F..",
        "?p=missing",
        "zip?p=..",
    ] {
        let res = get(&format!("/s/{token}/{path}").replace("/?", "?"))
            .send(&app.public)
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{path}");
        assert!(!res.text().contains("outside the mount"), "{path}");
    }
}

#[tokio::test]
async fn folder_archive_is_complete_and_sized() {
    let app = TestApp::new().await;
    let (token, id) = app.dir_share("docs").await;
    let res = get(&format!("/s/{token}/zip")).send(&app.public).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.header("content-type"), "application/zip");
    assert!(res.header("content-disposition").contains("docs.zip"));
    let bytes = res.bytes().to_vec();
    assert_eq!(res.header("content-length"), bytes.len().to_string());

    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    let mut names: Vec<String> = archive
        .file_names()
        .map(|n| n.unwrap().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "docs/",
            "docs/a.txt",
            "docs/deep/",
            "docs/deep/b.bin",
            "docs/Ünï cödé & <b>.txt"
        ]
    );
    let mut content = Vec::new();
    archive
        .by_name("docs/deep/b.bin")
        .unwrap()
        .read_to_end(&mut content)
        .unwrap();
    assert_eq!(content, vec![7u8; 100_000]);

    let sub = get(&format!("/s/{token}/zip?p=deep"))
        .send(&app.public)
        .await;
    let archive = zip::ZipArchive::new(Cursor::new(sub.bytes())).unwrap();
    assert_eq!(archive.len(), 2);
    assert!(sub.header("content-disposition").contains("deep.zip"));

    assert_eq!(
        app.state
            .db
            .share_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .download_count,
        2
    );
}

#[tokio::test]
async fn oversized_folders_cannot_be_archived() {
    let app = TestApp::with_limits("archive_max_entries = 3").await;
    let (token, id) = app.dir_share("docs").await;
    let res = get(&format!("/s/{token}/zip")).send(&app.public).await;
    // Not 413: nothing is wrong with the size of the request.
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.header("x-fileport-error"), "archive_too_many_files");
    assert!(res.text().contains("more than 3 entries"), "{}", res.text());
    assert_eq!(
        app.state
            .db
            .share_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .download_count,
        0
    );
    // A smaller sub-folder still works.
    assert_eq!(
        get(&format!("/s/{token}/zip?p=deep"))
            .send(&app.public)
            .await
            .status,
        StatusCode::OK
    );

    let app = TestApp::with_limits("archive_max_bytes = 2048").await;
    let (token, _) = app.dir_share("docs").await;
    let res = get(&format!("/s/{token}/zip")).send(&app.public).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.header("x-fileport-error"), "archive_too_large");
    assert!(res.text().contains("larger than 2.0 KB"), "{}", res.text());
    let german = get(&format!("/s/{token}/zip"))
        .header("accept-language", "de")
        .send(&app.public)
        .await;
    assert!(
        german.text().contains("größer als 2,0 KB"),
        "{}",
        german.text()
    );
}

/// The archive of the `docs` folder and the headers it was sent with.
async fn docs_archive(app: &TestApp, token: &str) -> (Vec<u8>, String) {
    let res = get(&format!("/s/{token}/zip")).send(&app.public).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.header("accept-ranges"), "bytes");
    let etag = res.header("etag").to_owned();
    assert!(etag.starts_with('"') && etag.len() > 10, "{etag}");
    (res.bytes().to_vec(), etag)
}

#[tokio::test]
async fn archives_can_be_resumed() {
    let app = TestApp::new().await;
    let (token, _) = app.dir_share("docs").await;
    let url = format!("/s/{token}/zip");
    let (full, etag) = docs_archive(&app, &token).await;
    let total = full.len();
    assert!(total > 100_000);

    // Anywhere: in headers, in file data, in the directory at the end.
    let starts = (1..total)
        .step_by(7_919)
        .chain([29, 30, 100, total - 200, total - 22, total - 1]);
    for start in starts {
        let res = get(&url)
            .header("range", &format!("bytes={start}-"))
            .send(&app.public)
            .await;
        assert_eq!(res.status, StatusCode::PARTIAL_CONTENT, "{start}");
        assert_eq!(
            res.header("content-range"),
            format!("bytes {start}-{}/{total}", total - 1)
        );
        assert_eq!(res.header("content-length"), (total - start).to_string());
        assert_eq!(res.header("etag"), etag);
        assert!(res.bytes() == &full[start..], "resumed at {start}");
    }

    // A piece from the middle and the last bytes.
    for (range, expected) in [
        ("bytes=0-0", &full[..1]),
        ("bytes=10-109", &full[10..110]),
        ("bytes=50000-50999", &full[50_000..51_000]),
        ("bytes=-1000", &full[total - 1000..]),
    ] {
        let res = get(&url).header("range", range).send(&app.public).await;
        assert_eq!(res.status, StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(res.header("content-length"), expected.len().to_string());
        assert!(res.bytes() == expected, "{range}");
    }

    // Beyond the end.
    let res = get(&url)
        .header("range", &format!("bytes={total}-"))
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(res.header("content-range"), format!("bytes */{total}"));

    // `If-Range` protects against continuing with a different archive.
    let res = get(&url)
        .header("range", "bytes=1000-")
        .header("if-range", &etag)
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::PARTIAL_CONTENT);
    fs::write(app.path("files/docs/a.txt"), "alpha, changed").unwrap();
    let res = get(&url)
        .header("range", "bytes=1000-")
        .header("if-range", &etag)
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_ne!(res.header("etag"), etag);
    assert_eq!(res.header("content-range"), "");
    let mut archive = zip::ZipArchive::new(Cursor::new(res.bytes())).unwrap();
    let mut content = String::new();
    archive
        .by_name("docs/a.txt")
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "alpha, changed");

    let head = req(Method::HEAD, &url).send(&app.public).await;
    assert_eq!(head.header("accept-ranges"), "bytes");
}

/// Resuming on a replica that has not produced the archive before: the
/// checksums of the files that are not sent again have to be computed.
#[tokio::test]
async fn archives_can_be_resumed_without_cached_checksums() {
    for range in [
        "bytes=40-",
        "bytes=150-",
        "bytes=60000-",
        "bytes=-250",
        "bytes=-30",
        "bytes=-1",
        "bytes=60000-60999",
    ] {
        let app = TestApp::new().await;
        fs::write(app.path("files/docs/zz.bin"), vec![9u8; 3_000_000]).unwrap();
        let (token, _) = app.dir_share("docs").await;
        let part = get(&format!("/s/{token}/zip"))
            .header("range", range)
            .send(&app.public)
            .await;
        assert_eq!(part.status, StatusCode::PARTIAL_CONTENT, "{range}");
        let (full, _) = docs_archive(&app, &token).await;

        let content_range = part.header("content-range");
        let (start, end) = content_range
            .strip_prefix("bytes ")
            .and_then(|v| v.split_once('/'))
            .and_then(|(span, _)| span.split_once('-'))
            .map(|(a, b)| (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()))
            .unwrap_or_else(|| panic!("{range}: {content_range}"));
        assert!(part.bytes() == &full[start..=end], "{range}");
        zip::ZipArchive::new(Cursor::new(&full)).unwrap();
    }
}

/// Resuming on another replica, or after a restart: the checksums of the
/// files that are not sent again come from the database.
#[tokio::test]
async fn resumed_archives_take_checksums_from_the_database() {
    let app = TestApp::new().await;
    let (token, _) = app.dir_share("docs").await;
    let url = format!("/s/{token}/zip");
    let (full, _) = docs_archive(&app, &token).await;
    app.state.checksums.save(&app.state.db).await;

    // A file that changes without its size or modification time changing
    // is taken for the same file. Only reading it again would tell, so the
    // old checksum in what follows shows that this did not happen.
    let path = app.path("files/docs/deep/b.bin");
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    fs::write(&path, vec![8u8; 100_000]).unwrap();
    let file = fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(modified).unwrap();
    drop(file);

    let directory = full
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("central directory");
    let data = full
        .windows(1000)
        .position(|w| w.iter().all(|b| *b == 7))
        .expect("data of b.bin");
    // Once with b.bin skipped entirely, once from the middle of it on.
    for start in [directory, data + 50_000] {
        // A replica that has not produced the archive: the same database
        // and files, nothing in memory.
        let replica = AppState::new(app.state.config.clone(), None).await.unwrap();
        let public = fileport_server::public::router(replica);
        let part = get(&url)
            .header("range", &format!("bytes={start}-"))
            .send(&public)
            .await;
        assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
        assert!(
            part.bytes()[directory - start..] == full[directory..],
            "from {start}"
        );
    }

    // Where nothing is known about the file, it is read, and the change
    // shows.
    let other = TestApp::new().await;
    fs::write(other.path("files/docs/deep/b.bin"), vec![8u8; 100_000]).unwrap();
    let (token, _) = other.dir_share("docs").await;
    let part = get(&format!("/s/{token}/zip"))
        .header("range", &format!("bytes={directory}-"))
        .send(&other.public)
        .await;
    assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.bytes().len(), full.len() - directory);
    assert!(part.bytes() != &full[directory..]);
}

/// The database keeps checksums for a while after they were last confirmed.
#[tokio::test]
async fn old_checksums_are_removed() {
    let app = TestApp::new().await;
    let db = &app.state.db;
    let ids = ["aa".to_owned(), "bb".to_owned(), "cc".to_owned()];
    let entry = |i: usize, crc| (ids[i].clone(), crc);
    let long_ago = now() - 8 * 86_400;
    db.save_file_checksums(&[entry(0, 1), entry(1, 2), entry(2, u32::MAX)], long_ago)
        .await
        .unwrap();
    // Confirmed, with a new value; twice in one go is no problem either.
    db.save_file_checksums(&[entry(1, 5), entry(1, 5)], now())
        .await
        .unwrap();
    db.save_file_checksums(&[entry(2, u32::MAX)], now() - 6 * 86_400)
        .await
        .unwrap();

    app.state.housekeeping().await;
    let mut left = db.file_checksums(&ids).await.unwrap();
    left.sort();
    assert_eq!(left, [entry(1, 5), entry(2, u32::MAX)]);
    assert!(db.file_checksums(&[]).await.unwrap().is_empty());
}

#[tokio::test]
async fn resuming_an_archive_is_not_counted_again() {
    let app = TestApp::new().await;
    let (token, id) = app
        .share(ShareKind::Download, "files", "docs", true, |s| {
            s.max_downloads = Some(1)
        })
        .await;
    let url = format!("/s/{token}/zip");
    let count = || async {
        app.state
            .db
            .share_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .download_count
    };

    let first = get(&url).send(&app.public).await;
    assert_eq!(first.status, StatusCode::OK);
    let full = first.bytes().to_vec();
    let grant = first.cookies();
    assert!(grant.starts_with("fpg_"));
    assert_eq!(count().await, 1);

    // Used up: nobody else gets anything, not even a part ...
    for range in [None, Some("bytes=5000-")] {
        let mut request = get(&url);
        if let Some(range) = range {
            request = request.header("range", range);
        }
        assert_eq!(
            request.send(&app.public).await.status,
            StatusCode::NOT_FOUND
        );
    }
    // ... but the visitor who was counted can continue,
    let resumed = get(&url)
        .header("range", "bytes=5000-")
        .cookie(&grant)
        .send(&app.public)
        .await;
    assert_eq!(resumed.status, StatusCode::PARTIAL_CONTENT);
    assert!(resumed.bytes() == &full[5000..]);
    assert!(resumed.cookies().is_empty());
    // though not start over.
    for range in [None, Some("bytes=0-")] {
        let mut request = get(&url).cookie(&grant);
        if let Some(range) = range {
            request = request.header("range", range);
        }
        assert_eq!(
            request.send(&app.public).await.status,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(count().await, 1);

    // Without a limit, a part requested by someone unknown counts as a
    // download of its own.
    let (token, id) = app.dir_share("docs").await;
    let url = format!("/s/{token}/zip");
    let part = get(&url)
        .header("range", "bytes=5000-")
        .send(&app.public)
        .await;
    assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
    let grant = part.cookies();
    let again = get(&url)
        .header("range", "bytes=6000-")
        .cookie(&grant)
        .send(&app.public)
        .await;
    assert_eq!(again.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        app.state
            .db
            .share_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .download_count,
        1
    );
}

#[tokio::test]
async fn archive_fails_loudly_when_a_file_shrinks() {
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let app = TestApp::new().await;
    // Large enough that the archive cannot be produced completely before
    // the response head is returned (the pipe holds 256 KiB).
    let big = app.path("files/docs/deep/b.bin");
    fs::write(&big, vec![1u8; 8 * 1024 * 1024]).unwrap();
    fs::write(app.path("files/docs/deep/c.bin"), vec![2u8; 1024 * 1024]).unwrap();
    let (token, _) = app.dir_share("docs/deep").await;

    let mut request = axum::http::Request::builder()
        .uri(format!("/s/{token}/zip"))
        .body(axum::body::Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(fileport_server::state::PeerAddr(
            "198.51.100.7:1".parse().unwrap(),
        ));
    // The head is sent once the folder has been measured ...
    let response = app.public.clone().oneshot(request).await.unwrap();
    let declared: usize = response.headers()["content-length"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(declared > 9 * 1024 * 1024);
    // ... then a file that has not been read yet loses most of its content.
    fs::write(app.path("files/docs/deep/c.bin"), b"short").unwrap();

    // The body must end with an error instead of looking complete.
    let collected = response.into_body().collect().await;
    assert!(
        collected.is_err(),
        "truncated archive was delivered as if complete"
    );
}

#[tokio::test]
async fn expired_and_revoked_links_stop_working() {
    let app = TestApp::new().await;
    let (expired, _) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.expires_at = Some(now() - 1)
        })
        .await;
    let (revoked, _) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.revoked_at = Some(now())
        })
        .await;
    let (future, _) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.expires_at = Some(now() + 60)
        })
        .await;
    let (gone_mount, _) = app
        .share(ShareKind::Download, "nope", "hello.txt", false, |_| {})
        .await;
    for token in [&expired, &revoked, &gone_mount] {
        for suffix in ["", "/dl/hello.txt"] {
            let res = get(&format!("/s/{token}{suffix}")).send(&app.public).await;
            assert_eq!(res.status, StatusCode::NOT_FOUND);
        }
    }
    assert_eq!(
        get(&format!("/s/{future}/dl/hello.txt"))
            .send(&app.public)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn download_limit_is_enforced_but_resume_is_possible() {
    let app = TestApp::new().await;
    let (token, id) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.max_downloads = Some(1)
        })
        .await;
    let url = format!("/s/{token}/dl/hello.txt");
    assert!(
        get(&format!("/s/{token}"))
            .send(&app.public)
            .await
            .text()
            .contains("Downloads left: 1")
    );

    let first = get(&url).send(&app.public).await;
    assert_eq!(first.status, StatusCode::OK);
    let grant = first.cookies();
    assert!(grant.starts_with("fpg_"));

    // Used up: the link is dead for everyone else ...
    assert_eq!(
        get(&url).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&format!("/s/{token}")).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&url)
            .header("range", "bytes=6-")
            .send(&app.public)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // ... but the visitor who was counted can resume an interrupted transfer.
    let resumed = get(&url)
        .header("range", "bytes=6-")
        .cookie(&grant)
        .send(&app.public)
        .await;
    assert_eq!(resumed.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(resumed.bytes(), b"world");
    // Starting over would be a second download.
    assert_eq!(
        get(&url).cookie(&grant).send(&app.public).await.status,
        StatusCode::NOT_FOUND
    );
    // A grant for one share is worthless for another.
    let (other, _) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.max_downloads = Some(1);
            s.download_count = 1;
        })
        .await;
    let forged = grant.replacen(&id, "x", 1);
    for cookie in [&grant, &forged] {
        let res = get(&format!("/s/{other}/dl/hello.txt"))
            .header("range", "bytes=6-")
            .cookie(cookie)
            .send(&app.public)
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        app.state
            .db
            .share_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .download_count,
        1
    );
}

#[tokio::test]
async fn concurrent_downloads_cannot_exceed_the_limit() {
    let app = TestApp::new().await;
    let (token, id) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.max_downloads = Some(3)
        })
        .await;
    let url = format!("/s/{token}/dl/hello.txt");
    let attempts = (0..12).map(|i| {
        let (router, url) = (app.public.clone(), url.clone());
        tokio::spawn(async move {
            get(&url)
                .peer(&format!("198.51.100.{i}:1"))
                .send(&router)
                .await
                .status
        })
    });
    let mut ok = 0;
    for attempt in attempts {
        if attempt.await.unwrap() == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 3);
    assert_eq!(
        app.state
            .db
            .share_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .download_count,
        3
    );
}

#[tokio::test]
async fn password_protection() {
    let app = TestApp::with_limits("unlock_attempts_per_client = 3").await;
    let hash = app.state.passwords.hash("open sesame").await.unwrap();
    let (token, id) = app
        .share(ShareKind::Download, "files", "docs", true, |s| {
            s.password_hash = Some(hash.clone())
        })
        .await;

    let page = get(&format!("/s/{token}")).send(&app.public).await;
    assert_eq!(page.status, StatusCode::UNAUTHORIZED);
    assert!(page.text().contains("type=\"password\""));
    assert!(
        !page.text().contains("a.txt"),
        "nothing is revealed before unlocking"
    );
    for path in ["dl/a.txt", "zip"] {
        let res = get(&format!("/s/{token}/{path}")).send(&app.public).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.header("location"), format!("/s/{token}"));
    }

    let unlock = format!("/s/{token}/unlock");
    let wrong = req(Method::POST, &unlock)
        .form("password=nope")
        .send(&app.public)
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.text().contains("not correct"));
    assert!(wrong.cookies().is_empty());

    let ok = req(Method::POST, &unlock)
        .form("password=open+sesame")
        .send(&app.public)
        .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    let cookie = ok.cookies();
    assert!(cookie.starts_with(&format!("fpu_{id}=")));
    let set_cookie = ok.header("set-cookie");
    assert!(
        set_cookie.contains("HttpOnly")
            && set_cookie.contains("Secure")
            && set_cookie.contains("SameSite=Lax")
    );
    assert!(set_cookie.contains(&format!("Path=/s/{token}")));

    assert!(
        get(&format!("/s/{token}"))
            .cookie(&cookie)
            .send(&app.public)
            .await
            .text()
            .contains("a.txt")
    );
    let res = get(&format!("/s/{token}/dl/a.txt"))
        .cookie(&cookie)
        .send(&app.public)
        .await;
    assert_eq!(res.bytes(), b"alpha");

    // The cookie is bound to this share ...
    let (other, _) = app
        .share(ShareKind::Download, "files", "docs", true, |s| {
            s.password_hash = Some(hash.clone())
        })
        .await;
    let transplanted = cookie.replacen(&id, "x", 1);
    for c in [&cookie, &transplanted] {
        assert_eq!(
            get(&format!("/s/{other}"))
                .cookie(c)
                .send(&app.public)
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    // ... and to the password: changing it locks everyone out again.
    let new_hash = app.state.passwords.hash("another one").await.unwrap();
    let mut share = app.state.db.share_by_id(&id).await.unwrap().unwrap();
    share.password_hash = Some(new_hash);
    let settings = fileport_server::db::ShareSettings {
        label: share.label,
        password_hash: share.password_hash,
        expires_at: None,
        max_downloads: None,
        drop_max_file_bytes: None,
        drop_max_total_bytes: None,
        drop_max_files: None,
        deliveries: Vec::new(),
    };
    app.state.db.update_share(&id, &settings).await.unwrap();
    assert_eq!(
        get(&format!("/s/{token}"))
            .cookie(&cookie)
            .send(&app.public)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn password_guessing_is_throttled() {
    let app =
        TestApp::with_limits("unlock_attempts_per_client = 3\nunlock_attempts_per_share = 5").await;
    let hash = app.state.passwords.hash("open sesame").await.unwrap();
    let (token, _) = app
        .share(ShareKind::Download, "files", "hello.txt", false, |s| {
            s.password_hash = Some(hash)
        })
        .await;
    let unlock = format!("/s/{token}/unlock");
    let attempt = |password: &'static str, peer: &'static str| {
        let (router, unlock) = (app.public.clone(), unlock.clone());
        async move {
            req(Method::POST, &unlock)
                .form(&format!("password={password}"))
                .peer(peer)
                .send(&router)
                .await
                .status
        }
    };
    for _ in 0..3 {
        assert_eq!(
            attempt("wrong", "198.51.100.1:1").await,
            StatusCode::UNAUTHORIZED
        );
    }
    // Locked out, even with the right password.
    assert_eq!(
        attempt("wrong", "198.51.100.1:1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        attempt("open+sesame", "198.51.100.1:1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Other clients are unaffected until the per-share limit is reached.
    assert_eq!(
        attempt("wrong", "198.51.100.2:1").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt("wrong", "198.51.100.3:1").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt("open+sesame", "198.51.100.4:1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn requests_are_rate_limited_per_client() {
    let app = TestApp::with_limits("requests_per_second = 1\nrequests_burst = 4").await;
    let mut limited = 0;
    for _ in 0..10 {
        if get("/nope").send(&app.public).await.status == StatusCode::TOO_MANY_REQUESTS {
            limited += 1;
        }
    }
    assert!(limited >= 4, "limited {limited} of 10");
    // Another client is not affected ...
    assert_eq!(
        get("/nope")
            .peer("203.0.113.9:1")
            .send(&app.public)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // ... and X-Forwarded-For only counts when it comes from a trusted proxy.
    let spoofed = get("/nope")
        .header("x-forwarded-for", "203.0.113.50")
        .send(&app.public)
        .await;
    assert_eq!(spoofed.status, StatusCode::TOO_MANY_REQUESTS);
    let proxied = get("/nope")
        .peer("10.1.2.3:1")
        .header("x-forwarded-for", "203.0.113.51")
        .send(&app.public)
        .await;
    assert_eq!(proxied.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn drop_share_accepts_uploads_only() {
    let app = TestApp::new().await;
    let (token, id) = app.drop_share("team", |_| {}).await;
    let inbox = app.path("inbox/team");
    fs::write(inbox.join("existing.txt"), "keep me").unwrap();

    let page = get(&format!("/s/{token}")).send(&app.public).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("Upload files"));
    assert!(
        !page.text().contains("existing.txt"),
        "drop shares never list files"
    );

    let put = |name: &str, body: &'static str| {
        req(Method::PUT, &format!("/s/{token}/upload/{name}")).body(body)
    };
    let res = put("report.pdf", "PDF DATA").send(&app.public).await;
    assert_eq!(res.status, StatusCode::CREATED);
    assert_eq!(res.header("x-fileport-name"), "report.pdf");
    assert_eq!(
        fs::read_to_string(inbox.join("report.pdf")).unwrap(),
        "PDF DATA"
    );

    // Existing files are never overwritten.
    let res = put("existing.txt", "new").send(&app.public).await;
    assert_eq!(res.header("x-fileport-name"), "existing%20%281%29.txt");
    assert_eq!(
        fs::read_to_string(inbox.join("existing.txt")).unwrap(),
        "keep me"
    );
    assert_eq!(
        fs::read_to_string(inbox.join("existing (1).txt")).unwrap(),
        "new"
    );

    for (name, code) in [
        ("..%2Fescape.txt", "bad_name"),
        (".hidden", "bad_name"),
        ("a%5Cb.txt", "bad_name"),
        ("%2Fetc%2Fpasswd", "bad_name"),
        ("con", "bad_name"),
    ] {
        let res = put(name, "x").send(&app.public).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(res.header("x-fileport-error"), code, "{name}");
    }
    assert!(!app.path("inbox/escape.txt").exists());

    // No way to read anything back.
    for path in ["dl/report.pdf", "dl/existing.txt", "zip", "zip?p=."] {
        let res = get(&format!("/s/{token}/{path}")).send(&app.public).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{path}");
    }
    // Browsing parameters are ignored: the page stays the upload form.
    let page = get(&format!("/s/{token}?p=..")).send(&app.public).await;
    assert!(!page.text().contains("existing.txt") && !page.text().contains("report.pdf"));

    let share = app.state.db.share_by_id(&id).await.unwrap().unwrap();
    assert_eq!((share.upload_count, share.upload_bytes), (2, 11));

    // Without a declared length nothing is accepted.
    let res = req(Method::PUT, &format!("/s/{token}/upload/x.txt"))
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::LENGTH_REQUIRED);
    // No temporary files are left behind.
    let leftovers: Vec<_> = fs::read_dir(&inbox)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers.len(), 3, "{leftovers:?}");
}

#[tokio::test]
async fn drop_share_limits() {
    let app = TestApp::new().await;
    let (token, id) = app
        .drop_share("team", |s| {
            s.drop_max_file_bytes = Some(10);
            s.drop_max_total_bytes = Some(15);
            s.drop_max_files = Some(3);
        })
        .await;
    let put = |name: &str, body: &'static str| {
        req(Method::PUT, &format!("/s/{token}/upload/{name}")).body(body)
    };

    let res = put("big.bin", "12345678901").send(&app.public).await;
    assert_eq!(
        (res.status, res.header("x-fileport-error")),
        (StatusCode::PAYLOAD_TOO_LARGE, "too_large")
    );
    assert_eq!(
        put("a.bin", "1234567890").send(&app.public).await.status,
        StatusCode::CREATED
    );
    // 10 of 15 bytes used: six more do not fit, five do.
    let res = put("b.bin", "123456").send(&app.public).await;
    assert_eq!(
        (res.status, res.header("x-fileport-error")),
        (StatusCode::PAYLOAD_TOO_LARGE, "quota")
    );
    assert_eq!(
        put("b.bin", "12345").send(&app.public).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        put("c.bin", "").send(&app.public).await.status,
        StatusCode::CREATED
    );
    // Three files stored: the count limit is reached.
    let res = put("d.bin", "").send(&app.public).await;
    assert_eq!(res.header("x-fileport-error"), "quota");

    let share = app.state.db.share_by_id(&id).await.unwrap().unwrap();
    assert_eq!((share.upload_count, share.upload_bytes), (3, 15));
    assert!(!app.path("inbox/team/big.bin").exists());
    assert!(!app.path("inbox/team/d.bin").exists());

    // A body that does not match its declared length is discarded and the
    // reserved quota is released.
    let (token, id) = app.drop_share("team", |s| s.drop_max_files = Some(1)).await;
    let res = req(Method::PUT, &format!("/s/{token}/upload/short.bin"))
        .body_declaring(b"abc", 10)
        .send(&app.public)
        .await;
    assert_ne!(res.status, StatusCode::CREATED);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let share = app.state.db.share_by_id(&id).await.unwrap().unwrap();
    assert_eq!((share.upload_count, share.upload_bytes), (0, 0));
    assert!(!app.path("inbox/team/short.bin").exists());
}

#[tokio::test]
async fn uploads_need_a_writable_drop_share() {
    let app = TestApp::new().await;
    // A download share never accepts uploads, even on a writable mount.
    let (download, _) = app
        .share(ShareKind::Download, "inbox", "team", true, |_| {})
        .await;
    let res = req(Method::PUT, &format!("/s/{download}/upload/x.txt"))
        .body("x")
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // A drop share on a read-only mount is dead.
    let (readonly, _) = app
        .share(ShareKind::Drop, "files", "docs", true, |_| {})
        .await;
    assert_eq!(
        get(&format!("/s/{readonly}"))
            .send(&app.public)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let res = req(Method::PUT, &format!("/s/{readonly}/upload/x.txt"))
        .body("x")
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert!(!app.path("files/docs/x.txt").exists());
    assert!(!app.path("inbox/team/x.txt").exists());
}

#[tokio::test]
async fn form_upload_without_javascript() {
    let app = TestApp::new().await;
    let (token, id) = app.drop_share("team", |_| {}).await;
    let boundary = "----fileporttest";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"one.txt\"\r\n\
         Content-Type: text/plain\r\n\r\nfirst\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"C:\\\\Users\\\\x\\\\two.txt\"\r\n\r\nsecond!\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"\"\r\n\r\n\r\n\
         --{boundary}--\r\n"
    );
    let res = req(Method::POST, &format!("/s/{token}/upload"))
        .header(
            "content-type",
            &format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send(&app.public)
        .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(res.header("location"), format!("/s/{token}?uploaded=2"));
    assert_eq!(
        fs::read_to_string(app.path("inbox/team/one.txt")).unwrap(),
        "first"
    );
    assert_eq!(
        fs::read_to_string(app.path("inbox/team/two.txt")).unwrap(),
        "second!"
    );
    let share = app.state.db.share_by_id(&id).await.unwrap().unwrap();
    assert_eq!((share.upload_count, share.upload_bytes), (2, 12));
    let page = get(&format!("/s/{token}?uploaded=2"))
        .send(&app.public)
        .await;
    assert!(page.text().contains("2 files were uploaded."));
}
