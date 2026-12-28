//! What the metrics endpoint reports.
//!
//! The recorder is installed once per process, so this is a single test in
//! a test binary of its own.

mod common;

use axum::http::{Method, StatusCode};
use common::{TestApp, get, req};
use fileport_server::db::ShareKind;
use fileport_server::util::now;

/// The value of the sample of `name` that carries all of `labels`.
fn sample(text: &str, name: &str, labels: &[&str]) -> Option<f64> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .find(|line| {
            let series = line.rsplit_once(' ').map_or("", |(series, _)| series);
            let (metric, rest) = series.split_once('{').unwrap_or((series, ""));
            metric == name && labels.iter().all(|label| rest.contains(label))
        })
        .and_then(|line| line.rsplit_once(' ')?.1.parse().ok())
}

#[tokio::test]
async fn metrics_report_what_the_server_does() {
    let metrics = fileport_server::ops::install_metrics().unwrap();
    let app = TestApp::with_metrics(metrics).await;

    // One share in every status, and a drop share.
    let (token, _) = app.file_share("hello.txt").await;
    let download = |edit: fn(&mut fileport_server::db::Share)| {
        app.share(ShareKind::Download, "files", "hello.txt", false, edit)
    };
    download(|s| s.expires_at = Some(now() - 10)).await;
    download(|s| {
        s.max_downloads = Some(2);
        s.download_count = 2;
    })
    .await;
    download(|s| {
        // Revoked wins over everything else.
        s.revoked_at = Some(now() - 5);
        s.expires_at = Some(now() - 10);
    })
    .await;
    download(|s| s.revoked_at = Some(now() - 5)).await;
    let (drop, _) = app
        .drop_share("team", |s| {
            // A download limit means nothing for a drop share.
            s.max_downloads = Some(0);
            s.drop_max_file_bytes = Some(4);
        })
        .await;

    // The database counts the statuses like `Share::status` decides them.
    let at = now();
    let shares = app.state.db.list_shares(100).await.unwrap();
    let counts = app.state.db.count_shares(at).await.unwrap();
    assert_eq!(counts.iter().map(|(_, _, n)| n).sum::<u64>(), 6);
    for (kind, status, n) in counts {
        let expected = shares
            .iter()
            .filter(|s| s.kind == kind && s.status(at) == status)
            .count() as u64;
        assert_eq!(n, expected, "{kind:?} {status:?}");
    }

    let res = get(&format!("/s/{token}/dl/hello.txt"))
        .send(&app.public)
        .await;
    assert_eq!(res.text(), "hello world");
    let put = |name: &str, body: &'static str| {
        req(Method::PUT, &format!("/s/{drop}/upload/{name}")).body(body)
    };
    assert_eq!(
        put("ok.txt", "1234").send(&app.public).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        put("big.txt", "12345").send(&app.public).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let res = get("/metrics").send(&app.ops).await;
    assert_eq!(res.status, StatusCode::OK);
    let text = res.text();
    let value = |name: &str, labels: &[&str]| {
        sample(&text, name, labels).unwrap_or_else(|| panic!("no {name} {labels:?} in\n{text}"))
    };

    assert_eq!(
        value("fileport_build_info", &[env!("CARGO_PKG_VERSION")]),
        1.0
    );
    for (kind, status, shares) in [
        ("download", "active", 1.0),
        ("download", "expired", 1.0),
        ("download", "exhausted", 1.0),
        ("download", "revoked", 2.0),
        ("drop", "active", 1.0),
        // Reported although there is none.
        ("drop", "revoked", 0.0),
    ] {
        let labels = [format!("kind=\"{kind}\""), format!("status=\"{status}\"")];
        assert_eq!(
            value("fileport_shares", &[&labels[0], &labels[1]]),
            shares,
            "{kind} {status}"
        );
    }

    assert_eq!(value("fileport_downloads_total", &["kind=\"file\""]), 1.0);
    assert_eq!(value("fileport_sent_bytes_total", &["kind=\"file\""]), 11.0);
    // The download is over.
    assert_eq!(value("fileport_downloads_active", &["kind=\"file\""]), 0.0);
    assert_eq!(value("fileport_uploads_total", &[]), 1.0);
    assert_eq!(value("fileport_received_bytes_total", &[]), 4.0);
    assert_eq!(
        value("fileport_uploads_rejected_total", &["reason=\"too_large\""]),
        1.0
    );

    let public = "listener=\"public\"";
    assert_eq!(
        value("fileport_http_requests_total", &[public, "status=\"200\""]),
        1.0
    );
    assert_eq!(value("fileport_http_requests_in_flight", &[public]), 0.0);
    // Durations are counted in buckets, which can be added up over replicas.
    assert_eq!(
        value(
            "fileport_http_request_duration_seconds_bucket",
            &[public, "le=\"+Inf\""]
        ),
        3.0
    );
    assert!(text.contains("# TYPE fileport_http_request_duration_seconds histogram"));
    assert!(text.contains("# HELP fileport_shares "));
    #[cfg(target_os = "linux")]
    assert!(value("process_resident_memory_bytes", &[]) > 0.0);

    // Only the ops listener serves them.
    for router in [&app.public, &app.admin] {
        let res = get("/metrics").send(router).await;
        assert!(!res.text().contains("fileport_build_info"));
    }
}
