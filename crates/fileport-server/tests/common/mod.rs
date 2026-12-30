//! Test harness: a complete application on temporary storage, driven
//! through its routers without opening sockets.
#![allow(dead_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use fileport_server::config::Config;
use fileport_server::db::{LoginMethod, Session, Share, ShareKind};
use fileport_server::security::crypto::{random_token, sha256_hex};
use fileport_server::state::{AppState, PeerAddr};
use fileport_server::util::now;
use http_body_util::BodyExt;
use metrics_exporter_prometheus::PrometheusHandle;
use tempfile::TempDir;
use tower::ServiceExt;

pub const ADMIN_URL: &str = "https://admin.test";
pub const PUBLIC_URL: &str = "https://share.test";

/// The local user of [`TestApp::with_local_user`] and their password.
pub const LOCAL_USER: &str = "ada";
pub const LOCAL_PASSWORD: &str = "correct horse battery";
const LOCAL_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$4fYRFBjy1/9B6WytdepKKA$cG4kbrAfud376/wXHEe3aDDv5H5UthOL9iCoYws4C2Q";
const OIDC: &str = r#"
    [oidc]
    issuer = "http://127.0.0.1:9"
    client_id = "fileport"
    client_secret = "secret"
    allowed_groups = ["admins"]
"#;

pub struct TestApp {
    pub state: AppState,
    pub public: Router,
    pub admin: Router,
    pub ops: Router,
    pub dir: TempDir,
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// `Err` if the body stream failed before completing.
    pub body: Result<Vec<u8>, String>,
}

impl TestResponse {
    pub fn bytes(&self) -> &[u8] {
        self.body.as_ref().expect("body stream failed")
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(self.bytes()).expect("JSON body")
    }
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap())
            .unwrap_or("")
    }
    /// `name=value` pairs of all `Set-Cookie` headers, ready to send back.
    pub fn cookies(&self) -> String {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()?.split(';').next())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// A request under construction.
pub struct Req {
    builder: axum::http::request::Builder,
    body: Body,
    peer: SocketAddr,
}

pub fn req(method: Method, uri: &str) -> Req {
    Req {
        builder: Request::builder().method(method).uri(uri),
        body: Body::empty(),
        peer: "198.51.100.7:40000".parse().unwrap(),
    }
}

pub fn get(uri: &str) -> Req {
    req(Method::GET, uri)
}

impl Req {
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.builder = self.builder.header(name, value);
        self
    }
    pub fn cookie(self, cookies: &str) -> Self {
        self.header("cookie", cookies)
    }
    pub fn peer(mut self, addr: &str) -> Self {
        self.peer = addr.parse().unwrap();
        self
    }
    /// Raw body with a matching `Content-Length`.
    pub fn body(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        let bytes = bytes.into();
        self.builder = self.builder.header("content-length", bytes.len());
        self.body = Body::from(bytes);
        self
    }
    /// Raw body whose `Content-Length` claims a different size.
    pub fn body_declaring(mut self, bytes: &'static [u8], declared: usize) -> Self {
        self.builder = self.builder.header("content-length", declared);
        self.body = Body::from(bytes);
        self
    }
    pub fn form(self, body: &str) -> Self {
        self.header("content-type", "application/x-www-form-urlencoded")
            .body(body.as_bytes())
    }
    /// JSON body with the headers the admin interface sends.
    pub fn json(self, value: serde_json::Value) -> Self {
        self.header("content-type", "application/json")
            .header("origin", ADMIN_URL)
            .header("x-fileport-csrf", "1")
            .body(value.to_string())
    }
    pub async fn send(self, router: &Router) -> TestResponse {
        let mut request = self.builder.body(self.body).unwrap();
        request.extensions_mut().insert(PeerAddr(self.peer));
        let response = router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let body = body
            .collect()
            .await
            .map(|b| b.to_bytes().to_vec())
            .map_err(|e| e.to_string());
        TestResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }
}

impl TestApp {
    pub async fn new() -> TestApp {
        Self::with_limits("").await
    }

    /// On a server that does not offer WebDAV.
    pub async fn without_webdav() -> TestApp {
        Self::with_config("", "[delivery.webdav]\nenabled = false").await
    }

    /// `limits` is the body of the `[limits]` table.
    pub async fn with_limits(limits: &str) -> TestApp {
        Self::with_config(limits, "").await
    }

    /// `limits` is the body of the `[limits]` table, `extra` further
    /// sections of the configuration.
    pub async fn with_config(limits: &str, extra: &str) -> TestApp {
        Self::build(limits, extra, OIDC, None).await
    }

    /// With the metrics endpoint switched on.
    pub async fn with_metrics(metrics: PrometheusHandle) -> TestApp {
        Self::build("", "", OIDC, Some(metrics)).await
    }

    /// With a user that logs in with [`LOCAL_USER`] and [`LOCAL_PASSWORD`],
    /// besides the identity provider or, without `oidc`, instead of it.
    pub async fn with_local_user(limits: &str, oidc: bool) -> TestApp {
        let user = format!(
            "[[auth.local.users]]\nusername = \"{LOCAL_USER}\"\nname = \"Ada Admin\"\n\
             password_hash = \"{LOCAL_PASSWORD_HASH}\""
        );
        Self::build(limits, &user, if oidc { OIDC } else { "" }, None).await
    }

    async fn build(
        limits: &str,
        extra: &str,
        oidc: &str,
        metrics: Option<PrometheusHandle>,
    ) -> TestApp {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("files");
        fs::create_dir_all(root.join("docs/deep")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::create_dir_all(dir.path().join("inbox/team")).unwrap();
        fs::write(root.join("hello.txt"), "hello world").unwrap();
        fs::write(root.join("docs/a.txt"), "alpha").unwrap();
        fs::write(root.join("docs/Ünï cödé & <b>.txt"), "unicode").unwrap();
        fs::write(root.join("docs/deep/b.bin"), vec![7u8; 100_000]).unwrap();
        fs::write(root.join("docs/.secret"), "hidden").unwrap();
        fs::write(dir.path().join("outside.txt"), "outside the mount").unwrap();

        // Set FILEPORT_TEST_DATABASE_URL to run the suite against PostgreSQL.
        let database = match std::env::var("FILEPORT_TEST_DATABASE_URL") {
            Ok(url) => isolated_schema(&url).await,
            Err(_) => format!("sqlite://{}", dir.path().join("test.db").display()),
        };
        let toml = format!(
            r#"
            [server]
            public_url = "{PUBLIC_URL}"
            admin_url = "{ADMIN_URL}"
            secret_key = "test-secret-key-0123456789abcdef-0123456789"
            trusted_proxies = ["10.0.0.0/8"]
            [database]
            url = "{database}"
            max_connections = 4
            {oidc}
            [limits]
            {limits}
            [[mounts]]
            name = "files"
            kind = "local"
            options = {{ root = "{root}" }}
            [[mounts]]
            name = "inbox"
            kind = "local"
            writable = true
            options = {{ root = "{inbox}" }}
            {extra}
            "#,
            root = root.display(),
            inbox = dir.path().join("inbox").display(),
        );
        let config = Config::from_toml(&toml, |_| None).unwrap();
        let state = AppState::new(config, metrics).await.unwrap();
        TestApp {
            public: fileport_server::public::router(state.clone()),
            admin: fileport_server::admin::router(state.clone()),
            ops: fileport_server::ops::router(state.clone()),
            state,
            dir,
        }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    /// Inserts a share directly into the database and returns its token.
    pub async fn share(
        &self,
        kind: ShareKind,
        mount: &str,
        path: &str,
        is_dir: bool,
        edit: impl FnOnce(&mut Share),
    ) -> (String, String) {
        let mut share = Share {
            id: uuid::Uuid::new_v4().simple().to_string(),
            kind,
            mount: mount.into(),
            path: path.into(),
            is_dir,
            label: String::new(),
            password_hash: None,
            expires_at: None,
            max_downloads: None,
            download_count: 0,
            drop_max_file_bytes: None,
            drop_max_total_bytes: None,
            drop_max_files: None,
            upload_count: 0,
            upload_bytes: 0,
            created_by: "tester".into(),
            created_by_name: "Tester".into(),
            created_at: now(),
            revoked_at: None,
            token_sealed: None,
            deliveries: Vec::new(),
        };
        edit(&mut share);
        let token = random_token();
        self.state
            .db
            .insert_share(&share, &sha256_hex(&token))
            .await
            .unwrap();
        (token, share.id)
    }

    pub async fn file_share(&self, path: &str) -> (String, String) {
        self.share(ShareKind::Download, "files", path, false, |_| {})
            .await
    }

    pub async fn dir_share(&self, path: &str) -> (String, String) {
        self.share(ShareKind::Download, "files", path, true, |_| {})
            .await
    }

    /// A download share with WebDAV switched on.
    pub async fn dav_share(
        &self,
        path: &str,
        is_dir: bool,
        edit: impl FnOnce(&mut Share),
    ) -> (String, String) {
        self.share(ShareKind::Download, "files", path, is_dir, |share| {
            share.deliveries = vec!["webdav".into()];
            edit(share);
        })
        .await
    }

    pub async fn drop_share(&self, path: &str, edit: impl FnOnce(&mut Share)) -> (String, String) {
        self.share(ShareKind::Drop, "inbox", path, true, edit).await
    }

    /// Creates an admin session and returns the cookie header value.
    pub async fn login(&self) -> String {
        self.session(now(), now(), now() + 3600).await
    }

    pub async fn session(&self, created_at: i64, last_seen_at: i64, expires_at: i64) -> String {
        self.insert_session(Session {
            id_hash: String::new(),
            method: LoginMethod::Oidc,
            credential: String::new(),
            subject: "user-1".into(),
            name: "Ada Admin".into(),
            email: "ada@example.com".into(),
            created_at,
            last_seen_at,
            expires_at,
        })
        .await
    }

    /// A fresh session as a password login of `subject` would have started
    /// it, with `credential` identifying the password.
    pub async fn local_session(&self, subject: &str, credential: &str) -> String {
        self.insert_session(Session {
            id_hash: String::new(),
            method: LoginMethod::Local,
            credential: credential.into(),
            subject: subject.into(),
            name: "Ada Admin".into(),
            email: String::new(),
            created_at: now(),
            last_seen_at: now(),
            expires_at: now() + 3600,
        })
        .await
    }

    /// Stores the session under a new token and returns the cookie header
    /// value.
    async fn insert_session(&self, mut session: Session) -> String {
        let token = random_token();
        session.id_hash = sha256_hex(&token);
        self.state.db.insert_session(&session).await.unwrap();
        format!("__Host-fileport_session={token}")
    }
}

/// Tests run in parallel against one PostgreSQL database. Each test app
/// gets a schema of its own so that they cannot see each other's rows.
async fn isolated_schema(url: &str) -> String {
    let schema = format!("t{}", uuid::Uuid::new_v4().simple());
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(url).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}options=-c%20search_path%3D{schema}")
}
