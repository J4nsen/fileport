//! Read-only WebDAV: download shares as a network folder.
//!
//! Lets tools that work file by file use a share, for example
//! `rclone sync` to mirror a large folder, or the file managers of desktop
//! systems. It is switched on share by share. A share is the collection
//! `/dav/<token>/`; a file share is a collection containing just that file.
//!
//! Only what is needed for reading exists (`OPTIONS`, `PROPFIND`, `GET`,
//! `HEAD`): nothing can be changed through this delivery, also not on
//! writable mounts, and upload shares are not reachable here at all.
//!
//! * **Password:** HTTP Basic authentication. The user name is ignored, the
//!   password is the share's.
//! * **Download limit:** tools fetch a folder as many single files, so
//!   counting requests would be meaningless. Everything one client address
//!   fetches from a share within twelve hours is one download, see
//!   [`access::session_download`]. Listing folders is not counted.

use std::fmt::Write;
use std::sync::Arc;

use anyhow::Result;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::any;
use axum::{Extension, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use fileport_core::{Entry, VPath};

use super::web::share_path;
use super::{Delivery, DeliveryFactory, no_options, serves};
use crate::access::{self, AccessError, Resolved};
use crate::db::ShareKind;
use crate::public::PublicError;
use crate::public::download::{file_etag, file_head};
use crate::state::{AppState, Client};
use crate::util::{self, encode_component, encode_path};

pub const KIND: &str = "webdav";

const ALLOW: &str = "OPTIONS, GET, HEAD, PROPFIND";

pub struct Factory;

impl DeliveryFactory for Factory {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn build(&self, options: toml::Table) -> Result<Arc<dyn Delivery>> {
        no_options(KIND, &options)?;
        Ok(Arc::new(WebDav))
    }
}

pub struct WebDav;

/// URL path of a share's collection, without the trailing slash.
fn dav_path(token: &str) -> String {
    format!("/dav/{token}")
}

impl Delivery for WebDav {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn public_routes(&self) -> Router<AppState> {
        Router::new()
            .route("/dav/{token}", any(root))
            .route("/dav/{token}/", any(root))
            .route("/dav/{token}/{*path}", any(below))
    }

    /// Reading only, so upload shares have nothing to offer here.
    fn supports(&self, kind: ShareKind) -> bool {
        kind == ShareKind::Download
    }

    fn link(&self, public_url: &str, token: &str) -> String {
        format!("{public_url}{}/", dav_path(token))
    }
}

async fn root(
    State(state): State<AppState>,
    Path(token): Path<String>,
    method: Method,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
) -> Response {
    respond(&state, &token, "", &method, &headers, &client).await
}

async fn below(
    State(state): State<AppState>,
    Path((token, path)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
) -> Response {
    respond(&state, &token, &path, &method, &headers, &client).await
}

async fn respond(
    state: &AppState,
    token: &str,
    path: &str,
    method: &Method,
    headers: &HeaderMap,
    client: &Client,
) -> Response {
    let mut res = match handle(state, token, path, method, headers, client).await {
        Ok(res) => res,
        Err(e) => e.into_response(),
    };
    // Compliance class 1: no locking.
    res.headers_mut()
        .insert("dav", HeaderValue::from_static("1"));
    res
}

/// What a path inside a share refers to.
enum Node {
    Collection {
        /// `None` for the collection that stands for a file share.
        abs: Option<VPath>,
        entry: Option<Entry>,
    },
    File {
        abs: VPath,
        entry: Entry,
    },
}

async fn locate(r: &Resolved, rel: &VPath) -> Result<Node, PublicError> {
    let provider = &r.mount.provider;
    if rel.is_root() && !r.share.is_dir {
        return Ok(Node::Collection {
            abs: None,
            entry: None,
        });
    }
    let abs = r.target(rel)?;
    let entry = provider.stat(&abs).await?;
    Ok(if entry.is_dir() {
        Node::Collection {
            abs: Some(abs),
            entry: Some(entry),
        }
    } else if entry.is_file() {
        Node::File { abs, entry }
    } else {
        return Err(PublicError::NotFound);
    })
}

async fn handle(
    state: &AppState,
    token: &str,
    path: &str,
    method: &Method,
    headers: &HeaderMap,
    client: &Client,
) -> Result<Response, PublicError> {
    // Answered without looking at the link: says nothing about any share.
    if method == Method::OPTIONS {
        let mut res = StatusCode::OK.into_response();
        let h = res.headers_mut();
        h.insert(header::ALLOW, HeaderValue::from_static(ALLOW));
        h.insert("ms-author-via", HeaderValue::from_static("DAV"));
        return Ok(res);
    }
    let propfind = method.as_str() == "PROPFIND";
    if !(propfind || method == Method::GET || method == Method::HEAD) {
        let mut res = StatusCode::METHOD_NOT_ALLOWED.into_response();
        res.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(ALLOW));
        return Ok(res);
    }

    let r = access::resolve(state, token).await?;
    // Only shares WebDAV was switched on for exist here.
    if !serves(&WebDav, &r.share) {
        return Err(PublicError::NotFound);
    }
    // Once the download limit is reached, only a client whose download was
    // counted may go on.
    if r.share.downloads_exhausted() && !access::has_session(state, &r, client) {
        return Err(PublicError::NotFound);
    }
    if r.share.password_hash.is_some() {
        let Some(password) = basic_password(headers) else {
            return Ok(challenge());
        };
        match access::check_password_remembered(state, &r, client, &password, KIND).await {
            Ok(()) => {}
            Err(AccessError::WrongPassword) => return Ok(challenge()),
            Err(e) => return Err(e.into()),
        }
    }

    // Collections are addressed with a trailing slash, which the parser
    // tolerates.
    let rel = VPath::parse(path).map_err(|_| PublicError::NotFound)?;
    let node = locate(&r, &rel).await?;
    if propfind {
        return propfind_response(&r, &rel, node, headers).await;
    }

    match node {
        // Nothing a WebDAV client asks for; a browser gets the share page.
        Node::Collection { .. } => {
            let mut to = share_path(r.token());
            if r.share.is_dir && !rel.is_root() {
                to.push_str(&format!("?p={}", encode_component(rel.as_str())));
            }
            Ok(Redirect::to(&to).into_response())
        }
        Node::File { abs, entry } => {
            let head = match file_head(&entry, headers) {
                Ok(head) => head,
                Err(unsatisfiable) => return Ok(*unsatisfiable),
            };
            if method == Method::HEAD {
                return Ok(head.into_head());
            }
            let slot = state
                .downloads
                .try_acquire(client.key)
                .ok_or(PublicError::Busy)?;
            let reader = r.mount.provider.open_read(&abs, head.start).await?;
            access::session_download(state, &r, client, KIND).await?;
            Ok(head.into_response(reader, slot, KIND))
        }
    }
}

/// The password from an `Authorization: Basic` header; the user name is
/// ignored.
fn basic_password(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (_user, password) = decoded.split_once(':')?;
    Some(password.to_owned())
}

fn challenge() -> Response {
    let mut res = StatusCode::UNAUTHORIZED.into_response();
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"fileport\", charset=\"UTF-8\""),
    );
    res
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Appends the `<D:response>` element for one resource.
fn write_resource(xml: &mut String, href: &str, name: &str, entry: Option<&Entry>, is_dir: bool) {
    let _ = write!(
        xml,
        "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname>",
        xml_escape(href),
        xml_escape(name)
    );
    if is_dir {
        xml.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
    } else {
        xml.push_str("<D:resourcetype/>");
    }
    if let Some(entry) = entry {
        if let Some(modified) = entry.modified.and_then(util::unix_seconds) {
            let _ = write!(
                xml,
                "<D:getlastmodified>{}</D:getlastmodified>",
                util::http_date(modified)
            );
        }
        if !is_dir {
            let _ = write!(
                xml,
                "<D:getcontentlength>{}</D:getcontentlength><D:getetag>{}</D:getetag>\
                 <D:getcontenttype>application/octet-stream</D:getcontenttype>",
                entry.size,
                xml_escape(&file_etag(entry))
            );
        }
    }
    xml.push_str("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
}

/// Answers `PROPFIND` with the properties of the resource and, for
/// `Depth: 1`, of what a collection contains. The same fixed set of
/// properties is returned whatever the request asks for.
async fn propfind_response(
    r: &Resolved,
    rel: &VPath,
    node: Node,
    headers: &HeaderMap,
) -> Result<Response, PublicError> {
    let children = match headers.get("depth").and_then(|v| v.to_str().ok()) {
        Some("0") => false,
        Some("1") => true,
        // A missing header means the whole tree, which is not offered.
        _ => {
            return Ok((
                StatusCode::FORBIDDEN,
                [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
                 <D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>",
            )
                .into_response());
        }
    };

    let base = dav_path(r.token());
    let href_of = |rel: &VPath, is_dir: bool| {
        let mut href = base.clone();
        if !rel.is_root() {
            href.push('/');
            href.push_str(&encode_path(rel.as_str()));
        }
        if is_dir {
            href.push('/');
        }
        href
    };
    let name_of = |rel: &VPath| match rel.file_name() {
        Some(name) => name.to_owned(),
        None => r.title(),
    };

    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
    match node {
        Node::File { entry, .. } => {
            write_resource(
                &mut xml,
                &href_of(rel, false),
                &entry.name,
                Some(&entry),
                false,
            );
        }
        Node::Collection { abs, entry } => {
            write_resource(
                &mut xml,
                &href_of(rel, true),
                &name_of(rel),
                entry.as_ref(),
                true,
            );
            if children {
                let provider = &r.mount.provider;
                let mut entries = match &abs {
                    Some(abs) => provider.list(abs).await?,
                    // A file share: the collection holds just the file.
                    None => {
                        let file = provider.stat(&r.root).await?;
                        if !file.is_file() {
                            return Err(PublicError::NotFound);
                        }
                        vec![file]
                    }
                };
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                for child in &entries {
                    // Names that cannot be part of a path cannot be fetched.
                    let Ok(child_rel) = rel.join_name(&child.name) else {
                        continue;
                    };
                    let is_dir = child.is_dir();
                    write_resource(
                        &mut xml,
                        &href_of(&child_rel, is_dir),
                        &child.name,
                        Some(child),
                        is_dir,
                    );
                }
            }
        }
    }
    xml.push_str("</D:multistatus>");
    Ok((
        StatusCode::MULTI_STATUS,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        xml,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_passwords() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            basic_password(&headers)
        };
        // "anyone:open sesame"
        assert_eq!(
            with("Basic YW55b25lOm9wZW4gc2VzYW1l").as_deref(),
            Some("open sesame")
        );
        // ":a:b" – no user name, colons in the password.
        assert_eq!(with("basic OmE6Yg==").as_deref(), Some("a:b"));
        assert_eq!(with("Bearer YW55b25lOm9wZW4gc2VzYW1l"), None);
        assert_eq!(with("Basic !!!"), None);
        // "nocolon"
        assert_eq!(with("Basic bm9jb2xvbg=="), None);
        assert_eq!(basic_password(&HeaderMap::new()), None);
    }

    #[test]
    fn xml_is_escaped() {
        assert_eq!(
            xml_escape("a & <b> \"c\" 'd'"),
            "a &amp; &lt;b&gt; &quot;c&quot; &apos;d&apos;"
        );
    }
}
