//! Template definitions of the public pages.

use askama::Template;

use super::texts::Texts;
use crate::util;

/// A timestamp in machine and human readable form.
pub struct Stamp {
    pub iso: String,
    pub text: String,
}

impl Stamp {
    pub fn new(ts: i64) -> Stamp {
        Stamp {
            iso: util::iso8601(ts),
            text: util::display_utc(ts),
        }
    }
}

/// How to use a share through WebDAV, shown if that is switched on for it.
pub struct WebDavHint {
    /// The address of the share's WebDAV folder.
    pub url: String,
    /// Whether the share is protected by a password.
    pub password: bool,
}

pub struct Crumb {
    pub label: String,
    pub href: String,
}

pub struct Row {
    pub name: String,
    pub is_dir: bool,
    /// Folder: browse link. File: download link.
    pub href: String,
    /// Folders only: archive download link.
    pub zip_href: String,
    pub size: String,
    pub modified: Option<Stamp>,
}

#[derive(Template)]
#[template(path = "dir.html")]
pub struct DirPage<'a> {
    pub t: &'static Texts,
    pub v: &'a str,
    pub title: String,
    pub count: usize,
    pub total_size: String,
    pub expires: Option<Stamp>,
    pub downloads_left: Option<i64>,
    pub zip_href: String,
    pub crumbs: Vec<Crumb>,
    pub current: String,
    pub parent_href: Option<String>,
    pub rows: Vec<Row>,
    pub truncated: bool,
    pub webdav: Option<WebDavHint>,
}

#[derive(Template)]
#[template(path = "file.html")]
pub struct FilePage<'a> {
    pub t: &'static Texts,
    pub v: &'a str,
    /// The file name, which is also the name of the download.
    pub name: String,
    /// The label chosen by the person who shared the file (may be empty).
    pub label: String,
    pub size: String,
    pub modified: Option<Stamp>,
    pub expires: Option<Stamp>,
    pub downloads_left: Option<i64>,
    pub href: String,
    pub webdav: Option<WebDavHint>,
}

#[derive(Template)]
#[template(path = "drop.html")]
pub struct DropPage<'a> {
    pub t: &'static Texts,
    pub v: &'a str,
    pub title: String,
    pub uploaded: Option<u32>,
    pub form_action: String,
    pub put_base: String,
    pub max_file_bytes: u64,
    pub max_file: String,
    pub remaining_files: Option<i64>,
    pub remaining_space: Option<String>,
    pub expires: Option<Stamp>,
}

#[derive(Template)]
#[template(path = "unlock.html")]
pub struct UnlockPage<'a> {
    pub t: &'static Texts,
    pub v: &'a str,
    pub action: String,
    pub wrong: bool,
}

#[derive(Template)]
#[template(path = "error.html")]
pub struct ErrorPage<'a> {
    pub t: &'static Texts,
    pub v: &'a str,
    pub title: &'static str,
    pub message: &'a str,
}
