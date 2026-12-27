//! Static assets of the share pages, embedded in the binary.

use axum::extract::Path;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

use super::PublicError;

pub const CSS: &str = include_str!("../../assets/share.css");
pub const JS: &str = include_str!("../../assets/share.js");
pub const FAVICON: &str = include_str!("../../assets/favicon.svg");

pub async fn serve(Path(file): Path<String>) -> Result<Response, PublicError> {
    let (content_type, body) = match file.as_str() {
        "share.css" => ("text/css; charset=utf-8", CSS),
        "share.js" => ("text/javascript; charset=utf-8", JS),
        "favicon.svg" => ("image/svg+xml", FAVICON),
        _ => return Err(PublicError::NotFound),
    };
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    // URLs carry a content hash, so the files can be cached for good.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    Ok(res)
}
