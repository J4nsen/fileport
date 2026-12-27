//! Serves the admin web interface, which is embedded in the binary.

use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/admin/dist"]
struct Assets;

/// Fallback handler of the admin router: static files, and `index.html` for
/// every other path so that client-side routes survive a reload.
pub async fn serve(method: Method, uri: Uri) -> Response {
    if !matches!(method, Method::GET | Method::HEAD) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = uri.path().trim_start_matches('/');
    if let Some(file) = Assets::get(path).filter(|_| !path.is_empty()) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        let mut res = file.data.into_response();
        let h = res.headers_mut();
        if let Ok(value) = HeaderValue::from_str(mime.as_ref()) {
            h.insert(header::CONTENT_TYPE, value);
        }
        // Build output under assets/ has content hashes in its file names.
        let cache = if path.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        return res;
    }
    // Missing files with an extension are real 404s, not application routes.
    if path
        .rsplit('/')
        .next()
        .is_some_and(|last| last.contains('.'))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match Assets::get("index.html") {
        Some(index) => {
            let mut res = index.data.into_response();
            let h = res.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            res
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The admin interface was not built into this binary. \
             Run `npm ci && npm run build` in web/admin and rebuild.",
        )
            .into_response(),
    }
}
