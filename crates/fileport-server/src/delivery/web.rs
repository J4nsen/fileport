//! The web pages: share pages for browsers with downloads, folder archives
//! and uploads. Always on and serving every share; the handlers are in
//! [`crate::public`].

use std::sync::Arc;

use anyhow::Result;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post, put};

use super::{Delivery, DeliveryFactory, no_options};
use crate::db::ShareKind;
use crate::public::{archive, download, share, upload};
use crate::state::AppState;

pub const KIND: &str = "web";

pub struct Factory;

impl DeliveryFactory for Factory {
    fn kind(&self) -> &'static str {
        KIND
    }

    /// Links to the share pages are what the admin interface hands out, and
    /// uploads only exist here.
    fn can_be_disabled(&self) -> bool {
        false
    }

    fn build(&self, options: toml::Table) -> Result<Arc<dyn Delivery>> {
        no_options(KIND, &options)?;
        Ok(Arc::new(Web))
    }
}

pub struct Web;

/// URL path of a share's landing page.
pub fn share_path(token: &str) -> String {
    format!("/s/{token}")
}

impl Delivery for Web {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn public_routes(&self) -> Router<AppState> {
        Router::new()
            .route("/s/{token}", get(share::landing))
            .route("/s/{token}/unlock", post(share::unlock))
            .route("/s/{token}/dl/{*path}", get(download::file))
            .route("/s/{token}/zip", get(archive::archive))
            .route("/s/{token}/upload/{name}", put(upload::put))
            .route(
                "/s/{token}/upload",
                post(upload::form).layer(DefaultBodyLimit::disable()),
            )
    }

    fn supports(&self, _kind: ShareKind) -> bool {
        true
    }

    /// Every share has its page.
    fn opt_in(&self) -> bool {
        false
    }

    fn link(&self, public_url: &str, token: &str) -> String {
        format!("{public_url}{}", share_path(token))
    }
}
