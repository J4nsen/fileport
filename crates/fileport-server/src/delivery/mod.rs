//! Deliveries: the ways a share reaches its recipient.
//!
//! A delivery is a protocol front end, the counterpart of a storage
//! provider: providers decide where shared files come *from*, deliveries
//! how they get *to* the visitor. They are compiled in (one Cargo feature
//! each, except for the web pages) and switched on in the configuration:
//!
//! ```toml
//! [delivery.webdav]
//! enabled = true
//! ```
//!
//! A delivery never decides on its own whether a visitor may have
//! something. That is the job of [`crate::access`], which all deliveries
//! share, so a link behaves the same whichever way it is used: expiry,
//! revocation, password, download limit and audit log.
//!
//! To add one: implement [`Delivery`] and [`DeliveryFactory`] and list the
//! factory in [`factories`].

pub mod web;
#[cfg(feature = "delivery-webdav")]
pub mod webdav;

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use axum::Router;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::db::Share;
use crate::state::AppState;

/// One way to reach a share.
#[async_trait]
pub trait Delivery: Send + Sync + 'static {
    /// Short identifier; also the name of the `[delivery.<kind>]` section.
    fn kind(&self) -> &'static str;

    /// Routes on the public HTTP listener. They run behind the listener's
    /// rate limit, client address resolution and security headers.
    fn public_routes(&self) -> Router<AppState> {
        Router::new()
    }

    /// Runs whatever the delivery needs besides the public HTTP listener,
    /// such as a listener for a protocol of its own, until `shutdown` is
    /// cancelled. An error stops the server.
    async fn run(&self, _state: AppState, _shutdown: CancellationToken) -> Result<()> {
        Ok(())
    }

    /// The address under which `share` can be reached through this
    /// delivery, if it can. `public_url` is the external base URL of the
    /// public listener, `token` the secret of the share's link.
    fn link(&self, public_url: &str, share: &Share, token: &str) -> Option<String>;
}

/// Creates a [`Delivery`] from its configuration section.
pub trait DeliveryFactory {
    fn kind(&self) -> &'static str;

    /// Whether the delivery is active without being mentioned in the
    /// configuration.
    fn enabled_by_default(&self) -> bool {
        false
    }

    /// Whether `enabled = false` is accepted.
    fn can_be_disabled(&self) -> bool {
        true
    }

    /// `options` is the delivery's configuration section without the
    /// `enabled` key. Unknown options must be rejected.
    fn build(&self, options: toml::Table) -> Result<Arc<dyn Delivery>>;
}

/// All deliveries compiled into this binary.
pub fn factories() -> Vec<Box<dyn DeliveryFactory>> {
    #[allow(unused_mut)]
    let mut all: Vec<Box<dyn DeliveryFactory>> = vec![Box::new(web::Factory)];
    #[cfg(feature = "delivery-webdav")]
    all.push(Box::new(webdav::Factory));
    all
}

/// A link to a share, as shown to administrators.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccessLink {
    /// The [`Delivery::kind`] it belongs to.
    pub kind: &'static str,
    pub url: String,
}

/// Builds the deliveries that the `[delivery]` table of the configuration
/// switches on.
pub fn build(config: &BTreeMap<String, toml::Table>) -> Result<Vec<Arc<dyn Delivery>>> {
    let factories = factories();
    for name in config.keys() {
        if !factories.iter().any(|f| f.kind() == name) {
            let known: Vec<_> = factories.iter().map(|f| f.kind()).collect();
            bail!(
                "unknown delivery {name:?} in the configuration; available: {}",
                known.join(", ")
            );
        }
    }
    let mut deliveries = Vec::new();
    for factory in factories {
        let kind = factory.kind();
        let mut options = config.get(kind).cloned().unwrap_or_default();
        let enabled = match options.remove("enabled") {
            None => factory.enabled_by_default(),
            Some(toml::Value::Boolean(enabled)) => enabled,
            Some(_) => bail!("delivery.{kind}.enabled must be true or false"),
        };
        if !enabled {
            if !factory.can_be_disabled() {
                bail!("delivery.{kind} cannot be disabled");
            }
            continue;
        }
        let delivery = factory
            .build(options)
            .with_context(|| format!("invalid configuration of delivery.{kind}"))?;
        deliveries.push(delivery);
    }
    Ok(deliveries)
}

/// The links under which a share can be reached, one per delivery that
/// serves it.
pub fn links(state: &AppState, share: &Share, token: &str) -> Vec<AccessLink> {
    let public_url = state.config.server.public_url.trim_end_matches('/');
    state
        .deliveries
        .iter()
        .filter_map(|d| {
            Some(AccessLink {
                kind: d.kind(),
                url: d.link(public_url, share, token)?,
            })
        })
        .collect()
}

/// Rejects configuration keys a delivery does not know.
pub(crate) fn no_options(kind: &str, options: &toml::Table) -> Result<()> {
    if let Some(key) = options.keys().next() {
        bail!("unknown option delivery.{kind}.{key}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(config: &str) -> Result<Vec<&'static str>> {
        let config: BTreeMap<String, toml::Table> = toml::from_str(config).unwrap();
        Ok(build(&config)?.iter().map(|d| d.kind()).collect())
    }

    #[test]
    fn deliveries_are_switched_on_in_the_configuration() {
        assert_eq!(kinds("").unwrap(), ["web"]);
        assert_eq!(kinds("[web]\nenabled = true").unwrap(), ["web"]);
        let error = |config| format!("{:#}", kinds(config).unwrap_err());
        assert!(error("[web]\nenabled = false").contains("cannot be disabled"));
        assert!(error("[web]\nenabled = 1").contains("must be true or false"));
        assert!(error("[web]\ncolour = 1").contains("unknown option delivery.web.colour"));
        let unknown = error("[gopher]\nenabled = true");
        assert!(unknown.contains("unknown delivery \"gopher\"") && unknown.contains("web"));
    }

    #[cfg(feature = "delivery-webdav")]
    #[test]
    fn webdav_is_opt_in() {
        assert_eq!(kinds("[webdav]").unwrap(), ["web"]);
        assert_eq!(kinds("[webdav]\nenabled = false").unwrap(), ["web"]);
        assert_eq!(
            kinds("[webdav]\nenabled = true").unwrap(),
            ["web", "webdav"]
        );
        let error = format!(
            "{:#}",
            kinds("[webdav]\nenabled = true\nwritable = true").unwrap_err()
        );
        assert!(error.contains("unknown option delivery.webdav.writable"));
    }
}
