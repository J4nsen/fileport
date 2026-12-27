use std::collections::BTreeMap;
use std::sync::Arc;

use crate::provider::StorageProvider;

#[derive(Debug, thiserror::Error)]
pub enum ProviderConfigError {
    #[error("unknown provider kind {0:?}")]
    UnknownKind(String),
    #[error("invalid mount name {0:?} (allowed: a-z, 0-9, '-', '_'; max 32 characters)")]
    InvalidName(String),
    #[error("duplicate mount name {0:?}")]
    DuplicateName(String),
    #[error("mount {mount:?}: {message}")]
    Invalid { mount: String, message: String },
}

/// The provider-independent part of a mount definition.
#[derive(Debug, Clone)]
pub struct MountSpec {
    pub name: String,
    pub kind: String,
    /// Whether uploads (file drop) into this mount are allowed at all.
    pub writable: bool,
    /// Provider specific options.
    pub options: toml::Table,
}

/// Builds provider instances of one kind from configuration.
pub trait ProviderFactory: Send + Sync {
    /// The value of `kind` in the mount configuration, e.g. `"local"`.
    fn kind(&self) -> &'static str;
    fn build(&self, spec: &MountSpec) -> Result<Arc<dyn StorageProvider>, ProviderConfigError>;
}

/// All provider kinds compiled into the binary.
#[derive(Default)]
pub struct Registry {
    factories: BTreeMap<&'static str, Box<dyn ProviderFactory>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, factory: impl ProviderFactory + 'static) -> &mut Self {
        self.factories.insert(factory.kind(), Box::new(factory));
        self
    }

    pub fn kinds(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.factories.keys().copied()
    }

    /// Instantiates all configured mounts.
    pub fn build_mounts(&self, specs: &[MountSpec]) -> Result<Mounts, ProviderConfigError> {
        let mut mounts = BTreeMap::new();
        for spec in specs {
            if !valid_mount_name(&spec.name) {
                return Err(ProviderConfigError::InvalidName(spec.name.clone()));
            }
            if mounts.contains_key(&spec.name) {
                return Err(ProviderConfigError::DuplicateName(spec.name.clone()));
            }
            let factory = self
                .factories
                .get(spec.kind.as_str())
                .ok_or_else(|| ProviderConfigError::UnknownKind(spec.kind.clone()))?;
            let provider = factory.build(spec)?;
            if spec.writable && !provider.capabilities().write {
                return Err(ProviderConfigError::Invalid {
                    mount: spec.name.clone(),
                    message: "provider does not support writing".into(),
                });
            }
            mounts.insert(
                spec.name.clone(),
                Mount {
                    name: spec.name.clone(),
                    kind: spec.kind.clone(),
                    writable: spec.writable,
                    provider,
                },
            );
        }
        Ok(Mounts { mounts })
    }
}

fn valid_mount_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && name.as_bytes()[0].is_ascii_alphanumeric()
}

/// A configured storage location.
#[derive(Clone)]
pub struct Mount {
    pub name: String,
    pub kind: String,
    pub writable: bool,
    pub provider: Arc<dyn StorageProvider>,
}

/// The set of configured mounts, keyed by name.
#[derive(Clone, Default)]
pub struct Mounts {
    mounts: BTreeMap<String, Mount>,
}

impl Mounts {
    pub fn get(&self, name: &str) -> Option<&Mount> {
        self.mounts.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Mount> {
        self.mounts.values()
    }

    pub fn len(&self) -> usize {
        self.mounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_names() {
        assert!(valid_mount_name("media"));
        assert!(valid_mount_name("nas-01_b"));
        for bad in ["", "-a", "A", "a b", "a/b", "..", &"a".repeat(33)] {
            assert!(!valid_mount_name(bad), "{bad:?}");
        }
    }
}
