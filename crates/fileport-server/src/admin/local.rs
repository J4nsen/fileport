//! Users from the configuration that log in with user name and password.
//!
//! They exist only in the configuration: there is no way to create a user
//! or to change a password through the web interface, so a compromised
//! administrator account cannot add accounts or lock others out.

use std::collections::HashMap;

use crate::config::{LocalAuthConfig, MAX_USERNAME_LEN, normalize_username};
use crate::security::crypto::{hash_password, random_token, sha256_hex};

/// Distinguishes local users from subjects of the identity provider, in
/// sessions and in the audit log.
const SUBJECT_PREFIX: &str = "local:";

#[derive(Debug, Clone)]
pub struct LocalUser {
    pub username: String,
    pub name: String,
    pub password_hash: String,
    /// Fingerprint of the password hash. Sessions carry it, so that they
    /// end when the password is changed.
    pub credential: String,
}

impl LocalUser {
    /// What sessions, shares and the audit log call this user.
    pub fn subject(&self) -> String {
        format!("{SUBJECT_PREFIX}{}", self.username)
    }
}

pub struct LocalUsers {
    users: HashMap<String, LocalUser>,
    /// Checked instead of a password hash when the user name is unknown.
    decoy_hash: String,
}

impl LocalUsers {
    pub fn new(config: &LocalAuthConfig) -> LocalUsers {
        let users: HashMap<_, _> = config
            .users
            .iter()
            .map(|user| {
                let user = LocalUser {
                    username: user.username.clone(),
                    name: user.name.clone(),
                    credential: sha256_hex(&user.password_hash),
                    password_hash: user.password_hash.clone(),
                };
                (user.username.clone(), user)
            })
            .collect();
        // The hash of a password nobody knows. Costs a moment at startup,
        // so only where there is a password login at all.
        let decoy_hash = if users.is_empty() {
            String::new()
        } else {
            hash_password(&random_token()).expect("hashing a password")
        };
        LocalUsers { users, decoy_hash }
    }

    /// Whether login with user name and password is offered.
    pub fn enabled(&self) -> bool {
        !self.users.is_empty()
    }

    /// The user that logs in as `input`.
    pub fn find(&self, input: &str) -> Option<&LocalUser> {
        self.users.get(&normalize_username(input)?)
    }

    /// The user a session belongs to.
    pub fn by_subject(&self, subject: &str) -> Option<&LocalUser> {
        self.users.get(subject.strip_prefix(SUBJECT_PREFIX)?)
    }

    /// The hash to check a password against. For a user that does not
    /// exist it is one that never matches, so that the answer takes as long
    /// as for one that does and user names cannot be probed by timing.
    /// (Exactly as long only for hashes with the default parameters, which
    /// is what `fileport hash-password` creates.)
    pub fn hash_to_check<'a>(&'a self, user: Option<&'a LocalUser>) -> &'a str {
        user.map_or(&self.decoy_hash, |user| &user.password_hash)
    }
}

/// What failed logins are counted under for a user name as it was entered,
/// whether or not such a user exists.
pub fn attempt_key(input: &str) -> String {
    input
        .trim()
        .chars()
        .take(MAX_USERNAME_LEN)
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LocalUserConfig;

    #[test]
    fn users_are_found_by_name_and_subject() {
        let users = LocalUsers::new(&LocalAuthConfig {
            users: vec![LocalUserConfig {
                username: "ada".into(),
                name: "Ada Admin".into(),
                password_hash: "$argon2id$stored".into(),
            }],
        });
        assert!(users.enabled());
        let ada = users.find(" Ada ").expect("case and spaces do not matter");
        assert_eq!(ada.subject(), "local:ada");
        assert_eq!(users.by_subject("local:ada").unwrap().name, "Ada Admin");
        // A subject of the identity provider is never a local user.
        assert!(users.by_subject("ada").is_none());
        assert!(users.find("bob").is_none());
        assert!(users.find("").is_none());

        assert_eq!(users.hash_to_check(Some(ada)), "$argon2id$stored");
        assert!(users.hash_to_check(None).starts_with("$argon2id$"));
        assert_ne!(ada.credential, ada.password_hash);

        assert_eq!(attempt_key("  ADA "), "ada");
        assert_eq!(attempt_key(&"x".repeat(500)).len(), MAX_USERNAME_LEN);
        assert!(!LocalUsers::new(&LocalAuthConfig::default()).enabled());
    }
}
