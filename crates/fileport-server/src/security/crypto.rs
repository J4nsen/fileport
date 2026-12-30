//! Tokens, hashes, signatures and password hashing.

use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

/// Length of a share or session token in characters (32 random bytes).
pub const TOKEN_LEN: usize = 43;
/// Longest password accepted, to bound the work done on untrusted input.
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Fills a buffer from the operating system's CSPRNG. Failure of the system
/// RNG is not recoverable.
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("operating system RNG failed");
    buf
}

/// A fresh 256-bit secret, URL-safe base64 encoded (43 characters).
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

/// Cheap syntactic check, so that garbage never reaches the database.
pub fn looks_like_token(s: &str) -> bool {
    s.len() == TOKEN_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// SHA-256 as lowercase hex. Tokens are high-entropy random values, so a
/// plain hash is sufficient for storing them (unlike passwords).
pub fn sha256_hex(input: &str) -> String {
    hex(&Sha256::digest(input.as_bytes()))
}

/// Signs and verifies short-lived cookie values of the public listener.
#[derive(Clone)]
pub struct Signer {
    key: Arc<[u8]>,
}

impl Signer {
    /// Derives the signing key from the configured secret.
    pub fn new(secret: &str) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(b"fileport/cookie-signing/v1");
        Signer {
            key: mac.finalize().into_bytes().to_vec().into(),
        }
    }

    fn mac(&self, purpose: &str, fields: &[&str], expires_at: i64) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts keys of any length");
        // Length-prefix every part so that field boundaries are unambiguous.
        let mut part = |s: &[u8]| {
            mac.update(&(s.len() as u64).to_be_bytes());
            mac.update(s);
        };
        part(purpose.as_bytes());
        for f in fields {
            part(f.as_bytes());
        }
        part(&expires_at.to_be_bytes());
        mac
    }

    /// Produces `"<expiry>.<signature>"` bound to `purpose` and `fields`.
    pub fn sign(&self, purpose: &str, fields: &[&str], expires_at: i64) -> String {
        let tag = self
            .mac(purpose, fields, expires_at)
            .finalize()
            .into_bytes();
        format!("{expires_at}.{}", URL_SAFE_NO_PAD.encode(tag))
    }

    /// Checks a value produced by [`Signer::sign`] for the same purpose and
    /// fields, and that it has not expired.
    pub fn verify(&self, purpose: &str, fields: &[&str], value: &str, now: i64) -> bool {
        let Some((exp, sig)) = value.split_once('.') else {
            return false;
        };
        let Ok(expires_at) = exp.parse::<i64>() else {
            return false;
        };
        let Ok(sig) = URL_SAFE_NO_PAD.decode(sig) else {
            return false;
        };
        // Constant-time comparison happens inside verify_slice.
        self.mac(purpose, fields, expires_at)
            .verify_slice(&sig)
            .is_ok()
            && expires_at > now
    }
}

/// Encrypts share tokens for storage, so that the admin interface can show
/// a share's link again after it was created.
///
/// Requests are still authenticated through the token's hash alone. The
/// encrypted copy only serves administrators; without the server's secret
/// key (which is not in the database) it reveals nothing, so a leaked
/// database or backup still contains no usable links.
#[derive(Clone)]
pub struct TokenVault {
    cipher: Arc<XChaCha20Poly1305>,
}

/// Version prefix of the sealed format: `v1.<base64url(nonce || ciphertext)>`.
const SEALED_PREFIX: &str = "v1.";
const NONCE_LEN: usize = 24;

impl TokenVault {
    /// Derives the encryption key from the configured secret.
    pub fn new(secret: &str) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(b"fileport/share-token-encryption/v1");
        let key = mac.finalize().into_bytes();
        TokenVault {
            cipher: Arc::new(
                XChaCha20Poly1305::new_from_slice(&key).expect("the derived key has 32 bytes"),
            ),
        }
    }

    /// Encrypts `token` for the share `share_id`. The ciphertext is bound to
    /// that share: it cannot be opened when copied to another row.
    pub fn seal(&self, share_id: &str, token: &str) -> String {
        let nonce = random_bytes::<NONCE_LEN>();
        let ciphertext = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: token.as_bytes(),
                    aad: share_id.as_bytes(),
                },
            )
            .expect("encrypting a short message cannot fail");
        let mut raw = nonce.to_vec();
        raw.extend_from_slice(&ciphertext);
        format!("{SEALED_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    }

    /// Recovers the token. `None` if the value was sealed with another
    /// secret key, belongs to another share or is damaged.
    pub fn open(&self, share_id: &str, sealed: &str) -> Option<String> {
        let raw = URL_SAFE_NO_PAD
            .decode(sealed.strip_prefix(SEALED_PREFIX)?)
            .ok()?;
        let (nonce, ciphertext) = raw.split_at_checked(NONCE_LEN)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let token = self
            .cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: share_id.as_bytes(),
                },
            )
            .ok()?;
        String::from_utf8(token)
            .ok()
            .filter(|t| looks_like_token(t))
    }
}

/// Argon2id password hashing, off the async runtime and with bounded
/// concurrency: every computation needs ~19 MiB and a few dozen
/// milliseconds of CPU, which would otherwise be an easy way to exhaust the
/// server.
#[derive(Clone)]
pub struct PasswordHasherPool {
    permits: Arc<Semaphore>,
}

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("password is empty or too long")]
    InvalidLength,
    #[error("password hashing failed")]
    Internal,
}

/// Computes the Argon2id hash of a password, as a PHC string. Blocks for a
/// few dozen milliseconds; requests go through [`PasswordHasherPool`].
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(PasswordError::InvalidLength);
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| PasswordError::Internal)
}

impl PasswordHasherPool {
    pub fn new(concurrency: usize) -> Self {
        PasswordHasherPool {
            permits: Arc::new(Semaphore::new(concurrency)),
        }
    }

    pub async fn hash(&self, password: &str) -> Result<String, PasswordError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err(PasswordError::InvalidLength);
        }
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| PasswordError::Internal)?;
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|_| PasswordError::Internal)?
    }

    /// Returns whether `password` matches the stored PHC hash string.
    pub async fn verify(&self, password: &str, hash: &str) -> bool {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return false;
        }
        let Ok(_permit) = self.permits.acquire().await else {
            return false;
        };
        let password = password.to_owned();
        let hash = hash.to_owned();
        tokio::task::spawn_blocking(move || {
            Argon2::default()
                .verify_password(password.as_bytes(), hash.as_str())
                .is_ok()
        })
        .await
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_tokens_open_only_with_the_same_key_and_share() {
        let vault = TokenVault::new("a-secret-key-with-at-least-32-characters");
        let token = random_token();
        let sealed = vault.seal("share-1", &token);
        assert!(!sealed.contains(&token));
        assert_ne!(sealed, vault.seal("share-1", &token), "nonces are random");
        assert_eq!(vault.open("share-1", &sealed), Some(token));

        assert_eq!(vault.open("share-2", &sealed), None);
        let other = TokenVault::new("another-secret-key-with-32-characters!");
        assert_eq!(other.open("share-1", &sealed), None);
        let mut damaged = sealed.clone();
        damaged.pop();
        damaged.push(if sealed.ends_with('A') { 'B' } else { 'A' });
        assert_eq!(vault.open("share-1", &damaged), None);
        for garbage in ["", "v1.", "v1.AAAA", "v2.AAAA", "not base64 at all"] {
            assert_eq!(vault.open("share-1", garbage), None);
        }
    }

    #[test]
    fn tokens_are_unique_and_well_formed() {
        let a = random_token();
        let b = random_token();
        assert_ne!(a, b);
        assert!(looks_like_token(&a));
        assert!(!looks_like_token("short"));
        assert!(!looks_like_token(&format!("{}/", &a[..TOKEN_LEN - 1])));
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn signatures_bind_purpose_fields_and_expiry() {
        let s = Signer::new("0123456789abcdef0123456789abcdef");
        let v = s.sign("unlock", &["share-1", "hash"], 1000);
        assert!(s.verify("unlock", &["share-1", "hash"], &v, 999));
        assert!(
            !s.verify("unlock", &["share-1", "hash"], &v, 1000),
            "expired"
        );
        assert!(
            !s.verify("grant", &["share-1", "hash"], &v, 999),
            "other purpose"
        );
        assert!(
            !s.verify("unlock", &["share-2", "hash"], &v, 999),
            "other share"
        );
        assert!(
            !s.verify("unlock", &["share-1", "other"], &v, 999),
            "password changed"
        );
        assert!(
            !s.verify("unlock", &["share-1h", "ash"], &v, 999),
            "shifted boundary"
        );
        // Extending the expiry invalidates the signature.
        let forged = v.replacen("1000", "9999", 1);
        assert!(!s.verify("unlock", &["share-1", "hash"], &forged, 999));
        let other = Signer::new("another secret key, also long enough");
        assert!(!other.verify("unlock", &["share-1", "hash"], &v, 999));
        for garbage in ["", ".", "1000", "1000.", "x.y", "1000.!!!"] {
            assert!(!s.verify("unlock", &["share-1", "hash"], garbage, 0));
        }
    }

    #[tokio::test]
    async fn password_roundtrip() {
        let pool = PasswordHasherPool::new(2);
        let hash = pool.hash("correct horse").await.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(pool.verify("correct horse", &hash).await);
        assert!(!pool.verify("wrong", &hash).await);
        assert!(!pool.verify("", &hash).await);
        assert!(!pool.verify("x", "not a hash").await);
        assert!(pool.hash("").await.is_err());
        assert!(pool.hash(&"x".repeat(MAX_PASSWORD_LEN + 1)).await.is_err());
    }
}
