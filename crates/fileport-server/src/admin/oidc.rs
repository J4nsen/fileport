//! OpenID Connect login (authorization code flow with PKCE).

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, reqwest,
};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::config::OidcConfig;
use crate::db::OidcFlow;

/// Provider metadata (endpoints and signing keys) is refreshed this often,
/// which also picks up key rotations.
const METADATA_TTL: Duration = Duration::from_secs(15 * 60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Who logged in, as asserted by the identity provider.
#[derive(Debug, Clone)]
pub struct Identity {
    pub subject: String,
    pub name: String,
    pub email: String,
    pub groups: Vec<String>,
}

pub struct Oidc {
    issuer: String,
    client_id: String,
    client_secret: String,
    redirect_url: String,
    scopes: Vec<String>,
    groups_claim: String,
    allowed_groups: Vec<String>,
    allowed_subjects: Vec<String>,
    http: reqwest::Client,
    metadata: RwLock<Option<(CoreProviderMetadata, Instant)>>,
}

impl Oidc {
    /// `admin_url` is the external base URL of the admin listener, where
    /// the provider sends the browser back to.
    pub fn new(config: &OidcConfig, admin_url: &str) -> Oidc {
        let http = reqwest::ClientBuilder::new()
            // Following redirects would open the door to SSRF via the
            // provider's responses.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .expect("HTTP client");
        Oidc {
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            client_secret: config.client_secret.clone(),
            redirect_url: format!("{admin_url}/auth/callback"),
            scopes: config.scopes.clone(),
            groups_claim: config.groups_claim.clone(),
            allowed_groups: config.allowed_groups.clone(),
            allowed_subjects: config.allowed_subjects.clone(),
            http,
            metadata: RwLock::new(None),
        }
    }

    /// Discovery document and keys, fetched lazily so that the service
    /// starts (and keeps serving shares) while the provider is unreachable.
    async fn metadata(&self) -> Result<CoreProviderMetadata> {
        if let Some((metadata, fetched)) = self.metadata.read().await.as_ref()
            && fetched.elapsed() < METADATA_TTL
        {
            return Ok(metadata.clone());
        }
        let issuer = IssuerUrl::new(self.issuer.clone()).context("invalid oidc.issuer")?;
        match CoreProviderMetadata::discover_async(issuer, &self.http).await {
            Ok(metadata) => {
                *self.metadata.write().await = Some((metadata.clone(), Instant::now()));
                Ok(metadata)
            }
            Err(e) => {
                // Prefer stale metadata over a failed login.
                if let Some((metadata, _)) = self.metadata.read().await.as_ref() {
                    tracing::warn!(error = %e, "OIDC discovery failed, using cached metadata");
                    return Ok(metadata.clone());
                }
                Err(anyhow!("OIDC discovery failed: {e}"))
            }
        }
    }

    /// Whether the identity provider can currently be reached.
    pub async fn ready(&self) -> bool {
        self.metadata().await.is_ok()
    }

    /// Starts a login. Returns the URL to send the browser to, the `state`
    /// value, and the data needed to complete the login later.
    pub async fn begin(&self) -> Result<(String, String, OidcFlow)> {
        let metadata = self.metadata().await?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.client_id.clone()),
            Some(ClientSecret::new(self.client_secret.clone())),
        )
        .set_redirect_uri(RedirectUrl::new(self.redirect_url.clone())?);

        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        for scope in self.scopes.iter().filter(|s| *s != "openid") {
            request = request.add_scope(Scope::new(scope.clone()));
        }
        let (url, state, nonce) = request.url();
        Ok((
            url.to_string(),
            state.secret().clone(),
            OidcFlow {
                nonce: nonce.secret().clone(),
                pkce_verifier: verifier.secret().clone(),
                created_at: crate::util::now(),
            },
        ))
    }

    /// Completes a login: exchanges the code, verifies the ID token
    /// (signature, issuer, audience, expiry, nonce) and collects the claims.
    pub async fn finish(&self, code: String, flow: OidcFlow) -> Result<Identity> {
        let metadata = self.metadata().await?;
        let userinfo_url = metadata.userinfo_endpoint().map(|u| u.url().clone());
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.client_id.clone()),
            Some(ClientSecret::new(self.client_secret.clone())),
        )
        .set_redirect_uri(RedirectUrl::new(self.redirect_url.clone())?);

        let tokens = client
            .exchange_code(AuthorizationCode::new(code))
            .context("provider has no token endpoint")?
            .set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier))
            .request_async(&self.http)
            .await
            .map_err(|e| anyhow!("token exchange failed: {e}"))?;
        let id_token = tokens.id_token().context("provider returned no ID token")?;
        let claims = id_token
            .claims(&client.id_token_verifier(), &Nonce::new(flow.nonce))
            .map_err(|e| anyhow!("ID token rejected: {e}"))?;
        let subject = claims.subject().to_string();

        // The token is verified at this point, so its payload can be read
        // as plain JSON to get at non-standard claims such as groups.
        let mut sources = vec![jwt_payload(&id_token.to_string())?];

        // Many providers (Authelia among them) only put a minimal set of
        // claims into the ID token and serve the rest from UserInfo.
        if let Some(url) = userinfo_url {
            match self
                .userinfo(url.as_str(), tokens.access_token().secret())
                .await
            {
                Ok(info) => {
                    // Guard against token substitution (OIDC Core 5.3.2).
                    if info.get("sub").and_then(Value::as_str) != Some(subject.as_str()) {
                        bail!("UserInfo response is for a different subject");
                    }
                    sources.push(info);
                }
                Err(e) => tracing::warn!(error = %e, "UserInfo request failed"),
            }
        }

        let text = |name: &str| {
            sources
                .iter()
                .find_map(|s| s.get(name).and_then(Value::as_str))
                .map(str::to_owned)
        };
        let groups = sources
            .iter()
            .find_map(|s| s.get(&self.groups_claim))
            .map(|v| match v {
                Value::Array(items) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                Value::String(one) => vec![one.clone()],
                _ => Vec::new(),
            })
            .unwrap_or_default();
        let email = text("email").unwrap_or_default();
        let name = text("name")
            .or_else(|| text("preferred_username"))
            .or_else(|| (!email.is_empty()).then(|| email.clone()))
            .unwrap_or_else(|| subject.clone());
        Ok(Identity {
            subject,
            name,
            email,
            groups,
        })
    }

    async fn userinfo(&self, url: &str, access_token: &str) -> Result<Value> {
        let response = self
            .http
            .get(url)
            .bearer_auth(access_token)
            .header("accept", "application/json")
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("status {}", response.status());
        }
        let body = response.bytes().await?;
        if body.len() > 64 * 1024 {
            bail!("response too large");
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// Whether this identity may use the admin interface. Without any
    /// restriction configured, everyone the provider authenticates may.
    pub fn is_allowed(&self, identity: &Identity) -> bool {
        if self.allowed_subjects.is_empty() && self.allowed_groups.is_empty() {
            return true;
        }
        self.allowed_subjects.contains(&identity.subject)
            || identity
                .groups
                .iter()
                .any(|g| self.allowed_groups.contains(g))
    }
}

/// Decodes the payload of a (previously verified) JWT.
fn jwt_payload(jwt: &str) -> Result<Value> {
    let payload = jwt.split('.').nth(1).context("malformed ID token")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .context("malformed ID token")?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn oidc(subjects: &[&str], groups: &[&str]) -> Oidc {
        let config = Config::from_toml(
            r#"
            [server]
            public_url = "https://share.example.com"
            admin_url = "https://admin.example.com"
            secret_key = "0123456789abcdef0123456789abcdef"
            [database]
            url = "sqlite::memory:"
            [oidc]
            issuer = "https://auth.example.com"
            client_id = "fileport"
            client_secret = "x"
            "#,
            |_| None,
        )
        .unwrap();
        let mut oidc = config.oidc.unwrap();
        oidc.allowed_subjects = subjects.iter().map(|s| s.to_string()).collect();
        oidc.allowed_groups = groups.iter().map(|s| s.to_string()).collect();
        Oidc::new(&oidc, &config.server.admin_url)
    }

    fn identity(subject: &str, groups: &[&str]) -> Identity {
        Identity {
            subject: subject.into(),
            name: String::new(),
            email: String::new(),
            groups: groups.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn authorization_rules() {
        assert!(oidc(&[], &[]).is_allowed(&identity("anyone", &[])));
        let by_group = oidc(&[], &["admins"]);
        assert!(by_group.is_allowed(&identity("a", &["users", "admins"])));
        assert!(!by_group.is_allowed(&identity("a", &["users"])));
        assert!(!by_group.is_allowed(&identity("a", &[])));
        let by_subject = oidc(&["alice"], &[]);
        assert!(by_subject.is_allowed(&identity("alice", &[])));
        assert!(!by_subject.is_allowed(&identity("bob", &["admins"])));
        let either = oidc(&["alice"], &["admins"]);
        assert!(either.is_allowed(&identity("alice", &[])));
        assert!(either.is_allowed(&identity("bob", &["admins"])));
        assert!(!either.is_allowed(&identity("bob", &["users"])));
    }

    #[test]
    fn redirect_url_and_payload() {
        assert_eq!(
            oidc(&[], &[]).redirect_url,
            "https://admin.example.com/auth/callback"
        );
        // {"sub":"u1","groups":["a","b"]}
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSIsImdyb3VwcyI6WyJhIiwiYiJdfQ.sig";
        let payload = jwt_payload(jwt).unwrap();
        assert_eq!(payload["sub"], "u1");
        assert_eq!(payload["groups"][1], "b");
        assert!(jwt_payload("garbage").is_err());
    }
}
