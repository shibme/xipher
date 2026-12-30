use crate::config::OIDCProviderConfig;
use crate::credential::{ENTITY_GROUP, ENTITY_SERVICE, ENTITY_USER};
use crate::security::lock;
use crate::token::{ALGORITHMS, Algorithm, Token, string_claim, string_slice_claim};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// An identity provider that doesn't answer in this time must not block a start, or a request, forever.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);

/// Somebody can have more than one, and each of them has its own key.
#[derive(Serialize)]
pub struct Identity {
    pub kind: &'static str,
    pub id: String,
}

#[derive(Debug, Deserialize)]
struct Discovery {
    #[serde(default)]
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    id_token_signing_alg_values_supported: Vec<String>,
}

/// The public keys of a provider. If XKMS doesn't know the type of one of them, the others still work.
#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Value>,
}

pub struct Authenticator {
    pub cfg: OIDCProviderConfig,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// How the provider calls itself in its tokens.
    issuers: Vec<String>,
    /// How the provider signs its tokens.
    algorithms: Vec<&'static Algorithm>,
    keys: Mutex<Option<(Vec<Value>, Instant)>>,
    client_secret: String,
    /// The provider doesn't take the client secret from the header.
    wants_secret_in_form: AtomicBool,
    scopes: Vec<String>,
    http: reqwest::Client,
}

/// Adds the cause, for example a timeout. On its own, the error only says that the request has failed.
fn explain(error: reqwest::Error) -> String {
    let mut words = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(error) = cause {
        words = format!("{words}: {error}");
        cause = error.source();
    }
    words
}

/// Why the provider has refused a request. It says so in JSON, see section 5.2 of RFC 6749.
async fn refusal(response: reqwest::Response) -> String {
    let status = response.status();
    let body: Value = response.json().await.unwrap_or_default();
    let words = ["error", "error_description"].map(|name| body[name].as_str().unwrap_or("?"));
    format!("{status} {words:?}")
}

impl Authenticator {
    pub async fn new(cfg: OIDCProviderConfig) -> Result<Self, String> {
        let client_secret = cfg
            .client_secret
            .read()
            .map_err(|e| format!("provider {:?}: resolving client secret: {e}", cfg.name))?;
        let http = reqwest::Client::builder()
            .timeout(PROVIDER_TIMEOUT)
            .build()
            .map_err(|e| format!("provider {:?}: {}", cfg.name, explain(e)))?;
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            cfg.issuer_url.trim_end_matches('/')
        );
        let resp = http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| format!("provider {:?}: oidc discovery: {}", cfg.name, explain(e)))?;
        if !resp.status().is_success() {
            return Err(format!(
                "provider {:?}: oidc discovery: status {}",
                cfg.name,
                resp.status()
            ));
        }
        let disc: Discovery = resp
            .json()
            .await
            .map_err(|e| format!("provider {:?}: oidc discovery: {}", cfg.name, explain(e)))?;
        if !disc.issuer.is_empty()
            && disc.issuer.trim_end_matches('/') != cfg.issuer_url.trim_end_matches('/')
        {
            return Err(format!(
                "provider {:?}: oidc discovery: issuer mismatch",
                cfg.name
            ));
        }
        Ok(Self::from_discovery(cfg, disc, client_secret, http))
    }

    fn from_discovery(
        cfg: OIDCProviderConfig,
        disc: Discovery,
        client_secret: String,
        http: reqwest::Client,
    ) -> Self {
        let mut scopes = cfg.scopes.clone();
        if scopes.is_empty() {
            scopes = vec!["openid".into(), "profile".into(), "email".into()];
        }
        let mut issuers = vec![if disc.issuer.is_empty() {
            cfg.issuer_url.clone()
        } else {
            disc.issuer
        }];
        if issuers[0] == "https://accounts.google.com" {
            // Google writes it both ways.
            issuers.push("accounts.google.com".into());
        }
        let mut names = disc.id_token_signing_alg_values_supported;
        if !ALGORITHMS.iter().any(|a| names.iter().any(|n| n == a.name)) {
            if !names.is_empty() {
                eprintln!(
                    "Warning: provider {:?} signs its tokens with {}. XKMS can only check {}.",
                    cfg.name,
                    names.join(", "),
                    ALGORITHMS.each_ref().map(|a| a.name).join(", ")
                );
            }
            // Every provider has to know this one.
            names = vec!["RS256".into()];
        }
        let is_expected = |algorithm: &&Algorithm| names.iter().any(|name| name == algorithm.name);
        let algorithms = ALGORITHMS.iter().filter(is_expected).collect();
        Self {
            cfg,
            authorization_endpoint: disc.authorization_endpoint,
            token_endpoint: disc.token_endpoint,
            jwks_uri: disc.jwks_uri,
            issuers,
            algorithms,
            keys: Mutex::new(None),
            client_secret,
            wants_secret_in_form: AtomicBool::new(false),
            scopes,
            http,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_auth(cfg: OIDCProviderConfig) -> Self {
        let disc = Discovery {
            issuer: String::new(),
            authorization_endpoint: "https://sso.example.com/authorize".into(),
            token_endpoint: "https://sso.example.com/token".into(),
            jwks_uri: "https://sso.example.com/jwks".into(),
            id_token_signing_alg_values_supported: Vec::new(),
        };
        Self::from_discovery(cfg, disc, String::new(), reqwest::Client::new())
    }

    pub fn auth_code_url(&self, state: &str, verifier: &str) -> String {
        let mut params: Vec<(&str, String)> = vec![
            ("client_id", self.cfg.client_id.clone()),
            ("redirect_uri", self.cfg.redirect_uri.clone()),
            ("response_type", "code".into()),
            ("scope", self.scopes.join(" ")),
            ("state", state.to_string()),
        ];
        if self.cfg.uses_pkce() {
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
            params.push(("code_challenge", challenge));
            params.push(("code_challenge_method", "S256".into()));
        }
        params.sort_by(|a, b| a.0.cmp(b.0));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        if self.authorization_endpoint.contains('?') {
            format!("{}&{query}", self.authorization_endpoint)
        } else {
            format!("{}?{query}", self.authorization_endpoint)
        }
    }

    pub async fn exchange_code(&self, code: &str, verifier: &str) -> Result<String, String> {
        // According to the standard, the client secret belongs into the header. But some providers only take it from the
        // form, and there is no reliable way to know.
        let in_header =
            !self.client_secret.is_empty() && !self.wants_secret_in_form.load(Ordering::Relaxed);
        let mut resp = self.request_token(code, verifier, in_header).await?;
        if in_header && resp.status().is_client_error() {
            let first = refusal(resp).await;
            resp = self.request_token(code, verifier, false).await?;
            if !resp.status().is_success() {
                let second = refusal(resp).await;
                return Err(format!(
                    "token exchange: {first}, and with the client secret in the form: {second}"
                ));
            }
            self.wants_secret_in_form.store(true, Ordering::Relaxed);
        }
        if !resp.status().is_success() {
            return Err(format!("token exchange: {}", refusal(resp).await));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("token exchange: {e}"))?;
        body.get("id_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "no id_token in token response".to_string())
    }

    async fn request_token(
        &self,
        code: &str,
        verifier: &str,
        secret_in_header: bool,
    ) -> Result<reqwest::Response, String> {
        let mut request = self.http.post(&self.token_endpoint);
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.cfg.redirect_uri),
        ];
        if self.cfg.uses_pkce() {
            form.push(("code_verifier", verifier));
        }
        if secret_in_header {
            let encode = |text: &str| -> String {
                url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
            };
            request = request.basic_auth(
                encode(&self.cfg.client_id),
                Some(encode(&self.client_secret)),
            );
        } else {
            form.push(("client_id", &self.cfg.client_id));
            if !self.client_secret.is_empty() {
                form.push(("client_secret", &self.client_secret));
            }
        }
        request
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("token exchange: {}", explain(e)))
    }

    async fn fetch_keys(&self) -> Result<Vec<Value>, String> {
        let answer = self.http.get(&self.jwks_uri).send().await;
        let answer = answer.and_then(|answer| answer.error_for_status());
        let keys = match answer {
            Ok(answer) => answer.json::<KeySet>().await,
            Err(e) => Err(e),
        };
        keys.map(|set| set.keys)
            .map_err(|e| format!("fetching the keys of the provider: {}", explain(e)))
    }

    async fn keys(&self, force_refresh: bool) -> Result<Vec<Value>, String> {
        if !force_refresh
            && let Some((keys, at)) = lock(&self.keys).as_ref()
            && at.elapsed().as_secs() < 300
        {
            return Ok(keys.clone());
        }
        let keys = self.fetch_keys().await?;
        *lock(&self.keys) = Some((keys.clone(), Instant::now()));
        Ok(keys)
    }

    /// Returns what a token says, but only if all of it is right. The order matters: a token that is too old or for
    /// somebody else must not make XKMS ask the provider for its keys.
    pub async fn verify(&self, raw_id_token: &str) -> Result<Map<String, Value>, String> {
        let token = Token::read(raw_id_token).ok_or("this isn't a signed token")?;
        token.check_claims(&self.issuers, &self.cfg.client_id)?;
        let algorithm = token.algorithm(&self.algorithms)?;
        let is_real =
            |keys: Vec<Value>| keys.iter().any(|key| token.is_signed_with(algorithm, key));
        // If no key fits, the provider may have a new one.
        if is_real(self.keys(false).await?) || is_real(self.keys(true).await?) {
            Ok(token.into_claims())
        } else {
            Err("the token isn't signed with a key of the provider".into())
        }
    }

    /// Who somebody can be with these claims.
    pub fn identities(&self, claims: &Map<String, Value>) -> Vec<Identity> {
        let names = &self.cfg.claims;
        let one = |kind, claim: &str| (kind, vec![string_claim(claims, claim)]);
        [
            one(ENTITY_USER, &names.user),
            one(ENTITY_SERVICE, &names.service),
            (ENTITY_GROUP, string_slice_claim(claims, &names.group)),
        ]
        .into_iter()
        .flat_map(|(kind, ids)| ids.into_iter().map(move |id| Identity { kind, id }))
        .filter(|identity| !identity.id.is_empty())
        .collect()
    }
}

pub async fn verify_any(
    raw_id_token: &str,
    auths: &[Authenticator],
) -> Result<(Map<String, Value>, usize), String> {
    let mut last_err = None;
    for (i, a) in auths.iter().enumerate() {
        match a.verify(raw_id_token).await {
            Ok(claims) => return Ok((claims, i)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| "no providers configured".into()))
}
