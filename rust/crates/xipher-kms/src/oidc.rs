use crate::config::OIDCProviderConfig;
use crate::credential::{ENTITY_GROUP, ENTITY_SERVICE, ENTITY_USER};
use crate::security::lock;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::dangerous::insecure_decode_claims;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// An identity provider that doesn't answer in this time must not block a start, or a request, forever.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);
/// Clocks are never exactly the same, so a token may seem to come from the near future.
const CLOCK_DIFFERENCE: u64 = 5 * 60;

#[derive(Debug, Clone)]
pub struct Identity {
    pub entity_type: String,
    pub id: String,
    pub name: String,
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

pub struct Authenticator {
    pub cfg: OIDCProviderConfig,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// How the provider calls itself in its tokens.
    issuers: Vec<String>,
    /// How the provider signs its tokens.
    algorithms: Vec<Algorithm>,
    jwks: Mutex<Option<(JwkSet, Instant)>>,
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
        let mut algorithms: Vec<Algorithm> = disc
            .id_token_signing_alg_values_supported
            .iter()
            .filter_map(|name| name.parse().ok())
            // For these, the client secret would be the key. XKMS only trusts keys that nobody but the provider has.
            .filter(|algorithm: &Algorithm| algorithm.family() != AlgorithmFamily::Hmac)
            .collect();
        if algorithms.is_empty() {
            let names = disc.id_token_signing_alg_values_supported.join(", ");
            if !names.is_empty() {
                eprintln!(
                    "Warning: provider {:?} signs its tokens with {names}. XKMS can't check that, only RS256 to RS512, PS256 to PS512, ES256, ES384 and EdDSA.",
                    cfg.name
                );
            }
            algorithms.push(Algorithm::RS256);
        }
        Self {
            cfg,
            authorization_endpoint: disc.authorization_endpoint,
            token_endpoint: disc.token_endpoint,
            jwks_uri: disc.jwks_uri,
            issuers,
            algorithms,
            jwks: Mutex::new(None),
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

    async fn fetch_jwks(&self) -> Result<JwkSet, String> {
        let resp = self
            .http
            .get(&self.jwks_uri)
            .send()
            .await
            .map_err(|e| format!("fetching jwks: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("fetching jwks: status {}", resp.status()));
        }
        resp.json::<JwkSet>()
            .await
            .map_err(|e| format!("fetching jwks: {e}"))
    }

    async fn jwks(&self, force_refresh: bool) -> Result<JwkSet, String> {
        if !force_refresh
            && let Some((set, at)) = lock(&self.jwks).as_ref()
            && at.elapsed().as_secs() < 300
        {
            return Ok(set.clone());
        }
        let set = self.fetch_jwks().await?;
        *lock(&self.jwks) = Some((set.clone(), Instant::now()));
        Ok(set)
    }

    fn verify_with_jwks(
        &self,
        raw_id_token: &str,
        header: &jsonwebtoken::Header,
        jwks: &JwkSet,
    ) -> Result<Map<String, Value>, String> {
        let candidates: Vec<&jsonwebtoken::jwk::Jwk> = jwks
            .keys
            .iter()
            .filter(|k| match &header.kid {
                Some(kid) => k.common.key_id.as_deref() == Some(kid.as_str()),
                None => true,
            })
            .collect();
        if candidates.is_empty() {
            return Err("verifying id token: no matching jwk".into());
        }
        let mut last_err = String::new();
        for jwk in candidates {
            let key = match DecodingKey::from_jwk(jwk) {
                Ok(k) => k,
                Err(e) => {
                    last_err = format!("verifying id token: {e}");
                    continue;
                }
            };
            let mut validation = Validation::new(header.alg);
            validation.set_issuer(&self.issuers);
            validation.set_audience(&[self.cfg.client_id.as_str()]);
            // Without this, a token that doesn't say who it is for would be good enough. Some providers give such tokens
            // to every application.
            validation.set_required_spec_claims(&["exp", "iss", "aud"]);
            validation.validate_nbf = true;
            validation.leeway = CLOCK_DIFFERENCE;
            // But no token is good for longer than it says.
            validation.reject_tokens_expiring_in_less_than = CLOCK_DIFFERENCE;
            match decode::<Value>(raw_id_token, &key, &validation) {
                Ok(data) => {
                    let Value::Object(map) = data.claims else {
                        return Err("parsing claims: expected object".into());
                    };
                    return Ok(map);
                }
                Err(e) => last_err = format!("verifying id token: {e}"),
            }
        }
        Err(last_err)
    }

    pub async fn verify(&self, raw_id_token: &str) -> Result<Map<String, Value>, String> {
        let header = decode_header(raw_id_token).map_err(|e| format!("verifying id token: {e}"))?;
        if !self.algorithms.contains(&header.alg) {
            return Err("verifying id token: the provider doesn't use this algorithm".into());
        }
        // Nothing is certain about these claims yet. They only tell which provider to ask, so that the others aren't
        // bothered, and nobody waits for one that is down.
        let claims: Map<String, Value> =
            insecure_decode_claims(raw_id_token).map_err(|e| format!("verifying id token: {e}"))?;
        if !self.issuers.contains(&string_claim(&claims, "iss")) {
            return Err("verifying id token: it comes from another provider".into());
        }
        let jwks = self.jwks(false).await?;
        match self.verify_with_jwks(raw_id_token, &header, &jwks) {
            Ok(claims) => Ok(claims),
            Err(first_err) => {
                // Key rotation: refresh the JWKS once and retry before failing.
                let fresh = self.jwks(true).await?;
                self.verify_with_jwks(raw_id_token, &header, &fresh)
                    .map_err(|_| first_err)
            }
        }
    }

    pub fn identities_from_claims(&self, claims: &Map<String, Value>) -> Vec<Identity> {
        let name = string_claim(claims, "name");
        let mut ids = Vec::new();
        if !self.cfg.claims.user.is_empty() {
            let v = string_claim(claims, &self.cfg.claims.user);
            if !v.is_empty() {
                ids.push(Identity {
                    entity_type: ENTITY_USER.into(),
                    id: v,
                    name: name.clone(),
                });
            }
        }
        if !self.cfg.claims.service.is_empty() {
            let v = string_claim(claims, &self.cfg.claims.service);
            if !v.is_empty() {
                ids.push(Identity {
                    entity_type: ENTITY_SERVICE.into(),
                    id: v,
                    name: name.clone(),
                });
            }
        }
        if !self.cfg.claims.group.is_empty() {
            for g in string_slice_claim(claims, &self.cfg.claims.group) {
                ids.push(Identity {
                    entity_type: ENTITY_GROUP.into(),
                    id: g,
                    name: name.clone(),
                });
            }
        }
        ids
    }

    pub fn has_identity(
        &self,
        claims: &Map<String, Value>,
        entity_type: &str,
        entity_id: &str,
    ) -> bool {
        self.identities_from_claims(claims)
            .iter()
            .any(|i| i.entity_type == entity_type && i.id == entity_id)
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

pub fn string_claim(claims: &Map<String, Value>, key: &str) -> String {
    claims
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn string_slice_claim(claims: &Map<String, Value>, key: &str) -> Vec<String> {
    match claims.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}
