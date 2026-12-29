use crate::config::OIDCProviderConfig;
use crate::credential::{ENTITY_GROUP, ENTITY_SERVICE, ENTITY_USER};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// An identity provider that doesn't answer in this time must not block a start, or a request, forever.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);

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
}

pub struct Authenticator {
    pub cfg: OIDCProviderConfig,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    jwks: Mutex<Option<(JwkSet, Instant)>>,
    client_secret: String,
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

impl Authenticator {
    pub async fn new(cfg: OIDCProviderConfig) -> Result<Self, String> {
        let client_secret = cfg
            .client_secret
            .read()
            .map_err(|e| format!("provider {:?}: resolving client secret: {e}", cfg.name))?;
        let http = reqwest::Client::builder()
            .timeout(PROVIDER_TIMEOUT)
            .build()
            .map_err(|e| format!("provider {:?}: {e}", cfg.name))?;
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
        let mut scopes = cfg.scopes.clone();
        if scopes.is_empty() {
            scopes = vec!["openid".into(), "profile".into(), "email".into()];
        }
        Ok(Self {
            cfg,
            authorization_endpoint: disc.authorization_endpoint,
            token_endpoint: disc.token_endpoint,
            jwks_uri: disc.jwks_uri,
            jwks: Mutex::new(None),
            client_secret,
            scopes,
            http,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_auth(cfg: OIDCProviderConfig) -> Self {
        Self {
            cfg,
            authorization_endpoint: "https://sso.example.com/authorize".into(),
            token_endpoint: "https://sso.example.com/token".into(),
            jwks_uri: "https://sso.example.com/jwks".into(),
            jwks: Mutex::new(None),
            client_secret: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            http: reqwest::Client::new(),
        }
    }

    pub fn auth_code_url(&self, state: &str) -> String {
        let mut params: Vec<(&str, String)> = vec![
            ("client_id", self.cfg.client_id.clone()),
            ("redirect_uri", self.cfg.redirect_uri.clone()),
            ("response_type", "code".into()),
            ("scope", self.scopes.join(" ")),
            ("state", state.to_string()),
        ];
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

    pub async fn exchange_code(&self, code: &str) -> Result<String, String> {
        let mut params: Vec<(&str, String)> = vec![
            ("client_id", self.cfg.client_id.clone()),
            ("code", code.to_string()),
            ("grant_type", "authorization_code".into()),
            ("redirect_uri", self.cfg.redirect_uri.clone()),
        ];
        if !self.client_secret.is_empty() {
            params.push(("client_secret", self.client_secret.clone()));
        }
        let resp = self
            .http
            .post(&self.token_endpoint)
            .form(&params)
            .send()
            .await
            .map_err(|e| format!("token exchange: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("token exchange: status {}", resp.status()));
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
        if !force_refresh {
            let guard = self.jwks.lock().unwrap();
            if let Some((set, at)) = guard.as_ref()
                && at.elapsed().as_secs() < 300
            {
                return Ok(set.clone());
            }
        }
        let set = self.fetch_jwks().await?;
        let mut guard = self.jwks.lock().unwrap();
        *guard = Some((set.clone(), Instant::now()));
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
            validation.set_issuer(&[self.cfg.issuer_url.as_str()]);
            validation.set_audience(&[self.cfg.client_id.as_str()]);
            validation.leeway = 0;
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
        if header.alg == Algorithm::HS256
            || header.alg == Algorithm::HS384
            || header.alg == Algorithm::HS512
        {
            return Err("verifying id token: unsupported symmetric algorithm".into());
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
