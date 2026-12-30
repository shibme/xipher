use crate::credential::can_share_keys;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::io::ErrorKind;

/// A setting without a value (`use_pkce:`) counts as one that isn't there. Templates like to leave such lines behind.
fn or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    value: D,
) -> Result<T, D::Error> {
    Ok(Option::deserialize(value)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SecretSource {
    #[serde(default, deserialize_with = "or_default")]
    pub env: String,
    #[serde(default, deserialize_with = "or_default")]
    pub file: String,
}

impl SecretSource {
    /// Reads the secret. A file stays where it is until [`Config::delete_secret_files`].
    pub fn read(&self) -> Result<String, String> {
        if !self.env.is_empty() {
            let v =
                std::env::var(&self.env).map_err(|_| format!("env var {:?} is empty", self.env))?;
            if v.is_empty() {
                return Err(format!("env var {:?} is empty", self.env));
            }
            return Ok(v);
        }
        if let Some(file) = self.used_file() {
            let b =
                std::fs::read(file).map_err(|e| format!("reading secret file {file:?}: {e}"))?;
            return Ok(String::from_utf8_lossy(&b).trim().to_string());
        }
        Ok(String::new())
    }

    fn used_file(&self) -> Option<&str> {
        (self.env.is_empty() && !self.file.is_empty()).then_some(&self.file)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ClaimsConfig {
    #[serde(default, deserialize_with = "or_default")]
    pub user: String,
    #[serde(default, deserialize_with = "or_default")]
    pub group: String,
    #[serde(default, deserialize_with = "or_default")]
    pub service: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PlaceholdersConfig {
    #[serde(default, deserialize_with = "or_default")]
    pub user: String,
    #[serde(default, deserialize_with = "or_default")]
    pub group: String,
    #[serde(default, deserialize_with = "or_default")]
    pub service: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct OIDCProviderConfig {
    #[serde(skip)]
    pub id: String,
    #[serde(default, deserialize_with = "or_default")]
    pub name: String,
    #[serde(default, deserialize_with = "or_default")]
    pub issuer_url: String,
    #[serde(default, deserialize_with = "or_default")]
    pub client_id: String,
    #[serde(default, deserialize_with = "or_default")]
    pub client_secret: SecretSource,
    #[serde(default, deserialize_with = "or_default")]
    pub redirect_uri: String,
    #[serde(default, deserialize_with = "or_default")]
    pub scopes: Vec<String>,
    #[serde(default, deserialize_with = "or_default")]
    pub use_pkce: Option<bool>,
    #[serde(default, deserialize_with = "or_default")]
    pub claims: ClaimsConfig,
    #[serde(default, deserialize_with = "or_default")]
    pub placeholders: PlaceholdersConfig,
}

impl OIDCProviderConfig {
    /// Only providers that fail because of PKCE have to go without it. All others at least ignore it.
    pub fn uses_pkce(&self) -> bool {
        self.use_pkce.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawServer {
    #[serde(default, deserialize_with = "or_default")]
    host: String,
    #[serde(default, deserialize_with = "or_default")]
    port: u16,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawAuthHeader {
    #[serde(default, deserialize_with = "or_default", rename = "type")]
    r#type: String,
    #[serde(default, deserialize_with = "or_default")]
    name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawCredential {
    #[serde(default, deserialize_with = "or_default")]
    seed: bool,
    #[serde(default, deserialize_with = "or_default")]
    key: bool,
    #[serde(default, deserialize_with = "or_default")]
    timeout: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawLogin {
    #[serde(default, deserialize_with = "or_default")]
    redirect_delay: Option<i64>,
    #[serde(default, deserialize_with = "or_default")]
    remember: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawXipherUrls {
    #[serde(default, deserialize_with = "or_default")]
    default: String,
    #[serde(default, deserialize_with = "or_default")]
    allowed: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawConfig {
    #[serde(default, deserialize_with = "or_default")]
    server: RawServer,
    #[serde(default, deserialize_with = "or_default")]
    seed_file: String,
    #[serde(default, deserialize_with = "or_default")]
    seed_fingerprint: String,
    #[serde(default, deserialize_with = "or_default")]
    pubkey_path: String,
    #[serde(default, deserialize_with = "or_default")]
    providers: BTreeMap<String, OIDCProviderConfig>,
    #[serde(default, deserialize_with = "or_default")]
    auth_header: RawAuthHeader,
    #[serde(default, deserialize_with = "or_default")]
    credential: RawCredential,
    #[serde(default, deserialize_with = "or_default")]
    login: RawLogin,
    #[serde(default, deserialize_with = "or_default")]
    post_quantum: Option<bool>,
    #[serde(default, deserialize_with = "or_default")]
    xipher_urls: RawXipherUrls,
}

#[derive(Debug, Clone, Default)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct AuthHeader {
    pub r#type: String,
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct CredentialConfig {
    pub seed: bool,
    pub key: bool,
    pub timeout: i64,
}

#[derive(Debug, Clone, Default)]
pub struct LoginConfig {
    pub redirect_delay: i64,
    pub remember: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub server: ServerConfig,
    pub seed_file: String,
    /// The only seed to accept. Empty if everything is fine.
    pub seed_fingerprint: String,
    pub pubkey_path: String,
    pub providers: Vec<OIDCProviderConfig>,
    pub auth_header: AuthHeader,
    pub credential: CredentialConfig,
    pub login: LoginConfig,
    pub xipher_home_url: String,
    pub post_quantum: bool,
    pub allowed_callback_urls: Vec<String>,
}

pub const AUTH_HEADER_BEARER: &str = "bearer";
pub const AUTH_HEADER_CUSTOM: &str = "custom";
pub const DEFAULT_PUB_KEY_PATH: &str = "/xpk/";
pub const DEFAULT_LOGIN_REDIRECT_DELAY: i64 = 3;

fn normalize_path_prefix(p: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return DEFAULT_PUB_KEY_PATH.to_string();
    }
    format!("/{}/", p.trim_matches('/'))
}

fn append_allowed(urls: &mut Vec<String>, raw_url: &str) {
    let raw = raw_url.trim();
    if raw.is_empty() {
        return;
    }
    if !urls.iter().any(|u| u == raw) {
        urls.push(raw.to_string());
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let b = std::fs::read(path).map_err(|e| format!("reading config {:?}: {e}", path))?;
        let raw: RawConfig =
            serde_yaml::from_slice(&b).map_err(|e| format!("parsing config: {e}"))?;
        let mut providers = Vec::with_capacity(raw.providers.len());
        for (id, mut p) in raw.providers {
            p.id = id;
            providers.push(p);
        }
        // BTreeMap already yields sorted-by-id order.
        let xipher_home_url = raw.xipher_urls.default.trim().to_string();
        let mut allowed_callback_urls = Vec::new();
        append_allowed(&mut allowed_callback_urls, &xipher_home_url);
        for a in &raw.xipher_urls.allowed {
            append_allowed(&mut allowed_callback_urls, a);
        }
        let login = LoginConfig {
            redirect_delay: raw
                .login
                .redirect_delay
                .unwrap_or(DEFAULT_LOGIN_REDIRECT_DELAY),
            remember: raw.login.remember.unwrap_or(true),
        };
        let c = Config {
            server: ServerConfig {
                host: raw.server.host,
                port: raw.server.port,
            },
            seed_file: raw.seed_file,
            seed_fingerprint: raw.seed_fingerprint.trim().to_string(),
            pubkey_path: normalize_path_prefix(&raw.pubkey_path),
            providers,
            auth_header: AuthHeader {
                r#type: raw.auth_header.r#type,
                name: raw.auth_header.name,
            },
            credential: CredentialConfig {
                seed: raw.credential.seed,
                key: raw.credential.key,
                timeout: raw.credential.timeout,
            },
            login,
            xipher_home_url,
            post_quantum: raw.post_quantum.unwrap_or(true),
            allowed_callback_urls,
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.server.port == 0 {
            return Err("server.port is required".into());
        }
        if self.seed_file.is_empty() {
            return Err("seed_file is required".into());
        }
        if self.providers.is_empty() {
            return Err("at least one provider is required".into());
        }
        let mut seen = std::collections::HashSet::new();
        for p in &self.providers {
            if p.name.is_empty() {
                return Err(format!("provider {:?}: name is required", p.id));
            }
            if !seen.insert(p.name.clone()) {
                return Err(format!("duplicate provider name {:?}", p.name));
            }
            if p.issuer_url.is_empty() {
                return Err(format!("provider {:?}: issuer_url is required", p.id));
            }
            if p.client_id.is_empty() {
                return Err(format!("provider {:?}: client_id is required", p.id));
            }
            if p.redirect_uri.is_empty() {
                return Err(format!("provider {:?}: redirect_uri is required", p.id));
            }
            if p.claims.user.is_empty() && p.claims.group.is_empty() && p.claims.service.is_empty()
            {
                return Err(format!(
                    "provider {:?}: at least one of claims.user/group/service is required",
                    p.id
                ));
            }
            let mut others = self.providers.iter();
            if let Some(other) = others.find(|other| can_share_keys(&other.id, &p.id)) {
                return Err(format!(
                    "providers {:?} and {:?} can't be used together, because their users could get the same keys. Rename one of them, which changes the keys of its users",
                    other.id, p.id
                ));
            }
        }
        match self.auth_header.r#type.as_str() {
            AUTH_HEADER_BEARER => {}
            AUTH_HEADER_CUSTOM => {
                if self.auth_header.name.is_empty() {
                    return Err(
                        "auth_header.name is required when auth_header.type is custom".into(),
                    );
                }
            }
            _ => {
                return Err(format!(
                    "auth_header.type must be {:?} or {:?}",
                    AUTH_HEADER_BEARER, AUTH_HEADER_CUSTOM
                ));
            }
        }
        if !self.credential.seed && !self.credential.key {
            return Err("at least one of credential.seed/credential.key must be true".into());
        }
        if self.allowed_callback_urls.is_empty() {
            return Err(
                "xipher_urls.default or xipher_urls.allowed must list at least one URL".into(),
            );
        }
        if self.login.redirect_delay < 0 || self.login.redirect_delay > 60 {
            return Err("login.redirect_delay must be between 0 and 60 seconds".into());
        }
        if !self.xipher_home_url.is_empty() {
            match url::Url::parse(&self.xipher_home_url) {
                Ok(u) if !u.scheme().is_empty() && u.host_str().is_some() => {}
                _ => return Err("xipher_urls.default must be an absolute URL".into()),
            }
        }
        Ok(())
    }

    /// Deletes the files that secrets came from. This has to be the last step of a start: if one before it fails, the
    /// next start needs them again.
    pub fn delete_secret_files(&self) -> Result<(), String> {
        let client_secrets = self
            .providers
            .iter()
            .filter_map(|p| p.client_secret.used_file());
        for file in client_secrets.chain([self.seed_file.as_str()]) {
            match std::fs::remove_file(file) {
                // Two providers can share a file.
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    return Err(format!("deleting secret file {file:?}: {e}"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn auth_header_name(&self) -> String {
        if self.auth_header.r#type == AUTH_HEADER_BEARER {
            "Authorization".to_string()
        } else {
            self.auth_header.name.clone()
        }
    }
}

pub fn origin_allowed(candidate: &str, allowed: &[String]) -> bool {
    let Ok(u) = url::Url::parse(candidate) else {
        return false;
    };
    if u.scheme().is_empty() || u.host_str().is_none() {
        return false;
    }
    for raw in allowed {
        let Ok(a) = url::Url::parse(raw) else {
            continue;
        };
        if u.scheme() == a.scheme() && u.host_str() == a.host_str() && u.port() == a.port() {
            return true;
        }
    }
    false
}
