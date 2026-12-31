use crate::error::{Error, Result};
use crate::keys::get_sanitised_value;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use xipher::PublicKey;

const KEY_URL_PREFIX: &str = "https://";
const WELL_KNOWN_KEY_PATH: &str = "/.well-known/xipher";
const MAX_KEY_RESPONSE_BYTES: usize = 8 << 10;
const MAX_KEY_NAME_LEN: usize = 64;
const KEY_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KEY_REDIRECTS: usize = 5;
const KEY_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_KEY_CACHE_ENTRIES: usize = 128;

#[derive(Deserialize)]
struct PublishedKey {
    #[serde(default)]
    name: String,
    #[serde(rename = "publicKey", default)]
    public_key: String,
}

struct CacheEntry {
    pub_key: String,
    name: String,
    expires: Instant,
}

struct PublicKeyCache {
    entries: HashMap<String, CacheEntry>,
    order: VecDeque<String>,
}

impl PublicKeyCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, url: &str) -> Option<(String, String)> {
        let now = Instant::now();
        let expired = {
            let entry = self.entries.get(url)?;
            entry.expires <= now
        };
        if expired {
            self.remove(url);
            return None;
        }
        if let Some(pos) = self.order.iter().position(|existing| existing == url) {
            self.order.remove(pos);
        }
        self.order.push_back(url.to_string());
        let entry = self.entries.get(url)?;
        Some((entry.pub_key.clone(), entry.name.clone()))
    }

    fn remove(&mut self, url: &str) {
        self.entries.remove(url);
        self.order.retain(|existing| existing != url);
    }

    fn insert(&mut self, url: &str, pub_key: String, name: String) {
        self.insert_with_expiry(url, pub_key, name, Instant::now() + KEY_CACHE_TTL);
    }

    fn insert_with_expiry(&mut self, url: &str, pub_key: String, name: String, expires: Instant) {
        let now = Instant::now();
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.remove(&key);
        }
        if self.entries.contains_key(url) {
            self.remove(url);
        }
        while self.entries.len() >= MAX_KEY_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            url.to_string(),
            CacheEntry {
                pub_key,
                name,
                expires,
            },
        );
        self.order.push_back(url.to_string());
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

fn cache() -> &'static Mutex<PublicKeyCache> {
    static CACHE: OnceLock<Mutex<PublicKeyCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(PublicKeyCache::new()))
}

/// Whether this is the complete address of a public key.
pub fn is_key_url(raw: &str) -> bool {
    raw.trim().starts_with(KEY_URL_PREFIX)
}

fn has_scheme(raw: &str) -> bool {
    let s = raw.trim().as_bytes();
    if s.is_empty() || !s[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1;
    while i < s.len() {
        match s[i] {
            b':' => return i + 2 < s.len() && s[i + 1] == b'/' && s[i + 2] == b'/',
            c if c.is_ascii_alphanumeric() || c == b'+' || c == b'.' || c == b'-' => i += 1,
            _ => return false,
        }
    }
    false
}

fn looks_like_domain(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || has_scheme(raw) || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let authority = match raw.find('/') {
        Some(i) => &raw[..i],
        None => raw,
    };
    if authority.is_empty() {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        None => authority,
    };
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for (idx, label) in labels.iter().enumerate() {
        let b = label.as_bytes();
        if b.is_empty() || !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric()
        {
            return false;
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return false;
        }
        if idx == labels.len() - 1 {
            if b.len() < 2 || !b.iter().all(|c| c.is_ascii_alphabetic()) {
                return false;
            }
        } else if b.len() > 63 {
            return false;
        }
    }
    true
}

pub fn public_looks_like_domain(raw: &str) -> bool {
    looks_like_domain(raw)
}

/// The host of an address without a scheme, such as `localhost:8771/path` or `[::1]:8771`.
fn schemeless_host(raw: &str) -> &str {
    let authority = raw.split('/').next().unwrap_or(raw);
    if authority.starts_with('[') {
        return authority.split_inclusive(']').next().unwrap_or(authority);
    }
    match authority.split_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_lowercase();
    if host == "localhost" {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn normalise_key_url(raw: &str) -> String {
    let raw = raw.trim();
    if has_scheme(raw) {
        return raw.to_string();
    }
    if is_loopback_host(schemeless_host(raw)) {
        format!("http://{raw}")
    } else {
        format!("{KEY_URL_PREFIX}{raw}")
    }
}

fn is_scheme_allowed(u: &url::Url) -> bool {
    if u.scheme() == "https" {
        return true;
    }
    if u.scheme() == "http"
        && let Some(host) = u.host_str()
    {
        return is_loopback_host(host);
    }
    false
}

fn key_url_candidates(raw_url: &str) -> Result<Vec<String>> {
    let mut u = url::Url::parse(raw_url.trim())
        .map_err(|e| Error::Message(format!("invalid public key URL: {e}")))?;
    if !is_scheme_allowed(&u) {
        return crate::error::msg("only https:// URLs are supported for public key resolution");
    }
    if u.path().is_empty() || u.path() == "/" {
        u.set_path(WELL_KNOWN_KEY_PATH);
        return Ok(vec![u.to_string()]);
    }
    let verbatim = u.to_string();
    let mut wk = u.clone();
    let path = format!("{}{}", u.path().trim_end_matches('/'), WELL_KNOWN_KEY_PATH);
    wk.set_path(&path);
    Ok(vec![verbatim, wk.to_string()])
}

fn sanitise_name(name: &str) -> String {
    let trimmed = name.trim();
    let cleaned: String = trimmed.chars().filter(|c| !c.is_control()).collect();
    if cleaned.chars().count() > MAX_KEY_NAME_LEN {
        cleaned.chars().take(MAX_KEY_NAME_LEN).collect()
    } else {
        cleaned
    }
}

fn parse_published_key(body: &[u8]) -> Result<(String, String)> {
    if let Ok(doc) = serde_json::from_slice::<PublishedKey>(body) {
        let pk = doc.public_key.trim();
        if PublicKey::is_pub_key_str(pk) {
            return Ok((pk.to_string(), sanitise_name(&doc.name)));
        }
    }
    if let Ok(s) = std::str::from_utf8(body) {
        let pk = s.trim();
        if PublicKey::is_pub_key_str(pk) {
            return Ok((pk.to_string(), String::new()));
        }
    }
    crate::error::msg("the URL did not serve a valid public key")
}

/// Reads no more than a public key needs. If there is more, the result is `None`.
fn read_published_key(source: impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    source
        .take((MAX_KEY_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut body)?;
    Ok((body.len() <= MAX_KEY_RESPONSE_BYTES).then_some(body))
}

/// The public key in a file, and the name of its owner. The file can contain whatever an address can serve.
pub fn read_public_key_from_file(path: &std::path::Path) -> Result<(String, String)> {
    let body = std::fs::File::open(path)
        .and_then(read_published_key)
        .map_err(|e| Error::Message(format!("failed to read the file with the public key: {e}")))?;
    body.and_then(|body| parse_published_key(&body).ok())
        .ok_or_else(|| Error::Message("the file does not contain a public key".into()))
}

#[cfg(feature = "http")]
fn http_client() -> Result<reqwest::blocking::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_KEY_REDIRECTS {
            attempt.error(format!("stopped after {MAX_KEY_REDIRECTS} redirects"))
        } else if !is_scheme_allowed(attempt.url()) {
            attempt.error("only https:// URLs are supported for public key resolution")
        } else {
            attempt.follow()
        }
    });
    reqwest::blocking::Client::builder()
        .timeout(KEY_FETCH_TIMEOUT)
        .redirect(policy)
        .build()
        .map_err(|e| Error::Message(format!("http client: {e}")))
}

#[cfg(feature = "http")]
fn fetch_one_url(resolved_url: &str) -> Result<(String, String)> {
    if let Some(hit) = cache().lock().unwrap().get(resolved_url) {
        return Ok(hit);
    }
    let client = http_client()?;
    let resp = client.get(resolved_url).send().map_err(|e| {
        Error::Message(format!(
            "failed to fetch public key from {resolved_url}: {e}"
        ))
    })?;
    if resp.status() != reqwest::StatusCode::OK {
        return crate::error::msg(format!(
            "failed to fetch public key from {resolved_url}: unexpected status {}",
            resp.status()
        ));
    }
    let body = read_published_key(resp).map_err(|e| {
        Error::Message(format!(
            "failed to read public key from {resolved_url}: {e}"
        ))
    })?;
    let Some(body) = body else {
        return crate::error::msg("public key response exceeded the size limit");
    };
    let (pk, name) = parse_published_key(&body)?;
    cache()
        .lock()
        .unwrap()
        .insert(resolved_url, pk.clone(), name.clone());
    Ok((pk, name))
}

#[cfg(feature = "http")]
fn fetch_public_key(raw_url: &str) -> Result<(String, String)> {
    let candidates = key_url_candidates(raw_url)?;
    let mut last = None;
    for c in candidates {
        match fetch_one_url(&c) {
            Ok(v) => return Ok(v),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| Error::Message("failed to fetch public key".into())))
}

#[cfg(feature = "http")]
pub fn fetch_public_key_from_url(raw_url: &str) -> Result<(String, String)> {
    fetch_public_key(&normalise_key_url(raw_url))
}

#[cfg(feature = "http")]
pub fn resolve_key_for_encryption(key_or_pwd: &str) -> Result<String> {
    if is_key_url(key_or_pwd) {
        let (pk, _) = fetch_public_key(key_or_pwd)?;
        Ok(pk)
    } else {
        Ok(get_sanitised_value(key_or_pwd, PublicKey::is_pub_key_str))
    }
}

#[cfg(not(feature = "http"))]
pub fn resolve_key_for_encryption(key_or_pwd: &str) -> Result<String> {
    if is_key_url(key_or_pwd) {
        return crate::error::msg("public key URL resolution is unavailable in this build");
    }
    Ok(get_sanitised_value(key_or_pwd, PublicKey::is_pub_key_str))
}

pub fn clear_key_cache() {
    cache().lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_without_a_scheme() {
        for (raw, address) in [
            ("alice.com", "https://alice.com"),
            ("alice.com:8443/keys", "https://alice.com:8443/keys"),
            ("  alice.com  ", "https://alice.com"),
            ("https://alice.com", "https://alice.com"),
            ("http://alice.com", "http://alice.com"), // refused later
            ("localhost", "http://localhost"),
            ("LOCALHOST:8080", "http://LOCALHOST:8080"),
            ("127.0.0.1/key", "http://127.0.0.1/key"),
            ("127.0.0.1:8080/key", "http://127.0.0.1:8080/key"),
            ("[::1]:8080", "http://[::1]:8080"),
            ("10.0.0.1:8080", "https://10.0.0.1:8080"),
        ] {
            assert_eq!(normalise_key_url(raw), address);
        }
    }

    #[test]
    fn only_the_own_computer_does_without_https() {
        for address in [
            "http://localhost/key",
            "http://localhost:8080/key",
            "http://127.0.0.5:9000",
            "http://[::1]:8080",
            "https://localhost/key",
            "https://alice.com",
        ] {
            assert!(key_url_candidates(address).is_ok(), "{address}");
        }
        for address in [
            "http://alice.com/key",
            "http://10.0.0.1",
            "http://localhost.alice.com",
            "ftp://localhost",
        ] {
            assert!(key_url_candidates(address).is_err(), "{address}");
        }
    }

    #[test]
    fn cache_bounds_and_expiry() {
        let mut c = PublicKeyCache::new();
        for i in 0..(MAX_KEY_CACHE_ENTRIES + 10) {
            c.insert(
                &format!("https://example.com/{i}"),
                format!("pk{i}"),
                String::new(),
            );
        }
        assert_eq!(c.entries.len(), MAX_KEY_CACHE_ENTRIES);
        assert!(c.get("https://example.com/0").is_none());
        assert!(c.get("https://example.com/137").is_some());
        let expired = Instant::now() - Duration::from_secs(1);
        c.insert_with_expiry("https://expired.example", "pk".into(), "n".into(), expired);
        assert!(c.get("https://expired.example").is_none());
        c.clear();
        assert!(c.entries.is_empty());
    }
}
