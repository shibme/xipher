//! The public keys of an identity provider.
//!
//! Everybody can write a token that none of them fits, as many as they want. The provider must not notice that, or it
//! blocks XKMS sooner or later, and then nobody can sign in any more.

use crate::oidc::explain;
use crate::security::lock;
use serde::Deserialize;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// If a provider takes one of its keys back, XKMS notices it after this time.
const MAX_AGE: Duration = Duration::from_secs(5 * 60);
/// XKMS leaves a provider alone for so long after each answer.
const PAUSE: Duration = Duration::from_secs(5);

/// Nobody has looked at these yet. If XKMS doesn't know the type of one of them, the others still work.
type Keys = Arc<[Value]>;

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Value>,
}

pub struct ProviderKeys {
    uri: String,
    http: reqwest::Client,
    /// The last keys that came, and when that was.
    known: Mutex<Option<(Keys, Instant)>>,
    /// The last answer, which can be a failure, and when it came. Whoever has the lock is the only one who asks.
    last: tokio::sync::Mutex<Option<(Result<Keys, String>, Instant)>>,
}

impl ProviderKeys {
    pub fn new(uri: String, http: reqwest::Client) -> Arc<Self> {
        Arc::new(Self {
            uri,
            http,
            known: Mutex::default(),
            last: tokio::sync::Mutex::default(),
        })
    }

    /// The keys that XKMS has. Nobody has to wait for them, even if XKMS is asking for new ones.
    pub fn known(&self) -> Option<Keys> {
        let known = lock(&self.known);
        let (keys, since) = known.as_ref()?;
        (since.elapsed() < MAX_AGE).then(|| keys.clone())
    }

    /// The keys that the provider has now, or had a moment ago. All who wait get the same answer.
    pub async fn newest(self: &Arc<Self>) -> Result<Keys, String> {
        let this = self.clone();
        // This goes on when a client disconnects. Otherwise, the next one could ask again at once.
        let answer = tokio::spawn(async move {
            let mut last = this.last.lock().await;
            if let Some((answer, since)) = &*last
                && since.elapsed() < PAUSE
            {
                return answer.clone();
            }
            let answer = this.ask().await;
            if let Ok(keys) = &answer {
                *lock(&this.known) = Some((keys.clone(), Instant::now()));
            }
            *last = Some((answer.clone(), Instant::now()));
            answer
        });
        answer.await.map_err(|e| e.to_string())?
    }

    async fn ask(&self) -> Result<Keys, String> {
        let answer = self.http.get(&self.uri).send().await;
        let answer = match answer.and_then(|answer| answer.error_for_status()) {
            Ok(answer) => answer.json().await,
            Err(e) => Err(e),
        };
        let set: KeySet =
            answer.map_err(|e| format!("asking the provider for its keys: {}", explain(e)))?;
        Ok(set.keys.into())
    }

    /// Everything that has happened was this much earlier.
    #[cfg(test)]
    pub async fn let_time_pass(&self, time: Duration) {
        if let Some((_, since)) = lock(&self.known).as_mut() {
            *since -= time;
        }
        if let Some((_, since)) = self.last.lock().await.as_mut() {
            *since -= time;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct Provider {
        requests: AtomicUsize,
        is_down: AtomicBool,
    }

    /// It takes a moment until it answers.
    async fn answer(State(provider): State<Arc<Provider>>) -> (StatusCode, &'static str) {
        provider.requests.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(50)).await;
        match provider.is_down.load(Ordering::Relaxed) {
            true => (StatusCode::SERVICE_UNAVAILABLE, "{}"),
            false => (StatusCode::OK, r#"{ "keys": [{ "kid": "main" }] }"#),
        }
    }

    async fn start() -> (Arc<Provider>, Arc<ProviderKeys>) {
        let provider = Arc::new(Provider::default());
        let routes = axum::Router::new().fallback(answer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/jwks", listener.local_addr().unwrap());
        let server = axum::serve(listener, routes.with_state(provider.clone()));
        tokio::spawn(server.into_future());
        (provider, ProviderKeys::new(uri, reqwest::Client::new()))
    }

    #[tokio::test]
    async fn many_share_one_answer() {
        let (provider, keys) = start().await;
        for expected in [1, 2] {
            let asking = tokio::task::JoinSet::from_iter((0..50).map(|_| {
                let keys = keys.clone();
                async move { keys.newest().await }
            }));
            for answer in asking.join_all().await {
                assert_eq!(answer.unwrap()[0]["kid"], "main");
            }
            // Whoever comes a bit later gets it, too.
            keys.let_time_pass(PAUSE / 2).await;
            keys.newest().await.unwrap();
            assert_eq!(provider.requests.load(Ordering::Relaxed), expected);
            keys.let_time_pass(PAUSE).await;
        }
    }

    #[tokio::test]
    async fn nobody_can_make_the_provider_start_again() {
        let (provider, keys) = start().await;
        for _ in 0..5 {
            // This client disconnects before the answer comes.
            let time = Duration::from_millis(5);
            tokio::time::timeout(time, keys.newest()).await.unwrap_err();
        }
        keys.newest().await.unwrap();
        assert_eq!(provider.requests.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_failure_does_not_take_the_keys_away() {
        let (provider, keys) = start().await;
        assert!(keys.known().is_none());
        keys.newest().await.unwrap();
        provider.is_down.store(true, Ordering::Relaxed);
        keys.let_time_pass(PAUSE).await;
        for _ in 0..5 {
            assert!(keys.newest().await.unwrap_err().contains("503"));
            assert!(keys.known().is_some());
        }
        assert_eq!(provider.requests.load(Ordering::Relaxed), 2);
        // But they aren't good forever.
        keys.let_time_pass(MAX_AGE).await;
        assert!(keys.known().is_none());
        provider.is_down.store(false, Ordering::Relaxed);
        keys.newest().await.unwrap();
        assert!(keys.known().is_some());
    }
}
