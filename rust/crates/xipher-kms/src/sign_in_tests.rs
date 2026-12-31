//! Tests with an identity provider that signs real tokens.

use crate::Server;
use crate::config::{
    AuthHeader, ClaimsConfig, Config, CredentialConfig, OIDCProviderConfig, SecretSource,
};
use crate::oidc::Authenticator;
use crate::token::ALGORITHMS;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, PqdsaKeyPair,
    PqdsaSigningAlgorithm, RsaEncoding, RsaKeyPair,
};
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;
use xipher::SecretKey;

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A key of an identity provider.
struct Signer {
    algorithm: &'static str,
    /// The part for everybody.
    public_key: Value,
    sign: Sign,
}

impl Signer {
    fn new(algorithm: &'static str) -> Self {
        match algorithm {
            "RS256" => Self::rsa(algorithm, &signature::RSA_PKCS1_SHA256),
            "RS384" => Self::rsa(algorithm, &signature::RSA_PKCS1_SHA384),
            "RS512" => Self::rsa(algorithm, &signature::RSA_PKCS1_SHA512),
            "PS256" => Self::rsa(algorithm, &signature::RSA_PSS_SHA256),
            "PS384" => Self::rsa(algorithm, &signature::RSA_PSS_SHA384),
            "PS512" => Self::rsa(algorithm, &signature::RSA_PSS_SHA512),
            "ES256" => Self::ec(algorithm, &signature::ECDSA_P256_SHA256_FIXED_SIGNING),
            "ES384" => Self::ec(algorithm, &signature::ECDSA_P384_SHA384_FIXED_SIGNING),
            "ES512" => Self::ec(algorithm, &signature::ECDSA_P521_SHA512_FIXED_SIGNING),
            "EdDSA" | "Ed25519" => {
                let key = Ed25519KeyPair::generate().unwrap();
                let x = encode(key.public_key());
                let sign = move |message: &[u8]| key.sign(message).as_ref().to_vec();
                Self::with(
                    algorithm,
                    json!({ "kty": "OKP", "crv": "Ed25519", "x": x }),
                    sign,
                )
            }
            "ML-DSA-44" => Self::ml_dsa(algorithm, &signature::ML_DSA_44_SIGNING),
            "ML-DSA-65" => Self::ml_dsa(algorithm, &signature::ML_DSA_65_SIGNING),
            "ML-DSA-87" => Self::ml_dsa(algorithm, &signature::ML_DSA_87_SIGNING),
            other => panic!("there is no test for {other}"),
        }
    }

    fn with(
        algorithm: &'static str,
        mut public_key: Value,
        sign: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        public_key["kid"] = algorithm.into();
        public_key["use"] = "sig".into();
        Self {
            algorithm,
            public_key,
            sign: Box::new(sign),
        }
    }

    fn rsa(algorithm: &'static str, encoding: &'static dyn RsaEncoding) -> Self {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let n = encode(key.public_key().modulus().big_endian_without_leading_zero());
        let e = encode(
            key.public_key()
                .exponent()
                .big_endian_without_leading_zero(),
        );
        let sign = move |message: &[u8]| {
            let mut signature = vec![0; key.public_modulus_len()];
            key.sign(encoding, &SystemRandom::new(), message, &mut signature)
                .unwrap();
            signature
        };
        Self::with(algorithm, json!({ "kty": "RSA", "n": n, "e": e }), sign)
    }

    fn ec(algorithm: &'static str, how: &'static EcdsaSigningAlgorithm) -> Self {
        let key = EcdsaKeyPair::generate(how).unwrap();
        let point = &key.public_key().as_ref()[1..];
        let (x, y) = point.split_at(point.len() / 2);
        let public_key = json!({ "kty": "EC", "x": encode(x), "y": encode(y) });
        Self::with(algorithm, public_key, move |message: &[u8]| {
            let signature = key.sign(&SystemRandom::new(), message).unwrap();
            signature.as_ref().to_vec()
        })
    }

    fn ml_dsa(algorithm: &'static str, how: &'static PqdsaSigningAlgorithm) -> Self {
        let key = PqdsaKeyPair::generate(how).unwrap();
        let public_key = json!({ "kty": "AKP", "alg": algorithm, "pub": encode(key.public_key()) });
        Self::with(algorithm, public_key, move |message: &[u8]| {
            let mut signature = vec![0; how.signature_len()];
            key.sign(message, &mut signature).unwrap();
            signature
        })
    }

    fn token(&self, header: &Value, claims: &Value) -> String {
        let message = format!(
            "{}.{}",
            encode(header.to_string()),
            encode(claims.to_string())
        );
        let signature = (self.sign)(message.as_bytes());
        format!("{message}.{}", encode(signature))
    }
}

struct Idp {
    issuer: String,
    keys: Vec<Signer>,
    /// The client secret has to be in the form, not in the header.
    is_picky: bool,
    /// GitHub Actions has no sign-in, only tokens.
    has_sign_in: bool,
    /// The token for the next sign-in.
    token: Mutex<String>,
    /// What XKMS has sent to get it.
    requests: Mutex<Vec<(HeaderMap, String)>>,
    /// How often somebody has asked for the public keys.
    key_requests: AtomicUsize,
    /// How many of the keys everybody can see.
    public: AtomicUsize,
}

impl Idp {
    async fn start(is_picky: bool) -> Arc<Self> {
        Self::start_with(is_picky, &["RS256"]).await
    }

    async fn start_with(is_picky: bool, algorithms: &[&'static str]) -> Arc<Self> {
        Self::start_as(is_picky, true, algorithms).await
    }

    async fn start_without_sign_in() -> Arc<Self> {
        Self::start_as(false, false, &["RS256"]).await
    }

    async fn start_as(is_picky: bool, has_sign_in: bool, algorithms: &[&'static str]) -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = Arc::new(Self {
            issuer: format!("http://{}", listener.local_addr().unwrap()),
            keys: algorithms.iter().map(|name| Signer::new(name)).collect(),
            is_picky,
            has_sign_in,
            token: Mutex::default(),
            requests: Mutex::default(),
            key_requests: AtomicUsize::new(0),
            public: AtomicUsize::new(algorithms.len()),
        });
        let routes = axum::Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(idp.clone());
        tokio::spawn(async { axum::serve(listener, routes).await });
        idp
    }

    /// Something that a token of Alice says. `null` takes a claim away.
    fn claims(&self, changes: Value) -> Value {
        let mut claims = json!({
            "iss": self.issuer, "aud": "xkms", "sub": "payments", "email": "alice@example.com", "name": "Alice",
            "groups": ["platform", "org/security"], "exp": now() + 60,
        });
        for (name, value) in changes.as_object().unwrap() {
            claims[name] = value.clone();
        }
        claims.as_object_mut().unwrap().retain(|_, v| !v.is_null());
        claims
    }

    /// A token from one of the keys.
    fn token_from(&self, key: &Signer, changes: Value) -> String {
        let header = json!({ "alg": key.algorithm, "kid": key.algorithm });
        key.token(&header, &self.claims(changes))
    }

    fn token_with(&self, changes: Value) -> String {
        self.token_from(&self.keys[0], changes)
    }

    fn config(&self, id: &str) -> OIDCProviderConfig {
        OIDCProviderConfig {
            id: id.into(),
            name: id.into(),
            issuer_url: self.issuer.clone(),
            client_id: "xkms".into(),
            client_secret: SecretSource {
                // Every system has this variable, and its value has characters that need care.
                env: "PATH".into(),
                ..Default::default()
            },
            redirect_uri: "https://xkms.example.com/callback".into(),
            claims: ClaimsConfig {
                user: "email".into(),
                group: "groups".into(),
                service: "sub".into(),
            },
            ..Default::default()
        }
    }
}

/// Without a name for the header, it is the usual one.
async fn start_xkms(providers: Vec<OIDCProviderConfig>, auth_header: &str) -> axum::Router {
    let name = format!("xkms-sign-in-{}", encode(&providers[0].issuer_url));
    let seed_file = std::env::temp_dir().join(name);
    std::fs::write(&seed_file, hex::encode((0u8..64).collect::<Vec<_>>())).unwrap();
    let is_usual = auth_header.is_empty();
    let header_type = if is_usual { "bearer" } else { "custom" };
    let cfg = Config {
        seed_file: seed_file.to_str().unwrap().into(),
        pubkey_path: "/xpk/".into(),
        providers,
        auth_header: AuthHeader {
            r#type: header_type.into(),
            name: auth_header.into(),
        },
        credential: CredentialConfig {
            key: true,
            ..Default::default()
        },
        xipher_home_url: "https://xipher.org".into(),
        allowed_callback_urls: vec!["https://xipher.org".into()],
        ..Default::default()
    };
    let server = Server::new(cfg).await.unwrap();
    std::fs::remove_file(seed_file).unwrap();
    Arc::new(server).router()
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let issuer = &idp.issuer;
    let mut algorithms: Vec<_> = idp.keys.iter().map(|key| key.algorithm).collect();
    // XKMS must never accept these two, whatever a provider says.
    algorithms.extend(["HS256", "none"]);
    let mut discovery = json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/jwks"),
        "id_token_signing_alg_values_supported": algorithms,
    });
    if idp.has_sign_in {
        discovery["authorization_endpoint"] = format!("{issuer}/authorize").into();
        discovery["token_endpoint"] = format!("{issuer}/token").into();
    }
    Json(discovery)
}

async fn jwks(State(idp): State<Arc<Idp>>) -> Json<Value> {
    idp.key_requests.fetch_add(1, Ordering::Relaxed);
    // XKMS can't do anything with these. They must not get in the way of the others.
    let mut keys = vec![
        json!({ "kty": "NEW", "kid": "next", "use": "dance", "key_ops": 5 }),
        json!({ "kty": "RSA", "n": "AAAA" }),
        json!({ "kty": "AKP", "pub": "AAAA" }),
        json!("not a key"),
    ];
    let public = idp.keys.iter().take(idp.public.load(Ordering::Relaxed));
    keys.extend(public.map(|key| key.public_key.clone()));
    Json(json!({ "keys": keys }))
}

async fn token(
    State(idp): State<Arc<Idp>>,
    headers: HeaderMap,
    form: String,
) -> (StatusCode, Json<Value>) {
    let is_in_form = form.contains("client_secret=");
    let is_wrong = form.contains("code=wrong");
    idp.requests.lock().unwrap().push((headers, form));
    let refuse = |status, error| (status, Json(json!({ "error": error })));
    if idp.is_picky && !is_in_form {
        return refuse(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    if is_wrong {
        return refuse(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let token = json!({ "id_token": *idp.token.lock().unwrap() });
    (StatusCode::OK, Json(token))
}

fn encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn now() -> u64 {
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    time.unwrap().as_secs()
}

/// Sends a request to XKMS. Returns the status, the headers and the content.
async fn send_with(
    xkms: &axum::Router,
    (method, path): (&str, &str),
    (header, value): (&str, &str),
) -> (u16, HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header, value)
        .body(Body::empty())
        .unwrap();
    let response = xkms.clone().oneshot(request).await.unwrap();
    let (status, headers) = (response.status().as_u16(), response.headers().clone());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

async fn send(xkms: &axum::Router, method: &str, path: &str, token: &str) -> (u16, String) {
    let value = format!("Bearer {token}");
    let (status, _, body) = send_with(xkms, (method, path), ("authorization", &value)).await;
    (status, body)
}

/// What XKMS says to the script of a page.
fn read_page(page: &str) -> Value {
    assert_eq!(page.matches("<script").count(), 2, "{page}");
    let (_, rest) = page.split_once("\nconst XKMS = ").unwrap();
    let (data, _) = rest.split_once(";\n").unwrap();
    serde_json::from_str(data).unwrap()
}

fn read_form(text: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

fn fragment(address: &str) -> HashMap<String, String> {
    let (_, fragment) = address.split_once('#').unwrap();
    read_form(fragment)
}

#[tokio::test]
async fn only_a_good_token_leads_to_a_key() {
    let idp = Idp::start(false).await;
    let xkms = start_xkms(vec![idp.config("corp")], "").await;
    let post = async |path: &str, token: &str| {
        send(&xkms, "POST", &format!("/api/v1/credential/{path}"), token).await
    };

    // Everybody gets the secret key that belongs to their public one.
    let good = idp.token_with(json!({}));
    for (path, kind, id) in [
        ("user", "user", "alice%40example.com"),
        ("service", "service", "payments"),
        ("group/platform", "group", "platform"),
        ("group/org%2Fsecurity", "group", "org%2Fsecurity"),
    ] {
        let (status, body) = post(path, &good).await;
        assert_eq!(status, 200, "{path}: {body}");
        let credential: Value = serde_json::from_str(&body).unwrap();
        let key = SecretKey::parse_secret_key_str(credential["key"].as_str().unwrap()).unwrap();
        let address = format!("/xpk/corp/{kind}/{id}/.well-known/xipher");
        let (_, body) = send(&xkms, "GET", &address, "").await;
        let public: Value = serde_json::from_str(&body).unwrap();
        let expected = key.public_key(false).unwrap().try_to_string().unwrap();
        assert_eq!(public["publicKey"], expected, "{path}");
    }
    assert_eq!(post("group/admins", &good).await.0, 403);

    let accepted = [
        json!({ "aud": ["other", "xkms"] }),
        json!({ "exp": now() as f64 + 59.5 }),
        // Clocks are never exactly the same.
        json!({ "nbf": now() + 60, "iat": now() + 60 }),
    ];
    for changes in accepted {
        assert_eq!(
            post("user", &idp.token_with(changes.clone())).await.0,
            200,
            "{changes}"
        );
    }
    let refused = [
        json!({ "aud": null }),
        json!({ "aud": [] }),
        json!({ "aud": "other" }),
        json!({ "aud": { "xkms": "xkms" } }),
        json!({ "iss": null }),
        json!({ "iss": "https://sso.example.com" }),
        json!({ "iss": [idp.issuer] }),
        json!({ "exp": null }),
        json!({ "exp": now() - 1 }),
        json!({ "exp": (now() + 60).to_string() }),
        json!({ "nbf": now() + 3600 }),
        json!({ "nbf": "now" }),
    ];
    for changes in refused {
        assert_eq!(
            post("user", &idp.token_with(changes.clone())).await.0,
            401,
            "{changes}"
        );
    }

    let stranger = Idp::start(false).await;
    let claims = idp.claims(json!({}));
    let [head, _, signature] = good.split('.').collect::<Vec<_>>()[..] else {
        panic!()
    };
    let eve = encode(
        idp.claims(json!({ "email": "eve@example.com" }))
            .to_string(),
    );
    let sign = |header: Value| idp.keys[0].token(&header, &claims);
    // Some programs write null for what they don't have.
    let empty = sign(json!({ "alg": "RS256", "kid": null, "crit": null, "b64": null }));
    assert_eq!(post("user", &empty).await.0, 200);
    let forged = [
        (
            "signed by somebody else",
            idp.token_from(&stranger.keys[0], json!({})),
        ),
        ("changed afterwards", format!("{head}.{eve}.{signature}")),
        ("without a signature", format!("{head}.{eve}.")),
        (
            "an unknown key",
            sign(json!({ "alg": "RS256", "kid": "other" })),
        ),
        (
            "another algorithm",
            sign(json!({ "alg": "RS384", "kid": "RS256" })),
        ),
        ("no algorithm", sign(json!({ "kid": "RS256" }))),
        (
            "an unknown extension",
            sign(json!({ "alg": "RS256", "kid": "RS256", "crit": ["exp"], "exp": 1 })),
        ),
        (
            "no Base64",
            sign(json!({ "alg": "RS256", "kid": "RS256", "b64": false })),
        ),
        ("no token at all", "a.b.c".into()),
    ];
    for (what, token) in forged {
        assert_eq!(post("user", &token).await.0, 401, "{what}");
    }
}

#[tokio::test]
async fn every_algorithm_leads_to_a_key() {
    let names = ALGORITHMS.each_ref().map(|algorithm| algorithm.name);
    let idp = Idp::start_with(false, &names).await;
    let xkms = start_xkms(vec![idp.config("corp")], "").await;
    let claims = idp.claims(json!({}));
    let ask = async |token: &str| {
        send(&xkms, "POST", "/api/v1/credential/user", token)
            .await
            .0
    };
    for key in &idp.keys {
        let name = key.algorithm;
        let good = idp.token_from(key, json!({}));
        assert_eq!(ask(&good).await, 200, "{name}");
        // Without the name of the key, XKMS has to find it.
        assert_eq!(ask(&key.token(&json!({ "alg": name }), &claims)).await, 200);

        // The signature is only good for what was signed.
        let (message, signature) = good.rsplit_once('.').unwrap();
        let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        signature[7] ^= 1;
        assert_eq!(ask(&format!("{message}.{}", encode(signature))).await, 401);

        // Nobody can take a signature for one of another kind. Only Ed25519 has two names.
        for other in names.into_iter().chain(["HS256", "none", "ES256K"]) {
            let is_same = [name, other].iter().all(|name| name.starts_with("Ed"));
            let expected = if is_same || other == name { 200 } else { 401 };
            let token = key.token(&json!({ "alg": other, "kid": name }), &claims);
            assert_eq!(ask(&token).await, expected, "{name} as {other}");
        }
    }
}

#[tokio::test]
async fn nobody_waits_for_another_provider() {
    let (first, second) = (Idp::start(false).await, Idp::start(false).await);
    let xkms = start_xkms(vec![first.config("first"), second.config("second")], "").await;
    let path = "/api/v1/credential/user";
    for _ in 0..3 {
        let (status, _) = send(&xkms, "POST", path, &second.token_with(json!({}))).await;
        assert_eq!(status, 200);
    }
    assert_eq!(first.key_requests.load(Ordering::Relaxed), 0);
    assert_eq!(second.key_requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_provider_without_a_sign_in_only_brings_tokens() {
    let (github, corp) = (Idp::start_without_sign_in().await, Idp::start(false).await);
    let github_config = || {
        let mut config = github.config("github");
        config.redirect_uri = String::new();
        // Nobody needs it, so it doesn't matter that it isn't there.
        config.client_secret.env = "XKMS_NO_SUCH_VARIABLE".into();
        config.claims.user = String::new();
        config.claims.group = String::new();
        config
    };
    let sub = "repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main";
    let token = github.token_with(json!({ "sub": sub, "email": null, "groups": null }));
    let public_key = SecretKey::new().unwrap().public_key(false).unwrap();
    let login = format!(
        "/login?xpk={}&xcb=https://xipher.org",
        public_key.try_to_string().unwrap()
    );
    let open = async |xkms: &axum::Router, address: &str| {
        send_with(xkms, ("GET", address), ("accept", "text/html")).await
    };
    let login_page = "https://xkms.example.com/login";

    for (others, page) in [
        (vec![], Value::Null),
        (vec![corp.config("corp")], login_page.into()),
        (
            vec![corp.config("corp"), corp.config("other")],
            login_page.into(),
        ),
    ] {
        let count = others.len();
        let providers = [vec![github_config()], others].concat();
        let xkms = start_xkms(providers, "").await;
        let path = "/api/v1/credential/service";
        let (status, body) = send(&xkms, "POST", path, &token).await;
        assert_eq!(status, 200, "{body}");
        let credential: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(credential["id"], sub);

        // The homepage still makes links for its services.
        let (_, _, home) = open(&xkms, "/").await;
        let home = read_page(&home);
        assert_eq!(home["providerURL"], page);
        assert_eq!(home["providers"].as_array().unwrap().len(), count + 1);
        assert_eq!(home["providers"][0]["id"], "github");
        let id = sub.replace('/', "%2F").replace('@', "%40");
        let address = format!("/xpk/github/service/{id}/.well-known/xipher");
        let (status, body) = send(&xkms, "GET", &address, "").await;
        assert_eq!(status, 200, "{body}");
        let public: Value = serde_json::from_str(&body).unwrap();
        let key = SecretKey::parse_secret_key_str(credential["key"].as_str().unwrap()).unwrap();
        let expected = key.public_key(false).unwrap().try_to_string().unwrap();
        assert_eq!(public["publicKey"], expected);

        let (status, headers, answer) = open(&xkms, &login).await;
        match count {
            0 => {
                assert_eq!(status, 400);
                assert!(answer.contains("Nobody can sign in here"), "{answer}");
            }
            // Nobody has to choose.
            1 => {
                assert_eq!(status, 302);
                let location = headers[header::LOCATION].to_str().unwrap();
                assert!(location.starts_with(&corp.issuer), "{location}");
            }
            _ => assert_eq!(read_page(&answer)["providers"], json!(["corp", "other"])),
        }
        let (status, _, answer) = open(&xkms, &format!("{login}&provider=github")).await;
        assert_eq!(status, 400);
        assert!(answer.contains("unknown provider"), "{answer}");
    }

    // The Helm chart always sets an address.
    assert!(Authenticator::new(github.config("github")).await.is_ok());
    let mut config = corp.config("corp");
    config.redirect_uri = String::new();
    let error = Authenticator::new(config).await.err().unwrap();
    assert!(error.contains("redirect_uri is required"), "{error}");
}

#[tokio::test]
async fn a_provider_can_replace_its_keys() {
    let idp = Idp::start_with(false, &["RS256", "ML-DSA-44"]).await;
    let auth = Authenticator::new(idp.config("corp")).await.unwrap();
    let [old, new] = [0, 1].map(|index| idp.token_from(&idp.keys[index], json!({})));
    let requests = || idp.key_requests.load(Ordering::Relaxed);
    idp.public.store(1, Ordering::Relaxed);
    assert!(auth.verify(&old).await.is_ok());
    // A token that no key fits can be a forged one, so XKMS doesn't ask every time.
    for _ in 0..50 {
        assert!(auth.verify(&new).await.is_err());
    }
    assert_eq!(requests(), 1);

    idp.public.store(2, Ordering::Relaxed);
    auth.keys.let_time_pass(Duration::from_secs(5)).await;
    assert!(auth.verify(&old).await.is_ok());
    assert_eq!(requests(), 1);
    assert!(auth.verify(&new).await.is_ok());
    assert!(auth.verify(&old).await.is_ok());
    assert_eq!(requests(), 2);
}

#[tokio::test]
async fn a_failure_has_a_reason() {
    for (is_picky, first) in [(false, "invalid_grant"), (true, "invalid_client")] {
        let idp = Idp::start(is_picky).await;
        let auth = Authenticator::new(idp.config("corp")).await.unwrap();
        let error = auth.exchange_code("wrong", "").await.unwrap_err();
        let (header, form) = error.split_once("in the form").unwrap();
        assert!(
            header.contains(first) && form.contains("invalid_grant"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn a_person_signs_in_with_a_browser() {
    for (is_picky, use_pkce, auth_header) in [
        (false, None, ""),
        (true, Some(true), "x-sign-in"),
        (false, Some(false), ""),
    ] {
        let idp = Idp::start(is_picky).await;
        let mut provider = idp.config("corp");
        provider.use_pkce = use_pkce;
        let has_pkce = use_pkce != Some(false);
        let xkms = start_xkms(vec![provider], auth_header).await;
        let mut verifiers = HashSet::new();
        let secret_key = SecretKey::new().unwrap();
        let public_key = secret_key
            .public_key(false)
            .unwrap()
            .try_to_string()
            .unwrap();
        let evil = "</script><script>alert(1)</script>";
        *idp.token.lock().unwrap() = idp.token_with(json!({ "groups": ["platform", "", evil] }));

        for round in 0..2 {
            let login =
                format!("/login?xpk={public_key}&state=mine&xcb=https%3A%2F%2Fxipher.org%2F");
            let open = async |address: &str| {
                send_with(&xkms, ("GET", address), ("accept", "text/html")).await
            };
            let (status, headers, _) = open(&login).await;
            assert_eq!(status, 302);
            let location = headers[header::LOCATION].to_str().unwrap();
            let (provider, asked) = location.split_once('?').unwrap();
            assert_eq!(provider, format!("{}/authorize", idp.issuer));
            let asked = read_form(asked);
            assert_eq!(asked.contains_key("code_challenge"), has_pkce);

            // The browser comes back from the identity provider.
            let callback = format!("/callback?code=a%26b&state={}", asked["state"]);
            let (status, headers, page) = open(&callback).await;
            assert_eq!(status, 200, "{page}");
            assert_eq!(headers[header::CACHE_CONTROL], "no-store");
            assert_eq!(open(&callback).await.0, 400, "only once");
            let page = read_page(&page);
            assert_eq!(page["provider"], "corp");
            let [alice, payments, platform, evil] = [
                ("user", "alice@example.com"),
                ("service", "payments"),
                ("group", "platform"),
                ("group", evil),
            ]
            .map(|(kind, id)| json!({ "kind": kind, "id": id }));
            assert_eq!(page["identities"], json!([alice, payments, platform, evil]));

            // The page has to send the token where XKMS looks for it.
            let text = |value: &Value| value.as_str().unwrap().to_string();
            let [name, before] = [0, 1].map(|index| text(&page["header"][index]));
            let value = before + &text(&page["token"]);
            let path = format!("/api/v1/credential/user?state={}", text(&page["state"]));
            let (status, _, body) = send_with(&xkms, ("POST", &path), (&name, &value)).await;
            assert_eq!(status, 200, "{body}");
            let answer: Value = serde_json::from_str(&body).unwrap();
            let address = answer["redirect"].as_str().unwrap();
            assert!(address.starts_with("https://xipher.org#"), "{address}");
            let result = fragment(address);
            assert_eq!(result["state"], "mine");
            let opened = secret_key.decrypt(result["xck"].as_bytes()).unwrap();
            let opened: Value = serde_json::from_slice(&opened).unwrap();
            assert_eq!(opened["id"], "alice@example.com");
            assert!(opened["key"].as_str().unwrap().starts_with("XSK_"));

            // The standard way comes first. If that doesn't work, XKMS remembers the other one.
            let requests = std::mem::take(&mut *idp.requests.lock().unwrap());
            let has_header =
                |(headers, _): &(HeaderMap, String)| headers.contains_key(header::AUTHORIZATION);
            let ways: Vec<bool> = requests.iter().map(has_header).collect();
            match (is_picky, round) {
                (false, _) => assert_eq!(ways, [true]),
                (true, 0) => assert_eq!(ways, [true, false]),
                (true, _) => assert_eq!(ways, [false]),
            }
            for (_, form) in &requests {
                let form = read_form(form);
                assert_eq!(form["code"], "a&b");
                assert_eq!(form["grant_type"], "authorization_code");
                assert_eq!(form.contains_key("code_verifier"), has_pkce);
            }
            // Only whoever has started the sign-in knows the secret for the code, and it is another one each time.
            if has_pkce {
                let verifier = read_form(&requests[0].1)["code_verifier"].clone();
                assert_eq!(asked["code_challenge_method"], "S256");
                assert_eq!(asked["code_challenge"], encode(Sha256::digest(&verifier)));
                assert!(verifiers.insert(verifier));
            }
        }
    }
}
