//! Tests with an identity provider that signs real tokens.

use crate::Server;
use crate::config::{
    AuthHeader, ClaimsConfig, Config, CredentialConfig, OIDCProviderConfig, SecretSource,
};
use crate::oidc::Authenticator;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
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
use tower::ServiceExt;
use xipher::SecretKey;

struct Idp {
    issuer: String,
    key: KeyPair,
    /// The client secret has to be in the form, not in the header.
    is_picky: bool,
    /// The token for the next sign-in.
    token: Mutex<String>,
    /// What XKMS has sent to get it.
    requests: Mutex<Vec<(HeaderMap, String)>>,
    /// How often somebody has asked for the public keys.
    key_requests: AtomicUsize,
}

impl Idp {
    async fn start(is_picky: bool) -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = Arc::new(Self {
            issuer: format!("http://{}", listener.local_addr().unwrap()),
            key: KeyPair::generate(KeySize::Rsa2048).unwrap(),
            is_picky,
            token: Mutex::default(),
            requests: Mutex::default(),
            key_requests: AtomicUsize::new(0),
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

    fn sign(&self, header: Value, claims: &Value) -> String {
        let message = format!(
            "{}.{}",
            encode(header.to_string()),
            encode(claims.to_string())
        );
        let mut signature = vec![0; self.key.public_modulus_len()];
        let random = aws_lc_rs::rand::SystemRandom::new();
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &random,
                message.as_bytes(),
                &mut signature,
            )
            .unwrap();
        format!("{message}.{}", encode(signature))
    }

    fn token_with(&self, changes: Value) -> String {
        self.sign(
            json!({ "alg": "RS256", "kid": "main" }),
            &self.claims(changes),
        )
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
        allowed_callback_urls: vec!["https://xipher.org".into()],
        ..Default::default()
    };
    let server = Server::new(cfg).await.unwrap();
    std::fs::remove_file(seed_file).unwrap();
    Arc::new(server).router()
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let issuer = &idp.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "id_token_signing_alg_values_supported": ["RS256", "HS256"],
    }))
}

async fn jwks(State(idp): State<Arc<Idp>>) -> Json<Value> {
    idp.key_requests.fetch_add(1, Ordering::Relaxed);
    let key = idp.key.public_key();
    let n = encode(key.modulus().big_endian_without_leading_zero());
    let e = encode(key.exponent().big_endian_without_leading_zero());
    // The first key is of a type that XKMS doesn't know. It must not get in the way of the other one.
    Json(json!({ "keys": [
        { "kty": "AKP", "kid": "next", "use": "sig", "alg": "ML-DSA-65", "pub": "AAAA" },
        { "kty": "RSA", "kid": "main", "use": "sig", "n": n, "e": e },
    ] }))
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
    assert_eq!(page.matches("<script").count(), 1, "{page}");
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
        json!({ "iss": null }),
        json!({ "iss": "https://sso.example.com" }),
        json!({ "exp": null }),
        json!({ "exp": now() - 1 }),
        json!({ "nbf": now() + 3600 }),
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
    let forged = [
        (
            "signed by somebody else",
            stranger.sign(json!({ "alg": "RS256", "kid": "main" }), &claims),
        ),
        ("changed afterwards", format!("{head}.{eve}.{signature}")),
        (
            "an unknown key",
            idp.sign(json!({ "alg": "RS256", "kid": "other" }), &claims),
        ),
        (
            "another algorithm",
            idp.sign(json!({ "alg": "RS384", "kid": "main" }), &claims),
        ),
        (
            "no algorithm",
            idp.sign(json!({ "alg": "none", "kid": "main" }), &claims),
        ),
        (
            "a shared secret",
            idp.sign(json!({ "alg": "HS256", "kid": "main" }), &claims),
        ),
        ("no token at all", "a.b.c".into()),
    ];
    for (what, token) in forged {
        assert_eq!(post("user", &token).await.0, 401, "{what}");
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
