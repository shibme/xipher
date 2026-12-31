use super::*;
use crate::config::OIDCProviderConfig;
use crate::credential::{ENTITY_USER, derive_seed, secret_key_from_seed};
use crate::oidc::Authenticator;
use crate::seed::{fingerprint, read_seed};
use crate::server::Server;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;
use zeroize::Zeroizing;

fn test_cfg() -> Config {
    Config {
        pubkey_path: "/xpk/".into(),
        allowed_callback_urls: vec!["https://xipher.org".into()],
        auth_header: crate::config::AuthHeader {
            r#type: "bearer".into(),
            name: "Authorization".into(),
        },
        credential: crate::config::CredentialConfig {
            seed: false,
            key: true,
            timeout: 0,
        },
        login: crate::config::LoginConfig {
            redirect_delay: 3,
            remember: true,
        },
        post_quantum: true,
        ..Default::default()
    }
}

fn test_provider() -> OIDCProviderConfig {
    OIDCProviderConfig {
        id: "test-provider".into(),
        name: "Test Provider".into(),
        issuer_url: "https://sso.example.com".into(),
        redirect_uri: "https://xkms.example.com/callback".into(),
        client_id: "xkms".into(),
        claims: crate::config::ClaimsConfig {
            user: "email".into(),
            group: "groups".into(),
            service: "sub".into(),
        },
        ..Default::default()
    }
}

fn test_server(cfg: Config, master: Vec<u8>) -> Arc<Server> {
    let auth = Authenticator::test_auth(test_provider());
    Arc::new(Server::test_server(cfg, vec![auth], master))
}

#[tokio::test]
async fn derive_seed_deterministic() {
    let master: Vec<u8> = (0u8..64).collect();
    let a = derive_seed(&master, "test-provider", ENTITY_USER, "alice@example.com").unwrap();
    assert_eq!(a.len(), 64);
    let b = derive_seed(&master, "test-provider", ENTITY_USER, "alice@example.com").unwrap();
    assert_eq!(a, b);
    let c = derive_seed(&master, "test-provider", "service", "alice@example.com").unwrap();
    assert_ne!(a, c);
    let d = derive_seed(&master, "test-provider", ENTITY_USER, "bob@example.com").unwrap();
    assert_ne!(a, d);
    let e = derive_seed(&master, "other-provider", ENTITY_USER, "alice@example.com").unwrap();
    assert_ne!(a, e);
    let sk = secret_key_from_seed(&a).unwrap();
    assert!(sk.try_to_string().is_ok());
}

#[test]
fn providers_that_could_share_keys_are_refused() {
    let seed = |provider, id| derive_seed(&[7; 64], provider, ENTITY_USER, id).unwrap();
    assert_eq!(seed("corp", "user:alice"), seed("corp:user", "alice"));

    let check = |ids: [&str; 2]| {
        let mut config = test_cfg();
        config.server.port = 8080;
        config.seed_file = "seed".into();
        let provider = |id: &str| OIDCProviderConfig {
            id: id.into(),
            name: id.into(),
            ..test_provider()
        };
        config.providers = ids.map(provider).into();
        config.validate()
    };
    for ids in [
        ["corp", "corp:user"],
        ["corp:group:eu", "corp"],
        ["corp:eu", "corp:eu:service"],
    ] {
        let error = check(ids).unwrap_err();
        assert!(error.contains("the same keys"), "{ids:?}: {error}");
    }
    for ids in [
        ["corp", "corp-user"],
        ["corp", "corp:users"],
        ["corp", "corp:eu"],
        ["user", "corp:user"],
    ] {
        assert_eq!(check(ids), Ok(()), "{ids:?}");
    }
}

/// Writes a seed file and reads it.
fn seed_from(content: impl AsRef<[u8]>, fingerprint: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    static NUMBER: AtomicUsize = AtomicUsize::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("xkms-seed-{}-{number}", std::process::id()));
    std::fs::write(&path, content).unwrap();
    let seed = read_seed(path.to_str().unwrap(), fingerprint);
    std::fs::remove_file(&path).unwrap();
    seed
}

#[test]
fn seeds_come_as_bytes_or_as_text() {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    let seed: Vec<u8> = (0u8..64)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    for text in [
        hex::encode(&seed),
        hex::encode_upper(&seed),
        STANDARD.encode(&seed),
        STANDARD_NO_PAD.encode(&seed),
    ] {
        assert_eq!(*seed_from(&text, "").unwrap(), seed, "{text}");
        assert_eq!(*seed_from(format!("\n {text}\r\n"), "").unwrap(), seed);
    }
    let raw: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(73)).collect();
    assert_eq!(*seed_from(&raw, "").unwrap(), raw);
    assert!(seed_from("tooshort", "").unwrap_err().contains("too short"));
    assert!(seed_from([b'A'; 80], "").unwrap_err().contains("entropy"));
}

#[test]
fn only_the_expected_seed_is_accepted() {
    let seed: Vec<u8> = (0u8..64).collect();
    let id = fingerprint(&seed).unwrap();
    // People put this into their configuration, so it must never change.
    assert_eq!(id, "b2a0-494e-0418-2545-aa32-7e6a-6ce9-b179");
    assert_eq!(*seed_from(&seed, &id).unwrap(), seed);
    assert_eq!(
        *seed_from(&seed, &id.replace('-', "").to_uppercase()).unwrap(),
        seed
    );
    let other: Vec<u8> = (1u8..65).collect();
    let error = seed_from(&other, &id).unwrap_err();
    assert!(
        error.contains(&id) && error.contains(&fingerprint(&other).unwrap()),
        "{error}"
    );
}

#[test]
fn a_file_that_can_mean_two_seeds_needs_a_decision() {
    use base64::Engine;
    let seed: Vec<u8> = (0u8..96)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let line = base64::engine::general_purpose::STANDARD.encode(&seed);
    // This is how `openssl rand -base64 96` writes it. Before 1.34.0, that was the same as one line. From 1.34.0 to
    // 2.0.0, the text was the seed.
    let text = format!("{}\n{}\n", &line[..64], &line[64..]);
    let error = seed_from(&text, "").unwrap_err();
    for meaning in [seed.as_slice(), text.as_bytes()] {
        let id = fingerprint(meaning).unwrap();
        assert!(error.contains(&id), "{error}");
        assert_eq!(*seed_from(&text, &id).unwrap(), meaning);
    }
    // Without a doubt, there is no question. Text from hexadecimal digits is too predictable to be a seed.
    let digits = hex::encode(&seed);
    let text = format!("{}\n{}\n", &digits[..60], &digits[60..]);
    assert_eq!(seed_from(text, "").unwrap().len(), 144);
}

#[test]
fn the_seed_stays_in_memory() {
    memory::protect_process().unwrap();
    let seed = Zeroizing::new(vec![0u8; 64]);
    memory::keep_out_of_swap(&seed).unwrap();
    #[cfg(target_os = "linux")]
    {
        // SAFETY: this only reads a flag of the process.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
        assert!(memory::is_on_disk(env!("CARGO_MANIFEST_DIR")));
        assert!(!memory::is_on_disk("/dev/shm"));
    }
}

#[tokio::test]
async fn a_start_that_fails_keeps_the_secrets() {
    let dir = std::env::temp_dir().join(format!("xkms-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (seed, secret) = (dir.join("seed"), dir.join("client-secret"));
    let raw: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(73)).collect();
    std::fs::write(&seed, raw).unwrap();
    std::fs::write(&secret, "a secret").unwrap();

    // An identity provider on this computer. For now, it only takes the port that XKMS wants.
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = taken.local_addr().unwrap();
    let issuer = format!("http://{address}");
    let mut cfg = test_cfg();
    cfg.server.host = "127.0.0.1".into();
    cfg.server.port = address.port();
    cfg.seed_file = seed.to_str().unwrap().into();
    // Two identity providers with the same file
    cfg.providers = vec![test_provider(), test_provider()];
    for provider in &mut cfg.providers {
        provider.client_secret.file = secret.to_str().unwrap().into();
        provider.issuer_url = "http://127.0.0.1:1".into();
    }
    let error = run(cfg.clone()).await.unwrap_err();
    assert!(error.contains("oidc discovery"), "{error}");
    assert!(seed.exists() && secret.exists());

    let discovery = axum::Json(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
    }));
    let idp = axum::Router::new().fallback(move || async { discovery });
    tokio::spawn(async { axum::serve(taken, idp).await });
    for provider in &mut cfg.providers {
        provider.issuer_url = issuer.clone();
    }
    let error = run(cfg.clone()).await.unwrap_err();
    assert!(error.starts_with("listen"), "{error}");
    assert!(seed.exists() && secret.exists());

    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.server.port = free.local_addr().unwrap().port();
    drop(free);
    let health = format!("http://127.0.0.1:{}/health", cfg.server.port);
    let running = tokio::spawn(run(cfg));
    while reqwest::get(&health).await.is_err() {
        assert!(!running.is_finished(), "{:?}", running.await);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!seed.exists() && !secret.exists());
    running.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn public_key_and_cors() {
    let master: Vec<u8> = (0u8..64).collect();
    for pq in [false, true] {
        let mut cfg = test_cfg();
        cfg.post_quantum = pq;
        let s = test_server(cfg, master.clone());
        let app = s.router();
        let req = Request::builder()
            .uri("/xpk/test-provider/group/cloud-engineering/.well-known/xipher")
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["name"], "Group - cloud-engineering");
        assert!(v["publicKey"].as_str().unwrap().starts_with("XPK_"));
    }
    let s = test_server(test_cfg(), master);
    let app = s.router();
    let req = Request::builder()
        .method("OPTIONS")
        .uri("/xpk/test-provider/user/x/.well-known/xipher")
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        res.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "*"
    );
}

#[tokio::test]
async fn security_headers_and_callback_allowed() {
    let s = test_server(test_cfg(), vec![1u8; 64]);
    let app = s.router();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/credential/user")
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(
        res.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
    assert_eq!(
        res.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(
        res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );

    let mut cfg = test_cfg();
    cfg.allowed_callback_urls = vec![
        "https://xipher.org".into(),
        "https://xipher.int.example.com".into(),
    ];
    let s = test_server(cfg, vec![1u8; 64]);
    assert!(s.callback_allowed("https://xipher.org/callback"));
    assert!(s.callback_allowed("https://xipher.int.example.com/x"));
    assert!(!s.callback_allowed("https://evil.com"));
    assert!(!s.callback_allowed("http://xipher.org"));
    assert!(!s.callback_allowed("not-a-url"));
}

#[tokio::test]
async fn docs_routes() {
    let s = test_server(test_cfg(), vec![1u8; 64]);
    let app = s.router();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "*"
    );
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["info"]["version"].as_str().is_some());

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/docs")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("spec-url=\"/openapi.json\""));
    assert!(!text.contains("src=\"http"));
    assert!(!text.contains("href=\"http"));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/docs/rapidoc-min.js")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ct = res
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(body.len() > 10000);
    assert!(ct.contains("javascript"));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/docs/../go.mod")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(res.headers().get(header::LOCATION).unwrap(), "/go.mod");

    let res = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/api-catalog")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("/openapi.json"));
    assert!(text.contains("service-desc"));
}

#[tokio::test]
async fn root_home_and_login_redirect() {
    let mut cfg = test_cfg();
    cfg.xipher_home_url = "https://xipher.org/app".into();
    cfg.allowed_callback_urls = vec!["https://xipher.org".into()];
    let mut prov = test_provider();
    prov.placeholders.user = "person@example.com".into();
    prov.placeholders.group = "platform-team".into();
    let auth = Authenticator::test_auth(prov);
    let s = Arc::new(Server::test_server(cfg, vec![auth], vec![1u8; 64]));
    let app = s.router();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    for want in [
        "const XKMS = {\"defaultXipherURL\":\"https://xipher.org/app\"",
        "\"providerURL\":\"https://xkms.example.com/login\"",
        "\"pubKeyPath\":\"/xpk/\"",
        "\"id\":\"test-provider\"",
        "\"types\":[\"user\",\"group\",\"service\"]",
        "\"placeholders\":{\"group\":\"platform-team\",\"user\":\"person@example.com\"}",
    ] {
        assert!(text.contains(want), "missing {want} in {text}");
    }
    let res = app
        .oneshot(
            Request::builder()
                .uri("/?xpk=XPK_test")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FOUND);
    assert_eq!(
        res.headers().get(header::LOCATION).unwrap(),
        "/login?xpk=XPK_test"
    );
}

/// Opens an address like a browser does. Returns the status, what the page may do, and the page.
async fn browse(app: &axum::Router, address: &str) -> (u16, String, String) {
    let request = Request::builder()
        .uri(address)
        .header(
            header::ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let policy = &response.headers()[header::CONTENT_SECURITY_POLICY];
    let (status, policy) = (response.status().as_u16(), policy.to_str().unwrap().into());
    let page = response.into_body().collect().await.unwrap().to_bytes();
    (status, policy, String::from_utf8(page.to_vec()).unwrap())
}

fn server_with_pages() -> axum::Router {
    let mut cfg = test_cfg();
    cfg.xipher_home_url = "https://xipher.org".into();
    let auths = ["Corp", "</script><script>alert(1)</script>"].map(|name| {
        let mut provider = test_provider();
        provider.name = name.into();
        Authenticator::test_auth(provider)
    });
    Arc::new(Server::test_server(cfg, auths.into(), vec![1u8; 64])).router()
}

/// A public key that somebody could sign in with.
fn public_key() -> String {
    let key = xipher::SecretKey::new().unwrap().public_key(false).unwrap();
    key.try_to_string().unwrap()
}

#[tokio::test]
async fn no_address_is_too_strange() {
    let app = server_with_pages();
    let open = async |address: &str| {
        let request = Request::builder()
            .uri(address)
            .body(axum::body::Body::empty());
        let response = app.clone().oneshot(request.unwrap()).await.unwrap();
        let location = response.headers().get(header::LOCATION);
        location.map_or(String::new(), |l| l.to_str().unwrap().into())
    };
    assert_eq!(open("//ü").await, "/%C3%BC");
    assert_eq!(open("//\\evil.example.com").await, "/%5Cevil.example.com");
    assert_eq!(open("/?a=ü").await, "/login?a=%C3%BC");

    let key = public_key();
    for (back, expected) in [
        ("https://xipher.org/%C3%BC", "https://xipher.org/%C3%BC"),
        (
            "https://xipher.org/%0D%0Aset-cookie:%20a",
            "https://xipher.org/set-cookie:%20a",
        ),
        // For a browser, this is a path of xipher.org, and it has to stay one.
        (
            "https://xipher.org%5C@evil.example.com",
            "https://xipher.org/@evil.example.com",
        ),
    ] {
        let login = format!("/login?xpk={key}&xcb={back}");
        let expected = format!("{expected}#xe=denied");
        assert_eq!(open(&format!("{login}&cancel=1")).await, expected);

        let provider = open(&format!("{login}&provider=Corp")).await;
        let (_, state) = provider.split_once("&state=").unwrap();
        assert_eq!(open(&format!("/cancel?state={state}")).await, expected);
    }
}

#[tokio::test]
async fn a_sign_in_that_can_not_work_does_not_start() {
    let app = server_with_pages();
    let (key, long) = (public_key(), "a".repeat(8 * 1024));
    let back = "xcb=https://xipher.org&provider=Corp";
    for (address, status, reason) in [
        (format!("/login?{back}"), 400, "missing xpk or xcb"),
        (format!("/login?xpk=XPK_A&{back}"), 400, "invalid xpk"),
        (
            format!("/login?xpk={key}&xcb=https://xipher.org.example.com"),
            400,
            "callback url not allowed",
        ),
        (
            format!("/login?xpk={key}&{back}&state={long}"),
            414,
            "address too long",
        ),
    ] {
        let (found, _, page) = browse(&app, &address).await;
        assert_eq!(found, status, "{reason}");
        assert!(page.contains(reason), "{reason} is not in {page}");
    }
}

#[test]
fn pkce_is_like_in_the_standard() {
    // This is the example in appendix B of RFC 7636.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected =
        "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&";
    let address = Authenticator::test_auth(test_provider()).auth_code_url("mine", verifier);
    assert!(address.contains(expected), "{address}");
}

#[test]
fn a_panic_does_not_lock_anybody_out() {
    let shared = std::sync::Mutex::new("still here");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = crate::security::lock(&shared);
        panic!("this is a part of the test");
    }));
    assert!(result.is_err() && shared.is_poisoned());
    assert_eq!(*crate::security::lock(&shared), "still here");
}

#[tokio::test]
async fn pages_only_run_their_own_code() {
    let app = server_with_pages();
    let login = format!(
        "/login?xpk={}&xcb=https://xipher.org&state=%3C/script%3E",
        public_key()
    );
    let mut nonces = std::collections::HashSet::new();
    for (address, expected) in [
        ("/", 200),
        (&login, 200),
        ("/login", 400),
        ("/nowhere", 404),
    ] {
        let (status, policy, page) = browse(&app, address).await;
        assert_eq!(status, expected, "{address}");
        assert!(page.starts_with("<!DOCTYPE html>"), "{address}");
        let (_, rest) = policy.split_once("'nonce-").unwrap();
        let (nonce, _) = rest.split_once('\'').unwrap();
        assert!(nonces.insert(nonce.to_string()), "{address} has an old one");
        // The effects have a script of their own, so that a sign-in works without them.
        for (tag, count) in [("script", 2), ("style", 1)] {
            let allowed = format!("<{tag} nonce=\"{nonce}\">");
            assert_eq!(page.matches(&allowed).count(), count, "{address}");
            assert_eq!(page.matches(&format!("<{tag}")).count(), count, "{address}");
            assert_eq!(
                page.matches(&format!("</{tag}")).count(),
                count,
                "{address}"
            );
        }
        assert!(policy.starts_with("default-src 'none';") && !policy.contains("unsafe"));
        assert!(!page.contains(" style=") && !page.contains(" onclick="));
    }
}

#[tokio::test]
async fn the_typeface_comes_with_its_license() {
    let app = server_with_pages();
    let (_, policy, page) = browse(&app, "/").await;
    assert!(page.contains("url(/fonts/mona-sans.woff2)") && policy.contains("font-src 'self';"));
    for (name, status, kind) in [
        ("mona-sans.woff2", 200, "font/woff2"),
        ("LICENSE.txt", 200, "text/plain; charset=utf-8"),
        ("other.woff2", 404, "text/plain; charset=utf-8"),
    ] {
        let request = Request::builder()
            .uri(format!("/fonts/{name}"))
            .body(axum::body::Body::empty());
        let response = app.clone().oneshot(request.unwrap()).await.unwrap();
        assert_eq!(response.status(), status, "{name}");
        assert_eq!(response.headers()[header::CONTENT_TYPE], kind, "{name}");
    }
}

#[tokio::test]
async fn people_get_an_explanation_and_programs_get_text() {
    let app = server_with_pages();
    let address = "/callback?code=a&state=b";
    let (status, _, page) = browse(&app, address).await;
    assert_eq!(status, 400);
    assert!(page.contains("<h1>This sign-in is over</h1>"));
    assert!(page.contains("invalid or expired state"));

    let request = Request::builder()
        .uri(address)
        .body(axum::body::Body::empty());
    let response = app.oneshot(request.unwrap()).await.unwrap();
    assert_eq!(response.status(), 400);
    let kind = &response.headers()[header::CONTENT_TYPE];
    assert_eq!(kind, "text/plain; charset=utf-8");
    let text = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(text, "invalid or expired state\n");
}

#[test]
fn config_validation_and_loading() {
    let yaml = r#"
server:
  port: 8080
seed_file: /tmp/xkms.seed
providers:
  corp:
    name: Corporate
    issuer_url: https://sso.example.com
    client_id: xkms
    redirect_uri: https://xkms.example.com/callback
    use_pkce: false
    claims:
      user: email
    placeholders:
      user: teammate@example.com
auth_header:
  type: bearer
credential:
  key: true
xipher_urls:
  default: https://xipher.org/app
  allowed:
    - https://xipher.int.example.com
"#;
    let dir = std::env::temp_dir().join(format!("xkms-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("xkms.yaml");
    std::fs::write(&path, yaml).unwrap();
    let c = Config::load(path.to_str().unwrap()).unwrap();
    assert_eq!(c.xipher_home_url, "https://xipher.org/app");
    assert_eq!(c.providers[0].placeholders.user, "teammate@example.com");
    assert!(c.providers[0].client_secret.env.is_empty());
    assert!(!c.providers[0].uses_pkce());
    assert!(crate::config::origin_allowed(
        "https://xipher.org/callback",
        &c.allowed_callback_urls
    ));
    assert!(crate::config::origin_allowed(
        "https://xipher.int.example.com/app",
        &c.allowed_callback_urls
    ));
    assert_eq!(c.login.redirect_delay, 3);
    assert!(c.login.remember);
    assert!(c.post_quantum);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_provider_for_services_needs_no_redirect_uri() {
    let example = include_str!("../assets/xkms.example.yaml");
    let path = std::env::temp_dir().join(format!("xkms-example-{}.yaml", std::process::id()));
    std::fs::write(&path, example).unwrap();
    let config = Config::load(path.to_str().unwrap()).unwrap();
    std::fs::remove_file(&path).unwrap();
    let github = config.providers.iter().find(|p| p.id == "github").unwrap();
    assert_eq!(github.redirect_uri, "");
    assert_eq!(github.client_secret.read(), Ok(String::new()));
    assert!(github.placeholders.service.starts_with("repo:"));
}

#[test]
fn a_setting_without_a_value_counts_as_missing() {
    // The Helm chart leaves such lines behind.
    let yaml = r#"
server: { port: 8080, host: }
seed_file: /tmp/xkms.seed
pubkey_path:
providers:
  corp:
    name: Corporate
    issuer_url: https://sso.example.com
    client_id: 12345
    client_secret:
    redirect_uri: https://xkms.example.com/callback
    scopes: null
    use_pkce:
    claims: { user: email, group: }
    placeholders:
auth_header: { type: bearer }
credential: { key: true, seed: null, timeout: null }
login:
post_quantum:
xipher_urls: { default: https://xipher.org, allowed: }
"#;
    let path = std::env::temp_dir().join(format!("xkms-empty-{}.yaml", std::process::id()));
    std::fs::write(&path, yaml).unwrap();
    let c = Config::load(path.to_str().unwrap()).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(c.pubkey_path, "/xpk/");
    assert_eq!(c.providers[0].client_id, "12345");
    assert!(c.providers[0].uses_pkce() && c.providers[0].scopes.is_empty());
    assert!(c.post_quantum && c.login.remember && !c.credential.seed);
}

#[test]
fn kms_hkdf_matches_go_vector() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/compat/vectors.json"
    );
    let data = std::fs::read_to_string(path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&data).unwrap();
    use base64::Engine;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).unwrap();
    let master = b64(v["kms"]["master"].as_str().unwrap());
    let derived = derive_seed(
        &master,
        v["kms"]["provider"].as_str().unwrap(),
        v["kms"]["type"].as_str().unwrap(),
        v["kms"]["id"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(*derived, b64(v["kms"]["derivedSeed"].as_str().unwrap()));
}

#[test]
fn openapi_contract_matches_routes() {
    let s = test_server(test_cfg(), vec![1u8; 64]);
    let doc: serde_json::Value = serde_json::from_slice(&s.openapi).unwrap();
    let mut documented = std::collections::HashSet::new();
    for (path, ops) in doc["paths"].as_object().unwrap() {
        for method in ops.as_object().unwrap().keys() {
            documented.insert(format!("{} {}", method.to_uppercase(), path));
        }
    }
    let mut registered = std::collections::HashSet::new();
    for (method, pattern) in s.route_table() {
        registered.insert(format!("{method} {pattern}"));
    }
    for pattern in &documented {
        assert!(
            registered.contains(pattern),
            "contract documents {pattern} but XKMS does not serve it"
        );
    }
    let undocumented = [
        "GET /{$}",
        "GET /favicon.svg",
        "GET /favicon.ico",
        "GET /fonts/{asset}",
        "OPTIONS /xpk/",
    ];
    for pattern in undocumented {
        assert!(
            registered.contains(pattern),
            "expected internal route {pattern} registered"
        );
        assert!(
            !documented.contains(pattern),
            "internal route {pattern} should not be in contract"
        );
        registered.remove(pattern);
    }
    for pattern in &registered {
        assert!(
            documented.contains(pattern),
            "route {pattern} served but missing from OpenAPI contract"
        );
    }
}
