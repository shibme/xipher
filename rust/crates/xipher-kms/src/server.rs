use crate::assets;
use crate::config::{AUTH_HEADER_BEARER, Config, origin_allowed};
use crate::credential::{
    Credential, ENTITY_GROUP, ENTITY_SERVICE, ENTITY_USER, build_credential, derive_seed,
    secret_key_from_seed,
};
use crate::memory;
use crate::oidc::{Authenticator, Identity, verify_any};
use crate::pages::{self, explain_errors};
use crate::routes::{
    API_CATALOG, CALLBACK, CANCEL, CREDENTIAL_GROUP, CREDENTIAL_SERVICE, CREDENTIAL_USER, DOCS,
    DOCS_ASSET, FAVICON_ICO, FAVICON_SVG, FONT, HEALTH, LOGIN, OPENAPI, ROOT, public_key_route,
};
use crate::security::{
    DEFAULT_CSP, allow_public_cors, clean_path_redirect, html_response, path_redirect,
    random_token, redirect, response, text_error,
};
use crate::seed::{fingerprint, read_seed};
use crate::sign_ins::{SignIn, SignIns};
use crate::token::{string_claim, string_slice_claim};
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::Arc;
use xipher::PublicKey;
use zeroize::Zeroizing;

/// XKMS remembers what is in the address of a sign-in. Most proxies don't let longer ones through either.
const MAX_LOGIN_LENGTH: usize = 8 * 1024;
pub const QUERY_STATE: &str = "state";
pub const PARAM_XPK: &str = "xpk";
pub const PARAM_ST: &str = "state";
pub const PARAM_XCB: &str = "xcb";
pub const PARAM_PROVIDER: &str = "provider";

pub struct Server {
    pub cfg: Config,
    pub auths: Vec<Authenticator>,
    seed: Zeroizing<Vec<u8>>,
    pub(crate) openapi: Vec<u8>,
    sign_ins: SignIns,
}

impl Server {
    /// Gets everything ready. The files with secrets stay where they are.
    pub async fn new(cfg: Config) -> Result<Self, String> {
        let mut auths = Vec::with_capacity(cfg.providers.len());
        for p in &cfg.providers {
            auths.push(Authenticator::new(p.clone()).await?);
        }
        let seed = read_seed(&cfg.seed_file, &cfg.seed_fingerprint)?;
        let openapi = build_openapi_spec()?;
        Ok(Self {
            cfg,
            auths,
            seed,
            openapi,
            sign_ins: SignIns::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn test_server(cfg: Config, auths: Vec<Authenticator>, seed: Vec<u8>) -> Self {
        let mut cfg = cfg;
        if cfg.pubkey_path.is_empty() {
            cfg.pubkey_path = crate::config::DEFAULT_PUB_KEY_PATH.to_string();
        }
        let openapi = build_openapi_spec().unwrap_or_default();
        Self {
            cfg,
            auths,
            seed: Zeroizing::new(seed),
            openapi,
            sign_ins: SignIns::default(),
        }
    }

    pub fn route_table(&self) -> Vec<(String, String)> {
        let pk = &self.cfg.pubkey_path;
        vec![
            ("GET".to_string(), HEALTH.to_string()),
            ("GET".to_string(), FAVICON_SVG.to_string()),
            ("GET".to_string(), FAVICON_ICO.to_string()),
            ("GET".to_string(), FONT.to_string()),
            ("GET".to_string(), "/{$}".to_string()),
            ("GET".to_string(), LOGIN.to_string()),
            ("GET".to_string(), CALLBACK.to_string()),
            ("GET".to_string(), CANCEL.to_string()),
            ("POST".to_string(), CREDENTIAL_USER.to_string()),
            ("POST".to_string(), CREDENTIAL_GROUP.to_string()),
            ("POST".to_string(), CREDENTIAL_SERVICE.to_string()),
            ("GET".to_string(), OPENAPI.to_string()),
            ("GET".to_string(), DOCS.to_string()),
            ("GET".to_string(), DOCS_ASSET.to_string()),
            ("GET".to_string(), API_CATALOG.to_string()),
            ("GET".to_string(), public_key_route(pk, "user")),
            ("GET".to_string(), public_key_route(pk, "group")),
            ("GET".to_string(), public_key_route(pk, "service")),
            ("OPTIONS".to_string(), pk.clone()),
        ]
    }

    pub fn callback_allowed(&self, xcb: &str) -> bool {
        origin_allowed(xcb, &self.cfg.allowed_callback_urls)
    }

    /// Where the browser goes back to, if that is allowed. What it gets is exactly what was checked, so it can't read the
    /// address in another way than XKMS does.
    fn way_back(&self, xcb: &str) -> Option<String> {
        let address = url::Url::parse(xcb).ok()?.to_string();
        self.callback_allowed(&address)
            .then(|| address.trim_end_matches('/').to_string())
    }

    fn auth_by_id(&self, id: &str) -> Option<&Authenticator> {
        self.auths.iter().find(|a| a.cfg.id == id)
    }

    /// The providers where people can sign in.
    fn sign_in_providers(&self) -> impl Iterator<Item = (usize, &Authenticator)> {
        let all = self.auths.iter().enumerate();
        all.filter(|(_, auth)| auth.has_sign_in())
    }

    /// Where people sign in, if they can.
    fn xkms_provider_url(&self) -> Result<Option<String>, String> {
        let Some((_, auth)) = self.sign_in_providers().next() else {
            return Ok(None);
        };
        let mut u = url::Url::parse(&auth.cfg.redirect_uri)
            .map_err(|_| "invalid provider redirect_uri".to_string())?;
        if u.scheme().is_empty() || u.host_str().is_none() {
            return Err("invalid provider redirect_uri".into());
        }
        u.set_path("/login");
        u.set_query(None);
        u.set_fragment(None);
        Ok(Some(u.to_string()))
    }

    fn extract_token(&self, headers: &HeaderMap) -> String {
        let name = self.cfg.auth_header_name();
        let Some(v) = headers.get(name) else {
            return String::new();
        };
        let Ok(v) = v.to_str() else {
            return String::new();
        };
        if v.is_empty() {
            return String::new();
        }
        if self.cfg.auth_header.r#type == AUTH_HEADER_BEARER {
            if let Some(after) = v.strip_prefix("Bearer ") {
                return after.trim().to_string();
            }
            return String::new();
        }
        v.trim().to_string()
    }

    pub fn router(self: Arc<Self>) -> Router {
        let pk = self.cfg.pubkey_path.clone();
        let mut router = Router::new()
            .route(HEALTH, get(handle_health))
            .route(FAVICON_SVG, get(handle_favicon))
            .route(FAVICON_ICO, get(handle_favicon))
            .route(FONT, get(handle_font))
            .route(ROOT, get(handle_root))
            .route(LOGIN, get(handle_login))
            .route(CALLBACK, get(handle_callback))
            .route(CANCEL, get(handle_cancel))
            .route(CREDENTIAL_USER, post(handle_credential_user))
            .route(CREDENTIAL_GROUP, post(handle_credential_group))
            .route(CREDENTIAL_SERVICE, post(handle_credential_service))
            .route(OPENAPI, get(handle_openapi))
            .route(DOCS, get(handle_docs))
            .route(DOCS_ASSET, get(handle_docs_asset))
            .route(API_CATALOG, get(handle_api_catalog));
        router = router
            .route(&pk, axum::routing::options(handle_public_key_preflight))
            .route(
                &public_key_route(&pk, "user"),
                get(handle_public_key_user).options(handle_public_key_preflight),
            )
            .route(
                &public_key_route(&pk, "group"),
                get(handle_public_key_group).options(handle_public_key_preflight),
            )
            .route(
                &public_key_route(&pk, "service"),
                get(handle_public_key_service).options(handle_public_key_preflight),
            );
        router
            .method_not_allowed_fallback(handle_method_not_allowed)
            .fallback(handle_fallback)
            .with_state(self)
            .layer(axum::middleware::from_fn(explain_errors))
            .layer(axum::middleware::from_fn(security_headers))
    }
}

/// Runs XKMS until somebody stops it.
pub async fn run(cfg: Config) -> Result<(), String> {
    if let Err(e) = memory::protect_process() {
        eprintln!("Warning: after a crash, the seed could end up in a dump: {e}");
    }
    let server = Arc::new(Server::new(cfg).await?);
    if let Err(e) = memory::keep_out_of_swap(&server.seed) {
        eprintln!("Warning: the seed could be swapped to a disk: {e}");
    }
    let addr = format!("{}:{}", server.cfg.server.host, server.cfg.server.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("listen {addr}: {e}"))?;
    if memory::is_on_disk(&server.cfg.seed_file) {
        eprintln!(
            "Warning: {} is on a disk, where deleted files can often be restored. Better put it into memory (tmpfs).",
            server.cfg.seed_file
        );
    }
    if !server.cfg.post_quantum {
        eprintln!(
            "Warning: with post_quantum: false, all public keys rely on X25519 alone. Remove that line, and XKMS serves better ones. The secret keys stay the same."
        );
    }
    // From here on, nothing can go wrong that another start could solve.
    server.cfg.delete_secret_files()?;
    let fingerprint = fingerprint(&server.seed)?;
    if server.cfg.seed_fingerprint.is_empty() {
        eprintln!(
            "This seed has the fingerprint {fingerprint}. Set seed_fingerprint to it, and XKMS refuses any other seed."
        );
    } else {
        eprintln!("The seed has the expected fingerprint {fingerprint}.");
    }
    eprintln!("Xipher KMS (XKMS) listening on {addr}");
    axum::serve(listener, server.router())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let path_redirect_target = clean_path_redirect(req.uri());
    let mut res = if let Some(target) = path_redirect_target {
        path_redirect(&target)
    } else {
        next.run(req).await
    };
    let h = res.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    h.entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    h.entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    h.entry(HeaderName::from_static("cross-origin-opener-policy"))
        .or_insert(HeaderValue::from_static("same-origin"));
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(DEFAULT_CSP));
    res
}

use axum::http::HeaderName;

fn build_openapi_spec() -> Result<Vec<u8>, String> {
    let mut doc: Value = serde_json::from_slice(assets::OPENAPI_SPEC)
        .map_err(|e| format!("parsing embedded openapi contract: {e}"))?;
    let version = {
        let info = xipher::Info::current();
        if info.version.is_empty() {
            "dev".to_string()
        } else {
            info.version
        }
    };
    if let Some(obj) = doc.as_object_mut() {
        let info = obj
            .entry("info".to_string())
            .or_insert_with(|| Value::Object(Default::default()));
        if let Some(info_obj) = info.as_object_mut() {
            info_obj.insert("version".to_string(), Value::String(version));
        }
    }
    serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())
}

fn write_json(headers: &mut HeaderMap, status: StatusCode, value: &impl Serialize) -> Response {
    if !headers.contains_key(header::CONTENT_TYPE) {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    let mut body = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    body.push(b'\n');
    let mut b = Response::builder().status(status);
    for (k, v) in headers.iter() {
        b = b.header(k, v);
    }
    b.body(Body::from(body)).unwrap()
}

fn write_json_value(status: StatusCode, value: &Value) -> Response {
    let mut body = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    body.push(b'\n');
    response(status, Some("application/json"), body)
}

async fn handle_health() -> Response {
    response(StatusCode::OK, Some("text/plain; charset=utf-8"), "ok\n")
}

async fn handle_favicon() -> Response {
    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml")
        .header(header::CACHE_CONTROL, "public, max-age=86400");
    let _ = &mut b;
    b.body(Body::from(assets::FAVICON_SVG.to_vec())).unwrap()
}

fn query_map(raw: Option<&str>) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(raw) = raw {
        for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
            m.insert(k.to_string(), v.to_string());
        }
    }
    m
}

fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(sorted)
        .finish()
}

/// Tells an administrator why somebody couldn't sign in. A log that doesn't work must not get in the way.
fn log_failure(auth: &Authenticator, reason: &str) {
    let name = &auth.cfg.name;
    // Some of it comes from outside, so it could have any length.
    let reason: String = reason.chars().take(500).collect();
    let _ = writeln!(
        std::io::stderr(),
        "A sign-in with {name:?} failed: {reason}"
    );
}

/// Back to the app, without a key.
fn decline(xcb: &str, state: &str) -> Response {
    let mut pairs = vec![("xe", "denied")];
    if !state.is_empty() {
        pairs.push((PARAM_ST, state));
    }
    redirect(&format!("{xcb}#{}", encode_pairs(&pairs)))
}

#[derive(Serialize)]
struct ProviderInfo {
    id: String,
    name: String,
    #[serde(rename = "types")]
    types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    placeholders: Option<BTreeMap<String, String>>,
}

#[derive(Serialize)]
struct HomeData {
    #[serde(rename = "defaultXipherURL")]
    default_xipher_url: String,
    #[serde(rename = "providerURL")]
    provider_url: Option<String>,
    #[serde(rename = "pubKeyPath")]
    pub_key_path: String,
    providers: Vec<ProviderInfo>,
}

async fn handle_root(State(s): State<Arc<Server>>, RawQuery(raw): RawQuery) -> Response {
    let raw = raw.unwrap_or_default();
    if raw.is_empty() && !s.cfg.xipher_home_url.is_empty() {
        return handle_home(s).await;
    }
    let mut target = "/login".to_string();
    if !raw.is_empty() {
        target.push('?');
        target.push_str(&raw);
    }
    redirect(&target)
}

async fn handle_home(s: Arc<Server>) -> Response {
    let provider_url = match s.xkms_provider_url() {
        Ok(u) => u,
        Err(_) => {
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "default xipher url unavailable",
            );
        }
    };
    let mut providers = Vec::new();
    for a in &s.auths {
        let mut types = Vec::new();
        if !a.cfg.claims.user.is_empty() {
            types.push(ENTITY_USER.to_string());
        }
        if !a.cfg.claims.group.is_empty() {
            types.push(ENTITY_GROUP.to_string());
        }
        if !a.cfg.claims.service.is_empty() {
            types.push(ENTITY_SERVICE.to_string());
        }
        let mut placeholders = BTreeMap::new();
        if !a.cfg.placeholders.user.is_empty() {
            placeholders.insert(ENTITY_USER.to_string(), a.cfg.placeholders.user.clone());
        }
        if !a.cfg.placeholders.group.is_empty() {
            placeholders.insert(ENTITY_GROUP.to_string(), a.cfg.placeholders.group.clone());
        }
        if !a.cfg.placeholders.service.is_empty() {
            placeholders.insert(
                ENTITY_SERVICE.to_string(),
                a.cfg.placeholders.service.clone(),
            );
        }
        providers.push(ProviderInfo {
            id: a.cfg.id.clone(),
            name: a.cfg.name.clone(),
            types,
            placeholders: if placeholders.is_empty() {
                None
            } else {
                Some(placeholders)
            },
        });
    }
    pages::HOME.render(&HomeData {
        default_xipher_url: s.cfg.xipher_home_url.clone(),
        provider_url,
        pub_key_path: s.cfg.pubkey_path.clone(),
        providers,
    })
}

async fn handle_login(State(s): State<Arc<Server>>, RawQuery(raw): RawQuery) -> Response {
    if raw.as_ref().is_some_and(|raw| raw.len() > MAX_LOGIN_LENGTH) {
        return text_error(StatusCode::URI_TOO_LONG, "address too long");
    }
    let q = query_map(raw.as_deref());
    let xpk = q.get(PARAM_XPK).cloned().unwrap_or_default();
    let xst = q.get(PARAM_ST).cloned().unwrap_or_default();
    let xcb = q.get(PARAM_XCB).cloned().unwrap_or_default();
    let provider_name = q.get(PARAM_PROVIDER).cloned().unwrap_or_default();
    if xpk.is_empty() || xcb.is_empty() {
        return text_error(StatusCode::BAD_REQUEST, "missing xpk or xcb");
    }
    if PublicKey::parse_public_key_str(&xpk).is_err() {
        return text_error(StatusCode::BAD_REQUEST, "invalid xpk");
    }
    let Some(xcb) = s.way_back(&xcb) else {
        return text_error(StatusCode::BAD_REQUEST, "callback url not allowed");
    };
    if q.get("cancel").map(|v| !v.is_empty()).unwrap_or(false) {
        return decline(&xcb, &xst);
    }
    let mut choices = s
        .sign_in_providers()
        .filter(|(_, auth)| provider_name.is_empty() || auth.cfg.name == provider_name)
        .map(|(index, _)| index);
    let provider_idx = match (choices.next(), choices.next()) {
        (Some(only), None) => only,
        (Some(_), Some(_)) => return handle_login_selector(&s, &xpk, &xst, &xcb),
        (None, _) if provider_name.is_empty() => {
            return text_error(StatusCode::BAD_REQUEST, "no provider with a sign-in");
        }
        (None, _) => return text_error(StatusCode::BAD_REQUEST, "unknown provider"),
    };
    let started = random_token(32).and_then(|verifier| {
        let sign_in = SignIn {
            provider: provider_idx,
            xpk,
            state: xst,
            xcb,
            verifier: verifier.clone(),
        };
        Ok((s.sign_ins.add(sign_in)?, verifier))
    });
    match started {
        Ok((id, verifier)) => redirect(&s.auths[provider_idx].auth_code_url(&id, &verifier)),
        Err(_) => text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

fn handle_login_selector(s: &Server, xpk: &str, xst: &str, xcb: &str) -> Response {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct LoginData<'a> {
        providers: Vec<&'a str>,
        params: String,
        redirect_delay: i64,
        remember: bool,
    }
    let mut params = vec![(PARAM_XPK, xpk), (PARAM_XCB, xcb)];
    if !xst.is_empty() {
        params.push((PARAM_ST, xst));
    }
    pages::LOGIN.render(&LoginData {
        providers: s
            .sign_in_providers()
            .map(|(_, auth)| auth.cfg.name.as_str())
            .collect(),
        params: encode_pairs(&params),
        redirect_delay: s.cfg.login.redirect_delay,
        remember: s.cfg.login.remember,
    })
}

async fn handle_callback(State(s): State<Arc<Server>>, RawQuery(raw): RawQuery) -> Response {
    let q = query_map(raw.as_deref());
    let code = q.get("code").cloned().unwrap_or_default();
    let state_id = q.get(QUERY_STATE).cloned().unwrap_or_default();
    let error = q.get("error").filter(|_| code.is_empty());
    if state_id.is_empty() || (code.is_empty() && error.is_none()) {
        return text_error(StatusCode::BAD_REQUEST, "missing code or state");
    }
    let Some(sign_in) = s.sign_ins.take(&state_id) else {
        return text_error(StatusCode::BAD_REQUEST, "invalid or expired state");
    };
    let auth = &s.auths[sign_in.provider];
    if let Some(error) = error {
        let more = q.get("error_description").map_or("?", |text| text);
        log_failure(auth, &format!("{:?}", [error, more]));
        return text_error(StatusCode::BAD_REQUEST, "missing code or state");
    }
    let raw_id_token = match auth.exchange_code(&code, &sign_in.verifier).await {
        Ok(t) => t,
        Err(e) => {
            log_failure(auth, &e);
            if e.contains("no id_token") {
                return text_error(StatusCode::BAD_GATEWAY, "no id_token in token response");
            }
            return text_error(StatusCode::BAD_GATEWAY, "code exchange failed");
        }
    };
    let claims = match auth.verify(&raw_id_token).await {
        Ok(claims) => claims,
        Err(e) => {
            log_failure(auth, &e);
            return text_error(StatusCode::UNAUTHORIZED, "invalid id_token");
        }
    };
    let Ok(state) = s.sign_ins.add(sign_in) else {
        return text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    /// The token is a part of the page. For an address, it could be too long: many proxies only allow 4 KB.
    #[derive(Serialize)]
    struct ConsentData<'a> {
        token: &'a str,
        state: &'a str,
        provider: &'a str,
        identities: Vec<Identity>,
        /// Where the token has to be when the page asks for a key, and what has to be before it.
        header: (String, &'a str),
    }
    let is_bearer = s.cfg.auth_header.r#type == AUTH_HEADER_BEARER;
    pages::CONSENT.render(&ConsentData {
        token: &raw_id_token,
        state: &state,
        provider: &auth.cfg.name,
        identities: auth.identities(&claims),
        header: (
            s.cfg.auth_header_name(),
            if is_bearer { "Bearer " } else { "" },
        ),
    })
}

async fn handle_credential_user(
    State(s): State<Arc<Server>>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    serve_credential(s, headers, raw, ENTITY_USER, "").await
}

async fn handle_credential_service(
    State(s): State<Arc<Server>>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    serve_credential(s, headers, raw, ENTITY_SERVICE, "").await
}

async fn handle_credential_group(
    State(s): State<Arc<Server>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    if name.is_empty() {
        return text_error(StatusCode::BAD_REQUEST, "missing group name");
    }
    serve_credential(s, headers, raw, ENTITY_GROUP, &name).await
}

async fn serve_credential(
    s: Arc<Server>,
    headers: HeaderMap,
    raw_query: Option<String>,
    entity_type: &str,
    group_name: &str,
) -> Response {
    let raw_token = s.extract_token(&headers);
    if raw_token.is_empty() {
        return text_error(StatusCode::UNAUTHORIZED, "missing token");
    }
    let (claims, auth_idx) = match verify_any(&raw_token, &s.auths).await {
        Ok(v) => v,
        Err(_) => return text_error(StatusCode::UNAUTHORIZED, "invalid token"),
    };
    let auth = &s.auths[auth_idx];
    let (entity_id, name) = match resolve_entity_id(auth, &claims, entity_type, group_name) {
        Ok(v) => v,
        Err(e) => return text_error(StatusCode::FORBIDDEN, &e),
    };
    let seed = match derive_seed(&s.seed, &auth.cfg.id, entity_type, &entity_id) {
        Ok(v) => v,
        Err(_) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let cred = match build_credential(&s.cfg.credential, &seed, entity_type, &entity_id, &name) {
        Ok(v) => v,
        Err(_) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let q = query_map(raw_query.as_deref());
    if let Some(state_id) = q.get(QUERY_STATE).filter(|v| !v.is_empty()) {
        return respond_sealed(&s, state_id, &cred);
    }
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    write_json(&mut h, StatusCode::OK, &cred)
}

fn resolve_entity_id(
    auth: &Authenticator,
    claims: &Map<String, Value>,
    entity_type: &str,
    group_name: &str,
) -> Result<(String, String), String> {
    let name = string_claim(claims, "name");
    match entity_type {
        ENTITY_USER => {
            if auth.cfg.claims.user.is_empty() {
                return Err(format!(
                    "provider {:?} does not support user credentials",
                    auth.cfg.name
                ));
            }
            let v = string_claim(claims, &auth.cfg.claims.user);
            if v.is_empty() {
                return Err("token has no user identity".into());
            }
            Ok((v, name))
        }
        ENTITY_SERVICE => {
            if auth.cfg.claims.service.is_empty() {
                return Err(format!(
                    "provider {:?} does not support service credentials",
                    auth.cfg.name
                ));
            }
            let v = string_claim(claims, &auth.cfg.claims.service);
            if v.is_empty() {
                return Err("token has no service identity".into());
            }
            Ok((v, name))
        }
        ENTITY_GROUP => {
            if auth.cfg.claims.group.is_empty() {
                return Err(format!(
                    "provider {:?} does not support group credentials",
                    auth.cfg.name
                ));
            }
            let groups = string_slice_claim(claims, &auth.cfg.claims.group);
            if !groups.iter().any(|g| g == group_name) {
                return Err(format!("token is not a member of group {:?}", group_name));
            }
            Ok((group_name.to_string(), name))
        }
        _ => Err("unknown entity type".into()),
    }
}

fn respond_sealed(s: &Server, state_id: &str, cred: &Credential) -> Response {
    let Some(sign_in) = s.sign_ins.take(state_id) else {
        return text_error(StatusCode::BAD_REQUEST, "invalid or expired state");
    };
    let payload = match serde_json::to_vec(cred) {
        Ok(p) => p,
        Err(_) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let pub_key = match PublicKey::parse_public_key_str(&sign_in.xpk) {
        Ok(k) => k,
        Err(_) => return text_error(StatusCode::BAD_REQUEST, "invalid xpk"),
    };
    let sealed = match pub_key.encrypt(&payload, true, true) {
        Ok(s) => s,
        Err(_) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, "sealing failed"),
    };
    let sealed_str = String::from_utf8_lossy(&sealed).to_string();
    let mut pairs = vec![("xck", sealed_str.as_str())];
    if !sign_in.state.is_empty() {
        pairs.push((PARAM_ST, sign_in.state.as_str()));
    }
    let redirect_url = format!("{}#{}", sign_in.xcb, encode_pairs(&pairs));
    let mut body = serde_json::to_vec(&json!({ "redirect": redirect_url })).unwrap_or_default();
    body.push(b'\n');
    response(StatusCode::OK, Some("application/json"), body)
}

async fn handle_cancel(State(s): State<Arc<Server>>, RawQuery(raw): RawQuery) -> Response {
    let q = query_map(raw.as_deref());
    let state_id = q.get(QUERY_STATE).cloned().unwrap_or_default();
    let Some(sign_in) = s.sign_ins.take(&state_id) else {
        return text_error(StatusCode::BAD_REQUEST, "invalid or expired state");
    };
    decline(&sign_in.xcb, &sign_in.state)
}

async fn handle_public_key_preflight() -> Response {
    let mut headers = HeaderMap::new();
    allow_public_cors(&mut headers);
    let mut b = Response::builder().status(StatusCode::NO_CONTENT);
    for (k, v) in headers.iter() {
        b = b.header(k, v);
    }
    b.body(Body::empty()).unwrap()
}

async fn handle_method_not_allowed() -> Response {
    text_error(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed")
}

async fn handle_fallback(State(s): State<Arc<Server>>, req: Request<Body>) -> Response {
    let path = req.uri().path();
    if req.method() == Method::OPTIONS && path.starts_with(&s.cfg.pubkey_path) {
        return handle_public_key_preflight().await;
    }
    text_error(StatusCode::NOT_FOUND, "404 page not found")
}

async fn handle_public_key_user(
    State(s): State<Arc<Server>>,
    Path((provider, id)): Path<(String, String)>,
) -> Response {
    serve_public_key(s, &provider, &id, ENTITY_USER, "User")
}

async fn handle_public_key_group(
    State(s): State<Arc<Server>>,
    Path((provider, id)): Path<(String, String)>,
) -> Response {
    serve_public_key(s, &provider, &id, ENTITY_GROUP, "Group")
}

async fn handle_public_key_service(
    State(s): State<Arc<Server>>,
    Path((provider, id)): Path<(String, String)>,
) -> Response {
    serve_public_key(s, &provider, &id, ENTITY_SERVICE, "Service")
}

fn serve_public_key(
    s: Arc<Server>,
    provider_id: &str,
    entity_id: &str,
    entity_type: &str,
    label: &str,
) -> Response {
    let mut headers = HeaderMap::new();
    allow_public_cors(&mut headers);
    let Some(auth) = s.auth_by_id(provider_id) else {
        return with_headers(
            text_error(StatusCode::NOT_FOUND, "unknown provider"),
            &headers,
        );
    };
    if entity_id.is_empty() {
        return with_headers(text_error(StatusCode::BAD_REQUEST, "missing id"), &headers);
    }
    let seed = match derive_seed(&s.seed, &auth.cfg.id, entity_type, entity_id) {
        Ok(v) => v,
        Err(_) => {
            return with_headers(
                text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
                &headers,
            );
        }
    };
    let sk = match secret_key_from_seed(&seed) {
        Ok(k) => k,
        Err(_) => {
            return with_headers(
                text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
                &headers,
            );
        }
    };
    let pk = match sk.public_key(s.cfg.post_quantum) {
        Ok(k) => k,
        Err(_) => {
            return with_headers(
                text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
                &headers,
            );
        }
    };
    let pk_str = match pk.try_to_string() {
        Ok(k) => k,
        Err(_) => {
            return with_headers(
                text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
                &headers,
            );
        }
    };
    let data = json!({
        "name": format!("{label} - {entity_id}"),
        "publicKey": pk_str,
    });
    with_headers(write_json_value(StatusCode::OK, &data), &headers)
}

fn with_headers(mut res: Response, headers: &HeaderMap) -> Response {
    for (k, v) in headers.iter() {
        res.headers_mut().insert(k.clone(), v.clone());
    }
    res
}

async fn handle_openapi(State(s): State<Arc<Server>>) -> Response {
    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::CACHE_CONTROL, "no-cache");
    let _ = &mut b;
    b.body(Body::from(s.openapi.clone())).unwrap()
}

async fn handle_docs() -> Response {
    const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
    let mut res = html_response(StatusCode::OK, assets::DOCS_PAGE.to_vec(), CSP);
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

async fn handle_docs_asset(Path(asset): Path<String>) -> Response {
    file(assets::rapidoc_asset(&asset), "public, max-age=3600")
}

/// It hardly ever changes, so browsers keep it for 30 days.
async fn handle_font(Path(asset): Path<String>) -> Response {
    file(assets::font_asset(&asset), "public, max-age=2592000")
}

/// A file that is a part of the program, if there is one.
fn file(asset: Option<(&'static [u8], &str)>, caching: &'static str) -> Response {
    let Some((bytes, ct)) = asset else {
        return text_error(StatusCode::NOT_FOUND, "404 page not found");
    };
    let mut res = response(StatusCode::OK, Some(ct), bytes);
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(caching));
    res
}

async fn handle_api_catalog() -> Response {
    let catalog = serde_json::json!({
        "linkset": [
            {
                "item": [
                    {
                        "href": "/openapi.json",
                        "rel": "service-desc",
                        "type": "application/openapi+json",
                        "title": "XKMS OpenAPI 3.1 contract"
                    },
                    {
                        "href": "/docs",
                        "rel": "service-doc",
                        "type": "text/html",
                        "title": "XKMS API reference"
                    }
                ]
            }
        ]
    });
    let mut body = serde_json::to_vec(&catalog).unwrap_or_default();
    body.push(b'\n');
    Response::builder()
        .status(StatusCode::OK)
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::CONTENT_TYPE, "application/linkset+json")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(body))
        .unwrap()
}
