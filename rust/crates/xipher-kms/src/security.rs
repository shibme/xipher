use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use std::sync::{Mutex, MutexGuard, PoisonError};

pub const DEFAULT_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/// Locks it, even if something went wrong while somebody else had it. One bad request must not stop all others.
pub fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn random_token(length: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; length];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(hex::encode(bytes))
}

pub fn nonce_b64() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(base64::engine::general_purpose::STANDARD.encode(b))
}

pub fn script_safe_json(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    s.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

pub fn allow_public_cors(headers: &mut HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}

pub fn text_error(status: StatusCode, message: &str) -> Response {
    let body = format!("{message}\n");
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .unwrap()
}

pub fn response(status: StatusCode, content_type: Option<&str>, body: impl Into<Body>) -> Response {
    let mut b = Response::builder().status(status);
    if let Some(ct) = content_type {
        b = b.header(header::CONTENT_TYPE, ct);
    }
    b.body(body.into()).unwrap()
}

pub fn html_response(status: StatusCode, body: impl Into<Body>, csp: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .body(body.into())
        .unwrap()
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// Writes everything as `%XX` that can't be in a header. A backslash could be, but browsers take it for a slash, and then
/// `/\example.com` is another website.
fn encode_address(address: &str) -> String {
    let mut encoded = String::with_capacity(address.len());
    for byte in address.bytes() {
        if byte.is_ascii_graphic() && byte != b'\\' {
            encoded.push(byte.into());
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn redirect_with_status(status: StatusCode, reason: &str, location: &str) -> Response {
    let location = encode_address(location);
    let body = format!("<a href=\"{}\">{reason}</a>.\n\n", html_escape(&location));
    Response::builder()
        .status(status)
        .header(header::LOCATION, location)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(body))
        .unwrap()
}

pub fn redirect(location: &str) -> Response {
    redirect_with_status(StatusCode::FOUND, "Found", location)
}

pub fn clean_path_redirect(uri: &axum::http::Uri) -> Option<String> {
    let path = uri.path();
    if !path.contains('/') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    let mut cleaned = if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    };
    if path.ends_with('/') && cleaned != "/" {
        cleaned.push('/');
    }
    if cleaned == path {
        return None;
    }
    let mut target = cleaned;
    if let Some(q) = uri.query() {
        target.push('?');
        target.push_str(q);
    }
    Some(target)
}

pub fn path_redirect(location: &str) -> Response {
    redirect_with_status(
        StatusCode::TEMPORARY_REDIRECT,
        "Temporary Redirect",
        location,
    )
}
