//! What people see in a browser. The frame, the style and a part of the script are the same for all pages.

use crate::security::{html_escape, html_response, nonce_b64, script_safe_json, text_error};
use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use serde::Serialize;

pub struct Page<'a> {
    title: &'a str,
    content: &'a str,
    script: &'a str,
    /// Where the script may send requests to.
    connect: &'a str,
}

/// For everybody who opens the address of XKMS.
pub const HOME: Page = Page {
    title: "Your sign-in is your key",
    content: include_str!("../assets/home.html"),
    script: include_str!("../assets/home.js"),
    connect: "'self'",
};
/// Which identity provider?
pub const LOGIN: Page = Page {
    title: "Sign in",
    content: include_str!("../assets/login.html"),
    script: include_str!("../assets/login.js"),
    connect: "'none'",
};
/// The key of which identity?
pub const CONSENT: Page = Page {
    title: "Choose an identity",
    content: include_str!("../assets/consent.html"),
    script: include_str!("../assets/consent.js"),
    connect: "'self'",
};

impl Page<'_> {
    /// The script of the page gets `data` as `XKMS`.
    pub fn render(&self, data: &impl Serialize) -> Response {
        let (Ok(nonce), Ok(data)) = (nonce_b64(), serde_json::to_vec(data)) else {
            return text_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        };
        let page = format!(
            include_str!("../assets/page.html"),
            title = self.title,
            content = self.content,
            style = include_str!("../assets/page.css"),
            common = include_str!("../assets/page.js"),
            script = self.script,
            effects = include_str!("../assets/effects.js"),
            data = script_safe_json(&data),
            nonce = nonce,
        );
        let csp = format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src {}; img-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            self.connect
        );
        let mut response = html_response(StatusCode::OK, page, &csp);
        // The page can contain a token, so nobody may keep it.
        let no_store = HeaderValue::from_static("no-store");
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, no_store);
        response
    }
}

/// An error is one line of text. Whoever gets it in a browser also wants to know what to do now.
pub async fn explain_errors(req: Request, next: Next) -> Response {
    let accepted = req.headers().get(header::ACCEPT);
    let is_in_browser = accepted.is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    let res = next.run(req).await;
    if !is_in_browser || res.status().as_u16() < 400 {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let reason = to_bytes(body, 1024).await.unwrap_or_default();
    let reason = String::from_utf8_lossy(&reason);
    let (icon, title, advice) = explain(reason.trim());
    let content = format!(
        include_str!("../assets/problem.html"),
        icon = icon,
        title = title,
        advice = advice,
        reason = html_escape(reason.trim()),
    );
    let page = Page {
        title,
        content: &content,
        script: "",
        connect: "'none'",
    };
    let (page, body) = page.render(&()).into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.extend(page.headers);
    Response::from_parts(parts, body)
}

/// An icon, what has happened, and what to do now.
fn explain(reason: &str) -> (&'static str, &'static str, &'static str) {
    match reason {
        "missing xpk or xcb" => (
            "key",
            "Start in Xipher",
            "This is where Xipher gets the keys of people and services. Open the app or use the command line, and it leads you here when you need to sign in.",
        ),
        "no provider with a sign-in" => (
            "key",
            "Nobody can sign in here",
            "This XKMS only has keys for services, and they get them with a token instead of a browser.",
        ),
        "invalid or expired state" => (
            "clock",
            "This sign-in is over",
            "Every sign-in works once, and for 15 minutes. Go back to Xipher and start again.",
        ),
        "callback url not allowed" => (
            "warning",
            "XKMS doesn’t know this app",
            "Keys only go to addresses that an administrator has allowed, and this one isn’t among them.",
        ),
        "missing code or state" => (
            "warning",
            "You are not signed in",
            "The identity provider sent you back without a sign-in. Go back to Xipher and start again.",
        ),
        "code exchange failed" | "no id_token in token response" | "invalid id_token" => (
            "warning",
            "The sign-in didn’t work",
            "XKMS can’t use what the identity provider has sent. Start again in Xipher, and tell an administrator if that doesn’t help.",
        ),
        "invalid xpk" | "unknown provider" | "address too long" => (
            "warning",
            "This link doesn’t work",
            "Something in it is wrong. Go back to Xipher and start again.",
        ),
        "404 page not found" | "Method Not Allowed" => (
            "search",
            "There is nothing here",
            "The address may be wrong. Everything that XKMS has to offer is in the API reference.",
        ),
        _ => (
            "warning",
            "That didn’t work",
            "Try it again in a moment, and tell an administrator if that doesn’t help.",
        ),
    }
}
