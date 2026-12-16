pub const HOME_PAGE: &[u8] = include_bytes!("../assets/home.html");
pub const LOGIN_PAGE: &[u8] = include_bytes!("../assets/login.html");
pub const CONSENT_PAGE: &[u8] = include_bytes!("../assets/consent.html");
pub const DOCS_PAGE: &[u8] = include_bytes!("../assets/docs.html");
pub const FAVICON_SVG: &[u8] = include_bytes!("../assets/favicon.svg");
pub const OPENAPI_SPEC: &[u8] = include_bytes!("../assets/openapi.json");

const RAPIDOC_DOCS_JS: &[u8] = include_bytes!("../assets/rapidoc/docs.js");
const RAPIDOC_MIN_JS: &[u8] = include_bytes!("../assets/rapidoc/rapidoc-min.js");
const RAPIDOC_LICENSE: &[u8] = include_bytes!("../assets/rapidoc/LICENSE.txt");
const RAPIDOC_VERSION: &[u8] = include_bytes!("../assets/rapidoc/VERSION.txt");

pub fn rapidoc_asset(name: &str) -> Option<(&'static [u8], &'static str)> {
    match name {
        "docs.js" => Some((RAPIDOC_DOCS_JS, "text/javascript; charset=utf-8")),
        "rapidoc-min.js" => Some((RAPIDOC_MIN_JS, "text/javascript; charset=utf-8")),
        "LICENSE.txt" => Some((RAPIDOC_LICENSE, "text/plain; charset=utf-8")),
        "VERSION.txt" => Some((RAPIDOC_VERSION, "text/plain; charset=utf-8")),
        _ => None,
    }
}
