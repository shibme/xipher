pub const DOCS_PAGE: &[u8] = include_bytes!("../assets/docs.html");
pub const FAVICON_SVG: &[u8] = include_bytes!("../assets/favicon.svg");
pub const OPENAPI_SPEC: &[u8] = include_bytes!("../assets/openapi.json");

const RAPIDOC_MIN_JS: &[u8] = include_bytes!("../assets/rapidoc/rapidoc-min.js");
const RAPIDOC_LICENSE: &[u8] = include_bytes!("../assets/rapidoc/LICENSE.txt");
const RAPIDOC_VERSION: &[u8] = include_bytes!("../assets/rapidoc/VERSION.txt");

const TYPEFACE: &[u8] = include_bytes!("../assets/fonts/mona-sans.woff2");
const TYPEFACE_LICENSE: &[u8] = include_bytes!("../assets/fonts/LICENSE.txt");

pub fn rapidoc_asset(name: &str) -> Option<(&'static [u8], &'static str)> {
    match name {
        "rapidoc-min.js" => Some((RAPIDOC_MIN_JS, "text/javascript; charset=utf-8")),
        "LICENSE.txt" => Some((RAPIDOC_LICENSE, "text/plain; charset=utf-8")),
        "VERSION.txt" => Some((RAPIDOC_VERSION, "text/plain; charset=utf-8")),
        _ => None,
    }
}

/// The typeface of the website. Its license has to be where the typeface is.
pub fn font_asset(name: &str) -> Option<(&'static [u8], &'static str)> {
    match name {
        "mona-sans.woff2" => Some((TYPEFACE, "font/woff2")),
        "LICENSE.txt" => Some((TYPEFACE_LICENSE, "text/plain; charset=utf-8")),
        _ => None,
    }
}
