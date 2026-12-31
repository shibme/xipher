pub(crate) const HEALTH: &str = "/health";
pub(crate) const FAVICON_SVG: &str = "/favicon.svg";
pub(crate) const FAVICON_ICO: &str = "/favicon.ico";
pub(crate) const FONT: &str = "/fonts/{asset}";
pub(crate) const ROOT: &str = "/";
pub(crate) const LOGIN: &str = "/login";
pub(crate) const CALLBACK: &str = "/callback";
pub(crate) const CANCEL: &str = "/cancel";
pub(crate) const CREDENTIAL_USER: &str = "/api/v1/credential/user";
pub(crate) const CREDENTIAL_GROUP: &str = "/api/v1/credential/group/{name}";
pub(crate) const CREDENTIAL_SERVICE: &str = "/api/v1/credential/service";
pub(crate) const OPENAPI: &str = "/openapi.json";
pub(crate) const DOCS: &str = "/docs";
pub(crate) const DOCS_ASSET: &str = "/docs/{asset}";
pub(crate) const API_CATALOG: &str = "/.well-known/api-catalog";

pub(crate) fn public_key_route(pk: &str, entity_type: &str) -> String {
    format!("{pk}{{provider}}/{entity_type}/{{id}}/.well-known/xipher")
}
