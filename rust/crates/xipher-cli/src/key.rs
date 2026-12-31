//! Decides which key `encrypt` and `keygen` use.

use std::io::{self, IsTerminal};
use std::path::Path;
use xipher::{PublicKey, SecretKey};
use xipher_runtime as rt;

use crate::input::{confirm_input, get_hidden_input, pwd_check};
use crate::webauth::get_secret_key_from_web_auth;

pub(crate) const XIPHER_PUB_KEY_FILE_EXT: &str = ".xpk";
pub(crate) const ENVAR_XIPHER_SECRET: &str = "XIPHER_SECRET";

/// None of the errors about a key repeats it. It could be a password, and end up in a log.
const NOT_A_KEY: &str = "--key is not a key, a file with a public key, or an address that starts with https://. If it is a password, put it into the variable XIPHER_SECRET instead, or add --fetch=false";

/// What the options of `encrypt` say about the key.
pub(crate) struct KeyOptions {
    pub key: Option<String>,
    pub fetch: Option<bool>,
    pub ignore_password_policy: bool,
    pub web_auth: bool,
    pub xipher_url: Option<String>,
    pub json_format: bool,
    /// The data comes from the standard input and goes to the standard output. So nobody can be asked or told there.
    pub is_stream: bool,
}

/// The secret key or the password in the variable. Files and Kubernetes secrets often end with a line break, but what
/// somebody types never does.
pub(crate) fn secret_in_variable() -> Option<String> {
    let value = std::env::var(ENVAR_XIPHER_SECRET).unwrap_or_default();
    let secret = value.trim_end_matches(['\r', '\n']);
    (!secret.is_empty()).then(|| secret.into())
}

/// A password in the variable has to be as good as one that somebody types.
pub(crate) fn check_password_in_variable(
    password: &str,
    ignore_policy: bool,
) -> Result<(), String> {
    // For `encrypt`, spaces around a password don't count, but for `decrypt` they do.
    if password.trim() != password {
        return Err(format!("{ENVAR_XIPHER_SECRET} starts or ends with a space"));
    }
    if ignore_policy {
        return Ok(());
    }
    pwd_check(password).map_err(|e| format!("{ENVAR_XIPHER_SECRET}: {e}"))
}

/// The key in `value`, or the public key in a link. If there is none, `value` can still be something else.
///
/// Something that only starts like a key is an error. It would be a bad password: whoever gets the whole key knows it.
fn find_key(value: &str) -> Result<Option<String>, String> {
    let starts_with = |value: &str, prefix: &str| {
        value
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    // Some programs show a link without its https://.
    let link = if rt::public_looks_like_domain(value) {
        format!("https://{}", value.trim())
    } else {
        value.into()
    };
    let key = rt::get_sanitised_value(&link, |part| starts_with(part, "XPK_"));
    if starts_with(&key, "XCT_") {
        return Err("this is a ciphertext (XCT_...), but it has to be a key".into());
    }
    if !starts_with(&key, "XPK_") && !starts_with(&key, "XSK_") {
        return Ok(None);
    }
    if PublicKey::parse_public_key_str(&key).is_err()
        && SecretKey::parse_secret_key_str(&key).is_err()
    {
        return Err("the key is not complete, or it contains a mistake. Copy all of it".into());
    }
    Ok(Some(key))
}

/// The secret key in `secret`. If there is none, it is a password. `subject` is where it comes from.
pub(crate) fn find_secret_key(secret: &str, subject: &str) -> Result<Option<String>, String> {
    let key = find_key(secret).map_err(|e| format!("{subject}: {e}"))?;
    if key.as_deref().is_some_and(PublicKey::is_pub_key_str) {
        return Err(format!(
            "{subject} contains a public key, but this needs a secret key or a password"
        ));
    }
    Ok(key)
}

/// The key or the password that `encrypt` uses.
pub(crate) fn key_for_encryption(options: &KeyOptions) -> Result<String, String> {
    if options.web_auth {
        if options.key.is_some() || options.fetch == Some(true) {
            return Err("--web-auth cannot be used with --key or --fetch, because it always gets your own key".into());
        }
        return get_secret_key_from_web_auth(options.xipher_url.as_deref().unwrap_or(""));
    }
    match options.key.as_deref() {
        None | Some("") => own_key(options),
        Some(key) => key_from_option(key, options),
    }
}

/// The value of `--key`. It only becomes a password if somebody says that it is one.
fn key_from_option(value: &str, options: &KeyOptions) -> Result<String, String> {
    if options.fetch == Some(true) {
        return load_key(value, options);
    }
    if let Some(key) = find_key(value)? {
        return Ok(key);
    }
    if options.fetch == Some(false) {
        return Ok(value.into());
    }
    if rt::is_key_url(value) {
        return load_key(value, options);
    }
    // A file with the name of a domain must not take the place of the key from there.
    let is_domain = rt::public_looks_like_domain(value);
    let file = Path::new(value);
    if (!is_domain || value.ends_with(XIPHER_PUB_KEY_FILE_EXT)) && file.exists() && !file.is_dir() {
        let (key, name) = rt::read_public_key_from_file(file).map_err(|e| e.to_string())?;
        if !options.json_format {
            let owner = if name.is_empty() {
                name
            } else {
                format!(" ({name})")
            };
            eprintln!("Using the public key in the file {value}{owner}");
        }
        return Ok(key);
    }
    if is_domain {
        let is_address = is_address(value, options).map_err(|e| {
            if value.ends_with(XIPHER_PUB_KEY_FILE_EXT) {
                format!("there is no such file, and {e}")
            } else {
                e
            }
        })?;
        if is_address {
            return load_key(value, options);
        }
    }
    Err(NOT_A_KEY.into())
}

/// The key of whoever runs the command: from the variable, or from a question.
fn own_key(options: &KeyOptions) -> Result<String, String> {
    // With --fetch, it has to be an address, and the variable never contains one.
    if options.fetch != Some(true)
        && let Some(secret) = secret_in_variable()
    {
        return key_from_variable(&secret, options);
    }
    if !options.is_stream {
        return key_from_question(options);
    }
    if options.fetch == Some(true) {
        return Err("--fetch needs the address of a public key in --key".into());
    }
    Err(format!(
        "set a public key using --key, provide a secret key or password via the {ENVAR_XIPHER_SECRET} environment variable, or use --web-auth"
    ))
}

fn key_from_variable(secret: &str, options: &KeyOptions) -> Result<String, String> {
    let key = match find_key(secret).map_err(|e| format!("{ENVAR_XIPHER_SECRET}: {e}"))? {
        Some(key) => key,
        None if rt::is_key_url(secret) => load_key(secret, options)?,
        None => {
            // A backup must not stop because its password is weak.
            if !options.is_stream {
                check_password_in_variable(secret, options.ignore_password_policy)?;
            }
            secret.into()
        }
    };
    if !options.json_format && !options.is_stream {
        println!("Using {ENVAR_XIPHER_SECRET}, because there is no --key.");
    }
    Ok(key)
}

fn key_from_question(options: &KeyOptions) -> Result<String, String> {
    let otherwise = format!("Add --key, or set {ENVAR_XIPHER_SECRET}");
    let input = get_hidden_input("Enter a public key, secret key, or password: ", &otherwise)?;
    let value = String::from_utf8_lossy(&input);
    if options.fetch == Some(true) {
        return load_key(&value, options);
    }
    if let Some(key) = find_key(&value)? {
        return Ok(key);
    }
    if options.fetch.is_none()
        && (rt::is_key_url(&value)
            || rt::public_looks_like_domain(&value) && is_address(&value, options)?)
    {
        return load_key(&value, options);
    }
    let password = value.trim();
    if !options.ignore_password_policy {
        pwd_check(password)?;
    }
    let confirmed = get_hidden_input("Confirm password: ", &otherwise)?;
    if String::from_utf8_lossy(&confirmed) != password {
        return Err("passwords do not match".into());
    }
    Ok(password.into())
}

/// Whether a domain is the address of a public key.
///
/// It could also be a password, and taking it for one encrypts with something that everybody can guess. So somebody has
/// to say which of the two it is. If there is nobody to ask, that is an error.
fn is_address(domain: &str, options: &KeyOptions) -> Result<bool, String> {
    if options.is_stream || !io::stdin().is_terminal() {
        return Err("the key looks like a domain, but it could also be a password. Add --fetch to load the public key from there, or --fetch=false if it is a password".into());
    }
    Ok(confirm_input(&format!(
        "'{domain}' looks like a domain. Fetch the public key from it?"
    )))
}

fn load_key(address: &str, options: &KeyOptions) -> Result<String, String> {
    let (key, name) = rt::fetch_public_key_from_url(address).map_err(|e| e.to_string())?;
    if !name.is_empty() && !options.json_format && !options.is_stream {
        println!("Resolved recipient: {name}");
    }
    Ok(key)
}
