use serde_json::{Map, Value};
use std::fs::File;
use std::io::{self, IsTerminal};
use std::path::Path;
use xipher::{PublicKey, SecretKey};
use xipher_runtime as rt;

use crate::cli::*;
use crate::fileio::{ThresholdFileWriter, go_open_error, write_file_0600};
use crate::input::{
    confirm_input, get_hidden_input, get_password_or_secret_key_from_user, get_visible_input,
    pwd_check, read_stdin_to_end,
};
use crate::util::{fail, print_subcommand_help, to_json_string};
use crate::webauth::get_secret_key_from_web_auth;

const XIPHER_PUB_KEY_FILE_EXT: &str = ".xpk";
const XIPHER_FILE_EXT: &str = ".xipher";
const FILE_WRITE_THRESHOLD: usize = 1024 * 1024;
const ENVAR_XIPHER_SECRET: &str = "XIPHER_SECRET";

/// The secret key or the password in the variable. Files and Kubernetes secrets often end with a line break, but what
/// somebody types never does.
fn secret_in_variable() -> Option<String> {
    let value = std::env::var(ENVAR_XIPHER_SECRET).unwrap_or_default();
    let secret = value.trim_end_matches(['\r', '\n']);
    (!secret.is_empty()).then(|| secret.into())
}

/// A password in the variable has to be as good as one that somebody types.
fn check_password_in_variable(password: &str, ignore_policy: bool) -> Result<(), String> {
    // For `encrypt`, spaces around a password don't count, but for `decrypt` they do.
    if password.trim() != password {
        return Err(format!("{ENVAR_XIPHER_SECRET} starts or ends with a space"));
    }
    if ignore_policy {
        return Ok(());
    }
    pwd_check(password).map_err(|e| format!("{ENVAR_XIPHER_SECRET}: {e}"))
}

pub(crate) fn keygen(args: KeygenArgs, json_format: bool) {
    if let Err(e) = keygen_inner(args, json_format) {
        fail(e, json_format);
    }
}

pub(crate) fn keygen_inner(args: KeygenArgs, json_format: bool) -> Result<(), String> {
    let quantum_safe = args.quantum_safe && !args.ecc;
    let public_key_file_path = args.public_key_file.unwrap_or_default();
    let mut result_map = Map::new();
    let secret = if args.auto {
        let sk = xipher::SecretKey::new().map_err(|e| e.to_string())?;
        let secret = sk.try_to_string().map_err(|e| e.to_string())?;
        if json_format {
            result_map.insert("secretKey".into(), Value::String(secret.clone()));
        } else {
            println!("Secret Key: {secret}");
            println!("Keep this secret key private. Anyone with it can decrypt your data.");
        }
        secret
    } else if let Some(secret) = secret_in_variable() {
        if PublicKey::is_pub_key_str(&rt::get_sanitised_value(&secret, PublicKey::is_pub_key_str)) {
            return Err(format!(
                "{ENVAR_XIPHER_SECRET} contains a public key, but this needs a secret key or a password"
            ));
        }
        if !SecretKey::is_secret_key_str(&secret) {
            check_password_in_variable(&secret, args.ignore_password_policy)?;
        }
        if json_format {
            result_map.insert("derivedFrom".into(), ENVAR_XIPHER_SECRET.into());
        } else {
            println!("Derived from the secret in {ENVAR_XIPHER_SECRET}.");
        }
        secret
    } else {
        let password = get_password_or_secret_key_from_user(
            true,
            args.ignore_password_policy,
            &format!("Set {ENVAR_XIPHER_SECRET}, or create a random key with --auto"),
        )?;
        String::from_utf8_lossy(&password).to_string()
    };
    let (pub_key_str, pub_key_url) =
        rt::get_public_key(&secret, quantum_safe).map_err(|e| e.to_string())?;
    result_map.insert("postQuantum".into(), Value::Bool(quantum_safe));
    if !public_key_file_path.is_empty() {
        let mut path = public_key_file_path;
        if !path.ends_with(XIPHER_PUB_KEY_FILE_EXT) {
            path.push_str(XIPHER_PUB_KEY_FILE_EXT);
        }
        write_file_0600(&path, pub_key_str.as_bytes())?;
        if json_format {
            result_map.insert("publicKeyFile".into(), Value::String(path));
        } else {
            println!("Public Key saved to: {path}");
        }
    } else if json_format {
        result_map.insert("publicKey".into(), Value::String(pub_key_str));
    } else {
        println!("Public Key: {pub_key_str}");
    }
    if !pub_key_url.is_empty() {
        if json_format {
            result_map.insert("publicKeyUrl".into(), Value::String(pub_key_url));
        } else {
            println!("Public Key URL: {pub_key_url}");
        }
    }
    if json_format {
        println!("{}", to_json_string(&Value::Object(result_map)));
    } else {
        if quantum_safe {
            println!("Post-quantum: on (X25519 + ML-KEM-1024)");
        } else {
            println!("Post-quantum: off (ECC)");
        }
        println!("This public key is safe to share with anyone.");
    }
    Ok(())
}

pub(crate) fn encrypt(args: EncryptArgs, json_format: bool) {
    let Some(cmd) = args.cmd else {
        print_subcommand_help("encrypt");
        return;
    };
    let result = match cmd {
        EncryptCmd::Text(a) => encrypt_text(
            args.key,
            args.fetch,
            args.ignore_password_policy,
            a,
            json_format,
        ),
        EncryptCmd::File(a) => encrypt_file(
            args.key,
            args.fetch,
            args.ignore_password_policy,
            a,
            json_format,
        ),
        EncryptCmd::Stream(a) => encrypt_stream(
            args.key,
            args.fetch,
            args.ignore_password_policy,
            a,
            json_format,
        ),
    };
    if let Err(e) = result {
        fail(e, json_format);
    }
}

fn encrypt_text(
    key: Option<String>,
    fetch: Option<bool>,
    ignore_password_policy: bool,
    args: EncryptTextArgs,
    json_format: bool,
) -> Result<(), String> {
    let key_pwd = get_key_pwd_str(
        key,
        fetch,
        ignore_password_policy,
        args.web_auth,
        args.xipher_url,
        json_format,
    )?;
    let input = match args.text.as_deref() {
        None | Some("") => get_hidden_input(
            "Enter text to encrypt: ",
            "Add it with --text, or pipe it in with --text -",
        )?,
        Some("-") => read_stdin_to_end()?,
        Some(t) => t.as_bytes().to_vec(),
    };
    let (ct_str, ct_url) = rt::encrypt_data(&key_pwd, &input, true).map_err(|e| e.to_string())?;
    if json_format {
        let mut m = Map::new();
        m.insert("encryptedText".into(), Value::String(ct_str));
        if !ct_url.is_empty() {
            m.insert("encryptedTextUrl".into(), Value::String(ct_url));
        }
        println!("{}", to_json_string(&Value::Object(m)));
    } else {
        println!("Encrypted text: {ct_str}");
        if !ct_url.is_empty() {
            println!("Encrypted text URL: {ct_url}");
        }
        println!("This encrypted text is safe to share over any medium.");
    }
    Ok(())
}

/// Whether the public key has to be loaded from the address in `key`.
///
/// A domain could also be a password, and taking it for one encrypts with something that everybody can guess. So
/// somebody has to say which of the two it is. If there is nobody to ask, that is an error. The message doesn't repeat
/// the value, because it could be a password and end up in a log.
fn is_address(key: &str, fetch: Option<bool>, can_ask: bool) -> Result<bool, String> {
    if let Some(fetch) = fetch {
        return Ok(fetch);
    }
    if !rt::public_looks_like_domain(key) {
        return Ok(false);
    }
    if can_ask {
        return Ok(confirm_input(&format!(
            "'{key}' looks like a domain. Fetch the public key from it?"
        )));
    }
    Err("the key looks like a domain, but it could also be a password. Add --fetch to load the public key from there, or --fetch=false if it is a password".into())
}

fn check_web_auth(key: &str, fetch: Option<bool>) -> Result<(), String> {
    if key.starts_with("XPK_") || fetch == Some(true) {
        return Err("--web-auth cannot be used when encrypting to a recipient public key".into());
    }
    Ok(())
}

/// `encrypt` with the key in the variable, instead of asking for one.
fn key_from_variable(
    secret: &str,
    ignore_password_policy: bool,
    json_format: bool,
) -> Result<String, String> {
    let (key, is_key, _) = rt::try_get_sanitised_key_or_pwd(secret).map_err(|e| e.to_string())?;
    if !is_key {
        check_password_in_variable(secret, ignore_password_policy)?;
    }
    if !json_format {
        println!("Using {ENVAR_XIPHER_SECRET}, because there is no --key.");
    }
    Ok(key)
}

fn get_key_pwd_str(
    key: Option<String>,
    fetch: Option<bool>,
    ignore_password_policy: bool,
    web_auth: bool,
    xipher_url: Option<String>,
    json_format: bool,
) -> Result<String, String> {
    if web_auth {
        check_web_auth(key.as_deref().unwrap_or(""), fetch)?;
        return get_secret_key_from_web_auth(xipher_url.as_deref().unwrap_or(""));
    }
    let otherwise = format!("Add --key, or set {ENVAR_XIPHER_SECRET}");
    let mut key_flag_input = false;
    let mut key_pwd_str = key.unwrap_or_default();
    if key_pwd_str.is_empty() {
        // With --fetch, it has to be an address, and the variable never contains one.
        if fetch != Some(true)
            && let Some(secret) = secret_in_variable()
        {
            return key_from_variable(&secret, ignore_password_policy, json_format);
        }
        let input = get_hidden_input("Enter a public key, secret key, or password: ", &otherwise)?;
        key_pwd_str = String::from_utf8_lossy(&input).to_string();
    } else {
        key_flag_input = true;
    }
    // The answer comes from where a text or a file could come from as well.
    if is_address(&key_pwd_str, fetch, io::stdin().is_terminal())? {
        let (pub_key_str, name) =
            rt::fetch_public_key_from_url(&key_pwd_str).map_err(|e| e.to_string())?;
        if !name.is_empty() && !json_format {
            println!("Resolved recipient: {name}");
        }
        return Ok(pub_key_str);
    }
    let (key_pwd_str, is_key, name) =
        rt::try_get_sanitised_key_or_pwd(&key_pwd_str).map_err(|e| e.to_string())?;
    if !name.is_empty() && !json_format {
        println!("Resolved recipient: {name}");
    }
    if !is_key && !key_flag_input {
        if !ignore_password_policy {
            pwd_check(&key_pwd_str)?;
        }
        let confirm_pwd = get_hidden_input("Confirm password: ", &otherwise)?;
        if String::from_utf8_lossy(&confirm_pwd) != key_pwd_str {
            return Err("passwords do not match".into());
        }
    }
    Ok(key_pwd_str)
}

fn choose_destination(
    mut dst_path: String,
    overwrite: bool,
    json_format: bool,
) -> Result<String, String> {
    loop {
        if dst_path.is_empty() {
            return Err("the output file needs a name. Add it with --out".into());
        }
        if !Path::new(&dst_path).exists() {
            return Ok(dst_path);
        }
        if overwrite {
            if !json_format {
                println!("Overwriting file: {dst_path}");
            }
            return Ok(dst_path);
        }
        if json_format {
            return Err(format!("file already exists: {dst_path}"));
        }
        println!("File already exists: {dst_path}");
        dst_path = get_visible_input("Enter a new output file path: ").map_err(|e| {
            format!("{e}. Replace the file with --overwrite, or choose another one with --out")
        })?;
    }
}

fn encrypt_file(
    key: Option<String>,
    fetch: Option<bool>,
    ignore_password_policy: bool,
    args: EncryptFileArgs,
    json_format: bool,
) -> Result<(), String> {
    let mut src = File::open(&args.file).map_err(|e| go_open_error(&args.file, e))?;
    let mut dst_path = args.out.unwrap_or_default();
    if dst_path.is_empty() {
        dst_path = format!("{}{XIPHER_FILE_EXT}", args.file);
    }
    dst_path = choose_destination(dst_path, args.overwrite, json_format)?;
    let mut writer = ThresholdFileWriter::new(&dst_path, FILE_WRITE_THRESHOLD);
    let key_pwd = match get_key_pwd_str(
        key,
        fetch,
        ignore_password_policy,
        args.web_auth,
        args.xipher_url,
        json_format,
    ) {
        Ok(k) => k,
        Err(e) => {
            let _ = writer.discard();
            return Err(e);
        }
    };
    if let Err(e) = rt::encrypt_stream(
        &key_pwd,
        &mut writer,
        &mut src,
        args.compress,
        args.xiphertext,
    ) {
        let _ = writer.discard();
        return Err(e.to_string());
    }
    if let Err(e) = writer.flush_writer() {
        let _ = writer.discard();
        return Err(e);
    }
    writer.close()?;
    if json_format {
        let mut m = Map::new();
        m.insert("encryptedFile".into(), Value::String(dst_path));
        println!("{}", to_json_string(&Value::Object(m)));
    } else {
        println!("Encrypted file: {dst_path}");
        println!("This encrypted file is safe to share over any medium.");
    }
    Ok(())
}

fn encrypt_stream(
    key: Option<String>,
    fetch: Option<bool>,
    ignore_password_policy: bool,
    args: EncryptStreamArgs,
    json_format: bool,
) -> Result<(), String> {
    let _ = ignore_password_policy;
    let key = key.unwrap_or_default();
    let key_pwd = if args.web_auth {
        check_web_auth(&key, fetch)?;
        get_secret_key_from_web_auth(args.xipher_url.as_deref().unwrap_or(""))?
    } else if key.is_empty() {
        if fetch == Some(true) {
            return Err("--fetch needs the address of a public key in --key".into());
        }
        let secret = get_secret_key_or_pwd(false)?;
        if secret.is_empty() {
            return Err(format!(
                "set a public key using --key, provide a secret key or password via the {ENVAR_XIPHER_SECRET} environment variable, or use --web-auth"
            ));
        }
        rt::resolve_key_for_encryption(&secret).map_err(|e| e.to_string())?
    // The data comes from the standard input, so this command never asks.
    } else if is_address(&key, fetch, false)? {
        let (pub_key_str, _) = rt::fetch_public_key_from_url(&key).map_err(|e| e.to_string())?;
        pub_key_str
    } else {
        rt::resolve_key_for_encryption(&key).map_err(|e| e.to_string())?
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    rt::encrypt_stream(
        &key_pwd,
        stdout.lock(),
        stdin.lock(),
        args.compress,
        args.xiphertext,
    )
    .map_err(|e| e.to_string())?;
    let _ = json_format;
    Ok(())
}

fn get_secret_key_or_pwd(interactive: bool) -> Result<String, String> {
    if let Some(secret) = secret_in_variable() {
        return Ok(secret);
    }
    if interactive {
        let otherwise = format!("Set {ENVAR_XIPHER_SECRET}, or use --web-auth");
        let pwd = get_password_or_secret_key_from_user(false, true, &otherwise)?;
        Ok(String::from_utf8_lossy(&pwd).to_string())
    } else {
        Ok(String::new())
    }
}

fn resolve_secret_key(
    web_auth: bool,
    xipher_url: Option<String>,
    interactive: bool,
) -> Result<String, String> {
    if web_auth {
        return get_secret_key_from_web_auth(xipher_url.as_deref().unwrap_or(""));
    }
    get_secret_key_or_pwd(interactive)
}

pub(crate) fn decrypt(args: DecryptArgs, json_format: bool) {
    let Some(cmd) = args.cmd else {
        print_subcommand_help("decrypt");
        return;
    };
    let result = match cmd {
        DecryptCmd::Text(a) => decrypt_text(a, json_format),
        DecryptCmd::File(a) => decrypt_file(a, json_format),
        DecryptCmd::Stream(a) => decrypt_stream(a, json_format),
    };
    if let Err(e) = result {
        fail(e, json_format);
    }
}

fn decrypt_text(args: DecryptTextArgs, json_format: bool) -> Result<(), String> {
    let sk = resolve_secret_key(args.web_auth, args.xipher_url, true)?;
    let data = rt::decrypt_data(&sk, &args.ciphertext).map_err(|e| e.to_string())?;
    if json_format {
        let mut m = Map::new();
        m.insert(
            "decryptedText".into(),
            Value::String(String::from_utf8_lossy(&data).to_string()),
        );
        println!("{}", to_json_string(&Value::Object(m)));
    } else {
        println!("{}", String::from_utf8_lossy(&data));
    }
    Ok(())
}

fn decrypt_file(args: DecryptFileArgs, json_format: bool) -> Result<(), String> {
    let src_path = args.file;
    let mut dst_path = args.out.unwrap_or_default();
    if dst_path.is_empty() {
        let idx = src_path.len() as isize - XIPHER_FILE_EXT.len() as isize;
        if idx > 0 && src_path.ends_with(XIPHER_FILE_EXT) {
            dst_path = src_path[..idx as usize].to_string();
        }
    }
    dst_path = choose_destination(dst_path, args.overwrite, json_format)?;
    let src = File::open(&src_path).map_err(|e| go_open_error(&src_path, e))?;
    let mut writer = ThresholdFileWriter::new(&dst_path, FILE_WRITE_THRESHOLD);
    let sk = match resolve_secret_key(args.web_auth, args.xipher_url, true) {
        Ok(s) => s,
        Err(e) => {
            let _ = writer.discard();
            return Err(e);
        }
    };
    if let Err(e) = rt::decrypt_stream(&sk, &mut writer, src) {
        let _ = writer.discard();
        return Err(e.to_string());
    }
    writer.close()?;
    if json_format {
        let mut m = Map::new();
        m.insert("decryptedFile".into(), Value::String(dst_path));
        println!("{}", to_json_string(&Value::Object(m)));
    } else {
        println!("Decrypted file: {dst_path}");
    }
    Ok(())
}

fn decrypt_stream(args: DecryptStreamArgs, json_format: bool) -> Result<(), String> {
    let sk = if args.web_auth {
        get_secret_key_from_web_auth(args.xipher_url.as_deref().unwrap_or(""))?
    } else {
        let s = get_secret_key_or_pwd(false)?;
        if s.is_empty() {
            return Err(format!(
                "provide a secret key or password via the {ENVAR_XIPHER_SECRET} environment variable or use --web-auth"
            ));
        }
        s
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    rt::decrypt_stream(&sk, stdout.lock(), stdin.lock()).map_err(|e| e.to_string())?;
    let _ = json_format;
    Ok(())
}

pub(crate) fn kms(args: KmsArgs) {
    let config_path = match args.config {
        Some(p) if !p.is_empty() => p,
        _ => fail("--config is required", false),
    };
    let cfg = match xipher_kms::Config::load(&config_path) {
        Ok(c) => c,
        Err(e) => fail(e, false),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => fail(e, false),
    };
    if let Err(e) = runtime.block_on(xipher_kms::run(cfg)) {
        fail(e, false);
    }
}

// ---------- Web auth (browser-assisted unlock) ----------------------------
