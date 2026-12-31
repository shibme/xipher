use serde_json::{Map, Value};
use std::fs::File;
use std::io::{self, IsTerminal};
use std::path::Path;
use xipher::SecretKey;
use xipher_runtime as rt;

use crate::cli::*;
use crate::fileio::{ThresholdFileWriter, go_open_error, write_file_0600};
use crate::input::{get_hidden_input, get_visible_input, read_stdin_to_end};
use crate::key::{
    ENVAR_XIPHER_SECRET, KeyOptions, XIPHER_PUB_KEY_FILE_EXT, check_password_in_variable,
    find_secret_key, key_for_encryption, secret_in_variable,
};
use crate::password;
use crate::util::{fail, print_subcommand_help, to_json_string};
use crate::webauth::get_secret_key_from_web_auth;

const XIPHER_FILE_EXT: &str = ".xipher";
const FILE_WRITE_THRESHOLD: usize = 1024 * 1024;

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
            eprintln!("Keep this secret key private. Anyone with it can decrypt your data.");
        }
        secret
    } else if let Some(secret) = secret_in_variable() {
        find_secret_key(&secret, ENVAR_XIPHER_SECRET)?;
        if !SecretKey::is_secret_key_str(&secret) {
            check_password_in_variable(&secret, args.ignore_password_policy)?;
        }
        if json_format {
            result_map.insert("derivedFrom".into(), ENVAR_XIPHER_SECRET.into());
        } else {
            eprintln!("Derived from the secret in {ENVAR_XIPHER_SECRET}.");
        }
        secret
    } else {
        ask_for_new_secret(args.ignore_password_policy)?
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
        eprintln!("This public key is safe to share with anyone.");
    }
    Ok(())
}

fn ask_for_new_secret(ignore_password_policy: bool) -> Result<String, String> {
    let otherwise = format!("Set {ENVAR_XIPHER_SECRET}, or create a random key with --auto");
    let input = get_hidden_input("Enter a password or secret key: ", &otherwise)?;
    let secret = String::from_utf8_lossy(&input).to_string();
    if let Some(key) = find_secret_key(&secret, "the answer")? {
        return Ok(key);
    }
    if !ignore_password_policy {
        password::check(&secret, false)?;
    }
    let confirmed = get_hidden_input("Confirm password or secret key: ", &otherwise)?;
    if input != confirmed {
        return Err("passwords do not match".into());
    }
    Ok(secret)
}

pub(crate) fn encrypt(args: EncryptArgs, json_format: bool) {
    let Some(cmd) = args.cmd else {
        print_subcommand_help("encrypt");
        return;
    };
    let (web_auth, xipher_url, is_stream) = match &cmd {
        EncryptCmd::Text(a) => (a.web_auth, &a.xipher_url, false),
        EncryptCmd::File(a) => (a.web_auth, &a.xipher_url, false),
        EncryptCmd::Stream(a) => (a.web_auth, &a.xipher_url, true),
    };
    let options = KeyOptions {
        key: args.key,
        fetch: args.fetch,
        ignore_password_policy: args.ignore_password_policy,
        web_auth,
        xipher_url: xipher_url.clone(),
        json_format,
        is_stream,
    };
    let result = match cmd {
        EncryptCmd::Text(a) => encrypt_text(&options, a),
        EncryptCmd::File(a) => encrypt_file(&options, a),
        EncryptCmd::Stream(a) => encrypt_stream(&options, a),
    };
    if let Err(e) = result {
        fail(e, json_format);
    }
}

fn encrypt_text(options: &KeyOptions, args: EncryptTextArgs) -> Result<(), String> {
    let key_pwd = key_for_encryption(options)?;
    let input = match args.text.as_deref() {
        None | Some("") => get_hidden_input(
            "Enter text to encrypt: ",
            "Add it with --text, or pipe it in with --text -",
        )?,
        Some("-") => read_stdin_to_end()?,
        Some(t) => t.as_bytes().to_vec(),
    };
    let (ct_str, ct_url) = rt::encrypt_data(&key_pwd, &input, true).map_err(|e| e.to_string())?;
    if options.json_format {
        let mut m = Map::new();
        m.insert("encryptedText".into(), Value::String(ct_str));
        if !ct_url.is_empty() {
            m.insert("encryptedTextUrl".into(), Value::String(ct_url));
        }
        println!("{}", to_json_string(&Value::Object(m)));
    } else if io::stdout().is_terminal() {
        println!("Encrypted text: {ct_str}");
        if !ct_url.is_empty() {
            println!("Encrypted text URL: {ct_url}");
        }
        eprintln!("This encrypted text is safe to share over any medium.");
    } else {
        // Another program gets it, or a file.
        println!("{ct_str}");
    }
    Ok(())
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
                eprintln!("Overwriting file: {dst_path}");
            }
            return Ok(dst_path);
        }
        if json_format {
            return Err(format!("file already exists: {dst_path}"));
        }
        eprintln!("File already exists: {dst_path}");
        dst_path = get_visible_input("Enter a new output file path: ").map_err(|e| {
            format!("{e}. Replace the file with --overwrite, or choose another one with --out")
        })?;
    }
}

fn encrypt_file(options: &KeyOptions, args: EncryptFileArgs) -> Result<(), String> {
    let mut src = File::open(&args.file).map_err(|e| go_open_error(&args.file, e))?;
    let mut dst_path = args.out.unwrap_or_default();
    if dst_path.is_empty() {
        dst_path = format!("{}{XIPHER_FILE_EXT}", args.file);
    }
    dst_path = choose_destination(dst_path, args.overwrite, options.json_format)?;
    let mut writer = ThresholdFileWriter::new(&dst_path, FILE_WRITE_THRESHOLD);
    let key_pwd = match key_for_encryption(options) {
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
    if options.json_format {
        let mut m = Map::new();
        m.insert("encryptedFile".into(), Value::String(dst_path));
        println!("{}", to_json_string(&Value::Object(m)));
    } else {
        println!("Encrypted file: {dst_path}");
        eprintln!("This encrypted file is safe to share over any medium.");
    }
    Ok(())
}

fn encrypt_stream(options: &KeyOptions, args: EncryptStreamArgs) -> Result<(), String> {
    let key_pwd = key_for_encryption(options)?;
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
    Ok(())
}

fn get_secret_key_or_pwd(interactive: bool) -> Result<String, String> {
    if let Some(secret) = secret_in_variable() {
        return Ok(secret);
    }
    if interactive {
        let otherwise = format!("Set {ENVAR_XIPHER_SECRET}, or use --web-auth");
        let pwd = get_hidden_input("Enter a password or secret key: ", &otherwise)?;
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
    let ciphertext = if args.ciphertext == "-" {
        String::from_utf8_lossy(&read_stdin_to_end()?).to_string()
    } else {
        args.ciphertext
    };
    // Mail programs break long lines. Nothing of that belongs to the ciphertext.
    let ciphertext: String = ciphertext.split_whitespace().collect();
    let sk = resolve_secret_key(args.web_auth, args.xipher_url, true)?;
    let data = rt::decrypt_data(&sk, &ciphertext).map_err(|e| e.to_string())?;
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
