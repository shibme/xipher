use crate::error::{Error, Result};
use std::io::{self, Read, Write};
use xipher::xcp::EncryptingWriter;
use xipher::{PublicKey, SecretKey, is_ct_str};

pub const URL_MAX_LENGTH: usize = 65536;
pub const XIPHER_WEB_URL: &str = "https://xipher.org/";
pub const XIPHER_WEB_BASE_DEFAULT: &str = "https://xipher.org";
pub const ENVAR_XIPHER_SECRET: &str = "XIPHER_SECRET";

pub fn get_sanitised_value<F: Fn(&str) -> bool>(str_or_url: &str, verifier: F) -> String {
    if let Ok(u) = url::Url::parse(str_or_url) {
        if let Some(frag) = u.fragment() {
            let trimmed = frag.trim();
            if verifier(trimmed) {
                return trimmed.to_string();
            }
        }
        for (_, value) in u.query_pairs() {
            let trimmed = value.trim();
            if verifier(trimmed) {
                return trimmed.to_string();
            }
        }
    }
    str_or_url.trim().to_string()
}

pub fn get_sanitised_key_or_pwd(key_pwd: &str) -> (String, bool, String) {
    #[cfg(feature = "http")]
    if crate::resolver::is_key_url(key_pwd) {
        return match crate::resolver::fetch_public_key_from_url(key_pwd) {
            Ok((k, name)) => (k, true, name),
            Err(_) => (key_pwd.to_string(), false, String::new()),
        };
    }
    let sanitised = get_sanitised_value(key_pwd, PublicKey::is_pub_key_str);
    let is_key = PublicKey::is_pub_key_str(&sanitised) || SecretKey::is_secret_key_str(&sanitised);
    (sanitised, is_key, String::new())
}

/// Try to resolve a URL/domain key; returns the original error if it fails.
pub fn try_get_sanitised_key_or_pwd(key_pwd: &str) -> Result<(String, bool, String)> {
    #[cfg(feature = "http")]
    if crate::resolver::is_key_url(key_pwd) {
        let (k, name) = crate::resolver::fetch_public_key_from_url(key_pwd)?;
        return Ok((k, true, name));
    }
    let sanitised = get_sanitised_value(key_pwd, PublicKey::is_pub_key_str);
    let is_key = PublicKey::is_pub_key_str(&sanitised) || SecretKey::is_secret_key_str(&sanitised);
    Ok((sanitised, is_key, String::new()))
}

pub fn secret_key_from_secret(secret_key_or_pwd: &str) -> Result<SecretKey> {
    if SecretKey::is_secret_key_str(secret_key_or_pwd) {
        Ok(SecretKey::parse_secret_key_str(secret_key_or_pwd)?)
    } else {
        Ok(SecretKey::new_for_password(secret_key_or_pwd.as_bytes())?)
    }
}

pub fn get_public_key(secret_key_or_pwd: &str, quantum_safe: bool) -> Result<(String, String)> {
    let sk = secret_key_from_secret(secret_key_or_pwd)?;
    let pk = sk.public_key(quantum_safe)?;
    let pk_str = pk.to_string()?;
    let mut url = format!("{XIPHER_WEB_URL}#{pk_str}");
    if url.len() > URL_MAX_LENGTH {
        url.clear();
    }
    Ok((pk_str, url))
}

pub fn encrypt_data(key_or_pwd: &str, data: &[u8], compress: bool) -> Result<(String, String)> {
    let mut buf = Vec::new();
    encrypt_stream(key_or_pwd, &mut buf, data, compress, true)?;
    let ct_str = String::from_utf8(buf).map_err(|e| Error::Message(e.to_string()))?;
    let mut ct_url = format!("{XIPHER_WEB_URL}#{ct_str}");
    if ct_url.len() > URL_MAX_LENGTH {
        ct_url.clear();
    }
    Ok((ct_str, ct_url))
}

pub fn encrypt_data_only(key_or_pwd: &str, data: &[u8], compress: bool) -> Result<String> {
    let (s, _) = encrypt_data(key_or_pwd, data, compress)?;
    Ok(s)
}

pub fn decrypt_data(secret_key_or_pwd: &str, ct_str: &str) -> Result<Vec<u8>> {
    let sanitised_ct = get_sanitised_value(ct_str, is_ct_str);
    if !is_ct_str(&sanitised_ct) {
        return crate::error::msg("invalid ciphertext");
    }
    let mut out = Vec::new();
    decrypt_stream(secret_key_or_pwd, &mut out, sanitised_ct.as_bytes())?;
    Ok(out)
}

pub fn new_encrypting_writer<'a, W: Write + 'a>(
    key_or_pwd: &str,
    dst: W,
    compress: bool,
    encode: bool,
) -> Result<EncryptingWriter<'a>> {
    let sanitised = get_sanitised_value(key_or_pwd, PublicKey::is_pub_key_str);
    if PublicKey::is_pub_key_str(&sanitised) {
        let pk = PublicKey::parse_public_key_str(&sanitised)?;
        Ok(pk.new_encrypting_writer(dst, compress, encode)?)
    } else {
        let sk = if SecretKey::is_secret_key_str(&sanitised) {
            SecretKey::parse_secret_key_str(&sanitised)?
        } else {
            SecretKey::new_for_password(sanitised.as_bytes())?
        };
        Ok(sk.new_encrypting_writer(dst, compress, encode)?)
    }
}

pub fn encrypt_stream<W: Write, R: Read>(
    key_or_pwd: &str,
    mut dst: W,
    mut src: R,
    compress: bool,
    encode: bool,
) -> Result<()> {
    let mut writer = new_encrypting_writer(key_or_pwd, &mut dst, compress, encode)?;
    io::copy(&mut src, &mut writer)?;
    writer.finish()?;
    Ok(())
}

pub fn new_decrypting_reader<'a, R: Read + 'a>(
    secret_key_or_pwd: &str,
    src: R,
) -> Result<Box<dyn Read + 'a>> {
    let sk = secret_key_from_secret(secret_key_or_pwd)?;
    Ok(sk.new_decrypting_reader(src)?)
}

pub fn decrypt_stream<W: Write, R: Read>(
    secret_key_or_pwd: &str,
    mut dst: W,
    src: R,
) -> Result<()> {
    let mut reader = new_decrypting_reader(secret_key_or_pwd, src)?;
    io::copy(&mut reader, &mut dst)?;
    Ok(())
}
