#![cfg_attr(not(feature = "http"), allow(dead_code))]

mod error;
mod keys;
mod resolver;
mod stream;

pub use error::{Error, Result};
pub use keys::{
    ENVAR_XIPHER_SECRET, URL_MAX_LENGTH, XIPHER_WEB_BASE_DEFAULT, XIPHER_WEB_URL, decrypt_data,
    decrypt_stream, encrypt_data, encrypt_data_only, encrypt_stream, get_public_key,
    get_sanitised_key_or_pwd, get_sanitised_value, new_decrypting_reader, new_encrypting_writer,
    secret_key_from_secret, try_get_sanitised_key_or_pwd,
};
#[cfg(feature = "http")]
pub use resolver::fetch_public_key_from_url;
pub use resolver::{
    clear_key_cache, is_key_url, public_looks_like_domain, read_public_key_from_file,
    resolve_key_for_encryption,
};
pub use stream::{SharedBuffer, StreamDecryptor, StreamEncryptor};

#[cfg(test)]
mod tests {
    use super::*;
    use xipher::{PublicKey, SecretKey};

    #[test]
    fn sanitise_fragment_and_query() {
        let pk = {
            let sk = SecretKey::new().unwrap();
            sk.public_key(false).unwrap().try_to_string().unwrap()
        };
        assert_eq!(
            get_sanitised_value(
                &format!("https://xipher.org/#{pk}"),
                PublicKey::is_pub_key_str
            ),
            pk
        );
        let v = get_sanitised_value(
            &format!("https://example.com/?x=1&k={pk}"),
            PublicKey::is_pub_key_str,
        );
        assert_eq!(v, pk);
        assert!(public_looks_like_domain("alice.com"));
        assert!(public_looks_like_domain("alice.com/keys"));
        assert!(!public_looks_like_domain("just a password"));
    }

    #[test]
    fn encrypt_decrypt_helpers() {
        let sk = SecretKey::new().unwrap();
        let s = sk.try_to_string().unwrap();
        let (ct, url) = encrypt_data(&s, b"hello", true).unwrap();
        assert!(url.starts_with("https://xipher.org/#XCT_"));
        assert_eq!(decrypt_data(&s, &ct).unwrap(), b"hello");
        let (pk, pkurl) = get_public_key(&s, true).unwrap();
        assert!(pkurl.starts_with("https://xipher.org/#XPK_"));
        let (ct2, _) = encrypt_data(&pk, b"hi", true).unwrap();
        assert_eq!(decrypt_data(&s, &ct2).unwrap(), b"hi");
    }
}
