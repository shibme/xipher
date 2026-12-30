use crate::config::CredentialConfig;
use base64::Engine;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use xipher::{PUBLIC_KEY_PREFIX, SecretKey};
use zeroize::{Zeroize, Zeroizing};

pub const ENTITY_USER: &str = "user";
pub const ENTITY_GROUP: &str = "group";
pub const ENTITY_SERVICE: &str = "service";
pub const CREDENTIAL_SEED_LENGTH: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub seed: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub key: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub name: String,
    pub id: String,
    #[serde(rename = "type")]
    pub entity_type: String,
    pub timeout: i64,
}

pub fn derive_seed(
    master: &[u8],
    provider_id: &str,
    entity_type: &str,
    entity_id: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let info = format!("xkms:{provider_id}:{entity_type}:{entity_id}");
    let mut seed = Zeroizing::new(vec![0u8; CREDENTIAL_SEED_LENGTH]);
    derive(master, &info, &mut seed)?;
    Ok(seed)
}

/// IDs can contain colons, so two providers can lead to the same text in `derive_seed`. With `corp` and `corp:user`, the
/// user `user:alice` of the first one would get the key of the user `alice` of the second one.
pub(crate) fn can_share_keys(provider_id: &str, longer_id: &str) -> bool {
    [ENTITY_USER, ENTITY_GROUP, ENTITY_SERVICE]
        .iter()
        .any(|kind| format!("{longer_id}:").starts_with(&format!("{provider_id}:{kind}:")))
}

/// Fills `output` with bytes that depend on the master seed and on `info`.
pub(crate) fn derive(master: &[u8], info: &str, output: &mut [u8]) -> Result<(), String> {
    let (mut key, hkdf) = Hkdf::<Sha256>::extract(None, master);
    // This key is as powerful as the seed itself.
    key.as_mut_slice().zeroize();
    hkdf.expand(info.as_bytes(), output)
        .map_err(|_| "deriving seed: hkdf expand failed".to_string())
}

pub fn secret_key_from_seed(seed: &[u8]) -> Result<SecretKey, String> {
    if seed.len() != CREDENTIAL_SEED_LENGTH {
        return Err(format!(
            "seed must be {CREDENTIAL_SEED_LENGTH} bytes, got {}",
            seed.len()
        ));
    }
    let mut arr = Zeroizing::new([0u8; CREDENTIAL_SEED_LENGTH]);
    arr.copy_from_slice(seed);
    SecretKey::from_seed(*arr).map_err(|e| e.to_string())
}

pub fn build_credential(
    cfg: &CredentialConfig,
    seed: &[u8],
    entity_type: &str,
    entity_id: &str,
    name: &str,
) -> Result<Credential, String> {
    let mut cred = Credential {
        seed: String::new(),
        key: String::new(),
        name: name.to_string(),
        id: entity_id.to_string(),
        entity_type: entity_type.to_string(),
        timeout: cfg.timeout,
    };
    if cfg.seed {
        cred.seed = base64::engine::general_purpose::STANDARD.encode(seed);
    }
    if cfg.key {
        let sk = secret_key_from_seed(seed)?;
        cred.key = sk.try_to_string().map_err(|e| e.to_string())?;
    }
    Ok(cred)
}

pub fn is_pub_key_str(s: &str) -> bool {
    s.starts_with(PUBLIC_KEY_PREFIX)
}
