//! Xipher: key/password-based asymmetric encryption with post-quantum
//! (hybrid X25519 + ML-KEM-1024) cryptography.

pub mod base32;
mod buffer;
pub mod crypto;
mod decrypt;
mod error;
pub mod kdf;
pub mod keys;
mod stream;
pub use crypto::{asx, ecc, hyb, kyb, xcp};

pub use error::{Error, Result};
pub use keys::{CT_PREFIX, PUBLIC_KEY_PREFIX, PublicKey, SECRET_KEY_PREFIX, SecretKey, is_ct_str};
pub use stream::Decryptor;

pub const APP_NAME: &str = "Xipher";
pub const APP_NAME_LC: &str = "xipher";
pub const WEB: &str = "https://xipher.org";
pub const DESCRIPTION: &str = "Xipher is a collection of cryptographic primitives for key/password-based asymmetric encryption, with post-quantum cryptography support.";
pub const ART: &str = r#"
  xxxxxxxxx      xxxxxxxxx  
   xxxxxxxxx    xxxxxxxxx   
    xxxxxxxxx  xxxxxxxxx    
     xxxxxxxxxxxxxxxxxx     
      xxxxxxx  xxxxxxx      
       xxxx      xxxx       
      xxxxxxx  xxxxxxx      
     xxxxxxx    xxxxxxx     
    xxxxxxx      xxxxxxx    
   xxxxxxx        xxxxxxx   
  xxxxxxx          xxxxxxx  
                             "#;

#[derive(Clone, Debug, serde::Serialize)]
pub struct Info {
    #[serde(rename = "appName")]
    pub app_name: String,
    #[serde(rename = "appNameLC")]
    pub app_name_lc: String,
    pub art: String,
    pub description: String,
    pub version: String,
    #[serde(rename = "builtAt")]
    pub built_at: String,
    #[serde(rename = "releaseURL")]
    pub release_url: String,
    #[serde(rename = "fullCommit")]
    pub full_commit: String,
    pub web: String,
    pub platform: String,
    #[serde(rename = "rustVersion")]
    pub rust_version: String,
}

impl Info {
    pub fn current() -> Self {
        let version = option_env!("XIPHER_VERSION")
            .filter(|v| !v.is_empty())
            .unwrap_or(env!("CARGO_PKG_VERSION"));
        let built_at = option_env!("XIPHER_COMMIT_DATE").unwrap_or("");
        let release_url = option_env!("XIPHER_RELEASE_URL").unwrap_or("");
        let full_commit = option_env!("XIPHER_FULL_COMMIT").unwrap_or("");
        Self {
            app_name: APP_NAME.to_string(),
            app_name_lc: APP_NAME_LC.to_string(),
            art: ART.to_string(),
            description: DESCRIPTION.to_string(),
            version: version.to_string(),
            built_at: built_at.to_string(),
            release_url: release_url.to_string(),
            full_commit: full_commit.to_string(),
            web: WEB.to_string(),
            platform: format!("{}/{}", go_os(), go_arch()),
            rust_version: option_env!("XIPHER_RUST_VERSION")
                .unwrap_or("rustc")
                .to_string(),
        }
    }
}

fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}
fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        other => other,
    }
}
