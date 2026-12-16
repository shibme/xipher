use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("xipher: invalid password")]
    InvalidPassword,
    #[error("xipher: invalid ciphertext")]
    InvalidCiphertext,
    #[error("xipher: can't derive secret key for passwords")]
    SecretKeyUnavailableForPwd,
    #[error("xipher: invalid public key")]
    InvalidPublicKey,
    #[error("xipher: invalid secret key")]
    InvalidSecretKey,
    #[error("xipher: invalid kdf spec")]
    InvalidKdfSpec,
    #[error("xipher: decryption failed, password required")]
    DecryptionFailedPwdRequired,
    #[error("xipher: decryption failed, key required")]
    DecryptionFailedKeyRequired,
    #[error("xipher: error generating salt")]
    GeneratingSalt,
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
