use crate::error::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{Zeroize, Zeroizing};

pub const KDF_PARAMS_LENGTH: usize = 3;
pub const KDF_SALT_LENGTH: usize = 16;
pub const KDF_SPEC_LENGTH: usize = KDF_PARAMS_LENGTH + KDF_SALT_LENGTH;
pub const SECRET_KEY_BASE_LENGTH: usize = 64;
pub const DEFAULT_KDF_ITERATIONS: u8 = 16;
pub const DEFAULT_KDF_MEMORY: u8 = 64;
pub const DEFAULT_KDF_THREADS: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfSpec {
    pub iterations: u8,
    pub memory: u8,
    pub threads: u8,
    pub salt: [u8; KDF_SALT_LENGTH],
}

pub(crate) fn validate_kdf_params(iterations: u8, memory: u8, threads: u8) -> Result<()> {
    if iterations == 0 || memory == 0 || threads == 0 {
        return Err(Error::InvalidKdfSpec);
    }
    Ok(())
}

impl KdfSpec {
    pub fn new(iterations: u8, memory: u8, threads: u8) -> Result<Self> {
        validate_kdf_params(iterations, memory, threads)?;
        let mut salt = [0u8; KDF_SALT_LENGTH];
        getrandom::fill(&mut salt).map_err(|_| Error::GeneratingSalt)?;
        Ok(Self {
            iterations,
            memory,
            threads,
            salt,
        })
    }

    pub fn derive_key(&self, password: &[u8]) -> Result<Zeroizing<[u8; SECRET_KEY_BASE_LENGTH]>> {
        let params = Params::new(
            self.memory as u32 * 1024,
            self.iterations as u32,
            self.threads as u32,
            Some(SECRET_KEY_BASE_LENGTH),
        )
        .map_err(|_| Error::InvalidKdfSpec)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; SECRET_KEY_BASE_LENGTH]);
        argon
            .hash_password_into(password, &self.salt, &mut out[..])
            .map_err(|e| Error::Message(format!("argon2: {e}")))?;
        Ok(out)
    }

    pub fn to_bytes(&self) -> [u8; KDF_SPEC_LENGTH] {
        let mut out = [0u8; KDF_SPEC_LENGTH];
        out[0] = self.iterations;
        out[1] = self.memory;
        out[2] = self.threads;
        out[KDF_PARAMS_LENGTH..].copy_from_slice(&self.salt);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.len() != KDF_SPEC_LENGTH {
            return Err(Error::InvalidKdfSpec);
        }
        if bytes.iter().all(|b| *b == 0) {
            return Ok(None);
        }
        let iterations = bytes[0];
        let memory = bytes[1];
        let threads = bytes[2];
        validate_kdf_params(iterations, memory, threads)?;
        let mut salt = [0u8; KDF_SALT_LENGTH];
        salt.copy_from_slice(&bytes[KDF_PARAMS_LENGTH..]);
        Ok(Some(Self {
            iterations,
            memory,
            threads,
            salt,
        }))
    }
}

impl Drop for KdfSpec {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}
