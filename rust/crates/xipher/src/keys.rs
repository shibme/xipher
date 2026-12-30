use crate::base32;
use crate::crypto::asx;
use crate::crypto::xcp;
use crate::error::{Error, Result};
use crate::kdf::{
    DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY, DEFAULT_KDF_THREADS, KDF_SPEC_LENGTH, KdfSpec,
    SECRET_KEY_BASE_LENGTH, validate_kdf_params,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub const PUBLIC_KEY_PREFIX: &str = "XPK_";
pub const SECRET_KEY_PREFIX: &str = "XSK_";
pub const CT_PREFIX: &str = "XCT_";

pub(crate) const KEY_TYPE_DIRECT: u8 = 0;
pub(crate) const KEY_TYPE_PWD: u8 = 1;
pub(crate) const CT_KEY_ASYMMETRIC: u8 = 0;
pub(crate) const CT_PWD_ASYMMETRIC: u8 = 1;
pub(crate) const CT_KEY_SYMMETRIC: u8 = 2;
pub(crate) const CT_PWD_SYMMETRIC: u8 = 3;
pub(crate) const KEY_VERSION: u8 = 0;

pub(crate) const SECRET_KEY_LENGTH: usize = SECRET_KEY_BASE_LENGTH + 2;
pub(crate) const PUBLIC_KEY_MIN_LENGTH: usize = asx::MIN_PUBLIC_KEY_LENGTH + 1;

const MAX_KDF_SPEC_CACHE_ENTRIES: usize = 16;

#[derive(Clone)]
pub struct SecretKey {
    pub(crate) version: u8,
    pub(crate) key_type: u8,
    /// Direct key material. Empty for password-based keys.
    pub(crate) key: Zeroizing<Vec<u8>>,
    /// Lazily initialized password state and per-spec derived-key cache.
    password_state: Option<Arc<Mutex<PasswordState>>>,
}

struct PasswordState {
    password: Zeroizing<Vec<u8>>,
    iterations: u8,
    memory: u8,
    threads: u8,
    encryption_spec: Option<KdfSpec>,
    spec_cache: Vec<(KdfSpec, Zeroizing<Vec<u8>>)>,
    #[cfg(test)]
    derivation_count: usize,
}

impl PasswordState {
    fn new(password: &[u8], iterations: u8, memory: u8, threads: u8) -> Self {
        Self {
            password: Zeroizing::new(password.to_vec()),
            iterations,
            memory,
            threads,
            encryption_spec: None,
            spec_cache: Vec::new(),
            #[cfg(test)]
            derivation_count: 0,
        }
    }

    fn key_for_spec_locked(&mut self, spec: &KdfSpec) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(pos) = self
            .spec_cache
            .iter()
            .position(|(cached_spec, _)| cached_spec == spec)
        {
            let entry = self.spec_cache.remove(pos);
            let key = entry.1.clone();
            self.spec_cache.push(entry);
            return Ok(key);
        }
        let derived = spec.derive_key(&self.password)?;
        let key = Zeroizing::new(derived.to_vec());
        #[cfg(test)]
        {
            self.derivation_count += 1;
        }
        if self.spec_cache.len() >= MAX_KDF_SPEC_CACHE_ENTRIES {
            self.spec_cache.remove(0);
        }
        self.spec_cache.push((spec.clone(), key.clone()));
        Ok(key)
    }

    fn encryption_spec_and_key(&mut self) -> Result<(KdfSpec, Zeroizing<Vec<u8>>)> {
        if self.encryption_spec.is_none() {
            self.encryption_spec = Some(KdfSpec::new(self.iterations, self.memory, self.threads)?);
        }
        let spec = self.encryption_spec.clone().ok_or(Error::InvalidKdfSpec)?;
        let key = self.key_for_spec_locked(&spec)?;
        Ok((spec, key))
    }
}

pub struct PublicKey {
    pub(crate) version: u8,
    pub(crate) key_type: u8,
    pub(crate) public_key: asx::PublicKey,
    pub(crate) spec: Option<KdfSpec>,
}

impl Clone for PublicKey {
    fn clone(&self) -> Self {
        let public_key = match &self.public_key {
            asx::PublicKey::Ecc(k) => asx::PublicKey::Ecc(k.clone()),
            asx::PublicKey::Kyber(k) => asx::PublicKey::Kyber(k.clone()),
            asx::PublicKey::Hybrid(k) => asx::PublicKey::Hybrid(k.clone()),
        };
        Self {
            version: self.version,
            key_type: self.key_type,
            public_key,
            spec: self.spec.clone(),
        }
    }
}

pub(crate) fn is_pwd_based(key_type: u8) -> bool {
    key_type % 2 == 1
}

pub(crate) fn symmetric_key_for(key: &[u8]) -> Result<[u8; 32]> {
    if key.len() == SECRET_KEY_BASE_LENGTH {
        let digest = Sha256::digest(key);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        return Ok(out);
    }
    if key.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(key);
        return Ok(out);
    }
    Err(Error::Message(format!(
        "chacha20poly1305: bad key length: expected 32, got {}",
        key.len()
    )))
}

impl SecretKey {
    /// Create a password-based secret key with the default Argon2id parameters.
    ///
    /// Construction is lazy: no salt is generated and no key is derived until
    /// the key is used for encryption or public-key derivation. Decryption uses
    /// the KDF spec embedded in the ciphertext, derives once, and caches derived
    /// keys per spec (bounded LRU) for reuse.
    pub fn new_for_password(password: &[u8]) -> Result<Self> {
        Self::new_for_password_with_params(
            password,
            DEFAULT_KDF_ITERATIONS,
            DEFAULT_KDF_MEMORY,
            DEFAULT_KDF_THREADS,
        )
    }

    /// Create a password-based secret key with custom Argon2id parameters.
    ///
    /// The parameters are validated immediately, but salt generation and key
    /// derivation are lazy: the salt is created only when this key is first used
    /// for encryption or public-key derivation. Decryption never creates a salt
    /// for this key; it derives from the ciphertext's embedded KDF spec and
    /// caches the result per spec.
    pub fn new_for_password_with_params(
        password: &[u8],
        iterations: u8,
        memory: u8,
        threads: u8,
    ) -> Result<Self> {
        validate_kdf_params(iterations, memory, threads)?;
        if password.is_empty() {
            return Err(Error::InvalidPassword);
        }
        Ok(Self {
            version: KEY_VERSION,
            key_type: KEY_TYPE_PWD,
            key: Zeroizing::new(Vec::new()),
            password_state: Some(Arc::new(Mutex::new(PasswordState::new(
                password, iterations, memory, threads,
            )))),
        })
    }

    pub fn new() -> Result<Self> {
        let mut seed = [0u8; SECRET_KEY_BASE_LENGTH];
        getrandom::fill(&mut seed).map_err(|e| Error::Message(format!("random: {e}")))?;
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; SECRET_KEY_BASE_LENGTH]) -> Result<Self> {
        Ok(Self {
            version: KEY_VERSION,
            key_type: KEY_TYPE_DIRECT,
            key: Zeroizing::new(seed.to_vec()),
            password_state: None,
        })
    }

    pub fn parse_secret_key(key: &[u8]) -> Result<Self> {
        if key.len() != SECRET_KEY_LENGTH || key[1] != KEY_TYPE_DIRECT {
            return Err(Error::Message(format!(
                "xipher: invalid secret key length: expected {SECRET_KEY_LENGTH}, got {}",
                key.len()
            )));
        }
        let mut seed = [0u8; SECRET_KEY_BASE_LENGTH];
        seed.copy_from_slice(&key[2..]);
        Ok(Self {
            version: key[0],
            key_type: KEY_TYPE_DIRECT,
            key: Zeroizing::new(seed.to_vec()),
            password_state: None,
        })
    }

    pub fn is_secret_key_str(s: &str) -> bool {
        s.len() == SECRET_KEY_PREFIX.len() + 106
            && s.starts_with(SECRET_KEY_PREFIX)
            && s[SECRET_KEY_PREFIX.len()..]
                .bytes()
                .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
    }

    pub fn parse_secret_key_str(s: &str) -> Result<Self> {
        if !Self::is_secret_key_str(s) {
            return Err(Error::InvalidSecretKey);
        }
        let bytes = base32::decode(&s[SECRET_KEY_PREFIX.len()..])?;
        Self::parse_secret_key(&bytes)
    }

    pub fn bytes(&self) -> Result<Vec<u8>> {
        if is_pwd_based(self.key_type) {
            return Err(Error::SecretKeyUnavailableForPwd);
        }
        let mut out = Vec::with_capacity(SECRET_KEY_LENGTH);
        out.push(self.version);
        out.push(self.key_type);
        out.extend_from_slice(&self.key);
        Ok(out)
    }

    /// Encode this secret key as an `XSK_...` string.
    ///
    /// Fails for password-based keys, which cannot be serialized.
    pub fn try_to_string(&self) -> Result<String> {
        Ok(format!(
            "{}{}",
            SECRET_KEY_PREFIX,
            base32::encode(&self.bytes()?)
        ))
    }

    /// Derives the public key. Others encrypt with it, and this secret key decrypts.
    ///
    /// With `pq`, it combines X25519 with ML-KEM-1024, which also withstands quantum computers. Better always do that:
    /// without it, the key is much smaller, but relies on X25519 alone.
    pub fn public_key(&self, pq: bool) -> Result<PublicKey> {
        let (spec, key) = if is_pwd_based(self.key_type) {
            let (spec, key) = self.with_password_state(|state| state.encryption_spec_and_key())?;
            (Some(spec), key)
        } else {
            (None, self.key.clone())
        };
        let asx_priv = asx::PrivateKey::parse(&key)?;
        let asx_pub = if pq {
            asx_priv.public_key_hybrid()?
        } else {
            asx_priv.public_key_ecc()?
        };
        Ok(PublicKey {
            version: self.version,
            key_type: self.key_type,
            public_key: asx_pub,
            spec,
        })
    }

    fn with_password_state<T>(&self, f: impl FnOnce(&mut PasswordState) -> Result<T>) -> Result<T> {
        let state = self.password_state.as_ref().ok_or(Error::InvalidKdfSpec)?;
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub(crate) fn key_for_spec(&self, spec: &KdfSpec) -> Result<Zeroizing<Vec<u8>>> {
        if self.password_state.is_some() {
            self.with_password_state(|state| state.key_for_spec_locked(spec))
        } else {
            Ok(self.key.clone())
        }
    }
}

impl PublicKey {
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let asx_bytes = self.public_key.bytes();
        let mut out = Vec::with_capacity(2 + KDF_SPEC_LENGTH + asx_bytes.len());
        out.push(self.version);
        out.push(self.key_type);
        if is_pwd_based(self.key_type) {
            let spec = self.spec.as_ref().ok_or(Error::InvalidKdfSpec)?;
            out.extend_from_slice(&spec.to_bytes());
        }
        out.extend_from_slice(&asx_bytes);
        Ok(out)
    }

    /// Encode this public key as an `XPK_...` string.
    pub fn try_to_string(&self) -> Result<String> {
        Ok(format!(
            "{}{}",
            PUBLIC_KEY_PREFIX,
            base32::encode(&self.bytes()?)
        ))
    }

    pub fn parse_public_key(pub_key_bytes: &[u8]) -> Result<Self> {
        if pub_key_bytes.len() < PUBLIC_KEY_MIN_LENGTH {
            return Err(Error::InvalidPublicKey);
        }
        let version = pub_key_bytes[0];
        let key_type = pub_key_bytes[1];
        if key_type != KEY_TYPE_DIRECT && key_type != KEY_TYPE_PWD {
            return Err(Error::InvalidPublicKey);
        }
        let mut key_bytes = &pub_key_bytes[2..];
        let mut spec = None;
        if key_type == KEY_TYPE_PWD {
            if key_bytes.len() < KDF_SPEC_LENGTH {
                return Err(Error::InvalidKdfSpec);
            }
            spec = KdfSpec::from_bytes(&key_bytes[..KDF_SPEC_LENGTH])?;
            if spec.is_none() {
                return Err(Error::InvalidKdfSpec);
            }
            key_bytes = &key_bytes[KDF_SPEC_LENGTH..];
        }
        let asx_pub = asx::PublicKey::parse(key_bytes)?;
        Ok(Self {
            version,
            key_type,
            public_key: asx_pub,
            spec,
        })
    }

    pub fn is_pub_key_str(s: &str) -> bool {
        s.starts_with(PUBLIC_KEY_PREFIX)
    }

    pub fn parse_public_key_str(s: &str) -> Result<Self> {
        if !Self::is_pub_key_str(s) {
            return Err(Error::InvalidPublicKey);
        }
        let bytes = base32::decode(&s[PUBLIC_KEY_PREFIX.len()..])?;
        Self::parse_public_key(&bytes)
    }
}

pub fn is_ct_str(s: &str) -> bool {
    s.starts_with(CT_PREFIX)
}

impl SecretKey {
    /// Encrypt using the key in symmetric mode, returning raw bytes/string output.
    pub fn encrypt(&self, data: &[u8], compress: bool, encode: bool) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encrypt_stream(&mut out, data, compress, encode)?;
        Ok(out)
    }

    pub fn encrypt_stream<W: std::io::Write, R: std::io::Read>(
        &self,
        mut dst: W,
        mut src: R,
        compress: bool,
        encode: bool,
    ) -> Result<()> {
        let mut writer = self.new_encrypting_writer(&mut dst, compress, encode)?;
        std::io::copy(&mut src, &mut writer)?;
        writer.finish()
    }

    pub fn new_encrypting_writer<'a, W: std::io::Write + 'a>(
        &self,
        dst: W,
        compress: bool,
        encode: bool,
    ) -> Result<xcp::EncryptingWriter<'a>> {
        let mut prefix = Vec::new();
        let key = if is_pwd_based(self.key_type) {
            let (spec, key) = self.with_password_state(|state| state.encryption_spec_and_key())?;
            prefix.push(CT_PWD_SYMMETRIC);
            prefix.extend_from_slice(&spec.to_bytes());
            key
        } else {
            prefix.push(CT_KEY_SYMMETRIC);
            self.key.clone()
        };
        let symm_key = symmetric_key_for(&key)?;
        xcp::encrypt_with_prefix(&symm_key, dst, &prefix, compress, encode)
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decrypt_stream(&mut out, ciphertext)?;
        Ok(out)
    }

    pub fn decrypt_stream<W: std::io::Write, R: std::io::Read>(
        &self,
        mut dst: W,
        src: R,
    ) -> Result<()> {
        let mut reader = self.new_decrypting_reader(src)?;
        std::io::copy(&mut reader, &mut dst)?;
        Ok(())
    }

    pub fn new_decrypting_reader<'a, R: std::io::Read + 'a>(
        &self,
        mut src: R,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let mut prefix = [0u8; 4];
        xcp::read_exact_map(&mut src, &mut prefix)?;
        if &prefix == b"XCT_" {
            let inner: Box<dyn std::io::Read + 'a> = Box::new(src);
            let decoder: Box<dyn std::io::Read + 'a> =
                Box::new(crate::base32::Base32Reader::new(inner));
            self.new_plain_decrypting_reader(decoder)
        } else {
            let prefixed: Box<dyn std::io::Read + 'a> =
                Box::new(PrefixReader::new(prefix.to_vec(), src));
            self.new_plain_decrypting_reader(prefixed)
        }
    }

    fn new_plain_decrypting_reader<'a>(
        &self,
        mut src: Box<dyn std::io::Read + 'a>,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let mut header = Vec::new();
        loop {
            match crate::decrypt::parse_decrypt_header(self, &header)? {
                crate::decrypt::HeaderProgress::Need(total) => {
                    let mut chunk = vec![0u8; total - header.len()];
                    xcp::read_exact_map(&mut *src, &mut chunk)?;
                    header.extend_from_slice(&chunk);
                }
                crate::decrypt::HeaderProgress::Ready { key, .. } => {
                    let cipher = xcp::SymmetricCipher::new(&key)?;
                    return cipher.decrypting_reader(src);
                }
            }
        }
    }
}

impl PublicKey {
    pub fn encrypt(&self, data: &[u8], compress: bool, encode: bool) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encrypt_stream(&mut out, data, compress, encode)?;
        Ok(out)
    }

    pub fn encrypt_stream<W: std::io::Write, R: std::io::Read>(
        &self,
        mut dst: W,
        mut src: R,
        compress: bool,
        encode: bool,
    ) -> Result<()> {
        let mut writer = self.new_encrypting_writer(&mut dst, compress, encode)?;
        std::io::copy(&mut src, &mut writer)?;
        writer.finish()
    }

    pub fn new_encrypting_writer<'a, W: std::io::Write + 'a>(
        &self,
        dst: W,
        compress: bool,
        encode: bool,
    ) -> Result<xcp::EncryptingWriter<'a>> {
        let mut prefix = Vec::new();
        if is_pwd_based(self.key_type) {
            prefix.push(CT_PWD_ASYMMETRIC);
            let spec = self.spec.as_ref().ok_or(Error::InvalidKdfSpec)?;
            prefix.extend_from_slice(&spec.to_bytes());
        } else {
            prefix.push(CT_KEY_ASYMMETRIC);
        }
        let (asx_prefix, key) = self.public_key.prepare_encrypt()?;
        prefix.extend_from_slice(&asx_prefix);
        xcp::encrypt_with_prefix(&key, dst, &prefix, compress, encode)
    }
}

struct PrefixReader<R: std::io::Read> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: std::io::Read> PrefixReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: std::io::Read> std::io::Read for PrefixReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    fn fast_password_key(password: &[u8]) -> SecretKey {
        SecretKey::new_for_password_with_params(password, 1, 1, 1).unwrap()
    }

    fn derivation_count(sk: &SecretKey) -> usize {
        let state = sk.password_state.as_ref().unwrap();
        let guard = state.lock().unwrap();
        guard.derivation_count
    }

    fn cached_spec_count(sk: &SecretKey) -> usize {
        let state = sk.password_state.as_ref().unwrap();
        let guard = state.lock().unwrap();
        guard.spec_cache.len()
    }

    fn has_encryption_spec(sk: &SecretKey) -> bool {
        let state = sk.password_state.as_ref().unwrap();
        let guard = state.lock().unwrap();
        guard.encryption_spec.is_some()
    }

    #[test]
    fn password_decrypt_derives_once_and_does_not_create_salt() {
        let password = b"single-derivation-password";
        let msg = b"password encrypted payload";
        let writer = fast_password_key(password);
        let ct = writer.encrypt(msg, false, false).unwrap();

        let reader = SecretKey::new_for_password(password).unwrap();
        assert_eq!(derivation_count(&reader), 0);
        assert!(!has_encryption_spec(&reader));
        assert_eq!(cached_spec_count(&reader), 0);

        let pt = reader.decrypt(&ct).unwrap();
        assert_eq!(pt, msg);
        assert_eq!(derivation_count(&reader), 1);
        assert!(!has_encryption_spec(&reader));
        assert_eq!(cached_spec_count(&reader), 1);
    }

    #[test]
    fn password_decrypt_reuses_cached_spec() {
        let password = b"cache-reuse-password";
        let msg = b"repeated decrypt payload";
        let writer = fast_password_key(password);
        let ct = writer.encrypt(msg, false, false).unwrap();
        let reader = SecretKey::new_for_password(password).unwrap();
        for _ in 0..5 {
            assert_eq!(reader.decrypt(&ct).unwrap(), msg);
        }
        assert_eq!(derivation_count(&reader), 1);
    }

    #[test]
    fn password_encrypt_then_decrypt_uses_one_derivation() {
        let password = b"encrypt-decrypt-password";
        let msg = b"same key roundtrip";
        let sk = fast_password_key(password);
        assert!(!has_encryption_spec(&sk));
        let ct = sk.encrypt(msg, false, false).unwrap();
        assert_eq!(derivation_count(&sk), 1);
        assert!(has_encryption_spec(&sk));
        assert_eq!(sk.decrypt(&ct).unwrap(), msg);
        assert_eq!(derivation_count(&sk), 1);
    }

    #[test]
    fn password_decrypt_caches_vault_working_set() {
        let password = b"vault-working-set-password";
        let reader = SecretKey::new_for_password(password).unwrap();
        let mut ciphertexts = Vec::new();
        for _ in 0..MAX_KDF_SPEC_CACHE_ENTRIES {
            let writer = fast_password_key(password);
            ciphertexts.push(writer.encrypt(b"vault payload", false, false).unwrap());
        }
        for ct in &ciphertexts {
            assert_eq!(reader.decrypt(ct).unwrap(), b"vault payload");
        }
        let want = MAX_KDF_SPEC_CACHE_ENTRIES;
        assert_eq!(derivation_count(&reader), want);
        assert_eq!(cached_spec_count(&reader), want);
        assert_eq!(reader.decrypt(&ciphertexts[0]).unwrap(), b"vault payload");
        assert_eq!(derivation_count(&reader), want);
        assert!(!has_encryption_spec(&reader));
    }

    #[test]
    fn password_decrypt_cache_is_bounded_lru() {
        let password = b"lru-password";
        let reader = SecretKey::new_for_password(password).unwrap();
        let mut ciphertexts = Vec::new();
        for _ in 0..MAX_KDF_SPEC_CACHE_ENTRIES + 2 {
            let writer = fast_password_key(password);
            ciphertexts.push(writer.encrypt(b"vault payload", false, false).unwrap());
        }
        for ct in &ciphertexts[..MAX_KDF_SPEC_CACHE_ENTRIES + 1] {
            assert_eq!(reader.decrypt(ct).unwrap(), b"vault payload");
        }
        assert_eq!(derivation_count(&reader), MAX_KDF_SPEC_CACHE_ENTRIES + 1);
        assert_eq!(cached_spec_count(&reader), MAX_KDF_SPEC_CACHE_ENTRIES);
        // The first entry was evicted, so decrypting it derives once more.
        assert_eq!(reader.decrypt(&ciphertexts[0]).unwrap(), b"vault payload");
        assert_eq!(derivation_count(&reader), MAX_KDF_SPEC_CACHE_ENTRIES + 2);
        assert_eq!(cached_spec_count(&reader), MAX_KDF_SPEC_CACHE_ENTRIES);
    }

    #[test]
    fn password_decrypt_wrong_password_fails_cleanly() {
        let writer = fast_password_key(b"right-password");
        let ct = writer.encrypt(b"secret", false, false).unwrap();
        let wrong = SecretKey::new_for_password(b"wrong-password").unwrap();
        assert!(wrong.decrypt(&ct).is_err());
        assert_eq!(derivation_count(&wrong), 1);
        assert!(!has_encryption_spec(&wrong));
    }

    #[test]
    fn password_concurrent_decrypt_derives_once() {
        let password = b"concurrent-password";
        let msg = b"concurrent decrypt";
        let writer = fast_password_key(password);
        let ct = Arc::new(writer.encrypt(msg, false, false).unwrap());
        let reader = SecretKey::new_for_password(password).unwrap();
        const THREADS: usize = 8;
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let reader = reader.clone();
            let ct = ct.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let pt = reader.decrypt(&ct).unwrap();
                assert_eq!(pt, msg);
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(derivation_count(&reader), 1);
    }
}
