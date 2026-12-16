use crate::ecc;
use crate::error::{Error, Result};
use crate::hyb;
use crate::kyb;
use crate::xcp;
use sha2::{Digest, Sha256};
use std::io::Read;
use zeroize::Zeroize;

pub const PRIVATE_KEY_LENGTH: usize = kyb::PRIVATE_KEY_LENGTH;
pub const MIN_PUBLIC_KEY_LENGTH: usize = ecc::KEY_LENGTH + 1;

const ALGO_ECC: u8 = 0;
const ALGO_KYBER: u8 = 1;
const ALGO_HYBRID: u8 = 2;

#[derive(Clone)]
pub struct PrivateKey {
    key: [u8; PRIVATE_KEY_LENGTH],
}

pub enum PublicKey {
    Ecc(ecc::PublicKey),
    Kyber(kyb::PublicKey),
    Hybrid(hyb::PublicKey),
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl PrivateKey {
    pub fn new() -> Result<Self> {
        let mut key = [0u8; PRIVATE_KEY_LENGTH];
        getrandom::fill(&mut key).map_err(|e| Error::Message(format!("random: {e}")))?;
        Ok(Self { key })
    }

    pub fn parse(key: &[u8]) -> Result<Self> {
        if key.len() != PRIVATE_KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid private key lengths [please use {PRIVATE_KEY_LENGTH} bytes]"
            )));
        }
        let mut k = [0u8; PRIVATE_KEY_LENGTH];
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.key
    }

    pub(crate) fn ecc_priv(&self) -> Result<ecc::PrivateKey> {
        let digest = Sha256::digest(self.key);
        ecc::PrivateKey::parse(&digest)
    }

    pub(crate) fn kyb_priv(&self) -> Result<kyb::PrivateKey> {
        kyb::PrivateKey::new_for_seed(&self.key)
    }

    pub(crate) fn hyb_priv(&self) -> Result<hyb::PrivateKey> {
        Ok(hyb::PrivateKey::new(self.ecc_priv()?, self.kyb_priv()?))
    }

    pub fn public_key_ecc(&self) -> Result<PublicKey> {
        Ok(PublicKey::Ecc(self.ecc_priv()?.public_key()))
    }

    pub fn public_key_kyber(&self) -> Result<PublicKey> {
        Ok(PublicKey::Kyber(self.kyb_priv()?.public_key()?))
    }

    pub fn public_key_hybrid(&self) -> Result<PublicKey> {
        let e = self.public_key_ecc()?;
        let k = self.public_key_kyber()?;
        match (e, k) {
            (PublicKey::Ecc(ep), PublicKey::Kyber(kp)) => {
                Ok(PublicKey::Hybrid(hyb::PublicKey::new(ep, kp)))
            }
            _ => unreachable!(),
        }
    }

    /// Decrypt an asx record. The leading algorithm byte is consumed here.
    pub fn decrypting_reader<'a>(&self, mut src: Box<dyn Read + 'a>) -> Result<Box<dyn Read + 'a>> {
        let mut algo = [0u8; 1];
        xcp::read_exact_map(&mut *src, &mut algo)?;
        match algo[0] {
            ALGO_ECC => {
                let priv_key = self.ecc_priv()?;
                let mut eph = [0u8; ecc::KEY_LENGTH];
                xcp::read_exact_map(&mut *src, &mut eph)?;
                let shared = priv_key.decapsulate(&eph)?;
                let cipher = xcp::SymmetricCipher::new(&shared)?;
                cipher.decrypting_reader(src)
            }
            ALGO_KYBER => {
                let priv_key = self.kyb_priv()?;
                let mut ct = vec![0u8; kyb::CIPHERTEXT_LENGTH];
                xcp::read_exact_map(&mut *src, &mut ct)?;
                let shared = priv_key.decapsulate(&ct)?;
                let cipher = xcp::SymmetricCipher::new(&shared)?;
                cipher.decrypting_reader(src)
            }
            ALGO_HYBRID => {
                let priv_key = self.hyb_priv()?;
                hyb::decrypting_reader(&priv_key, src)
            }
            _ => Err(Error::Message("invalid algorithm".into())),
        }
    }
}

impl PublicKey {
    pub fn parse(key: &[u8]) -> Result<Self> {
        if key.len() < MIN_PUBLIC_KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid public key lengths [please use a minimum of {MIN_PUBLIC_KEY_LENGTH} bytes]"
            )));
        }
        match key[0] {
            ALGO_ECC => Ok(PublicKey::Ecc(ecc::PublicKey::parse(&key[1..])?)),
            ALGO_KYBER => Ok(PublicKey::Kyber(kyb::PublicKey::parse(&key[1..])?)),
            ALGO_HYBRID => Ok(PublicKey::Hybrid(hyb::PublicKey::parse(&key[1..])?)),
            _ => Err(Error::InvalidPublicKey),
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        match self {
            PublicKey::Ecc(k) => {
                let mut out = vec![ALGO_ECC];
                out.extend_from_slice(k.bytes());
                out
            }
            PublicKey::Kyber(k) => {
                let mut out = vec![ALGO_KYBER];
                out.extend_from_slice(&k.bytes());
                out
            }
            PublicKey::Hybrid(k) => {
                let mut out = vec![ALGO_HYBRID];
                out.extend_from_slice(&k.bytes());
                out
            }
        }
    }

    /// Build the algorithm byte + KEM material prefix and derived symmetric key.
    pub fn prepare_encrypt(&self) -> Result<(Vec<u8>, [u8; 32])> {
        match self {
            PublicKey::Ecc(pk) => {
                let (eph, shared) = pk.encapsulate()?;
                let mut prefix = Vec::with_capacity(1 + ecc::KEY_LENGTH);
                prefix.push(ALGO_ECC);
                prefix.extend_from_slice(&eph);
                Ok((prefix, shared))
            }
            PublicKey::Kyber(pk) => {
                let (ct, shared) = pk.encapsulate()?;
                let mut prefix = Vec::with_capacity(1 + kyb::CIPHERTEXT_LENGTH);
                prefix.push(ALGO_KYBER);
                prefix.extend_from_slice(&ct);
                Ok((prefix, shared))
            }
            PublicKey::Hybrid(pk) => hyb::prepare_encrypt(pk),
        }
    }
}
