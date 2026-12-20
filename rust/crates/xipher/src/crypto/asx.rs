use crate::crypto::ecc;
use crate::crypto::hyb;
use crate::crypto::kyb;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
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
