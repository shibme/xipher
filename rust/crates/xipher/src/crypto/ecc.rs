use crate::error::{Error, Result};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroize;

pub const KEY_LENGTH: usize = 32;

#[derive(Clone)]
pub struct PrivateKey {
    key: [u8; KEY_LENGTH],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key: [u8; KEY_LENGTH],
}

fn random_32() -> Result<[u8; KEY_LENGTH]> {
    let mut b = [0u8; KEY_LENGTH];
    getrandom::fill(&mut b).map_err(|e| Error::Message(format!("random: {e}")))?;
    Ok(b)
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl PrivateKey {
    pub fn new() -> Result<Self> {
        Ok(Self { key: random_32()? })
    }

    pub fn parse(key: &[u8]) -> Result<Self> {
        if key.len() != KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid key lengths [please use {KEY_LENGTH} bytes]"
            )));
        }
        let mut k = [0u8; KEY_LENGTH];
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.key
    }

    pub fn public_key(&self) -> PublicKey {
        let secret = StaticSecret::from(self.key);
        let pk = XPublicKey::from(&secret);
        PublicKey { key: pk.to_bytes() }
    }

    pub fn decapsulate(&self, eph_pub: &[u8]) -> Result<[u8; 32]> {
        if eph_pub.len() != KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid key lengths [please use {KEY_LENGTH} bytes]"
            )));
        }
        let mut peer = [0u8; KEY_LENGTH];
        peer.copy_from_slice(eph_pub);
        let secret = StaticSecret::from(self.key);
        let pk = XPublicKey::from(peer);
        let shared = secret.diffie_hellman(&pk);
        if !shared.was_contributory() {
            return Err(Error::Message("x25519: bad shared secret".into()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.as_bytes());
        Ok(out)
    }
}

impl PublicKey {
    pub fn parse(key: &[u8]) -> Result<Self> {
        if key.len() != KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid key lengths [please use {KEY_LENGTH} bytes]"
            )));
        }
        let mut k = [0u8; KEY_LENGTH];
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.key
    }

    pub fn encapsulate(&self) -> Result<([u8; 32], [u8; 32])> {
        let eph = random_32()?;
        let secret = StaticSecret::from(eph);
        let eph_pub = XPublicKey::from(&secret).to_bytes();
        let peer = XPublicKey::from(self.key);
        let shared = secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(Error::Message("x25519: bad shared secret".into()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.as_bytes());
        Ok((eph_pub, out))
    }
}
