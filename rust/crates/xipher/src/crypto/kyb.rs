use crate::error::{Error, Result};
use ml_kem::kem::Decapsulate;
use ml_kem::{
    B32, Ciphertext, DecapsulationKey, EncapsulationKey, Key, KeyExport, MlKem1024, Seed,
};
use zeroize::Zeroize;

pub const PRIVATE_KEY_LENGTH: usize = 64;
pub const PUBLIC_KEY_LENGTH: usize = 1568;
pub const CIPHERTEXT_LENGTH: usize = 1568;

type Dk = DecapsulationKey<MlKem1024>;
type Ek = EncapsulationKey<MlKem1024>;

#[derive(Clone)]
pub struct PrivateKey {
    seed: [u8; PRIVATE_KEY_LENGTH],
}

#[derive(Clone)]
pub struct PublicKey {
    pk: Ek,
}

fn seed_array(bytes: &[u8]) -> Result<Seed> {
    Seed::try_from(bytes).map_err(|_| {
        Error::Message(format!(
            "invalid private key lengths [please use {PRIVATE_KEY_LENGTH} bytes]"
        ))
    })
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl PrivateKey {
    pub fn new() -> Result<Self> {
        let mut seed = [0u8; PRIVATE_KEY_LENGTH];
        getrandom::fill(&mut seed).map_err(|e| Error::Message(format!("random: {e}")))?;
        Ok(Self { seed })
    }

    pub fn new_for_seed(key_seed: &[u8]) -> Result<Self> {
        if key_seed.len() != PRIVATE_KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid private key lengths [please use {PRIVATE_KEY_LENGTH} bytes]"
            )));
        }
        let mut seed = [0u8; PRIVATE_KEY_LENGTH];
        seed.copy_from_slice(key_seed);
        Ok(Self { seed })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.seed
    }

    pub fn decapsulation_key(&self) -> Result<Dk> {
        let seed = seed_array(&self.seed)?;
        Ok(Dk::from_seed(seed))
    }

    pub fn public_key(&self) -> Result<PublicKey> {
        let dk = self.decapsulation_key()?;
        Ok(PublicKey {
            pk: dk.encapsulation_key().clone(),
        })
    }

    pub fn decapsulate(&self, key_enc: &[u8]) -> Result<[u8; 32]> {
        if key_enc.len() != CIPHERTEXT_LENGTH {
            return Err(Error::Message(format!(
                "invalid ciphertext lengths [please use {CIPHERTEXT_LENGTH} bytes]"
            )));
        }
        let ct = Ciphertext::<MlKem1024>::try_from(key_enc)
            .map_err(|_| Error::Message("invalid ml-kem ciphertext".into()))?;
        let dk = self.decapsulation_key()?;
        let ss = dk.decapsulate(&ct);
        let mut out = [0u8; 32];
        let ss_bytes: &[u8] = ss.as_ref();
        out.copy_from_slice(ss_bytes);
        Ok(out)
    }
}

impl PublicKey {
    pub fn parse(key_bytes: &[u8]) -> Result<Self> {
        if key_bytes.len() != PUBLIC_KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid public key lengths [please use {PUBLIC_KEY_LENGTH} bytes]"
            )));
        }
        let key: Key<Ek> = Key::<Ek>::try_from(key_bytes)
            .map_err(|_| Error::Message("invalid ml-kem public key".into()))?;
        let pk = Ek::new(&key).map_err(|_| Error::Message("invalid ml-kem public key".into()))?;
        Ok(Self { pk })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let bytes = self.pk.to_bytes();
        let b: &[u8] = bytes.as_ref();
        b.to_vec()
    }

    pub fn encapsulate(&self) -> Result<(Vec<u8>, [u8; 32])> {
        let mut m_bytes = [0u8; 32];
        getrandom::fill(&mut m_bytes).map_err(|e| Error::Message(format!("random: {e}")))?;
        let m = B32::try_from(&m_bytes[..]).map_err(|_| Error::Message("invalid random".into()))?;
        let (ct, ss) = self.pk.encapsulate_deterministic(&m);
        let mut out = [0u8; 32];
        let ss_bytes: &[u8] = ss.as_ref();
        out.copy_from_slice(ss_bytes);
        let ct_bytes: &[u8] = ct.as_ref();
        Ok((ct_bytes.to_vec(), out))
    }
}
