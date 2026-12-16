use crate::ecc;
use crate::error::{Error, Result};
use crate::kyb;
use crate::xcp;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const PUBLIC_KEY_LENGTH: usize = ecc::KEY_LENGTH + kyb::PUBLIC_KEY_LENGTH;
const HYB_LABEL: &[u8] = b"xipher/hybrid-x25519-mlkem1024/v1";

#[derive(Clone)]
pub struct PublicKey {
    e_pub: ecc::PublicKey,
    k_pub: kyb::PublicKey,
}

#[derive(Clone)]
pub struct PrivateKey {
    ecc_priv: ecc::PrivateKey,
    kyb_priv: kyb::PrivateKey,
}

impl PrivateKey {
    pub fn new(ecc_priv: ecc::PrivateKey, kyb_priv: kyb::PrivateKey) -> Self {
        Self { ecc_priv, kyb_priv }
    }
}

impl PublicKey {
    pub fn new(e_pub: ecc::PublicKey, k_pub: kyb::PublicKey) -> Self {
        Self { e_pub, k_pub }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = self.e_pub.bytes().to_vec();
        out.extend_from_slice(&self.k_pub.bytes());
        out
    }

    pub fn parse(key: &[u8]) -> Result<Self> {
        if key.len() != PUBLIC_KEY_LENGTH {
            return Err(Error::Message(format!(
                "invalid public key length [please use {PUBLIC_KEY_LENGTH} bytes]"
            )));
        }
        let e_pub = ecc::PublicKey::parse(&key[..ecc::KEY_LENGTH])?;
        let k_pub = kyb::PublicKey::parse(&key[ecc::KEY_LENGTH..])?;
        Ok(Self { e_pub, k_pub })
    }
}

fn derive_key(
    ecc_ss: &[u8],
    kyb_ss: &[u8],
    ecc_eph: &[u8],
    recipient_ecc_pub: &[u8],
    kyb_ct: &[u8],
) -> Result<[u8; 32]> {
    const IKM_LENGTH: usize = 32 * 4 + kyb::CIPHERTEXT_LENGTH;
    if ecc_ss.len() + kyb_ss.len() + ecc_eph.len() + recipient_ecc_pub.len() + kyb_ct.len()
        != IKM_LENGTH
    {
        return Err(Error::Message("invalid hybrid key material length".into()));
    }
    let mut ikm = Zeroizing::new([0u8; IKM_LENGTH]);
    let mut offset = 0usize;
    for part in [ecc_ss, kyb_ss, ecc_eph, recipient_ecc_pub, kyb_ct] {
        ikm[offset..offset + part.len()].copy_from_slice(part);
        offset += part.len();
    }
    let hk = Hkdf::<Sha256>::new(None, &ikm[..]);
    let mut out = [0u8; xcp::KEY_LENGTH];
    hk.expand(HYB_LABEL, &mut out)
        .map_err(|_| Error::Message("hkdf expand failed".into()))?;
    Ok(out)
}

/// Produce hybrid KEM prefix bytes (algo byte + X25519 ephemeral + ML-KEM ciphertext)
/// and the derived symmetric key.
pub fn prepare_encrypt(public_key: &PublicKey) -> Result<(Vec<u8>, [u8; 32])> {
    let (ecc_eph, ecc_ss) = public_key.e_pub.encapsulate()?;
    let (kyb_ct, kyb_ss) = public_key.k_pub.encapsulate()?;
    let key = derive_key(
        &ecc_ss,
        &kyb_ss,
        &ecc_eph,
        public_key.e_pub.bytes(),
        &kyb_ct,
    )?;
    let mut prefix = Vec::with_capacity(1 + ecc::KEY_LENGTH + kyb::CIPHERTEXT_LENGTH);
    prefix.push(2u8); // algoHybrid
    prefix.extend_from_slice(&ecc_eph);
    prefix.extend_from_slice(&kyb_ct);
    Ok((prefix, key))
}

pub(crate) fn decrypt_key_material(
    priv_key: &PrivateKey,
    ecc_eph: &[u8],
    kyb_ct: &[u8],
) -> Result<[u8; 32]> {
    if ecc_eph.len() != ecc::KEY_LENGTH {
        return Err(Error::Message(format!(
            "invalid key lengths [please use {} bytes]",
            ecc::KEY_LENGTH
        )));
    }
    if kyb_ct.len() != kyb::CIPHERTEXT_LENGTH {
        return Err(Error::Message(format!(
            "invalid ciphertext lengths [please use {} bytes]",
            kyb::CIPHERTEXT_LENGTH
        )));
    }
    let ecc_ss = priv_key.ecc_priv.decapsulate(ecc_eph)?;
    let kyb_ss = priv_key.kyb_priv.decapsulate(kyb_ct)?;
    let ecc_pub = priv_key.ecc_priv.public_key();
    derive_key(&ecc_ss, &kyb_ss, ecc_eph, ecc_pub.bytes(), kyb_ct)
}

/// Decrypt a hybrid record whose algo byte has already been consumed.
pub fn decrypting_reader<'a>(
    priv_key: &PrivateKey,
    mut src: Box<dyn std::io::Read + 'a>,
) -> Result<Box<dyn std::io::Read + 'a>> {
    let mut eph = [0u8; ecc::KEY_LENGTH];
    xcp::read_exact_map(&mut *src, &mut eph)?;
    let mut ct = vec![0u8; kyb::CIPHERTEXT_LENGTH];
    xcp::read_exact_map(&mut *src, &mut ct)?;
    let key = decrypt_key_material(priv_key, &eph, &ct)?;
    let cipher = xcp::SymmetricCipher::new(&key)?;
    cipher.decrypting_reader(src)
}
