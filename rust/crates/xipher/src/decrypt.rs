use crate::crypto::asx;
use crate::crypto::hyb;
use crate::error::{Error, Result};
use crate::kdf::{KDF_SPEC_LENGTH, KdfSpec};
use crate::keys::{
    CT_KEY_ASYMMETRIC, CT_KEY_SYMMETRIC, CT_PWD_ASYMMETRIC, CT_PWD_SYMMETRIC, SecretKey,
    is_pwd_based, symmetric_key_for,
};
use zeroize::Zeroizing;

/// Result of inspecting the outer ciphertext header.
pub(crate) enum HeaderProgress {
    /// More header bytes are required; the value is the total header+material
    /// length needed so far.
    Need(usize),
    /// The full setup header was parsed and the symmetric xcp key derived.
    Ready { consumed: usize, key: [u8; 32] },
}

/// Parse the outer ciphertext header (type tag, optional KDF spec, and for
/// asymmetric records the KEM algorithm/material) and derive the xcp symmetric
/// key. Shared by the `Read` adapter and the push-based streaming decryptor.
pub(crate) fn parse_decrypt_header(sk: &SecretKey, buf: &[u8]) -> Result<HeaderProgress> {
    if buf.is_empty() {
        return Ok(HeaderProgress::Need(1));
    }
    let ct_type = buf[0];
    let (header_len, pwd_based) = match ct_type {
        CT_KEY_ASYMMETRIC | CT_KEY_SYMMETRIC => (1usize, false),
        CT_PWD_ASYMMETRIC | CT_PWD_SYMMETRIC => (1 + KDF_SPEC_LENGTH, true),
        _ => return Err(Error::InvalidCiphertext),
    };
    if pwd_based && !is_pwd_based(sk.key_type) {
        return Err(Error::DecryptionFailedPwdRequired);
    }
    if !pwd_based && is_pwd_based(sk.key_type) {
        return Err(Error::DecryptionFailedKeyRequired);
    }
    if buf.len() < header_len {
        return Ok(HeaderProgress::Need(header_len));
    }
    let key: Zeroizing<Vec<u8>> = if pwd_based {
        let spec = KdfSpec::from_bytes(&buf[1..header_len])?.ok_or(Error::InvalidKdfSpec)?;
        sk.key_for_spec(&spec)?
    } else {
        sk.key.clone()
    };
    match ct_type {
        CT_KEY_SYMMETRIC | CT_PWD_SYMMETRIC => {
            let symm = symmetric_key_for(&key)?;
            Ok(HeaderProgress::Ready {
                consumed: header_len,
                key: symm,
            })
        }
        CT_KEY_ASYMMETRIC | CT_PWD_ASYMMETRIC => {
            if buf.len() < header_len + 1 {
                return Ok(HeaderProgress::Need(header_len + 1));
            }
            let algo = buf[header_len];
            let material_len = match algo {
                0 => 32usize,
                1 => 1568usize,
                2 => 32 + 1568,
                _ => return Err(Error::Message("invalid algorithm".into())),
            };
            let total = header_len + 1 + material_len;
            if buf.len() < total {
                return Ok(HeaderProgress::Need(total));
            }
            let material = &buf[header_len + 1..total];
            let priv_key = asx::PrivateKey::parse(&key)?;
            let symm = match algo {
                0 => priv_key.ecc_priv()?.decapsulate(material)?,
                1 => priv_key.kyb_priv()?.decapsulate(material)?,
                2 => hyb::decrypt_key_material(
                    &priv_key.hyb_priv()?,
                    &material[..32],
                    &material[32..],
                )?,
                _ => unreachable!(),
            };
            Ok(HeaderProgress::Ready {
                consumed: total,
                key: symm,
            })
        }
        _ => Err(Error::InvalidCiphertext),
    }
}
