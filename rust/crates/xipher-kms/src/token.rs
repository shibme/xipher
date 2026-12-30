//! Is a token real, and is it for XKMS? This is the whole check, for every identity provider and every algorithm.
//!
//! The mathematics comes from AWS-LC. What to look at is in RFC 7515, 7517 and 7519, and the algorithms are in RFC 7518,
//! 8037 (Ed25519) and 9964 (ML-DSA).

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, VerificationAlgorithm};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};

/// Clocks are never exactly the same, so a token may seem to come from the near future.
const CLOCK_DIFFERENCE: f64 = 5.0 * 60.0;

/// A way to sign tokens.
pub struct Algorithm {
    pub name: &'static str,
    /// The type of the key that it needs.
    key_type: &'static str,
    check: &'static dyn VerificationAlgorithm,
}

const fn algorithm(
    name: &'static str,
    key_type: &'static str,
    check: &'static dyn VerificationAlgorithm,
) -> Algorithm {
    Algorithm {
        name,
        key_type,
        check,
    }
}

/// Everything that XKMS accepts. `none` and HS256 must never be in here: without a signature, everybody could write a
/// token, and with HS256, the client secret would be the key. XKMS only trusts keys that nobody but the provider has.
pub static ALGORITHMS: [Algorithm; 14] = [
    algorithm("RS256", "RSA", &signature::RSA_PKCS1_2048_8192_SHA256),
    algorithm("RS384", "RSA", &signature::RSA_PKCS1_2048_8192_SHA384),
    algorithm("RS512", "RSA", &signature::RSA_PKCS1_2048_8192_SHA512),
    algorithm("PS256", "RSA", &signature::RSA_PSS_2048_8192_SHA256),
    algorithm("PS384", "RSA", &signature::RSA_PSS_2048_8192_SHA384),
    algorithm("PS512", "RSA", &signature::RSA_PSS_2048_8192_SHA512),
    algorithm("ES256", "EC", &signature::ECDSA_P256_SHA256_FIXED),
    algorithm("ES384", "EC", &signature::ECDSA_P384_SHA384_FIXED),
    algorithm("ES512", "EC", &signature::ECDSA_P521_SHA512_FIXED),
    algorithm("EdDSA", "OKP", &signature::ED25519),
    // The new name for the same algorithm, see RFC 9864.
    algorithm("Ed25519", "OKP", &signature::ED25519),
    algorithm("ML-DSA-44", "AKP", &signature::ML_DSA_44),
    algorithm("ML-DSA-65", "AKP", &signature::ML_DSA_65),
    algorithm("ML-DSA-87", "AKP", &signature::ML_DSA_87),
];

impl Algorithm {
    /// Did the owner of this public key sign the message?
    fn is_signed(&self, key: &Value, message: &[u8], signature: &[u8]) -> bool {
        // A key of the type AKP can be for any algorithm, so it always says for which one.
        let fits =
            key["kty"] == self.key_type && (self.key_type != "AKP" || key["alg"] == self.name);
        let is_valid = |key: Vec<u8>| self.check.verify_sig(&key, message, signature).is_ok();
        fits && read_key(key).is_some_and(is_valid)
    }
}

/// Turns a public key of an identity provider into what AWS-LC needs.
fn read_key(key: &Value) -> Option<Vec<u8>> {
    let part = |name: &str| URL_SAFE_NO_PAD.decode(key[name].as_str()?).ok();
    match key["kty"].as_str()? {
        "RSA" => {
            let (n, e) = (part("n")?, part("e")?);
            let key = RsaPublicKeyComponents { n, e }.as_der().ok()?;
            Some(key.as_ref().to_vec())
        }
        // The 4 says that both coordinates follow.
        "EC" => Some([vec![4], part("x")?, part("y")?].concat()),
        "OKP" => part("x"),
        "AKP" => part("pub"),
        _ => None,
    }
}

/// A token in its parts. Nothing in it is certain before all three checks.
pub struct Token<'a> {
    header: Map<String, Value>,
    claims: Map<String, Value>,
    /// What the signature is for.
    message: &'a [u8],
    signature: Vec<u8>,
}

impl<'a> Token<'a> {
    pub fn read(text: &'a str) -> Option<Self> {
        let (message, signature) = text.rsplit_once('.')?;
        let (header, claims) = message.split_once('.')?;
        let read = |part: &str| {
            let json = URL_SAFE_NO_PAD.decode(part).ok()?;
            let mut values: Map<String, Value> = serde_json::from_slice(&json).ok()?;
            // Some programs write null for what they don't have.
            values.retain(|_, value| !value.is_null());
            Some(values)
        };
        Some(Self {
            header: read(header)?,
            claims: read(claims)?,
            message: message.as_bytes(),
            signature: URL_SAFE_NO_PAD.decode(signature).ok()?,
        })
    }

    /// Does it come from this provider, is it for this client, and is it valid now?
    pub fn check_claims(&self, issuers: &[String], client_id: &str) -> Result<(), String> {
        let issuer = string_claim(&self.claims, "iss");
        if !issuers.contains(&issuer) {
            return Err(format!("the token comes from {issuer:?}"));
        }
        // Some providers have tokens for everybody. Without this, the token for any other application would do.
        let clients = string_slice_claim(&self.claims, "aud");
        if !clients.iter().any(|name| name == client_id) {
            return Err(format!(
                "the token is for {clients:?}, not for {client_id:?}"
            ));
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_err(|e| e.to_string())?.as_secs_f64();
        let end = self.claims.get("exp").and_then(Value::as_f64);
        if end.unwrap_or(0.0) <= now {
            return Err("the token isn't valid any more".into());
        }
        // Most tokens don't have a start.
        let start = self.claims.get("nbf");
        let start = start.map_or(0.0, |start| start.as_f64().unwrap_or(f64::INFINITY));
        if start > now + CLOCK_DIFFERENCE {
            return Err("the token isn't valid yet".into());
        }
        Ok(())
    }

    /// Which of the algorithms of the provider is it?
    pub fn algorithm(&self, expected: &[&'static Algorithm]) -> Result<&'static Algorithm, String> {
        // XKMS knows no extensions, so it must not ignore one that is critical (section 4.1.11 of RFC 7515). And without
        // Base64, the signature is for something else (section 3 of RFC 7797).
        let is_plain = self.header.get("b64").is_none_or(|value| *value == true);
        if self.header.contains_key("crit") || !is_plain {
            return Err("the token uses an extension that XKMS doesn't know".into());
        }
        let name = string_claim(&self.header, "alg");
        let found = expected.iter().find(|algorithm| algorithm.name == name);
        found.copied().ok_or_else(|| {
            let names: Vec<_> = expected.iter().map(|algorithm| algorithm.name).collect();
            format!("the token is signed with {name:?}, not with one of {names:?}")
        })
    }

    /// Did the owner of this public key sign it?
    pub fn is_signed_with(&self, algorithm: &Algorithm, key: &Value) -> bool {
        // If the token doesn't say which key it needs, it can be any of them.
        let is_right = self.header.get("kid").is_none_or(|id| key["kid"] == *id);
        is_right && algorithm.is_signed(key, self.message, &self.signature)
    }

    pub fn into_claims(self) -> Map<String, Value> {
        self.claims
    }
}

pub fn string_claim(claims: &Map<String, Value>, key: &str) -> String {
    claims
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn string_slice_claim(claims: &Map<String, Value>, key: &str) -> Vec<String> {
    match claims.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Example {
        algorithm: &'static Algorithm,
        key: Value,
        message: String,
        signature: Vec<u8>,
    }

    impl Example {
        fn read(example: Value) -> Self {
            let signed = example["signed"].as_str().unwrap();
            let (message, signature) = signed.rsplit_once('.').unwrap();
            let (header, _) = message.split_once('.').unwrap();
            let header = URL_SAFE_NO_PAD.decode(header).unwrap();
            let header: Value = serde_json::from_slice(&header).unwrap();
            let is_used = |algorithm: &&Algorithm| header["alg"] == algorithm.name;
            Self {
                algorithm: ALGORITHMS.iter().find(is_used).unwrap(),
                key: example["key"].clone(),
                message: message.into(),
                signature: URL_SAFE_NO_PAD.decode(signature).unwrap(),
            }
        }

        fn is_signed(&self) -> bool {
            let message = self.message.as_bytes();
            self.algorithm
                .is_signed(&self.key, message, &self.signature)
        }
    }

    /// Signed messages from the standards.
    fn examples() -> Vec<Example> {
        let examples: Vec<Value> =
            serde_json::from_str(include_str!("../testdata/signatures.json")).unwrap();
        assert_eq!(examples.len(), 7);
        examples.into_iter().map(Example::read).collect()
    }

    #[test]
    fn signatures_are_like_in_the_standards() {
        for mut example in examples() {
            let name = example.algorithm.name;
            assert!(example.is_signed(), "{name}");
            example.signature[7] ^= 1;
            assert!(!example.is_signed(), "{name} with another signature");
            example.signature[7] ^= 1;
            example.message.push('A');
            assert!(!example.is_signed(), "{name} with another message");
            example.message.pop();
            example.signature.pop();
            assert!(!example.is_signed(), "{name} without the end");
        }
    }

    #[test]
    fn a_key_is_only_for_its_own_algorithm() {
        for mut example in examples() {
            // It is still the right key, but the provider says that it is for something else.
            let key = &mut example.key;
            match example.algorithm.key_type {
                "OKP" => *key = serde_json::json!({ "kty": "AKP", "alg": "new", "pub": key["x"] }),
                "AKP" => key["alg"] = "new".into(),
                _ => key["kty"] = "new".into(),
            }
            assert!(!example.is_signed(), "{}", example.algorithm.name);
        }
    }

    #[test]
    fn a_token_has_three_parts() {
        let part = |text: &str| URL_SAFE_NO_PAD.encode(text);
        let good = format!("{}.{}.{}", part("{}"), part("{}"), part("signature"));
        assert!(Token::read(&good).is_some());
        for bad in [
            String::new(),
            "..".into(),
            part("{}"),
            format!("{0}.{0}", part("{}")),
            // An encrypted token has five parts.
            format!("{0}.{0}.{0}.{0}.{0}", part("{}")),
            format!("{good}="),
            format!(" {good}"),
            format!("{good}\n"),
            format!("{}.{}.", part("{}"), part("[]")),
            format!("{}.{}.", part("{}"), part("Payload")),
            format!("{}.{}.", part("null"), part("{}")),
        ] {
            assert!(Token::read(&bad).is_none(), "{bad:?}");
        }
    }
}
