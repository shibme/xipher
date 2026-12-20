use base64::Engine;
use serde_json::Value;
use xipher::{PublicKey, SecretKey, is_ct_str};

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/compat/vectors.json"
    );
    let data = std::fs::read_to_string(path).expect("read vectors");
    serde_json::from_str(&data).unwrap()
}

fn decrypt_all(sk: &SecretKey, v: &Value, field: &str, plaintext: &[u8]) {
    for vec in v[field].as_array().unwrap() {
        let compress = vec["compress"].as_bool().unwrap();
        let encode = vec["encode"].as_bool().unwrap();
        let ct = b64(vec["ciphertext"].as_str().unwrap());
        let pt = sk
            .decrypt(&ct)
            .unwrap_or_else(|e| panic!("decrypt {field} compress={compress} encode={encode}: {e}"));
        assert_eq!(pt, plaintext, "{field} compress={compress} encode={encode}");
    }
}

#[test]
fn go_vectors_core() {
    let v = vectors();
    let seed_vec = b64(v["seed"].as_str().unwrap());
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&seed_vec);
    let sk = SecretKey::from_seed(seed).unwrap();
    assert_eq!(
        sk.try_to_string().unwrap(),
        v["secretKey"].as_str().unwrap()
    );
    let pk_ecc = sk.public_key(false).unwrap();
    assert_eq!(
        pk_ecc.try_to_string().unwrap(),
        v["publicKeyEcc"].as_str().unwrap()
    );
    let pk_hyb = sk.public_key(true).unwrap();
    assert_eq!(
        pk_hyb.try_to_string().unwrap(),
        v["publicKeyHybrid"].as_str().unwrap()
    );

    let msg = b64(v["message"].as_str().unwrap());
    decrypt_all(&sk, &v, "symmetric", &msg);

    let pk_ecc_parsed =
        PublicKey::parse_public_key_str(v["publicKeyEcc"].as_str().unwrap()).unwrap();
    for vec in v["asymmetricEcc"].as_array().unwrap() {
        let ct = b64(vec["ciphertext"].as_str().unwrap());
        let pt = sk.decrypt(&ct).unwrap();
        assert_eq!(pt, msg);
        // Also verify encryption with the parsed public key round-trips.
        let ct2 = pk_ecc_parsed
            .encrypt(
                &msg,
                vec["compress"].as_bool().unwrap(),
                vec["encode"].as_bool().unwrap(),
            )
            .unwrap();
        assert_eq!(sk.decrypt(&ct2).unwrap(), msg);
    }

    let pk_hyb_parsed =
        PublicKey::parse_public_key_str(v["publicKeyHybrid"].as_str().unwrap()).unwrap();
    for vec in v["asymmetricHybrid"].as_array().unwrap() {
        let ct = b64(vec["ciphertext"].as_str().unwrap());
        let pt = sk.decrypt(&ct).unwrap();
        assert_eq!(pt, msg);
        let ct2 = pk_hyb_parsed
            .encrypt(
                &msg,
                vec["compress"].as_bool().unwrap(),
                vec["encode"].as_bool().unwrap(),
            )
            .unwrap();
        assert_eq!(sk.decrypt(&ct2).unwrap(), msg);
    }

    let big = b64(v["bigMessage"].as_str().unwrap());
    let big_ct = b64(v["bigCiphertext"].as_str().unwrap());
    assert_eq!(sk.decrypt(&big_ct).unwrap(), big);

    // Password vectors.
    let pv = &v["password"];
    let password = b64(pv["value"].as_str().unwrap());
    let psk = SecretKey::new_for_password(&password).unwrap();
    decrypt_all(&psk, pv, "symmetric", &msg);
    let ppk_ecc = PublicKey::parse_public_key_str(pv["publicKeyEcc"].as_str().unwrap()).unwrap();
    for vec in pv["asymmetricEcc"].as_array().unwrap() {
        let ct = b64(vec["ciphertext"].as_str().unwrap());
        assert_eq!(psk.decrypt(&ct).unwrap(), msg);
        let ct2 = ppk_ecc
            .encrypt(
                &msg,
                vec["compress"].as_bool().unwrap(),
                vec["encode"].as_bool().unwrap(),
            )
            .unwrap();
        assert_eq!(psk.decrypt(&ct2).unwrap(), msg);
    }
    let ppk_hyb = PublicKey::parse_public_key_str(pv["publicKeyHybrid"].as_str().unwrap()).unwrap();
    for vec in pv["asymmetricHybrid"].as_array().unwrap() {
        let ct = b64(vec["ciphertext"].as_str().unwrap());
        assert_eq!(psk.decrypt(&ct).unwrap(), msg);
        let ct2 = ppk_hyb
            .encrypt(
                &msg,
                vec["compress"].as_bool().unwrap(),
                vec["encode"].as_bool().unwrap(),
            )
            .unwrap();
        assert_eq!(psk.decrypt(&ct2).unwrap(), msg);
    }

    let wrong_pwd = SecretKey::new_for_password(b"wrong-password").unwrap();
    let first_pwd_ct = b64(pv["symmetric"][0]["ciphertext"].as_str().unwrap());
    assert!(wrong_pwd.decrypt(&first_pwd_ct).is_err());

    // Legacy pure ML-KEM (algo 1).
    let kv = &v["kyber"];
    assert!(PublicKey::is_pub_key_str(kv["publicKey"].as_str().unwrap()));
    let kct = b64(kv["ciphertext"].as_str().unwrap());
    assert_eq!(sk.decrypt(&kct).unwrap(), msg);

    // Legacy xcp nonce schemes.
    for lv in v["legacy"].as_array().unwrap() {
        let ct = b64(lv["ciphertext"].as_str().unwrap());
        let pt = b64(lv["plaintext"].as_str().unwrap());
        assert_eq!(sk.decrypt(&ct).unwrap(), pt, "legacy {}", lv["kind"]);
    }
}

#[test]
fn roundtrip_sizes_and_encoding() {
    let sk = SecretKey::new().unwrap();
    let pk = sk.public_key(true).unwrap();
    for size in [0usize, 1, 100, 65535, 65536, 65537, 131072, 196608 + 123] {
        let data: Vec<u8> = (0..size).map(|i| (i * 31) as u8).collect();
        for compress in [false, true] {
            for encode in [false, true] {
                let ct = sk.encrypt(&data, compress, encode).unwrap();
                if encode {
                    assert!(std::str::from_utf8(&ct).unwrap().starts_with("XCT_"));
                    assert!(is_ct_str(std::str::from_utf8(&ct).unwrap()));
                }
                assert_eq!(sk.decrypt(&ct).unwrap(), data);
                let ct_pk = pk.encrypt(&data, compress, encode).unwrap();
                assert_eq!(sk.decrypt(&ct_pk).unwrap(), data);
            }
        }
    }
}

#[test]
fn wrong_key_and_tamper_fail() {
    let sk = SecretKey::new().unwrap();
    let other = SecretKey::new().unwrap();
    let data = vec![42u8; 70_000];
    let ct = sk.encrypt(&data, false, false).unwrap();
    assert!(other.decrypt(&ct).is_err());
    let mut bad = ct.clone();
    let idx = bad.len() - 1;
    bad[idx] ^= 1;
    assert!(sk.decrypt(&bad).is_err());
    let ct_pk = sk
        .public_key(true)
        .unwrap()
        .encrypt(&data, true, false)
        .unwrap();
    assert!(sk.decrypt(&ct_pk).unwrap() == data);
}

#[test]
fn symmetric_key_string_roundtrip() {
    let sk = SecretKey::new().unwrap();
    let s = sk.try_to_string().unwrap();
    assert!(SecretKey::is_secret_key_str(&s));
    let parsed = SecretKey::parse_secret_key_str(&s).unwrap();
    let ct = parsed.encrypt(b"hi", true, true).unwrap();
    assert_eq!(sk.decrypt(&ct).unwrap(), b"hi");
    assert!(sk.bytes().is_ok());
    let pwd = SecretKey::new_for_password(b"Password1!").unwrap();
    assert!(pwd.bytes().is_err());
    assert!(pwd.try_to_string().is_err());
}

fn decrypt_chunked(sk: &SecretKey, ct: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
    let mut dec = sk.decryptor();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < ct.len() {
        let size = chunk_sizes[idx % chunk_sizes.len()].max(1);
        idx += 1;
        let end = (pos + size).min(ct.len());
        out.extend_from_slice(&dec.push(&ct[pos..end]).unwrap());
        pos = end;
    }
    out.extend_from_slice(&dec.finish().unwrap());
    out
}

#[test]
fn streaming_decryptor_matches_vectors() {
    let v = vectors();
    let seed_vec = b64(v["seed"].as_str().unwrap());
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&seed_vec);
    let sk = SecretKey::from_seed(seed).unwrap();
    let msg = b64(v["message"].as_str().unwrap());
    for field in ["symmetric", "asymmetricEcc", "asymmetricHybrid"] {
        for vec in v[field].as_array().unwrap() {
            let ct = b64(vec["ciphertext"].as_str().unwrap());
            for chunks in [&[1usize][..], &[3, 7, 11][..], &[4096][..]] {
                assert_eq!(
                    decrypt_chunked(&sk, &ct, chunks),
                    msg,
                    "{field} chunks={chunks:?}"
                );
            }
        }
    }
    let pv = &v["password"];
    let password = b64(pv["value"].as_str().unwrap());
    let psk = SecretKey::new_for_password(&password).unwrap();
    for field in ["symmetric", "asymmetricEcc", "asymmetricHybrid"] {
        for vec in pv[field].as_array().unwrap() {
            let ct = b64(vec["ciphertext"].as_str().unwrap());
            assert_eq!(decrypt_chunked(&psk, &ct, &[1, 5, 13]), msg, "pwd {field}");
        }
    }
    let big_ct = b64(v["bigCiphertext"].as_str().unwrap());
    let big = b64(v["bigMessage"].as_str().unwrap());
    assert_eq!(decrypt_chunked(&sk, &big_ct, &[65537, 1000]), big);
    let kv = &v["kyber"];
    assert_eq!(
        decrypt_chunked(&sk, &b64(kv["ciphertext"].as_str().unwrap()), &[1, 2, 100]),
        msg
    );
    for lv in v["legacy"].as_array().unwrap() {
        let ct = b64(lv["ciphertext"].as_str().unwrap());
        let pt = b64(lv["plaintext"].as_str().unwrap());
        assert_eq!(
            decrypt_chunked(&sk, &ct, &[12345]),
            pt,
            "legacy {}",
            lv["kind"]
        );
    }
}

#[test]
fn streaming_decryptor_roundtrips_block_boundaries() {
    let sk = SecretKey::new().unwrap();
    let pk = sk.public_key(true).unwrap();
    for (size, compress, encode) in [
        (0usize, false, false),
        (1, true, true),
        (65536, false, false),
        (65537, true, true),
        (131072 + 19, true, false),
        (196608, false, true),
    ] {
        let data: Vec<u8> = (0..size).map(|i| (i * 17) as u8).collect();
        let ct = sk.encrypt(&data, compress, encode).unwrap();
        assert_eq!(decrypt_chunked(&sk, &ct, &[4093, 777]), data);
        let ct_pk = pk.encrypt(&data, compress, encode).unwrap();
        assert_eq!(decrypt_chunked(&sk, &ct_pk, &[65552, 1]), data);
    }
}
