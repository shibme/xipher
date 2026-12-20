use js_sys::{Object, Reflect, Uint8Array};
use std::cell::RefCell;
use std::collections::HashMap;
use wasm_bindgen::prelude::*;
use xipher::SecretKey;
use xipher_runtime as rt;

thread_local! {
    static ENCRYPTORS: RefCell<HashMap<u32, rt::StreamEncryptor>> = RefCell::new(HashMap::new());
    static DECRYPTERS: RefCell<HashMap<u32, rt::StreamDecryptor>> = RefCell::new(HashMap::new());
    static NEXT_ENCRYPTER_ID: RefCell<u32> = const { RefCell::new(1) };
    static NEXT_DECRYPTER_ID: RefCell<u32> = const { RefCell::new(1) };
}

fn ok(v: JsValue) -> JsValue {
    let o = Object::new();
    let _ = Reflect::set(&o, &JsValue::from_str("result"), &v);
    o.into()
}

fn err_msg(s: impl AsRef<str>) -> JsValue {
    let o = Object::new();
    let _ = Reflect::set(
        &o,
        &JsValue::from_str("error"),
        &JsValue::from_str(s.as_ref()),
    );
    o.into()
}

fn result_bytes(r: Result<Vec<u8>, impl std::fmt::Display>) -> JsValue {
    match r {
        Ok(bytes) => {
            let arr = Uint8Array::new_with_length(bytes.len() as u32);
            arr.copy_from(&bytes);
            ok(arr.into())
        }
        Err(e) => err_msg(e.to_string()),
    }
}

fn result_string(result: Result<String, String>) -> JsValue {
    match result {
        Ok(value) => ok(JsValue::from_str(&value)),
        Err(err) => err_msg(err),
    }
}

fn bytes_to_js(bytes: &[u8]) -> JsValue {
    let arr = Uint8Array::new_with_length(bytes.len() as u32);
    arr.copy_from(bytes);
    arr.into()
}

#[wasm_bindgen(js_name = xipherNewSecretKey)]
pub fn xipher_new_secret_key() -> JsValue {
    result_string(
        SecretKey::new()
            .and_then(|k| k.try_to_string())
            .map_err(|e| e.to_string()),
    )
}

#[wasm_bindgen(js_name = xipherSecretKeyFromSeed)]
pub fn xipher_secret_key_from_seed(seed: JsValue) -> JsValue {
    let arr = Uint8Array::new(&seed);
    let len = arr.length() as usize;
    if len != 64 {
        return err_msg(format!("seed must be exactly 64 bytes, got {len}"));
    }
    let bytes = arr.to_vec();
    let mut seed_arr = [0u8; 64];
    seed_arr.copy_from_slice(&bytes);
    result_string(
        SecretKey::from_seed(seed_arr)
            .and_then(|k| k.try_to_string())
            .map_err(|e| e.to_string()),
    )
}

#[wasm_bindgen(js_name = xipherGetPublicKey)]
pub fn xipher_get_public_key(secret: JsValue, quantum_safe: JsValue) -> JsValue {
    let Some(secret) = secret.as_string() else {
        return err_msg(
            "supported arguments: secret key (required), quantum safe (defaults to true)",
        );
    };
    let quantum_safe = if quantum_safe.is_undefined() || quantum_safe.is_null() {
        true
    } else {
        quantum_safe.as_bool().unwrap_or(true)
    };
    result_string(
        rt::get_public_key(&secret, quantum_safe)
            .map(|(pk, _)| pk)
            .map_err(|e| e.to_string()),
    )
}

#[wasm_bindgen(js_name = xipherEncryptStr)]
pub fn xipher_encrypt_str(key: JsValue, message: JsValue) -> JsValue {
    let (Some(key), Some(message)) = (key.as_string(), message.as_string()) else {
        return err_msg(
            "supported arguments: public key, secret key or password (required), message (required)",
        );
    };
    result_string(rt::encrypt_data_only(&key, message.as_bytes(), true).map_err(|e| e.to_string()))
}

#[wasm_bindgen(js_name = xipherDecryptStr)]
pub fn xipher_decrypt_str(secret: JsValue, ciphertext: JsValue) -> JsValue {
    let (Some(secret), Some(ciphertext)) = (secret.as_string(), ciphertext.as_string()) else {
        return err_msg(
            "supported arguments: secret key or password (required), ciphertext (required)",
        );
    };
    result_string(
        rt::decrypt_data(&secret, &ciphertext)
            .map(|pt| String::from_utf8_lossy(&pt).to_string())
            .map_err(|e| e.to_string()),
    )
}

#[wasm_bindgen(js_name = xipherNewEncryptingTransformer)]
pub fn xipher_new_encrypting_transformer(key: JsValue, compress: JsValue) -> JsValue {
    let Some(key) = key.as_string() else {
        return err_msg(
            "supported arguments: public key, secret key or password (required), compress (required)",
        );
    };
    let compress = compress.as_bool().unwrap_or(false);
    match rt::StreamEncryptor::new(&key, compress, false) {
        Ok(enc) => {
            let id = NEXT_ENCRYPTER_ID.with(|id| {
                let mut id = id.borrow_mut();
                let cur = *id;
                *id += 1;
                cur
            });
            ENCRYPTORS.with(|m| m.borrow_mut().insert(id, enc));
            ok(JsValue::from_f64(id as f64))
        }
        Err(e) => err_msg(e.to_string()),
    }
}

fn parse_id(v: &JsValue) -> Option<u32> {
    v.as_f64().map(|f| f as u32)
}

#[wasm_bindgen(js_name = xipherEncryptThroughTransformer)]
pub fn xipher_encrypt_through_transformer(id: JsValue, input: JsValue) -> JsValue {
    let Some(id) = parse_id(&id) else {
        return err_msg("supported arguments: id (required), input (required)");
    };
    let input_bytes = Uint8Array::new(&input).to_vec();
    let res = ENCRYPTORS.with(|m| {
        let mut map = m.borrow_mut();
        match map.get_mut(&id) {
            Some(enc) => enc.transform(&input_bytes).map_err(|e| e.to_string()),
            None => Err(format!("encrypter not found for id: {id}")),
        }
    });
    result_bytes(res)
}

#[wasm_bindgen(js_name = xipherCloseEncryptingTransformer)]
pub fn xipher_close_encrypting_transformer(id: JsValue) -> JsValue {
    let Some(id) = parse_id(&id) else {
        return err_msg("supported arguments: id (required)");
    };
    let enc = ENCRYPTORS.with(|m| m.borrow_mut().remove(&id));
    let Some(enc) = enc else {
        return err_msg(format!("encrypter not found for id: {id}"));
    };
    match enc.close() {
        Ok(bytes) => ok(bytes_to_js(&bytes)),
        Err(e) => err_msg(e.to_string()),
    }
}

#[wasm_bindgen(js_name = xipherNewDecryptingTransformer)]
pub fn xipher_new_decrypting_transformer(key: JsValue) -> JsValue {
    let Some(key) = key.as_string() else {
        return err_msg("supported arguments: secret key or password (required)");
    };
    let dec = rt::StreamDecryptor::new(&key);
    let id = NEXT_DECRYPTER_ID.with(|id| {
        let mut id = id.borrow_mut();
        let cur = *id;
        *id += 1;
        cur
    });
    DECRYPTERS.with(|m| m.borrow_mut().insert(id, dec));
    ok(JsValue::from_f64(id as f64))
}

#[wasm_bindgen(js_name = xipherDecryptThroughTransformer)]
pub fn xipher_decrypt_through_transformer(id: JsValue, input: JsValue) -> JsValue {
    let Some(id) = parse_id(&id) else {
        return err_msg("supported arguments: id (required), input (required)");
    };
    let input_bytes = Uint8Array::new(&input).to_vec();
    let res = DECRYPTERS.with(|m| {
        let mut map = m.borrow_mut();
        match map.get_mut(&id) {
            Some(dec) => dec.transform(&input_bytes).map_err(|e| e.to_string()),
            None => Err(format!("decrypter not found for id: {id}")),
        }
    });
    result_bytes(res)
}

#[wasm_bindgen(js_name = xipherCloseDecryptingTransformer)]
pub fn xipher_close_decrypting_transformer(id: JsValue) -> JsValue {
    let Some(id) = parse_id(&id) else {
        return err_msg("supported arguments: id (required)");
    };
    let dec = DECRYPTERS.with(|m| m.borrow_mut().remove(&id));
    let Some(dec) = dec else {
        return err_msg(format!("decrypter not found for id: {id}"));
    };
    match dec.close() {
        Ok(bytes) => ok(bytes_to_js(&bytes)),
        Err(e) => err_msg(e.to_string()),
    }
}
