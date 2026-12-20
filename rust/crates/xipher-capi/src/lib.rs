use libc::{c_char, c_int};
use std::ffi::{CStr, CString};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use xipher_runtime as rt;

type FfiResult = std::result::Result<String, String>;

unsafe fn set_c_string(out: *mut *mut c_char, out_len: *mut c_int, value: &str) {
    if out.is_null() {
        if !out_len.is_null() {
            unsafe { *out_len = 0 };
        }
        return;
    }
    let c = CString::new(value).unwrap_or_else(|_| CString::new("").expect("empty CString"));
    let len = c.as_bytes().len();
    let ptr = unsafe { libc::malloc(len + 1) } as *mut u8;
    if ptr.is_null() {
        unsafe {
            *out = ptr::null_mut();
            if !out_len.is_null() {
                *out_len = 0;
            }
        }
        return;
    }
    unsafe {
        ptr::copy_nonoverlapping(c.as_ptr() as *const u8, ptr, len);
        *ptr.add(len) = 0;
        *out = ptr as *mut c_char;
        if !out_len.is_null() {
            *out_len = len as c_int;
        }
    }
}

unsafe fn clear_output(out: *mut *mut c_char, out_len: *mut c_int) {
    unsafe {
        if !out.is_null() {
            *out = ptr::null_mut();
        }
        if !out_len.is_null() {
            *out_len = 0;
        }
    }
}

unsafe fn finish_ffi(
    result: std::result::Result<FfiResult, Box<dyn std::any::Any + Send>>,
    out: *mut *mut c_char,
    out_len: *mut c_int,
    err_message: *mut *mut c_char,
    err_length: *mut c_int,
) {
    unsafe {
        match result {
            Ok(Ok(value)) => {
                clear_output(err_message, err_length);
                set_c_string(out, out_len, &value);
            }
            Ok(Err(err)) => {
                clear_output(out, out_len);
                set_c_string(err_message, err_length, &err);
            }
            Err(_) => {
                clear_output(out, out_len);
                set_c_string(err_message, err_length, "xipher: panic");
            }
        }
    }
}

unsafe fn cstr_to_string(p: *const c_char) -> std::result::Result<String, String> {
    if p.is_null() {
        return Err("xipher: nil string argument".into());
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map(|s| s.to_string())
        .map_err(|e| e.to_string())
}

/// Generate a new secret key.
///
/// # Safety
///
/// All output pointers must be null or valid pointers to writable memory. The
/// returned `secret_key` and `err_message` strings are allocated with `malloc`
/// and must be freed by the C caller with `free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn XipherNewSecretKey(
    secret_key: *mut *mut c_char,
    secret_key_length: *mut c_int,
    err_message: *mut *mut c_char,
    err_length: *mut c_int,
) {
    let result = catch_unwind(AssertUnwindSafe(|| -> FfiResult {
        xipher::SecretKey::new()
            .and_then(|sk| sk.try_to_string())
            .map_err(|e| e.to_string())
    }));
    unsafe {
        finish_ffi(
            result,
            secret_key,
            secret_key_length,
            err_message,
            err_length,
        )
    };
}

/// Derive a public key from a secret key, password, or key reference.
///
/// # Safety
///
/// `secret_key_or_password` must be a valid NUL-terminated C string. All output
/// pointers must be null or valid pointers to writable memory. Returned strings
/// are allocated with `malloc` and must be freed by the C caller with `free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn XipherGetPublicKey(
    secret_key_or_password: *const c_char,
    quantum_safe: c_int,
    public_key: *mut *mut c_char,
    public_key_length: *mut c_int,
    err_message: *mut *mut c_char,
    err_length: *mut c_int,
) {
    let result = catch_unwind(AssertUnwindSafe(|| -> FfiResult {
        let key = unsafe { cstr_to_string(secret_key_or_password) }?;
        let (pk, _) = rt::get_public_key(&key, quantum_safe != 0).map_err(|e| e.to_string())?;
        Ok(pk)
    }));
    unsafe {
        finish_ffi(
            result,
            public_key,
            public_key_length,
            err_message,
            err_length,
        )
    };
}

/// Encrypt data with a public key, secret key, password, or key reference.
///
/// # Safety
///
/// `key_or_password` and `data` must be valid NUL-terminated C strings. All
/// output pointers must be null or valid pointers to writable memory. Returned
/// strings are allocated with `malloc` and must be freed by the C caller with
/// `free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn XipherEncryptData(
    key_or_password: *const c_char,
    data: *const c_char,
    cipher_text: *mut *mut c_char,
    cipher_text_length: *mut c_int,
    err_message: *mut *mut c_char,
    err_length: *mut c_int,
) {
    let result = catch_unwind(AssertUnwindSafe(|| -> FfiResult {
        let key = unsafe { cstr_to_string(key_or_password) }?;
        if data.is_null() {
            return Err("xipher: nil data argument".to_string());
        }
        let data_bytes = unsafe { CStr::from_ptr(data) }.to_bytes().to_vec();
        let key = rt::resolve_key_for_encryption(&key).map_err(|e| e.to_string())?;
        rt::encrypt_data_only(&key, &data_bytes, true).map_err(|e| e.to_string())
    }));
    unsafe {
        finish_ffi(
            result,
            cipher_text,
            cipher_text_length,
            err_message,
            err_length,
        )
    };
}

/// Decrypt ciphertext with a secret key or password.
///
/// # Safety
///
/// `secret_key_or_password` and `cipher_text` must be valid NUL-terminated C
/// strings. All output pointers must be null or valid pointers to writable
/// memory. Returned strings are allocated with `malloc` and must be freed by
/// the C caller with `free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn XipherDecryptData(
    secret_key_or_password: *const c_char,
    cipher_text: *const c_char,
    data: *mut *mut c_char,
    data_length: *mut c_int,
    err_message: *mut *mut c_char,
    err_length: *mut c_int,
) {
    let result = catch_unwind(AssertUnwindSafe(|| -> FfiResult {
        let key = unsafe { cstr_to_string(secret_key_or_password) }?;
        let ct = unsafe { cstr_to_string(cipher_text) }?;
        let pt = rt::decrypt_data(&key, &ct).map_err(|e| e.to_string())?;
        String::from_utf8(pt).map_err(|e| e.to_string())
    }));
    unsafe { finish_ffi(result, data, data_length, err_message, err_length) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_roundtrip() {
        unsafe {
            let mut sk: *mut c_char = ptr::null_mut();
            let mut sk_len = 0;
            let mut err: *mut c_char = ptr::null_mut();
            let mut err_len = 0;
            XipherNewSecretKey(&mut sk, &mut sk_len, &mut err, &mut err_len);
            assert!(!sk.is_null());
            let sk_str = CStr::from_ptr(sk).to_str().unwrap().to_string();
            assert_eq!(sk_str.len(), sk_len as usize);
            libc::free(sk as *mut libc::c_void);

            let sk_c = CString::new(sk_str).unwrap();
            let mut pk: *mut c_char = ptr::null_mut();
            let mut pk_len = 0;
            XipherGetPublicKey(
                sk_c.as_ptr(),
                0,
                &mut pk,
                &mut pk_len,
                &mut err,
                &mut err_len,
            );
            assert!(!pk.is_null());
            let pk_str = CStr::from_ptr(pk).to_str().unwrap().to_string();
            libc::free(pk as *mut libc::c_void);

            let pk_c = CString::new(pk_str).unwrap();
            let data = CString::new("hello c api").unwrap();
            let mut ct: *mut c_char = ptr::null_mut();
            let mut ct_len = 0;
            XipherEncryptData(
                pk_c.as_ptr(),
                data.as_ptr(),
                &mut ct,
                &mut ct_len,
                &mut err,
                &mut err_len,
            );
            assert!(!ct.is_null());
            let ct_str = CStr::from_ptr(ct).to_str().unwrap().to_string();
            libc::free(ct as *mut libc::c_void);

            let ct_c = CString::new(ct_str).unwrap();
            let mut pt: *mut c_char = ptr::null_mut();
            let mut pt_len = 0;
            XipherDecryptData(
                sk_c.as_ptr(),
                ct_c.as_ptr(),
                &mut pt,
                &mut pt_len,
                &mut err,
                &mut err_len,
            );
            assert!(!pt.is_null());
            let pt_str = CStr::from_ptr(pt).to_str().unwrap().to_string();
            assert_eq!(pt_str, "hello c api");
            libc::free(pt as *mut libc::c_void);
        }
    }
}
