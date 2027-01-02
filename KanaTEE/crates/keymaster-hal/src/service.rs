use std::collections::HashMap;
use std::ffi::c_int;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use kana_tee_client::{hex_decode, hex_encode, ClientError, KanaTeeClient};
use serde_json::{json, Value};

use crate::abi::*;
use crate::params::*;

const NONCE_LEN: usize = 12;
const CBC_IV_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AesCipher {
    Gcm,
    CbcPkcs7,
}

#[derive(Clone, Debug)]
struct Operation {
    key_id: [u8; 16],
    algorithm: u32,
    purpose: c_int,
    cipher: Option<AesCipher>,
    nonce: Option<Vec<u8>>,
    aad: Vec<u8>,
    data: Vec<u8>,
}

struct State {
    configured: bool,
    os_version: u32,
    os_patch_level: u32,
    ops: HashMap<u64, Operation>,
}

pub struct KeymasterContext {
    client: KanaTeeClient,
    state: Mutex<State>,
}

impl KeymasterContext {
    pub fn new(client: KanaTeeClient) -> Self {
        Self {
            client,
            state: Mutex::new(State {
                configured: false,
                os_version: 0,
                os_patch_level: 0,
                ops: HashMap::new(),
            }),
        }
    }

    pub fn configure(&self, params: &[OwnedParam]) -> c_int {
        let mut state = self.lock();
        if state.configured {
            return KM_ERROR_OK;
        }
        state.os_version = find_u32(params, KM_TAG_OS_VERSION).unwrap_or(0);
        state.os_patch_level = find_u32(params, KM_TAG_OS_PATCHLEVEL).unwrap_or(0);
        state.configured = true;
        KM_ERROR_OK
    }

    pub fn add_rng_entropy(&self, _data: &[u8]) -> c_int {
        KM_ERROR_OK
    }

    pub fn generate_key(
        &self,
        params: &[OwnedParam],
        key_blob: *mut KeymasterKeyBlob,
        characteristics: *mut KeymasterKeyCharacteristics,
    ) -> c_int {
        if key_blob.is_null() {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if find_u32(params, KM_TAG_KEY_SIZE).unwrap_or(256) != 256 {
            return KM_ERROR_UNSUPPORTED_KEY_SIZE;
        }
        let metadata = match self.prepare_metadata(params, KM_ORIGIN_GENERATED, None) {
            Ok(m) => m,
            Err(err) => return err,
        };
        let algorithm = match find_u32(&metadata, KM_TAG_ALGORITHM) {
            Some(v) => v,
            None => return KM_ERROR_UNSUPPORTED_ALGORITHM,
        };
        let purposes = find_all_u32(&metadata, KM_TAG_PURPOSE);
        let purpose_names = match purpose_names(&purposes) {
            Ok(names) => names,
            Err(err) => return err,
        };
        let request = json!({
            "op": "keymaster.generate",
            "algorithm": algorithm_name(algorithm),
            "purposes": purpose_names,
        });
        let response = match self.request(&request) {
            Ok(response) => response,
            Err(err) => return map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
        };
        let key_id = match parse_key_id_response(&response) {
            Ok(id) => id,
            Err(err) => return err,
        };
        let blob = encode_keyblob(&key_id, &metadata);
        unsafe { *key_blob = empty_key_blob() };
        match alloc_key_blob(&blob) {
            Ok(allocated) => unsafe { *key_blob = allocated },
            Err(err) => return err,
        }
        if !characteristics.is_null() {
            let visible = characteristics_view(&metadata);
            if let Err(err) = unsafe { write_characteristics(&visible, characteristics) } {
                unsafe { free_blob((*key_blob).key_material as *mut u8) };
                return err;
            }
        }
        KM_ERROR_OK
    }

    pub fn get_key_characteristics(
        &self,
        blob: &[u8],
        client_id: &[u8],
        app_data: &[u8],
        characteristics: *mut KeymasterKeyCharacteristics,
    ) -> c_int {
        let (_key_id, metadata) = match decode_keyblob(blob) {
            Some(value) => value,
            None => return KM_ERROR_INVALID_KEY_BLOB,
        };
        if let Err(err) = check_app_identity(&metadata, client_id, app_data) {
            return err;
        }
        let visible = characteristics_view(&metadata);
        match unsafe { write_characteristics(&visible, characteristics) } {
            Ok(()) => KM_ERROR_OK,
            Err(err) => err,
        }
    }

    pub fn import_key(
        &self,
        params: &[OwnedParam],
        key_format: c_int,
        key_data: &[u8],
        key_blob: *mut KeymasterKeyBlob,
        characteristics: *mut KeymasterKeyCharacteristics,
    ) -> c_int {
        if key_blob.is_null() {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if key_format != KM_KEY_FORMAT_RAW {
            return KM_ERROR_UNSUPPORTED_KEY_FORMAT;
        }
        let algorithm = match find_u32(params, KM_TAG_ALGORITHM) {
            Some(value @ (KM_ALGORITHM_AES | KM_ALGORITHM_HMAC)) => value,
            _ => return KM_ERROR_UNSUPPORTED_ALGORITHM,
        };
        let key_len_ok = match algorithm {
            KM_ALGORITHM_AES => matches!(key_data.len(), 16 | 24 | 32),
            KM_ALGORITHM_HMAC => matches!(key_data.len(), 16 | 24 | 32 | 64),
            _ => false,
        };
        if !key_len_ok {
            return KM_ERROR_UNSUPPORTED_KEY_SIZE;
        }
        let metadata = match self.prepare_metadata(
            params,
            KM_ORIGIN_IMPORTED,
            Some((key_data.len() * 8) as u32),
        ) {
            Ok(m) => m,
            Err(err) => return err,
        };
        let purposes = find_all_u32(&metadata, KM_TAG_PURPOSE);
        let purpose_names = match purpose_names(&purposes) {
            Ok(names) => names,
            Err(err) => return err,
        };
        let request = json!({
            "op": "keymaster.import",
            "algorithm": algorithm_name(algorithm),
            "purposes": purpose_names,
            "key_hex": hex_encode(key_data),
        });
        let response = match self.request(&request) {
            Ok(response) => response,
            Err(err) => return map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
        };
        let key_id = match parse_key_id_response(&response) {
            Ok(id) => id,
            Err(err) => return err,
        };
        let blob = encode_keyblob(&key_id, &metadata);
        unsafe { *key_blob = empty_key_blob() };
        match alloc_key_blob(&blob) {
            Ok(allocated) => unsafe { *key_blob = allocated },
            Err(err) => return err,
        }
        if !characteristics.is_null() {
            let visible = characteristics_view(&metadata);
            if let Err(err) = unsafe { write_characteristics(&visible, characteristics) } {
                unsafe { free_blob((*key_blob).key_material as *mut u8) };
                return err;
            }
        }
        KM_ERROR_OK
    }

    pub fn export_key(&self, _export_format: c_int) -> c_int {
        KM_ERROR_UNSUPPORTED_KEY_FORMAT
    }

    pub fn attest_key(&self) -> c_int {
        KM_ERROR_UNIMPLEMENTED
    }

    pub fn upgrade_key(&self, blob: &[u8]) -> Result<Vec<u8>, c_int> {
        let (key_id, mut metadata) = decode_keyblob(blob).ok_or(KM_ERROR_INVALID_KEY_BLOB)?;
        let state = self.lock();
        let os_version = state.os_version;
        let os_patch_level = state.os_patch_level;
        drop(state);
        metadata.retain(|p| p.tag != KM_TAG_OS_VERSION && p.tag != KM_TAG_OS_PATCHLEVEL);
        metadata.push(OwnedParam::u32(KM_TAG_OS_VERSION, os_version));
        metadata.push(OwnedParam::u32(KM_TAG_OS_PATCHLEVEL, os_patch_level));
        Ok(encode_keyblob(&key_id, &metadata))
    }

    pub fn delete_key(&self, blob: &[u8]) -> c_int {
        let (key_id, _metadata) = match decode_keyblob(blob) {
            Some(value) => value,
            None => return KM_ERROR_INVALID_KEY_BLOB,
        };
        let request = json!({
            "op": "keymaster.delete",
            "key_id": hex_encode(&key_id),
        });
        match self.request(&request) {
            Ok(_) => KM_ERROR_OK,
            Err(ClientError::Service(msg)) if msg.contains("not found") => KM_ERROR_OK,
            Err(err) => map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
        }
    }

    pub fn delete_all_keys(&self) -> c_int {
        match self.request(&json!({"op": "keymaster.delete_all"})) {
            Ok(_) => KM_ERROR_OK,
            Err(err) => map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
        }
    }

    pub fn begin(
        &self,
        purpose: c_int,
        blob: &[u8],
        in_params: &[OwnedParam],
        out_params: *mut KeymasterKeyParamSet,
        out_handle: *mut u64,
    ) -> c_int {
        if out_handle.is_null() || out_params.is_null() {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        let (key_id, metadata) = match decode_keyblob(blob) {
            Some(value) => value,
            None => return KM_ERROR_INVALID_KEY_BLOB,
        };
        let app_id = find_blob(in_params, KM_TAG_APPLICATION_ID).unwrap_or(&[]);
        let app_data = find_blob(in_params, KM_TAG_APPLICATION_DATA).unwrap_or(&[]);
        if let Err(err) = check_app_identity(&metadata, app_id, app_data) {
            return err;
        }
        let algorithm = match find_u32(&metadata, KM_TAG_ALGORITHM) {
            Some(v) => v,
            None => return KM_ERROR_UNSUPPORTED_ALGORITHM,
        };
        let purposes = find_all_u32(&metadata, KM_TAG_PURPOSE);
        let purpose_value = purpose as u32;
        if !purposes.contains(&purpose_value) {
            return KM_ERROR_INCOMPATIBLE_PURPOSE;
        }

        let mut out = Vec::new();
        let (cipher, nonce) = match algorithm {
            KM_ALGORITHM_AES => {
                let cipher = match aes_cipher(&metadata) {
                    Ok(cipher) => cipher,
                    Err(err) => return err,
                };
                match purpose {
                    KM_PURPOSE_ENCRYPT | KM_PURPOSE_DECRYPT => {}
                    _ => return KM_ERROR_INCOMPATIBLE_PURPOSE,
                }
                let iv_len = match cipher {
                    AesCipher::Gcm => NONCE_LEN,
                    AesCipher::CbcPkcs7 => CBC_IV_LEN,
                };
                let nonce = if purpose == KM_PURPOSE_DECRYPT {
                    let Some(provided) = find_blob(in_params, KM_TAG_NONCE) else {
                        return KM_ERROR_MISSING_NONCE;
                    };
                    if provided.len() != iv_len {
                        return KM_ERROR_INVALID_NONCE;
                    }
                    Some(provided.to_vec())
                } else if let Some(provided) = find_blob(in_params, KM_TAG_NONCE) {
                    if !find_bool(&metadata, KM_TAG_CALLER_NONCE) {
                        return KM_ERROR_CALLER_NONCE_PROHIBITED;
                    }
                    if provided.len() != iv_len {
                        return KM_ERROR_INVALID_NONCE;
                    }
                    Some(provided.to_vec())
                } else {
                    let mut generated = vec![0u8; iv_len];
                    if !fill_random(&mut generated) {
                        return KM_ERROR_UNKNOWN_ERROR;
                    }
                    out.push(OwnedParam::blob(KM_TAG_NONCE, generated.clone()));
                    Some(generated)
                };
                (Some(cipher), nonce)
            }
            KM_ALGORITHM_HMAC => {
                match purpose {
                    KM_PURPOSE_SIGN | KM_PURPOSE_VERIFY => {}
                    _ => return KM_ERROR_INCOMPATIBLE_PURPOSE,
                }
                for digest in find_all_u32(&metadata, KM_TAG_DIGEST) {
                    if digest != KM_DIGEST_NONE && digest != KM_DIGEST_SHA_2_256 {
                        return KM_ERROR_UNSUPPORTED_DIGEST;
                    }
                }
                (None, None)
            }
            _ => return KM_ERROR_UNSUPPORTED_ALGORITHM,
        };

        if out_params.is_null() && !out.is_empty() {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        let written = match write_param_set(&out) {
            Ok(set) => set,
            Err(err) => return err,
        };
        unsafe { *out_params = written };

        let mut state = self.lock();
        let mut handle = random_u64();
        while handle == 0 || state.ops.contains_key(&handle) {
            handle = random_u64();
        }
        if state.ops.len() >= 1024 {
            return KM_ERROR_TOO_MANY_OPERATIONS;
        }
        let aad = find_blob(in_params, KM_TAG_ADDITIONAL_DATA)
            .unwrap_or(&[])
            .to_vec();
        state.ops.insert(
            handle,
            Operation {
                key_id,
                algorithm,
                purpose,
                cipher,
                nonce,
                aad,
                data: Vec::new(),
            },
        );
        unsafe { *out_handle = handle };
        KM_ERROR_OK
    }

    pub fn update(
        &self,
        handle: u64,
        in_params: &[OwnedParam],
        input: &[u8],
        input_consumed: *mut usize,
        out_params: *mut KeymasterKeyParamSet,
        output: *mut KeymasterBlob,
    ) -> c_int {
        if input_consumed.is_null() || output.is_null() {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        let mut state = self.lock();
        let Some(op) = state.ops.get_mut(&handle) else {
            return KM_ERROR_INVALID_OPERATION_HANDLE;
        };
        if let Some(aad) = find_blob(in_params, KM_TAG_ADDITIONAL_DATA) {
            if !op.data.is_empty() {
                return KM_ERROR_INVALID_ARGUMENT;
            }
            op.aad.extend_from_slice(aad);
        }
        op.data.extend_from_slice(input);
        drop(state);
        unsafe {
            *input_consumed = input.len();
            *output = empty_blob();
            if !out_params.is_null() {
                *out_params = empty_param_set();
            }
        }
        KM_ERROR_OK
    }

    pub fn finish(
        &self,
        handle: u64,
        in_params: &[OwnedParam],
        input: &[u8],
        signature: &[u8],
        out_params: *mut KeymasterKeyParamSet,
        output: *mut KeymasterBlob,
    ) -> c_int {
        if output.is_null() {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        let mut state = self.lock();
        let Some(mut op) = state.ops.remove(&handle) else {
            return KM_ERROR_INVALID_OPERATION_HANDLE;
        };
        drop(state);
        if let Some(aad) = find_blob(in_params, KM_TAG_ADDITIONAL_DATA) {
            op.aad.extend_from_slice(aad);
        }
        op.data.extend_from_slice(input);
        unsafe {
            *output = empty_blob();
            if !out_params.is_null() {
                *out_params = empty_param_set();
            }
        }

        match (op.algorithm, op.purpose) {
            (KM_ALGORITHM_AES, KM_PURPOSE_ENCRYPT) => {
                let (Some(cipher), Some(nonce)) = (op.cipher, op.nonce) else {
                    return KM_ERROR_INVALID_NONCE;
                };
                let request = match cipher {
                    AesCipher::Gcm => {
                        if nonce.len() != NONCE_LEN {
                            return KM_ERROR_INVALID_NONCE;
                        }
                        json!({
                            "op": "keymaster.encrypt_raw",
                            "key_id": hex_encode(&op.key_id),
                            "nonce_hex": hex_encode(&nonce),
                            "aad_hex": hex_encode(&op.aad),
                            "plaintext_hex": hex_encode(&op.data),
                        })
                    }
                    AesCipher::CbcPkcs7 => {
                        if nonce.len() != CBC_IV_LEN {
                            return KM_ERROR_INVALID_NONCE;
                        }
                        json!({
                            "op": "keymaster.encrypt_cbc",
                            "key_id": hex_encode(&op.key_id),
                            "iv_hex": hex_encode(&nonce),
                            "plaintext_hex": hex_encode(&op.data),
                        })
                    }
                };
                let response = match self.request(&request) {
                    Ok(response) => response,
                    Err(err) => return map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
                };
                let ciphertext = match response
                    .get("ciphertext_hex")
                    .and_then(Value::as_str)
                    .and_then(|text| hex_decode(text).ok())
                {
                    Some(bytes) => bytes,
                    None => return KM_ERROR_UNKNOWN_ERROR,
                };
                match alloc_blob(&ciphertext) {
                    Ok(blob) => unsafe { *output = blob },
                    Err(err) => return err,
                }
                KM_ERROR_OK
            }
            (KM_ALGORITHM_AES, KM_PURPOSE_DECRYPT) => {
                let (Some(cipher), Some(nonce)) = (op.cipher, op.nonce) else {
                    return KM_ERROR_INVALID_NONCE;
                };
                let request = match cipher {
                    AesCipher::Gcm => {
                        if nonce.len() != NONCE_LEN {
                            return KM_ERROR_INVALID_NONCE;
                        }
                        json!({
                            "op": "keymaster.decrypt_raw",
                            "key_id": hex_encode(&op.key_id),
                            "nonce_hex": hex_encode(&nonce),
                            "aad_hex": hex_encode(&op.aad),
                            "ciphertext_hex": hex_encode(&op.data),
                        })
                    }
                    AesCipher::CbcPkcs7 => {
                        if nonce.len() != CBC_IV_LEN {
                            return KM_ERROR_INVALID_NONCE;
                        }
                        json!({
                            "op": "keymaster.decrypt_cbc",
                            "key_id": hex_encode(&op.key_id),
                            "iv_hex": hex_encode(&nonce),
                            "ciphertext_hex": hex_encode(&op.data),
                        })
                    }
                };
                match self.request(&request) {
                    Ok(response) => {
                        let plaintext = match response
                            .get("plaintext_hex")
                            .and_then(Value::as_str)
                            .and_then(|text| hex_decode(text).ok())
                        {
                            Some(bytes) => bytes,
                            None => return KM_ERROR_UNKNOWN_ERROR,
                        };
                        match alloc_blob(&plaintext) {
                            Ok(blob) => unsafe { *output = blob },
                            Err(err) => return err,
                        }
                        KM_ERROR_OK
                    }
                    Err(ClientError::Service(msg)) if msg.contains("not found") => {
                        KM_ERROR_INVALID_KEY_BLOB
                    }
                    Err(_) => KM_ERROR_VERIFICATION_FAILED,
                }
            }
            (KM_ALGORITHM_HMAC, KM_PURPOSE_SIGN) => {
                let request = json!({
                    "op": "keymaster.sign",
                    "key_id": hex_encode(&op.key_id),
                    "data_hex": hex_encode(&op.data),
                });
                let response = match self.request(&request) {
                    Ok(response) => response,
                    Err(err) => return map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
                };
                let mac = match response
                    .get("signature_hex")
                    .and_then(Value::as_str)
                    .and_then(|text| hex_decode(text).ok())
                {
                    Some(bytes) => bytes,
                    None => return KM_ERROR_UNKNOWN_ERROR,
                };
                match alloc_blob(&mac) {
                    Ok(blob) => unsafe { *output = blob },
                    Err(err) => return err,
                }
                KM_ERROR_OK
            }
            (KM_ALGORITHM_HMAC, KM_PURPOSE_VERIFY) => {
                if signature.is_empty() {
                    return KM_ERROR_VERIFICATION_FAILED;
                }
                let request = json!({
                    "op": "keymaster.verify",
                    "key_id": hex_encode(&op.key_id),
                    "data_hex": hex_encode(&op.data),
                    "signature_hex": hex_encode(signature),
                });
                match self.request(&request) {
                    Ok(response) => {
                        if response.get("valid").and_then(Value::as_bool) == Some(true) {
                            KM_ERROR_OK
                        } else {
                            KM_ERROR_VERIFICATION_FAILED
                        }
                    }
                    Err(ClientError::Service(msg)) if msg.contains("not found") => {
                        KM_ERROR_INVALID_KEY_BLOB
                    }
                    Err(err) => map_client_error(err, KM_ERROR_UNKNOWN_ERROR),
                }
            }
            (_algorithm, _purpose) => KM_ERROR_INCOMPATIBLE_PURPOSE,
        }
    }

    pub fn abort(&self, handle: u64) -> c_int {
        let mut state = self.lock();
        if state.ops.remove(&handle).is_some() {
            KM_ERROR_OK
        } else {
            KM_ERROR_INVALID_OPERATION_HANDLE
        }
    }

    fn prepare_metadata(
        &self,
        params: &[OwnedParam],
        origin: u32,
        key_size_override: Option<u32>,
    ) -> Result<Vec<OwnedParam>, c_int> {
        let algorithm = find_u32(params, KM_TAG_ALGORITHM).ok_or(KM_ERROR_UNSUPPORTED_ALGORITHM)?;
        let purposes = find_all_u32(params, KM_TAG_PURPOSE);
        purpose_names(&purposes)?;
        let key_size = key_size_override
            .or_else(|| find_u32(params, KM_TAG_KEY_SIZE))
            .unwrap_or(256);
        if algorithm == KM_ALGORITHM_AES {
            if !matches!(key_size, 128 | 192 | 256) {
                return Err(KM_ERROR_UNSUPPORTED_KEY_SIZE);
            }
            aes_cipher(params)?;
            if let Some(mac) = find_u32(params, KM_TAG_MIN_MAC_LENGTH) {
                if mac != 128 && mac != 96 && mac != 64 {
                    return Err(KM_ERROR_UNSUPPORTED_MAC_LENGTH);
                }
            }
        } else if algorithm == KM_ALGORITHM_HMAC {
            if !matches!(key_size, 128 | 192 | 256 | 512) {
                return Err(KM_ERROR_UNSUPPORTED_KEY_SIZE);
            }
            if find_all_u32(params, KM_TAG_DIGEST)
                .into_iter()
                .any(|d| d != KM_DIGEST_NONE && d != KM_DIGEST_SHA_2_256)
            {
                return Err(KM_ERROR_UNSUPPORTED_DIGEST);
            }
        } else {
            return Err(KM_ERROR_UNSUPPORTED_ALGORITHM);
        }

        let mut metadata: Vec<OwnedParam> = params
            .iter()
            .filter(|p| {
                !matches!(
                    p.tag,
                    KM_TAG_ORIGIN
                        | KM_TAG_CREATION_DATETIME
                        | KM_TAG_OS_VERSION
                        | KM_TAG_OS_PATCHLEVEL
                        | KM_TAG_KEY_SIZE
                        | KM_TAG_BLOB_USAGE_REQUIREMENTS
                )
            })
            .cloned()
            .collect();
        let state = self.lock();
        let os_version = state.os_version;
        let os_patch_level = state.os_patch_level;
        drop(state);
        metadata.push(OwnedParam::u32(KM_TAG_KEY_SIZE, key_size));
        metadata.push(OwnedParam::u32(KM_TAG_ORIGIN, origin));
        metadata.push(OwnedParam::u64(KM_TAG_CREATION_DATETIME, now_millis()));
        metadata.push(OwnedParam::u32(KM_TAG_OS_VERSION, os_version));
        metadata.push(OwnedParam::u32(KM_TAG_OS_PATCHLEVEL, os_patch_level));
        metadata.push(OwnedParam::u32(
            KM_TAG_BLOB_USAGE_REQUIREMENTS,
            0, /* KM_BLOB_STANDALONE */
        ));
        Ok(metadata)
    }

    pub fn password_hwkey(
        &self,
        mode: c_int,
        password: &[u8],
        salt: &[u8],
        data: &[u8],
        iv: &[u8],
        aad: &[u8],
        out: &mut [u8],
        tag: &mut [u8],
        out_tag: &mut [u8],
    ) -> c_int {
        if out.len() != data.len() || tag.len() != 16 || out_tag.len() != 16 {
            return KM_ERROR_INVALID_ARGUMENT;
        }
        let salt = if salt.len() >= 16 { &salt[..16] } else { salt };
        let iv = if iv.len() >= 12 { &iv[..12] } else { iv };
        let aad = if aad.len() >= 16 { &aad[..16] } else { aad };
        let request = match mode {
            1 => json!({
                "op": "keymaster.password_hwkey_encrypt",
                "password_hex": hex_encode(password),
                "salt_hex": hex_encode(salt),
                "nonce_hex": hex_encode(iv),
                "aad_hex": hex_encode(aad),
                "plaintext_hex": hex_encode(data),
            }),
            0 => json!({
                "op": "keymaster.password_hwkey_decrypt",
                "password_hex": hex_encode(password),
                "salt_hex": hex_encode(salt),
                "nonce_hex": hex_encode(iv),
                "aad_hex": hex_encode(aad),
                "ciphertext_hex": hex_encode(data),
                "tag_hex": hex_encode(&tag[..16]),
            }),
            _ => return KM_ERROR_UNIMPLEMENTED,
        };
        let response = match self.request(&request) {
            Ok(response) => response,
            Err(err) => {
                return match err {
                    ClientError::Service(msg)
                        if mode == 0
                            && (msg.contains("crypto error")
                                || msg.contains("authentication")
                                || msg.contains("decrypt")) =>
                    {
                        KM_ERROR_VERIFICATION_FAILED
                    }
                    ClientError::Service(msg) if msg.contains("invalid input") => {
                        KM_ERROR_INVALID_ARGUMENT
                    }
                    ClientError::Service(msg) if msg.contains("not found") => {
                        KM_ERROR_INVALID_KEY_BLOB
                    }
                    ClientError::Service(msg) if msg.contains("unsupported") => {
                        KM_ERROR_UNIMPLEMENTED
                    }
                    _ => KM_ERROR_UNKNOWN_ERROR,
                };
            }
        };
        if mode == 1 {
            let Some(ciphertext) = response
                .get("ciphertext_hex")
                .and_then(Value::as_str)
                .and_then(|text| hex_decode(text).ok())
            else {
                return KM_ERROR_UNKNOWN_ERROR;
            };
            let Some(tag_bytes) = response
                .get("tag_hex")
                .and_then(Value::as_str)
                .and_then(|text| hex_decode(text).ok())
            else {
                return KM_ERROR_UNKNOWN_ERROR;
            };
            if ciphertext.len() != data.len() || tag_bytes.len() != 16 {
                return KM_ERROR_UNKNOWN_ERROR;
            }
            out.copy_from_slice(&ciphertext);
            tag.copy_from_slice(&tag_bytes);
            out_tag.fill(0);
            KM_ERROR_OK
        } else {
            let Some(plaintext) = response
                .get("plaintext_hex")
                .and_then(Value::as_str)
                .and_then(|text| hex_decode(text).ok())
            else {
                return KM_ERROR_UNKNOWN_ERROR;
            };
            if plaintext.len() != data.len() {
                return KM_ERROR_VERIFICATION_FAILED;
            }
            out.copy_from_slice(&plaintext);
            out_tag.fill(0);
            KM_ERROR_OK
        }
    }

    fn request(&self, request: &Value) -> Result<Value, ClientError> {
        self.client.request(request)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn aes_cipher(metadata: &[OwnedParam]) -> Result<AesCipher, c_int> {
    let modes = find_all_u32(metadata, KM_TAG_BLOCK_MODE);
    let paddings = find_all_u32(metadata, KM_TAG_PADDING);
    if modes.contains(&KM_MODE_GCM) {
        if paddings.iter().any(|pad| *pad != KM_PAD_NONE) {
            return Err(KM_ERROR_UNSUPPORTED_PADDING_MODE);
        }
        Ok(AesCipher::Gcm)
    } else if modes.contains(&KM_MODE_CBC) {
        if paddings.iter().any(|pad| *pad != KM_PAD_PKCS7) {
            return Err(KM_ERROR_UNSUPPORTED_PADDING_MODE);
        }
        Ok(AesCipher::CbcPkcs7)
    } else {
        Err(KM_ERROR_UNSUPPORTED_BLOCK_MODE)
    }
}

fn characteristics_view(metadata: &[OwnedParam]) -> Vec<OwnedParam> {
    metadata
        .iter()
        .filter(|p| {
            !matches!(
                p.tag,
                KM_TAG_APPLICATION_ID
                    | KM_TAG_APPLICATION_DATA
                    | KM_TAG_ROOT_OF_TRUST
                    | KM_TAG_AUTH_TOKEN
                    | KM_TAG_NONCE
                    | KM_TAG_ASSOCIATED_DATA
            )
        })
        .cloned()
        .collect()
}

fn check_app_identity(
    metadata: &[OwnedParam],
    client_id: &[u8],
    app_data: &[u8],
) -> Result<(), c_int> {
    if let Some(expected) = find_blob(metadata, KM_TAG_APPLICATION_ID) {
        if expected != client_id {
            return Err(KM_ERROR_INVALID_KEY_BLOB);
        }
    }
    if let Some(expected) = find_blob(metadata, KM_TAG_APPLICATION_DATA) {
        if expected != app_data {
            return Err(KM_ERROR_INVALID_KEY_BLOB);
        }
    }
    Ok(())
}

fn algorithm_name(algorithm: u32) -> &'static str {
    match algorithm {
        KM_ALGORITHM_AES => "aes256gcm",
        KM_ALGORITHM_HMAC => "hmacsha256",
        _ => "",
    }
}

fn purpose_names(purposes: &[u32]) -> Result<Vec<&'static str>, c_int> {
    if purposes.is_empty() {
        return Err(KM_ERROR_UNSUPPORTED_PURPOSE);
    }
    purposes
        .iter()
        .map(|purpose| match *purpose {
            0 => Ok("encrypt"),
            1 => Ok("decrypt"),
            2 => Ok("sign"),
            3 => Ok("verify"),
            _ => Err(KM_ERROR_UNSUPPORTED_PURPOSE),
        })
        .collect()
}

fn parse_key_id_response(response: &Value) -> Result<[u8; 16], c_int> {
    let text = response
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or(KM_ERROR_UNKNOWN_ERROR)?;
    let bytes = hex_decode(text).map_err(|_| KM_ERROR_UNKNOWN_ERROR)?;
    bytes.try_into().map_err(|_| KM_ERROR_UNKNOWN_ERROR)
}

fn map_client_error(err: ClientError, fallback: c_int) -> c_int {
    match err {
        ClientError::Service(msg) => {
            if msg.contains("not found") {
                KM_ERROR_INVALID_KEY_BLOB
            } else if msg.contains("not authorized") {
                KM_ERROR_INCOMPATIBLE_PURPOSE
            } else if msg.contains("invalid input") {
                KM_ERROR_INVALID_ARGUMENT
            } else if msg.contains("unsupported") {
                KM_ERROR_UNSUPPORTED_ALGORITHM
            } else {
                fallback
            }
        }
        _ => fallback,
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

extern "C" {
    fn getrandom(buf: *mut libc::c_void, buflen: usize, flags: u32) -> isize;
}

fn fill_random(out: &mut [u8]) -> bool {
    unsafe { getrandom(out.as_mut_ptr() as *mut libc::c_void, out.len(), 0) == out.len() as isize }
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if !fill_random(&mut bytes) {
        return now_millis().wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    u64::from_le_bytes(bytes)
}
