use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::KanaError;
use crate::gatekeeper::GateKeeperService;
use crate::hat::{HatService, HwAuthToken, PasswordHandle};
use crate::hex;
use crate::keymaster::{KeyAlgorithm, KeyId, KeyParams, KeyPurpose, KeymasterService};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Transport-agnostic JSON API. A Unix-socket, Binder or HIDL transport only
/// needs to hand parsed JSON objects to [`KanaTeeApi::handle`].
pub struct KanaTeeApi {
    gatekeeper: Arc<dyn GateKeeperService>,
    keymaster: Arc<dyn KeymasterService>,
    hat: Arc<dyn HatService>,
}

impl KanaTeeApi {
    pub fn new(
        gatekeeper: Arc<dyn GateKeeperService>,
        keymaster: Arc<dyn KeymasterService>,
        hat: Arc<dyn HatService>,
    ) -> Self {
        Self {
            gatekeeper,
            keymaster,
            hat,
        }
    }

    pub fn handle(&self, request: &Value) -> Value {
        match self.dispatch(request) {
            Ok(mut value) => {
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("ok".into(), Value::Bool(true));
                }
                value
            }
            Err(err) => json!({ "ok": false, "error": err.to_string() }),
        }
    }

    fn dispatch(&self, request: &Value) -> Result<Value, KanaError> {
        let op = request
            .get("op")
            .and_then(Value::as_str)
            .ok_or(KanaError::InvalidInput("missing op"))?;
        match op {
            "ping" => Ok(json!({
                "service": "kana-tee",
                "version": VERSION,
            })),
            "gatekeeper.enroll" => self.gatekeeper_enroll(request),
            "gatekeeper.verify" => self.gatekeeper_verify(request),
            "gatekeeper.delete_user" => self.gatekeeper_delete_user(request),
            "gatekeeper.delete_all" => self.gatekeeper_delete_all(request),
            "keymaster.generate" => self.keymaster_generate(request),
            "keymaster.delete" => self.keymaster_delete(request),
            "keymaster.encrypt" => self.keymaster_encrypt(request),
            "keymaster.decrypt" => self.keymaster_decrypt(request),
            "keymaster.sign" => self.keymaster_sign(request),
            "keymaster.verify" => self.keymaster_verify(request),
            "keymaster.encrypt_raw" => self.keymaster_encrypt_raw(request),
            "keymaster.decrypt_raw" => self.keymaster_decrypt_raw(request),
            "keymaster.encrypt_cbc" => self.keymaster_encrypt_cbc(request),
            "keymaster.decrypt_cbc" => self.keymaster_decrypt_cbc(request),
            "keymaster.import" => self.keymaster_import(request),
            "keymaster.delete_all" => self.keymaster_delete_all(request),
            "keymaster.password_hwkey_encrypt" => self.keymaster_password_hwkey_encrypt(request),
            "keymaster.password_hwkey_decrypt" => self.keymaster_password_hwkey_decrypt(request),
            "hat.issue" => self.hat_issue(request),
            "hat.verify" => self.hat_verify(request),
            "hat.resign" => self.hat_resign(request),
            _ => Err(KanaError::Unsupported("unknown op")),
        }
    }

    fn gatekeeper_enroll(&self, request: &Value) -> Result<Value, KanaError> {
        let uid = optional_u64(request, "uid")?.unwrap_or(0) as u32;
        let password = hex::decode(required_str(request, "password_hex")?)?;

        let current_handle;
        let current_password;
        let current = match (
            request.get("current_handle_hex").and_then(Value::as_str),
            request.get("current_password_hex").and_then(Value::as_str),
        ) {
            (Some(handle_hex), Some(password_hex)) => {
                let bytes = hex::decode(handle_hex)?;
                current_handle = PasswordHandle::from_bytes(&bytes)?;
                current_password = hex::decode(password_hex)?;
                Some((&current_handle, current_password.as_slice()))
            }
            _ => None,
        };

        let handle = self.gatekeeper.enroll(uid, current, &password)?;
        Ok(json!({ "handle_hex": hex::encode(&handle.to_bytes()) }))
    }

    fn gatekeeper_verify(&self, request: &Value) -> Result<Value, KanaError> {
        let uid = optional_u64(request, "uid")?.unwrap_or(0) as u32;
        let challenge = optional_u64(request, "challenge")?.unwrap_or(0);
        let handle_bytes = hex::decode(required_str(request, "handle_hex")?)?;
        let handle = PasswordHandle::from_bytes(&handle_bytes)?;
        let password = hex::decode(required_str(request, "password_hex")?)?;

        let outcome = self.gatekeeper.verify(uid, challenge, &handle, &password)?;
        Ok(json!({
            "token_hex": hex::encode(&outcome.token.to_bytes()),
            "request_reenroll": outcome.request_reenroll,
        }))
    }

    fn gatekeeper_delete_user(&self, request: &Value) -> Result<Value, KanaError> {
        let uid = optional_u64(request, "uid")?.unwrap_or(0) as u32;
        self.gatekeeper.delete_user(uid)?;
        Ok(json!({}))
    }

    fn gatekeeper_delete_all(&self, _request: &Value) -> Result<Value, KanaError> {
        self.gatekeeper.delete_all_users()?;
        Ok(json!({}))
    }

    fn keymaster_generate(&self, request: &Value) -> Result<Value, KanaError> {
        let params = parse_key_params(request)?;
        let id = self.keymaster.generate_key(&params)?;
        Ok(json!({ "key_id": hex::encode(&id) }))
    }

    fn keymaster_delete(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        self.keymaster.delete_key(&id)?;
        Ok(json!({}))
    }

    fn keymaster_encrypt(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let aad = optional_hex(request, "aad_hex")?;
        let plaintext = hex::decode(required_str(request, "plaintext_hex")?)?;
        let ciphertext = self.keymaster.encrypt(&id, &aad, &plaintext)?;
        Ok(json!({ "ciphertext_hex": hex::encode(&ciphertext) }))
    }

    fn keymaster_decrypt(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let aad = optional_hex(request, "aad_hex")?;
        let ciphertext = hex::decode(required_str(request, "ciphertext_hex")?)?;
        let plaintext = self.keymaster.decrypt(&id, &aad, &ciphertext)?;
        Ok(json!({ "plaintext_hex": hex::encode(&plaintext) }))
    }

    fn keymaster_sign(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let data = hex::decode(required_str(request, "data_hex")?)?;
        let signature = self.keymaster.sign(&id, &data)?;
        Ok(json!({ "signature_hex": hex::encode(&signature) }))
    }

    fn keymaster_verify(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let data = hex::decode(required_str(request, "data_hex")?)?;
        let signature = hex::decode(required_str(request, "signature_hex")?)?;
        let valid = self.keymaster.verify(&id, &data, &signature)?;
        Ok(json!({ "valid": valid }))
    }

    fn keymaster_encrypt_raw(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let nonce = hex::decode(required_str(request, "nonce_hex")?)?;
        let aad = optional_hex(request, "aad_hex")?;
        let plaintext = hex::decode(required_str(request, "plaintext_hex")?)?;
        let ciphertext = self
            .keymaster
            .encrypt_with_nonce(&id, &nonce, &aad, &plaintext)?;
        Ok(json!({ "ciphertext_hex": hex::encode(&ciphertext) }))
    }

    fn keymaster_decrypt_raw(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let nonce = hex::decode(required_str(request, "nonce_hex")?)?;
        let aad = optional_hex(request, "aad_hex")?;
        let ciphertext = hex::decode(required_str(request, "ciphertext_hex")?)?;
        let plaintext = self
            .keymaster
            .decrypt_with_nonce(&id, &nonce, &aad, &ciphertext)?;
        Ok(json!({ "plaintext_hex": hex::encode(&plaintext) }))
    }

    fn keymaster_encrypt_cbc(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let iv = hex::decode(required_str(request, "iv_hex")?)?;
        let plaintext = hex::decode(required_str(request, "plaintext_hex")?)?;
        let ciphertext = self.keymaster.encrypt_cbc(&id, &iv, &plaintext)?;
        Ok(json!({ "ciphertext_hex": hex::encode(&ciphertext) }))
    }

    fn keymaster_decrypt_cbc(&self, request: &Value) -> Result<Value, KanaError> {
        let id = parse_key_id(request)?;
        let iv = hex::decode(required_str(request, "iv_hex")?)?;
        let ciphertext = hex::decode(required_str(request, "ciphertext_hex")?)?;
        let plaintext = self.keymaster.decrypt_cbc(&id, &iv, &ciphertext)?;
        Ok(json!({ "plaintext_hex": hex::encode(&plaintext) }))
    }

    fn keymaster_import(&self, request: &Value) -> Result<Value, KanaError> {
        let params = parse_key_params(request)?;
        let material = hex::decode(required_str(request, "key_hex")?)?;
        let id = self.keymaster.import_key(&params, &material)?;
        Ok(json!({ "key_id": hex::encode(&id) }))
    }

    fn keymaster_delete_all(&self, _request: &Value) -> Result<Value, KanaError> {
        self.keymaster.delete_all_keys()?;
        Ok(json!({}))
    }

    fn keymaster_password_hwkey_encrypt(&self, request: &Value) -> Result<Value, KanaError> {
        let password = hex::decode(required_str(request, "password_hex")?)?;
        let salt = hex::decode(required_str(request, "salt_hex")?)?;
        let nonce = hex::decode(required_str(request, "nonce_hex")?)?;
        let aad = hex::decode(required_str(request, "aad_hex")?)?;
        let plaintext = hex::decode(required_str(request, "plaintext_hex")?)?;
        let (ciphertext, tag) = self
            .keymaster
            .password_hwkey_encrypt(&password, &salt, &nonce, &aad, &plaintext)?;
        Ok(json!({
            "ciphertext_hex": hex::encode(&ciphertext),
            "tag_hex": hex::encode(&tag),
        }))
    }

    fn keymaster_password_hwkey_decrypt(&self, request: &Value) -> Result<Value, KanaError> {
        let password = hex::decode(required_str(request, "password_hex")?)?;
        let salt = hex::decode(required_str(request, "salt_hex")?)?;
        let nonce = hex::decode(required_str(request, "nonce_hex")?)?;
        let aad = hex::decode(required_str(request, "aad_hex")?)?;
        let ciphertext = hex::decode(required_str(request, "ciphertext_hex")?)?;
        let tag = hex::decode(required_str(request, "tag_hex")?)?;
        let plaintext = self
            .keymaster
            .password_hwkey_decrypt(&password, &salt, &nonce, &aad, &ciphertext, &tag)?;
        Ok(json!({ "plaintext_hex": hex::encode(&plaintext) }))
    }

    fn hat_issue(&self, request: &Value) -> Result<Value, KanaError> {
        let authenticator_type = optional_u64(request, "authenticator_type")?.unwrap_or(2) as u32;
        let challenge = optional_u64(request, "challenge")?.unwrap_or(0);
        let user_id = optional_u64(request, "user_id")?.unwrap_or(0);
        let authenticator_id = optional_u64(request, "authenticator_id")?.unwrap_or(0);
        let timestamp_ms = optional_u64(request, "timestamp_ms")?.unwrap_or(0);
        let token = self.hat.issue(
            authenticator_type,
            challenge,
            user_id,
            authenticator_id,
            timestamp_ms,
        )?;
        Ok(json!({ "token_hex": hex::encode(&token.to_bytes()) }))
    }

    fn hat_verify(&self, request: &Value) -> Result<Value, KanaError> {
        let token = parse_hat_token(request)?;
        let valid = self.hat.verify(&token)?;
        Ok(json!({ "valid": valid }))
    }

    fn hat_resign(&self, request: &Value) -> Result<Value, KanaError> {
        let token = parse_hat_token(request)?;
        let resigned = self.hat.resign(&token)?;
        Ok(json!({ "token_hex": hex::encode(&resigned.to_bytes()) }))
    }
}

fn parse_hat_token(request: &Value) -> Result<HwAuthToken, KanaError> {
    let bytes = hex::decode(required_str(request, "token_hex")?)?;
    HwAuthToken::from_bytes(&bytes)
}

fn parse_key_params(request: &Value) -> Result<KeyParams, KanaError> {
    let algorithm = match required_str(request, "algorithm")? {
        "aes256gcm" | "aes-256-gcm" => KeyAlgorithm::Aes256Gcm,
        "hmacsha256" | "hmac-sha256" => KeyAlgorithm::HmacSha256,
        _ => return Err(KanaError::InvalidInput("unknown algorithm")),
    };
    let purposes = request
        .get("purposes")
        .and_then(Value::as_array)
        .ok_or(KanaError::InvalidInput("missing purposes array"))?
        .iter()
        .map(|value| match value.as_str() {
            Some("encrypt") => Ok(KeyPurpose::Encrypt),
            Some("decrypt") => Ok(KeyPurpose::Decrypt),
            Some("sign") => Ok(KeyPurpose::Sign),
            Some("verify") => Ok(KeyPurpose::Verify),
            _ => Err(KanaError::InvalidInput("unknown key purpose")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(KeyParams {
        algorithm,
        purposes,
    })
}

fn required_str<'a>(request: &'a Value, key: &'static str) -> Result<&'a str, KanaError> {
    request
        .get(key)
        .and_then(Value::as_str)
        .ok_or(KanaError::InvalidInput("missing string field"))
}

fn optional_u64(request: &Value, key: &'static str) -> Result<Option<u64>, KanaError> {
    match request.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or(KanaError::InvalidInput("field must be an unsigned integer")),
    }
}

fn optional_hex(request: &Value, key: &'static str) -> Result<Vec<u8>, KanaError> {
    match request.get(key).and_then(Value::as_str) {
        Some(text) => hex::decode(text),
        None => Ok(Vec::new()),
    }
}

fn parse_key_id(request: &Value) -> Result<KeyId, KanaError> {
    let bytes = hex::decode(required_str(request, "key_id")?)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| KanaError::InvalidInput("key_id must be 16 bytes"))
}
