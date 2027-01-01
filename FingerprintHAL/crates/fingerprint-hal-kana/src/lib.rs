//! KanaTEE HAT authority adapter for the fingerprint HAL.
//!
//! Uses KanaTEE's newline-JSON control socket to verify enrollment HAT tokens
//! and re-sign authentication tokens with the shared KanaTEE HAT key.

use fingerprint_hal_core::{HalError, HatAuthority, HwAuthToken};
use kana_tee_client::{hex_decode, hex_encode, ClientError, KanaTeeClient};
use serde_json::{json, Value};

pub struct KanaTeeHat {
    client: KanaTeeClient,
}

impl KanaTeeHat {
    pub fn new(client: KanaTeeClient) -> Self {
        Self { client }
    }

    pub fn from_env() -> Self {
        Self::new(KanaTeeClient::from_env())
    }

    fn request(&self, request: &Value) -> Result<Value, HalError> {
        self.client.request(request).map_err(|err| match err {
            ClientError::Io(io) => HalError::Io(io.to_string()),
            ClientError::Protocol(msg) => HalError::Backend(msg),
            ClientError::Service(msg) => HalError::Backend(msg),
        })
    }
}

impl HatAuthority for KanaTeeHat {
    fn verify(&self, token: &HwAuthToken) -> Result<bool, HalError> {
        let response = self.request(&json!({
            "op": "hat.verify",
            "token_hex": hex_encode(token.as_bytes()),
        }))?;
        Ok(response
            .get("valid")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn resign(&self, token: &HwAuthToken) -> Result<HwAuthToken, HalError> {
        let response = self.request(&json!({
            "op": "hat.resign",
            "token_hex": hex_encode(token.as_bytes()),
        }))?;
        let token_hex = response
            .get("token_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| HalError::Backend("KanaTEE did not return token_hex".into()))?;
        let bytes = hex_decode(token_hex)
            .map_err(|err| HalError::Backend(format!("invalid token_hex: {err}")))?;
        HwAuthToken::from_bytes(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn verifies_and_resigns_through_kana_client() {
        let dir = std::env::temp_dir().join(format!("fp-kana-hat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let request: Value = serde_json::from_str(line.trim()).unwrap();
                let response = match request["op"].as_str().unwrap() {
                    "hat.verify" => json!({"ok": true, "valid": true}),
                    "hat.resign" => json!({
                        "ok": true,
                        "token_hex": request["token_hex"].as_str().unwrap(),
                    }),
                    _ => json!({"ok": false, "error": "unexpected op"}),
                };
                serde_json::to_writer(&mut stream, &response).unwrap();
                stream.write_all(b"\n").unwrap();
            }
        });

        let authority = KanaTeeHat::new(KanaTeeClient::new(&socket));
        let token = HwAuthToken::signed(7, 0, 11, 2, 100, [0x5a; 32]);
        assert!(authority.verify(&token).unwrap());
        assert_eq!(authority.resign(&token).unwrap(), token);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
