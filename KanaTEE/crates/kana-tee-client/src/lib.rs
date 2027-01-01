//! Thin client for `kanateed`'s newline-delimited JSON control socket.
//!
//! Native HAL shims use this crate so the wire protocol stays in one place.

use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

pub const DEFAULT_SOCKET: &str = "/data/vendor/kana-tee/control.sock";

#[derive(Debug)]
pub enum ClientError {
    Io(std::io::Error),
    Protocol(String),
    Service(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(err) => write!(f, "socket io error: {err}"),
            ClientError::Protocol(msg) => write!(f, "protocol error: {msg}"),
            ClientError::Service(msg) => write!(f, "service error: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(err: std::io::Error) -> Self {
        ClientError::Io(err)
    }
}

/// One request/response exchange with `kanateed`.
#[derive(Clone, Debug)]
pub struct KanaTeeClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl KanaTeeClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Uses `KANATEE_SOCKET` when set, otherwise the default vendor path.
    pub fn from_env() -> Self {
        let path = std::env::var_os("KANATEE_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
        Self::new(path)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn request(&self, request: &Value) -> Result<Value, ClientError> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut payload =
            serde_json::to_vec(request).map_err(|err| ClientError::Protocol(err.to_string()))?;
        payload.push(b'\n');
        stream.write_all(&payload)?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Err(ClientError::Protocol("daemon closed without reply".into()));
        }

        let response: Value = serde_json::from_str(line.trim_end())
            .map_err(|err| ClientError::Protocol(format!("invalid response json: {err}")))?;
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(response)
        } else {
            Err(ClientError::Service(
                response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown service error")
                    .to_string(),
            ))
        }
    }
}

/// Encodes arbitrary bytes as lowercase hex for the JSON protocol.
pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(TABLE[(byte >> 4) as usize] as char);
        out.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase hex from a JSON response.
pub fn hex_decode(text: &str) -> Result<Vec<u8>, ClientError> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(ClientError::Protocol("odd-length hex".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(c: u8) -> Result<u8, ClientError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(ClientError::Protocol("invalid hex digit".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;

    #[test]
    fn roundtrips_request_and_service_error() {
        let dir = std::env::temp_dir().join(format!("kana-client-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();

        let core: Arc<dyn kana_tee_core::crypto::CryptoProvider> =
            Arc::new(kana_tee_core::crypto::SoftwareCrypto::new());
        let hat = Arc::new(kana_tee_core::hat::AuthTokenSigner::new(
            core.clone(),
            kana_tee_core::sealing::MasterKey::from_bytes([2u8; 32]),
        ));
        let api = Arc::new(kana_tee_core::api::KanaTeeApi::new(
            Arc::new(kana_tee_core::gatekeeper::SoftwareGatekeeper::new(
                core.clone(),
                kana_tee_core::sealing::MasterKey::from_bytes([1u8; 32]),
                kana_tee_core::sealing::MasterKey::from_bytes([2u8; 32]),
                Arc::new(kana_tee_core::gatekeeper::SystemClock),
                kana_tee_core::gatekeeper::GatekeeperPolicy::default(),
            )),
            Arc::new(
                kana_tee_core::keymaster::SoftwareKeymaster::new(
                    core.clone(),
                    Arc::new(kana_tee_core::sealing::AesGcmSealer::new(
                        core,
                        kana_tee_core::sealing::MasterKey::from_bytes([3u8; 32]),
                    )),
                    dir.join("keys"),
                )
                .unwrap(),
            ),
            hat,
        ));

        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(line.trim()).unwrap();
                let response = api.handle(&request);
                let mut stream = stream;
                serde_json::to_writer(&mut stream, &response).unwrap();
                stream.write_all(b"\n").unwrap();
            }
        });

        let client = KanaTeeClient::new(&socket);
        let pong = client.request(&serde_json::json!({"op": "ping"})).unwrap();
        assert_eq!(pong["ok"], Value::Bool(true));
        assert_eq!(pong["service"], "kana-tee");

        assert!(client.request(&serde_json::json!({"op": "bogus"})).is_err());

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_roundtrip() {
        let encoded = hex_encode(b"\x00\xab\xff");
        assert_eq!(encoded, "00abff");
        assert_eq!(hex_decode(&encoded).unwrap(), b"\x00\xab\xff");
        assert!(hex_decode("0").is_err());
    }
}
