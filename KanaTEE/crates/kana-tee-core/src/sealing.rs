use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroize;

use crate::crypto::{CryptoProvider, AES256_KEY_LEN, AES_GCM_NONCE_LEN};
use crate::error::{KanaError, Result};

/// 256-bit root secret held in memory. Zeroized on drop.
#[derive(Clone)]
pub struct MasterKey([u8; AES256_KEY_LEN]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; AES256_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn expose(&self) -> &[u8; AES256_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Source of the root key. Implementations can be file-backed, kernel-keyring
/// backed (planned), or in-memory for tests.
pub trait MasterKeyProvider: Send + Sync {
    fn load_or_create(&self) -> Result<MasterKey>;
}

/// Stores the master key in a 0600 file under the KanaTEE state directory.
pub struct FileMasterKey {
    path: PathBuf,
    crypto: Arc<dyn CryptoProvider>,
}

impl FileMasterKey {
    pub fn new(path: impl Into<PathBuf>, crypto: Arc<dyn CryptoProvider>) -> Self {
        Self {
            path: path.into(),
            crypto,
        }
    }
}

impl MasterKeyProvider for FileMasterKey {
    fn load_or_create(&self) -> Result<MasterKey> {
        if let Some(parent) = self.path.parent() {
            ensure_private_dir(parent)?;
        }

        match read_exact_key(&self.path) {
            Ok(key) => return Ok(key),
            Err(KanaError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let mut bytes = [0u8; AES256_KEY_LEN];
        self.crypto.fill_random(&mut bytes)?;
        match write_new_key(&self.path, &bytes) {
            Ok(()) => Ok(MasterKey(bytes)),
            Err(KanaError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                read_exact_key(&self.path)
            }
            Err(err) => Err(err),
        }
    }
}

fn read_exact_key(path: &Path) -> Result<MasterKey> {
    let mut file = fs::File::open(path)?;
    let mut bytes = [0u8; AES256_KEY_LEN];
    file.read_exact(&mut bytes)
        .map_err(|_| KanaError::Crypto("master key file has wrong length".into()))?;
    Ok(MasterKey(bytes))
}

fn write_new_key(path: &Path, bytes: &[u8; AES256_KEY_LEN]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    Ok(())
}

/// Authenticated, encrypted blob. Format: version(1) || nonce(12) || ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlob {
    version: u8,
    nonce: [u8; AES_GCM_NONCE_LEN],
    ciphertext: Vec<u8>,
}

const SEALED_BLOB_VERSION: u8 = 1;

impl SealedBlob {
    pub fn from_parts(nonce: [u8; AES_GCM_NONCE_LEN], ciphertext: Vec<u8>) -> Self {
        Self {
            version: SEALED_BLOB_VERSION,
            nonce,
            ciphertext,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + AES_GCM_NONCE_LEN + self.ciphertext.len());
        out.push(self.version);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + AES_GCM_NONCE_LEN {
            return Err(KanaError::InvalidInput("sealed blob too short"));
        }
        if bytes[0] != SEALED_BLOB_VERSION {
            return Err(KanaError::Unsupported("unknown sealed blob version"));
        }
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        nonce.copy_from_slice(&bytes[1..1 + AES_GCM_NONCE_LEN]);
        Ok(Self {
            version: bytes[0],
            nonce,
            ciphertext: bytes[1 + AES_GCM_NONCE_LEN..].to_vec(),
        })
    }
}

/// Encryption-at-rest contract used for key material and any persistent state.
pub trait Sealer: Send + Sync {
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedBlob>;
    fn open(&self, blob: &SealedBlob, aad: &[u8]) -> Result<Vec<u8>>;
}

pub struct AesGcmSealer {
    crypto: Arc<dyn CryptoProvider>,
    key: MasterKey,
}

impl AesGcmSealer {
    pub fn new(crypto: Arc<dyn CryptoProvider>, key: MasterKey) -> Self {
        Self { crypto, key }
    }
}

impl Sealer for AesGcmSealer {
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedBlob> {
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        self.crypto.fill_random(&mut nonce)?;
        let ciphertext =
            self.crypto
                .aes256_gcm_seal(self.key.expose(), &nonce, aad, plaintext)?;
        Ok(SealedBlob::from_parts(nonce, ciphertext))
    }

    fn open(&self, blob: &SealedBlob, aad: &[u8]) -> Result<Vec<u8>> {
        self.crypto
            .aes256_gcm_open(self.key.expose(), &blob.nonce, aad, &blob.ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;

    fn sealer() -> AesGcmSealer {
        let crypto: Arc<dyn CryptoProvider> = Arc::new(SoftwareCrypto::new());
        AesGcmSealer::new(crypto, MasterKey::from_bytes([3u8; 32]))
    }

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let sealer = sealer();
        let blob = sealer.seal(b"payload", b"aad").unwrap();
        assert_eq!(sealer.open(&blob, b"aad").unwrap(), b"payload");
        assert!(sealer.open(&blob, b"other").is_err());

        let reparsed = SealedBlob::from_bytes(&blob.to_bytes()).unwrap();
        assert_eq!(sealer.open(&reparsed, b"aad").unwrap(), b"payload");
    }

    #[test]
    fn file_master_key_persists() {
        let dir = std::env::temp_dir().join(format!("kana-tee-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let crypto: Arc<dyn CryptoProvider> = Arc::new(SoftwareCrypto::new());
        let provider = FileMasterKey::new(dir.join("master.key"), crypto);
        let first = provider.load_or_create().unwrap();
        let second = provider.load_or_create().unwrap();
        assert_eq!(first.expose(), second.expose());
        let _ = fs::remove_dir_all(&dir);
    }
}
