use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{CryptoProvider, AES_GCM_NONCE_LEN};
use crate::error::{KanaError, Result};
use crate::sealing::{ensure_private_dir, SealedBlob, Sealer};

pub type KeyId = [u8; 16];
pub const KEY_MATERIAL_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Aes256Gcm,
    HmacSha256,
}

impl KeyAlgorithm {
    fn to_byte(self) -> u8 {
        match self {
            KeyAlgorithm::Aes256Gcm => 1,
            KeyAlgorithm::HmacSha256 => 2,
        }
    }

    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(KeyAlgorithm::Aes256Gcm),
            2 => Ok(KeyAlgorithm::HmacSha256),
            _ => Err(KanaError::Unsupported("unknown key algorithm")),
        }
    }

    fn key_len(self) -> usize {
        KEY_MATERIAL_LEN
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
}

impl KeyPurpose {
    fn bit(self) -> u8 {
        match self {
            KeyPurpose::Encrypt => 1 << 0,
            KeyPurpose::Decrypt => 1 << 1,
            KeyPurpose::Sign => 1 << 2,
            KeyPurpose::Verify => 1 << 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyParams {
    pub algorithm: KeyAlgorithm,
    pub purposes: Vec<KeyPurpose>,
}

impl KeyParams {
    fn purpose_bits(&self) -> u8 {
        self.purposes.iter().fold(0u8, |acc, p| acc | p.bit())
    }

    fn allows(&self, purpose: KeyPurpose) -> bool {
        self.purposes.contains(&purpose)
    }
}

/// Minimal Keymaster contract needed by the lockscreen / keystore flow.
/// Asymmetric attestation and full Keymaster tags are a later milestone.
pub trait KeymasterService: Send + Sync {
    fn generate_key(&self, params: &KeyParams) -> Result<KeyId>;
    fn delete_key(&self, id: &KeyId) -> Result<()>;
    fn encrypt(&self, id: &KeyId, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;
    fn decrypt(&self, id: &KeyId, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;
    fn sign(&self, id: &KeyId, data: &[u8]) -> Result<Vec<u8>>;
    fn verify(&self, id: &KeyId, data: &[u8], signature: &[u8]) -> Result<bool>;

    /// AES-256-GCM seal with a caller-provided nonce (Keymaster HAL path).
    fn encrypt_with_nonce(
        &self,
        id: &KeyId,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    /// AES-256-GCM open with a caller-provided nonce (Keymaster HAL path).
    fn decrypt_with_nonce(
        &self,
        id: &KeyId,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// Stores caller-provided key material (imported Keymaster keys).
    fn import_key(&self, params: &KeyParams, material: &[u8]) -> Result<KeyId>;

    /// Removes every stored key (Keymaster deleteAllKeys).
    fn delete_all_keys(&self) -> Result<()>;
}

struct KeyRecord {
    params: KeyParams,
    material: Zeroizing<Vec<u8>>,
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// File-backed software Keymaster. Keys are stored individually, sealed with
/// the injected [`Sealer`] and bound to their key id through the AAD.
pub struct SoftwareKeymaster {
    crypto: Arc<dyn CryptoProvider>,
    sealer: Arc<dyn Sealer>,
    dir: PathBuf,
}

impl SoftwareKeymaster {
    pub fn new(
        crypto: Arc<dyn CryptoProvider>,
        sealer: Arc<dyn Sealer>,
        dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let dir = dir.into();
        ensure_private_dir(&dir)?;
        Ok(Self {
            crypto,
            sealer,
            dir,
        })
    }

    fn key_path(&self, id: &KeyId) -> PathBuf {
        self.dir.join(format!("{}.key", crate::hex::encode(id)))
    }

    fn aad(id: &KeyId) -> Vec<u8> {
        let mut aad = b"kana.keymaster.v1:".to_vec();
        aad.extend_from_slice(crate::hex::encode(id).as_bytes());
        aad
    }

    fn save(&self, id: &KeyId, record: &KeyRecord) -> Result<()> {
        let sealed = self
            .sealer
            .seal(&record.material, &Self::aad(id))?
            .to_bytes();
        let mut blob = Vec::with_capacity(2 + sealed.len());
        blob.push(record.params.algorithm.to_byte());
        blob.push(record.params.purpose_bits());
        blob.extend_from_slice(&sealed);

        let tmp = self.dir.join(format!(
            ".{}.tmp.{}",
            crate::hex::encode(id),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(&blob)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.key_path(id))?;
        Ok(())
    }

    fn load(&self, id: &KeyId) -> Result<KeyRecord> {
        let mut bytes = Vec::new();
        let path = self.key_path(id);
        fs::File::open(&path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    KanaError::NotFound
                } else {
                    KanaError::Io(err)
                }
            })?
            .read_to_end(&mut bytes)?;
        if bytes.len() < 3 {
            return Err(KanaError::InvalidInput("truncated key record"));
        }
        let algorithm = KeyAlgorithm::from_byte(bytes[0])?;
        let bits = bytes[1];
        let purposes = [
            (KeyPurpose::Encrypt, 1 << 0),
            (KeyPurpose::Decrypt, 1 << 1),
            (KeyPurpose::Sign, 1 << 2),
            (KeyPurpose::Verify, 1 << 3),
        ]
        .into_iter()
        .filter(|(_, bit)| bits & bit != 0)
        .map(|(purpose, _)| purpose)
        .collect::<Vec<_>>();
        if purposes.is_empty() {
            return Err(KanaError::InvalidInput("key record has no purposes"));
        }

        let sealed = SealedBlob::from_bytes(&bytes[2..])?;
        let material = Zeroizing::new(self.sealer.open(&sealed, &Self::aad(id))?);
        if material.len() != algorithm.key_len() {
            return Err(KanaError::Crypto("key material has wrong length".into()));
        }
        Ok(KeyRecord {
            params: KeyParams {
                algorithm,
                purposes,
            },
            material,
        })
    }

    fn load_allowing(&self, id: &KeyId, purpose: KeyPurpose) -> Result<KeyRecord> {
        let record = self.load(id)?;
        if !record.params.allows(purpose) {
            return Err(KanaError::InvalidInput(
                "key is not authorized for this purpose",
            ));
        }
        Ok(record)
    }
}

impl KeymasterService for SoftwareKeymaster {
    fn generate_key(&self, params: &KeyParams) -> Result<KeyId> {
        if params.purposes.is_empty() {
            return Err(KanaError::InvalidInput(
                "at least one key purpose is required",
            ));
        }
        let mut id = [0u8; 16];
        for _ in 0..8 {
            self.crypto.fill_random(&mut id)?;
            if !self.key_path(&id).exists() {
                break;
            }
        }
        let mut material = Zeroizing::new(vec![0u8; params.algorithm.key_len()]);
        self.crypto.fill_random(&mut material)?;

        let record = KeyRecord {
            params: params.clone(),
            material,
        };
        self.save(&id, &record)?;
        Ok(id)
    }

    fn delete_key(&self, id: &KeyId) -> Result<()> {
        match fs::remove_file(self.key_path(id)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(KanaError::NotFound),
            Err(err) => Err(KanaError::Io(err)),
        }
    }

    fn encrypt(&self, id: &KeyId, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Encrypt)?;
        if record.params.algorithm != KeyAlgorithm::Aes256Gcm {
            return Err(KanaError::InvalidInput("key is not an AES-GCM key"));
        }
        let key: [u8; 32] = record.material.as_slice().try_into().unwrap();
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        self.crypto.fill_random(&mut nonce)?;
        let ciphertext = self.crypto.aes256_gcm_seal(&key, &nonce, aad, plaintext)?;
        let mut out = Vec::with_capacity(AES_GCM_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt(&self, id: &KeyId, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Decrypt)?;
        if record.params.algorithm != KeyAlgorithm::Aes256Gcm {
            return Err(KanaError::InvalidInput("key is not an AES-GCM key"));
        }
        if ciphertext.len() < AES_GCM_NONCE_LEN + 16 {
            return Err(KanaError::InvalidInput("ciphertext too short"));
        }
        let key: [u8; 32] = record.material.as_slice().try_into().unwrap();
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        nonce.copy_from_slice(&ciphertext[..AES_GCM_NONCE_LEN]);
        self.crypto
            .aes256_gcm_open(&key, &nonce, aad, &ciphertext[AES_GCM_NONCE_LEN..])
    }

    fn sign(&self, id: &KeyId, data: &[u8]) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Sign)?;
        if record.params.algorithm != KeyAlgorithm::HmacSha256 {
            return Err(KanaError::InvalidInput("key is not an HMAC key"));
        }
        Ok(self.crypto.hmac_sha256(&record.material, data)?.to_vec())
    }

    fn verify(&self, id: &KeyId, data: &[u8], signature: &[u8]) -> Result<bool> {
        let record = self.load_allowing(id, KeyPurpose::Verify)?;
        if record.params.algorithm != KeyAlgorithm::HmacSha256 {
            return Err(KanaError::InvalidInput("key is not an HMAC key"));
        }
        let expected = self.crypto.hmac_sha256(&record.material, data)?;
        if signature.len() != expected.len() {
            return Ok(false);
        }
        Ok(bool::from(expected.ct_eq(signature)))
    }

    fn encrypt_with_nonce(
        &self,
        id: &KeyId,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Encrypt)?;
        if record.params.algorithm != KeyAlgorithm::Aes256Gcm {
            return Err(KanaError::InvalidInput("key is not an AES-GCM key"));
        }
        if nonce.len() != AES_GCM_NONCE_LEN {
            return Err(KanaError::InvalidInput("AES-GCM nonce must be 12 bytes"));
        }
        let key: [u8; 32] = record.material.as_slice().try_into().unwrap();
        let nonce: [u8; AES_GCM_NONCE_LEN] = nonce.try_into().unwrap();
        self.crypto.aes256_gcm_seal(&key, &nonce, aad, plaintext)
    }

    fn decrypt_with_nonce(
        &self,
        id: &KeyId,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Decrypt)?;
        if record.params.algorithm != KeyAlgorithm::Aes256Gcm {
            return Err(KanaError::InvalidInput("key is not an AES-GCM key"));
        }
        if nonce.len() != AES_GCM_NONCE_LEN {
            return Err(KanaError::InvalidInput("AES-GCM nonce must be 12 bytes"));
        }
        if ciphertext.len() < 16 {
            return Err(KanaError::InvalidInput("ciphertext too short"));
        }
        let key: [u8; 32] = record.material.as_slice().try_into().unwrap();
        let nonce: [u8; AES_GCM_NONCE_LEN] = nonce.try_into().unwrap();
        self.crypto.aes256_gcm_open(&key, &nonce, aad, ciphertext)
    }

    fn import_key(&self, params: &KeyParams, material: &[u8]) -> Result<KeyId> {
        if params.purposes.is_empty() {
            return Err(KanaError::InvalidInput(
                "at least one key purpose is required",
            ));
        }
        if material.len() != params.algorithm.key_len() {
            return Err(KanaError::InvalidInput("imported key has wrong length"));
        }
        let mut id = [0u8; 16];
        for _ in 0..8 {
            self.crypto.fill_random(&mut id)?;
            if !self.key_path(&id).exists() {
                break;
            }
        }
        let record = KeyRecord {
            params: params.clone(),
            material: Zeroizing::new(material.to_vec()),
        };
        self.save(&id, &record)?;
        Ok(id)
    }

    fn delete_all_keys(&self) -> Result<()> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(KanaError::Io(err)),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;
    use crate::sealing::{AesGcmSealer, MasterKey};

    fn keymaster(dir: PathBuf) -> SoftwareKeymaster {
        let crypto: Arc<dyn CryptoProvider> = Arc::new(SoftwareCrypto::new());
        let sealer: Arc<dyn Sealer> = Arc::new(AesGcmSealer::new(
            crypto.clone(),
            MasterKey::from_bytes([9u8; 32]),
        ));
        SoftwareKeymaster::new(crypto, sealer, dir).unwrap()
    }

    #[test]
    fn aes_and_hmac_key_lifecycle() {
        let dir = std::env::temp_dir().join(format!("kana-tee-km-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let km = keymaster(dir.clone());

        let aes = km
            .generate_key(&KeyParams {
                algorithm: KeyAlgorithm::Aes256Gcm,
                purposes: vec![KeyPurpose::Encrypt, KeyPurpose::Decrypt],
            })
            .unwrap();
        let sealed = km.encrypt(&aes, b"aad", b"plain").unwrap();
        assert_eq!(km.decrypt(&aes, b"aad", &sealed).unwrap(), b"plain");
        assert!(km.decrypt(&aes, b"wrong", &sealed).is_err());
        assert!(km.sign(&aes, b"x").is_err());

        let hmac = km
            .generate_key(&KeyParams {
                algorithm: KeyAlgorithm::HmacSha256,
                purposes: vec![KeyPurpose::Sign, KeyPurpose::Verify],
            })
            .unwrap();
        let tag = km.sign(&hmac, b"message").unwrap();
        assert!(km.verify(&hmac, b"message", &tag).unwrap());
        assert!(!km.verify(&hmac, b"message!", &tag).unwrap());

        let nonce = [5u8; 12];
        let raw = km.encrypt_with_nonce(&aes, &nonce, b"aad", b"raw").unwrap();
        assert_eq!(
            km.decrypt_with_nonce(&aes, &nonce, b"aad", &raw).unwrap(),
            b"raw"
        );
        assert!(km
            .decrypt_with_nonce(&aes, &[0u8; 12], b"aad", &raw)
            .is_err());

        let imported = km
            .import_key(
                &KeyParams {
                    algorithm: KeyAlgorithm::Aes256Gcm,
                    purposes: vec![KeyPurpose::Encrypt, KeyPurpose::Decrypt],
                },
                &[0x42; 32],
            )
            .unwrap();
        assert_eq!(
            km.decrypt_with_nonce(
                &imported,
                &nonce,
                b"",
                &km.encrypt_with_nonce(&imported, &nonce, b"", b"imp")
                    .unwrap()
            )
            .unwrap(),
            b"imp"
        );

        km.delete_key(&aes).unwrap();
        assert!(matches!(km.delete_key(&aes), Err(KanaError::NotFound)));
        km.delete_all_keys().unwrap();
        assert!(matches!(
            km.encrypt_with_nonce(&imported, &nonce, b"", b"x"),
            Err(KanaError::NotFound)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
