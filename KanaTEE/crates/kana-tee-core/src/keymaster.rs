use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{CryptoProvider, AES256_KEY_LEN, AES_GCM_NONCE_LEN};
use crate::error::{KanaError, Result};
use crate::sealing::{ensure_private_dir, SealedBlob, Sealer};

pub type KeyId = [u8; 16];
pub const KEY_MATERIAL_LEN: usize = 32;

/// Stable, non-deletable Keymaster key slot backing Samsung's
/// `encrypt_password_hwkey_v2` vendor operation. It wraps the Keystore master
/// key blob under a key derived from this hardware key and the user password.
const PASSWORD_HWKEY_ID: KeyId = *b"KanaPwHwKeyV1\0\0\0";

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

    fn default_key_len(self) -> usize {
        KEY_MATERIAL_LEN
    }

    fn allows_material_len(self, len: usize) -> bool {
        match self {
            KeyAlgorithm::Aes256Gcm => matches!(len, 16 | 24 | 32),
            KeyAlgorithm::HmacSha256 => matches!(len, 16 | 24 | 32 | 64),
        }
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

    /// AES-CBC with PKCS#7 padding (Keymaster CBC key path).
    fn encrypt_cbc(
        &self,
        id: &KeyId,
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    /// AES-CBC with PKCS#7 unpadding (Keymaster CBC key path).
    fn decrypt_cbc(
        &self,
        id: &KeyId,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// Stores caller-provided key material (imported Keymaster keys).
    fn import_key(&self, params: &KeyParams, material: &[u8]) -> Result<KeyId>;

    /// Removes every stored key (Keymaster deleteAllKeys).
    fn delete_all_keys(&self) -> Result<()>;

    /// Samsung `encrypt_password_hwkey_v2` encrypt mode. Derives a wrapping key
    /// from the persistent password-HW key and the user password, then seals
    /// `plaintext` with AES-256-GCM. Returns `(ciphertext, tag)`.
    fn password_hwkey_encrypt(
        &self,
        _password: &[u8],
        _salt: &[u8],
        _nonce: &[u8],
        _aad: &[u8],
        _plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16])> {
        Err(KanaError::Unsupported("password HW key encryption"))
    }

    /// Samsung `encrypt_password_hwkey_v2` decrypt mode.
    fn password_hwkey_decrypt(
        &self,
        _password: &[u8],
        _salt: &[u8],
        _nonce: &[u8],
        _aad: &[u8],
        _ciphertext: &[u8],
        _tag: &[u8],
    ) -> Result<Vec<u8>> {
        Err(KanaError::Unsupported("password HW key decryption"))
    }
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
        if !algorithm.allows_material_len(material.len()) {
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

impl SoftwareKeymaster {
    fn password_hwkey_material(&self) -> Result<Zeroizing<Vec<u8>>> {
        match self.load(&PASSWORD_HWKEY_ID) {
            Ok(record) => Ok(record.material),
            Err(KanaError::NotFound) => {
                if self.key_path(&PASSWORD_HWKEY_ID).exists() {
                    return self.load(&PASSWORD_HWKEY_ID).map(|record| record.material);
                }
                let mut material = Zeroizing::new(vec![0u8; KEY_MATERIAL_LEN]);
                self.crypto.fill_random(&mut material)?;
                let record = KeyRecord {
                    params: KeyParams {
                        algorithm: KeyAlgorithm::Aes256Gcm,
                        purposes: vec![KeyPurpose::Encrypt, KeyPurpose::Decrypt],
                    },
                    material,
                };
                self.save(&PASSWORD_HWKEY_ID, &record)?;
                self.load(&PASSWORD_HWKEY_ID).map(|record| record.material)
            }
            Err(err) => Err(err),
        }
    }

    fn password_wrapping_key(
        &self,
        password: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<[u8; AES256_KEY_LEN]>> {
        let hardware = self.password_hwkey_material()?;
        let mut info = Vec::with_capacity(32 + password.len());
        info.extend_from_slice(b"kana.samsung.pwhwkey.v1\0");
        info.extend_from_slice(password);
        let mut key = Zeroizing::new([0u8; AES256_KEY_LEN]);
        self.crypto
            .hkdf_sha256(Some(salt), &hardware, &info, &mut key[..])?;
        Ok(key)
    }

    fn password_nonce(nonce: &[u8]) -> Result<[u8; AES_GCM_NONCE_LEN]> {
        if nonce.len() < AES_GCM_NONCE_LEN {
            return Err(KanaError::InvalidInput("password HW key nonce too short"));
        }
        let mut out = [0u8; AES_GCM_NONCE_LEN];
        out.copy_from_slice(&nonce[..AES_GCM_NONCE_LEN]);
        Ok(out)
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
        let mut material = Zeroizing::new(vec![0u8; params.algorithm.default_key_len()]);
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
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        self.crypto.fill_random(&mut nonce)?;
        let ciphertext = self
            .crypto
            .aes_gcm_seal(record.material.as_slice(), &nonce, aad, plaintext)?;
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
        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        nonce.copy_from_slice(&ciphertext[..AES_GCM_NONCE_LEN]);
        self.crypto
            .aes_gcm_open(record.material.as_slice(), &nonce, aad, &ciphertext[AES_GCM_NONCE_LEN..])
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
        let nonce: [u8; AES_GCM_NONCE_LEN] = nonce.try_into().unwrap();
        self.crypto
            .aes_gcm_seal(record.material.as_slice(), &nonce, aad, plaintext)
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
        let nonce: [u8; AES_GCM_NONCE_LEN] = nonce.try_into().unwrap();
        self.crypto
            .aes_gcm_open(record.material.as_slice(), &nonce, aad, ciphertext)
    }

    fn encrypt_cbc(&self, id: &KeyId, iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Encrypt)?;
        if record.params.algorithm != KeyAlgorithm::Aes256Gcm {
            return Err(KanaError::InvalidInput("key is not an AES key"));
        }
        let iv: [u8; 16] = iv
            .try_into()
            .map_err(|_| KanaError::InvalidInput("AES-CBC IV must be 16 bytes"))?;
        self.crypto
            .aes_cbc_pkcs7_encrypt(record.material.as_slice(), &iv, plaintext)
    }

    fn decrypt_cbc(&self, id: &KeyId, iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let record = self.load_allowing(id, KeyPurpose::Decrypt)?;
        if record.params.algorithm != KeyAlgorithm::Aes256Gcm {
            return Err(KanaError::InvalidInput("key is not an AES key"));
        }
        let iv: [u8; 16] = iv
            .try_into()
            .map_err(|_| KanaError::InvalidInput("AES-CBC IV must be 16 bytes"))?;
        self.crypto
            .aes_cbc_pkcs7_decrypt(record.material.as_slice(), &iv, ciphertext)
    }

    fn import_key(&self, params: &KeyParams, material: &[u8]) -> Result<KeyId> {
        if params.purposes.is_empty() {
            return Err(KanaError::InvalidInput(
                "at least one key purpose is required",
            ));
        }
        if !params.algorithm.allows_material_len(material.len()) {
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
        let protected = self.key_path(&PASSWORD_HWKEY_ID);
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path == protected {
                continue;
            }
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

    fn password_hwkey_encrypt(
        &self,
        password: &[u8],
        salt: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16])> {
        let key = self.password_wrapping_key(password, salt)?;
        let nonce = Self::password_nonce(nonce)?;
        let sealed = self
            .crypto
            .aes256_gcm_seal(&key, &nonce, aad, plaintext)?;
        if sealed.len() < 16 {
            return Err(KanaError::Crypto("sealed output too short".into()));
        }
        let tag_offset = sealed.len() - 16;
        let tag: [u8; 16] = sealed[tag_offset..]
            .try_into()
            .map_err(|_| KanaError::Crypto("invalid GCM tag length".into()))?;
        Ok((sealed[..tag_offset].to_vec(), tag))
    }

    fn password_hwkey_decrypt(
        &self,
        password: &[u8],
        salt: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>> {
        if tag.len() != 16 {
            return Err(KanaError::InvalidInput("invalid GCM tag length"));
        }
        let key = self.password_wrapping_key(password, salt)?;
        let nonce = Self::password_nonce(nonce)?;
        let mut sealed = Vec::with_capacity(ciphertext.len() + tag.len());
        sealed.extend_from_slice(ciphertext);
        sealed.extend_from_slice(tag);
        self.crypto.aes256_gcm_open(&key, &nonce, aad, &sealed)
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

    #[test]
    fn aes_cbc_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kana-tee-km-cbc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let km = keymaster(dir.clone());
        let aes = km
            .generate_key(&KeyParams {
                algorithm: KeyAlgorithm::Aes256Gcm,
                purposes: vec![KeyPurpose::Encrypt, KeyPurpose::Decrypt],
            })
            .unwrap();
        let iv = [0x5au8; 16];
        let plaintext = b"diagmon-db-password";
        let ciphertext = km.encrypt_cbc(&aes, &iv, plaintext).unwrap();
        assert_eq!(km.decrypt_cbc(&aes, &iv, &ciphertext).unwrap(), plaintext);
        let mut tampered = ciphertext.clone();
        let previous_block_last = tampered.len() - 17;
        tampered[previous_block_last] ^= 1;
        assert!(km.decrypt_cbc(&aes, &iv, &tampered).is_err());
        assert!(km.decrypt_cbc(&aes, &iv, &ciphertext[..15]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_hwkey_roundtrip_survives_delete_all() {
        let dir = std::env::temp_dir().join(format!("kana-tee-pwhw-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let km = keymaster(dir.clone());

        let password = b"1234";
        let salt = [7u8; 16];
        let nonce = [9u8; 12];
        let aad = [11u8; 16];
        let plaintext = b"masterkey-blob-bytes";
        let (ciphertext, tag) = km
            .password_hwkey_encrypt(password, &salt, &nonce, &aad, plaintext)
            .unwrap();
        assert_eq!(ciphertext.len(), plaintext.len());
        assert_eq!(
            km.password_hwkey_decrypt(password, &salt, &nonce, &aad, &ciphertext, &tag)
                .unwrap(),
            plaintext
        );
        assert!(km
            .password_hwkey_decrypt(b"0000", &salt, &nonce, &aad, &ciphertext, &tag)
            .is_err());

        // Standard deleteAllKeys must not destroy the wrapping key underlying
        // Samsung's password HW key path.
        km.delete_all_keys().unwrap();
        assert_eq!(
            km.password_hwkey_decrypt(password, &salt, &nonce, &aad, &ciphertext, &tag)
                .unwrap(),
            plaintext
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
