use aes_gcm::aead::{consts::U12, Aead, KeyInit, Payload};
use aes_gcm::aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Key, Nonce};
use sha2::{Digest, Sha256};

type Aes192Gcm = AesGcm<Aes192, U12>;

use super::{CryptoProvider, AES256_KEY_LEN, AES_GCM_NONCE_LEN};
use crate::error::{KanaError, Result};

/// Portable RustCrypto backend (used on hosts and as fallback when AF_ALG
/// is unavailable or the kernel crypto user API is not enabled yet).
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareCrypto;

impl SoftwareCrypto {
    pub fn new() -> Self {
        Self
    }
}

impl CryptoProvider for SoftwareCrypto {
    fn fill_random(&self, out: &mut [u8]) -> Result<()> {
        getrandom::getrandom(out)
            .map_err(|err| KanaError::Crypto(format!("getrandom failed: {err}")))
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32]> {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
        Ok(hmac_sha256_raw(key, data))
    }

    fn aes256_gcm_seal(
        &self,
        key: &[u8; AES256_KEY_LEN],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
        cipher
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| KanaError::Crypto("aes256-gcm seal failed".into()))
    }

    fn aes256_gcm_open(
        &self,
        key: &[u8; AES256_KEY_LEN],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| KanaError::Crypto("aes256-gcm open failed".into()))
    }

    fn aes_gcm_seal(
        &self,
        key: &[u8],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let nonce = Nonce::from_slice(nonce);
        match key.len() {
            16 => Aes128Gcm::new_from_slice(key)
                .map_err(|_| KanaError::InvalidInput("invalid AES-128 key"))?
                .encrypt(nonce, payload),
            24 => Aes192Gcm::new_from_slice(key)
                .map_err(|_| KanaError::InvalidInput("invalid AES-192 key"))?
                .encrypt(nonce, payload),
            32 => Aes256Gcm::new_from_slice(key)
                .map_err(|_| KanaError::InvalidInput("invalid AES-256 key"))?
                .encrypt(nonce, payload),
            _ => return Err(KanaError::InvalidInput("unsupported AES key length")),
        }
        .map_err(|_| KanaError::Crypto("aes-gcm seal failed".into()))
    }

    fn aes_gcm_open(
        &self,
        key: &[u8],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let nonce = Nonce::from_slice(nonce);
        match key.len() {
            16 => Aes128Gcm::new_from_slice(key)
                .map_err(|_| KanaError::InvalidInput("invalid AES-128 key"))?
                .decrypt(nonce, payload),
            24 => Aes192Gcm::new_from_slice(key)
                .map_err(|_| KanaError::InvalidInput("invalid AES-192 key"))?
                .decrypt(nonce, payload),
            32 => Aes256Gcm::new_from_slice(key)
                .map_err(|_| KanaError::InvalidInput("invalid AES-256 key"))?
                .decrypt(nonce, payload),
            _ => return Err(KanaError::InvalidInput("unsupported AES key length")),
        }
        .map_err(|_| KanaError::Crypto("aes-gcm open failed".into()))
    }
}

/// RFC 2104 HMAC-SHA256.
pub(crate) fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
