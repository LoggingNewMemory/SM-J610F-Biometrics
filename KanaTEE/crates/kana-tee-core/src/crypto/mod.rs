//! Cryptographic primitives contract.
//!
//! Domain modules depend only on [`CryptoProvider`], never on a concrete
//! implementation. [`SoftwareCrypto`] is the portable RustCrypto backend;
//! [`KernelCrypto`] routes hashing/HMAC through the Linux kernel crypto API
//! (AF_ALG) and keeps AES-GCM in-process until algif_aead is enabled in the
//! VaniCho kernel.

mod kernel;
mod software;

pub use kernel::KernelCrypto;
pub use software::SoftwareCrypto;

use crate::error::{KanaError, Result};

pub const AES256_KEY_LEN: usize = 32;
pub const AES_GCM_NONCE_LEN: usize = 12;

/// All cryptographic primitives KanaTEE needs, behind one cohesive contract.
pub trait CryptoProvider: Send + Sync {
    fn fill_random(&self, out: &mut [u8]) -> Result<()>;

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32]>;

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]>;

    fn aes256_gcm_seal(
        &self,
        key: &[u8; AES256_KEY_LEN],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    fn aes256_gcm_open(
        &self,
        key: &[u8; AES256_KEY_LEN],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// AES-GCM with a 128-, 192-, or 256-bit key (Keymaster imported keys).
    fn aes_gcm_seal(
        &self,
        key: &[u8],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    /// AES-GCM open with a 128-, 192-, or 256-bit key.
    fn aes_gcm_open(
        &self,
        key: &[u8],
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// AES-CBC with PKCS#7 padding (Keymaster CBC keys).
    fn aes_cbc_pkcs7_encrypt(
        &self,
        key: &[u8],
        iv: &[u8; 16],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    /// AES-CBC with PKCS#7 padding removal (Keymaster CBC keys).
    fn aes_cbc_pkcs7_decrypt(
        &self,
        key: &[u8],
        iv: &[u8; 16],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// RFC 5869 HKDF-SHA256 (extract + expand).
    fn hkdf_sha256(
        &self,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        if out.len() > 255 * 32 {
            return Err(KanaError::InvalidInput("hkdf output too long"));
        }
        let zeros = [0u8; 32];
        let salt = salt.filter(|s| !s.is_empty()).unwrap_or(&zeros);
        let prk = self.hmac_sha256(salt, ikm)?;

        let mut previous: Vec<u8> = Vec::new();
        let mut counter: u8 = 1;
        let mut offset = 0;

        while offset < out.len() {
            let mut input = Vec::with_capacity(previous.len() + info.len() + 1);
            input.extend_from_slice(&previous);
            input.extend_from_slice(info);
            input.push(counter);
            let block = self.hmac_sha256(&prk, &input)?;
            previous = block.to_vec();

            let take = (out.len() - offset).min(block.len());
            out[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
            counter = counter
                .checked_add(1)
                .ok_or(KanaError::InvalidInput("hkdf counter overflow"))?;
        }
        Ok(())
    }

    /// PBKDF2-HMAC-SHA256 (RFC 8018).
    fn pbkdf2_hmac_sha256(
        &self,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<()> {
        if iterations == 0 {
            return Err(KanaError::InvalidInput("pbkdf2 iterations must be > 0"));
        }
        let blocks = out.len().div_ceil(32);
        for block_index in 0..blocks {
            let block_number = (block_index as u32) + 1;
            let mut salt_block = Vec::with_capacity(salt.len() + 4);
            salt_block.extend_from_slice(salt);
            salt_block.extend_from_slice(&block_number.to_be_bytes());

            let mut u = self.hmac_sha256(password, &salt_block)?;
            let mut t = u;
            for _ in 1..iterations {
                u = self.hmac_sha256(password, &u)?;
                for (a, b) in t.iter_mut().zip(u.iter()) {
                    *a ^= *b;
                }
            }
            let start = block_index * 32;
            let take = (out.len() - start).min(32);
            out[start..start + take].copy_from_slice(&t[..take]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn providers() -> Vec<Box<dyn CryptoProvider>> {
        vec![
            Box::new(SoftwareCrypto::new()),
            Box::new(crate::crypto::KernelCrypto::new()),
        ]
    }

    #[test]
    fn sha256_known_vector() {
        for provider in providers() {
            let digest = provider.sha256(b"abc").unwrap();
            assert_eq!(
                crate::hex::encode(&digest),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
        }
    }

    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        for provider in providers() {
            let mac = provider
                .hmac_sha256(b"Jefe", b"what do ya want for nothing?")
                .unwrap();
            assert_eq!(
                crate::hex::encode(&mac),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
            );
        }
    }

    #[test]
    fn hkdf_sha256_rfc5869_case_1() {
        for provider in providers() {
            let ikm = crate::hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
            let salt = crate::hex::decode("000102030405060708090a0b0c").unwrap();
            let info = crate::hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
            let mut out = [0u8; 42];
            provider
                .hkdf_sha256(Some(&salt), &ikm, &info, &mut out)
                .unwrap();
            assert_eq!(
                crate::hex::encode(&out),
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            );
        }
    }

    #[test]
    fn aes_cbc_pkcs7_roundtrip_and_padding_validation() {
        for provider in providers() {
            for key in [&[1u8; 16][..], &[2u8; 24][..], &[3u8; 32][..]] {
                let iv = [4u8; 16];
                for plaintext in [&b""[..], &b"hello"[..], &[9u8; 16][..], &[8u8; 31][..]] {
                    let ciphertext = provider
                        .aes_cbc_pkcs7_encrypt(key, &iv, plaintext)
                        .unwrap();
                    assert_eq!(ciphertext.len() % 16, 0);
                    assert!(ciphertext.len() > plaintext.len());
                    let recovered = provider
                        .aes_cbc_pkcs7_decrypt(key, &iv, &ciphertext)
                        .unwrap();
                    assert_eq!(recovered, plaintext);
                }
            }
            assert!(provider
                .aes_cbc_pkcs7_decrypt(&[3u8; 32], &[4u8; 16], &[0u8; 16],)
                .is_err());
        }
    }

    #[test]
    fn aes256_gcm_roundtrip_and_tamper_detection() {
        for provider in providers() {
            let key = [7u8; 32];
            let nonce = [9u8; 12];
            let ciphertext = provider
                .aes256_gcm_seal(&key, &nonce, b"aad", b"secret payload")
                .unwrap();
            let plaintext = provider
                .aes256_gcm_open(&key, &nonce, b"aad", &ciphertext)
                .unwrap();
            assert_eq!(plaintext, b"secret payload");

            let mut tampered = ciphertext.clone();
            tampered[0] ^= 0x01;
            assert!(provider
                .aes256_gcm_open(&key, &nonce, b"aad", &tampered)
                .is_err());
            assert!(provider
                .aes256_gcm_open(&key, &nonce, b"other", &ciphertext)
                .is_err());
        }
    }
}
