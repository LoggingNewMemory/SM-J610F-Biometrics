use std::sync::Arc;

use crate::crypto::CryptoProvider;
use crate::error::Result;
use crate::sealing::MasterKey;

/// Derives purpose-bound subkeys from a single master key via HKDF-SHA256.
/// Components ask for a named purpose instead of sharing raw key material.
pub struct KeyHierarchy {
    master: MasterKey,
    crypto: Arc<dyn CryptoProvider>,
}

impl KeyHierarchy {
    pub fn new(master: MasterKey, crypto: Arc<dyn CryptoProvider>) -> Self {
        Self { master, crypto }
    }

    pub fn derive(&self, purpose: &str) -> Result<MasterKey> {
        let mut out = [0u8; 32];
        self.crypto.hkdf_sha256(
            None,
            self.master.expose(),
            purpose.as_bytes(),
            &mut out,
        )?;
        Ok(MasterKey::from_bytes(out))
    }
}
