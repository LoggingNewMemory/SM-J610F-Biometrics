//! Android Gatekeeper wire structures: `password_handle_t` and `hw_auth_token_t`.
//! Layouts match `system/core/gatekeeper` / the stock soft gatekeeper on SM-J610F.

use std::sync::Arc;

use subtle::ConstantTimeEq;

use crate::crypto::CryptoProvider;
use crate::error::{KanaError, Result};
use crate::sealing::MasterKey;

pub const HANDLE_VERSION: u8 = 2;
pub const HANDLE_LEN: usize = 58;
pub const TOKEN_LEN: usize = 69;
pub const TOKEN_HMAC_LEN: usize = 32;

pub const HW_AUTH_PASSWORD: u32 = 1;
pub const HW_AUTH_BIOMETRIC: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordHandle {
    pub version: u8,
    pub user_id: u64,
    pub flags: u64,
    pub salt: u64,
    pub signature: [u8; 32],
    pub hardware_backed: bool,
}

impl PasswordHandle {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDLE_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.user_id.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.salt.to_le_bytes());
        out.extend_from_slice(&self.signature);
        out.push(u8::from(self.hardware_backed));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HANDLE_LEN {
            return Err(KanaError::InvalidInput("password handle has wrong length"));
        }
        let mut signature = [0u8; 32];
        signature.copy_from_slice(&bytes[25..57]);
        Ok(Self {
            version: bytes[0],
            user_id: u64::from_le_bytes(bytes[1..9].try_into().unwrap()),
            flags: u64::from_le_bytes(bytes[9..17].try_into().unwrap()),
            salt: u64::from_le_bytes(bytes[17..25].try_into().unwrap()),
            signature,
            hardware_backed: bytes[57] != 0,
        })
    }

    /// Input covered by the signature: version || user_id || flags || salt || password.
    pub fn signing_input(&self, password: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(25 + password.len());
        input.push(self.version);
        input.extend_from_slice(&self.user_id.to_le_bytes());
        input.extend_from_slice(&self.flags.to_le_bytes());
        input.extend_from_slice(&self.salt.to_le_bytes());
        input.extend_from_slice(password);
        input
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwAuthToken {
    pub version: u8,
    pub challenge: u64,
    pub user_id: u64,
    pub authenticator_id: u64,
    pub authenticator_type: u32,
    pub timestamp: u64,
    pub hmac: [u8; TOKEN_HMAC_LEN],
}

impl HwAuthToken {
    pub fn unsigned_bytes(&self) -> [u8; TOKEN_LEN - TOKEN_HMAC_LEN] {
        let mut out = [0u8; TOKEN_LEN - TOKEN_HMAC_LEN];
        out[0] = self.version;
        // AOSP's legacy hw_auth_token_t conversion (hidlVec2AuthToken /
        // authToken2HidlVec) treats challenge, user_id, and authenticator_id as
        // native/little-endian fields, while type and timestamp are big-endian.
        out[1..9].copy_from_slice(&self.challenge.to_le_bytes());
        out[9..17].copy_from_slice(&self.user_id.to_le_bytes());
        out[17..25].copy_from_slice(&self.authenticator_id.to_le_bytes());
        out[25..29].copy_from_slice(&self.authenticator_type.to_be_bytes());
        out[29..37].copy_from_slice(&self.timestamp.to_be_bytes());
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TOKEN_LEN);
        out.extend_from_slice(&self.unsigned_bytes());
        out.extend_from_slice(&self.hmac);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TOKEN_LEN {
            return Err(KanaError::InvalidInput("auth token has wrong length"));
        }
        let mut hmac = [0u8; 32];
        hmac.copy_from_slice(&bytes[37..69]);
        Ok(Self {
            version: bytes[0],
            challenge: u64::from_le_bytes(bytes[1..9].try_into().unwrap()),
            user_id: u64::from_le_bytes(bytes[9..17].try_into().unwrap()),
            authenticator_id: u64::from_le_bytes(bytes[17..25].try_into().unwrap()),
            authenticator_type: u32::from_be_bytes(bytes[25..29].try_into().unwrap()),
            timestamp: u64::from_be_bytes(bytes[29..37].try_into().unwrap()),
            hmac,
        })
    }
}

/// Signs Hardware Auth Tokens (shared between Gatekeeper and Keymaster, the
/// same role the dead TEE HAT key played).
pub struct AuthTokenSigner {
    crypto: Arc<dyn CryptoProvider>,
    key: MasterKey,
}

/// Hardware-auth-token authority contract shared by Gatekeeper and KanaTEE's
/// JSON API (used by biometric HALs to verify/re-sign tokens).
pub trait HatService: Send + Sync {
    fn issue(
        &self,
        authenticator_type: u32,
        challenge: u64,
        user_id: u64,
        authenticator_id: u64,
        timestamp_ms: u64,
    ) -> Result<HwAuthToken>;

    fn verify(&self, token: &HwAuthToken) -> Result<bool>;

    /// Re-signs an existing token while preserving its authenticator fields.
    fn resign(&self, token: &HwAuthToken) -> Result<HwAuthToken> {
        self.issue(
            token.authenticator_type,
            token.challenge,
            token.user_id,
            token.authenticator_id,
            token.timestamp,
        )
    }
}

impl AuthTokenSigner {
    pub fn new(crypto: Arc<dyn CryptoProvider>, key: MasterKey) -> Self {
        Self { crypto, key }
    }

    pub fn issue(
        &self,
        authenticator_type: u32,
        challenge: u64,
        user_id: u64,
        authenticator_id: u64,
        timestamp_ms: u64,
    ) -> Result<HwAuthToken> {
        let mut token = HwAuthToken {
            version: 0,
            challenge,
            user_id,
            authenticator_id,
            authenticator_type,
            timestamp: timestamp_ms,
            hmac: [0u8; 32],
        };
        token.hmac = self
            .crypto
            .hmac_sha256(self.key.expose(), &token.unsigned_bytes())?;
        Ok(token)
    }

    pub fn verify(&self, token: &HwAuthToken) -> Result<bool> {
        let expected = self
            .crypto
            .hmac_sha256(self.key.expose(), &token.unsigned_bytes())?;
        Ok(bool::from(expected.ct_eq(&token.hmac)))
    }
}

impl HatService for AuthTokenSigner {
    fn issue(
        &self,
        authenticator_type: u32,
        challenge: u64,
        user_id: u64,
        authenticator_id: u64,
        timestamp_ms: u64,
    ) -> Result<HwAuthToken> {
        AuthTokenSigner::issue(
            self,
            authenticator_type,
            challenge,
            user_id,
            authenticator_id,
            timestamp_ms,
        )
    }

    fn verify(&self, token: &HwAuthToken) -> Result<bool> {
        AuthTokenSigner::verify(self, token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;

    #[test]
    fn handle_roundtrip_layout() {
        let handle = PasswordHandle {
            version: HANDLE_VERSION,
            user_id: 0x1122334455667788,
            flags: 1,
            salt: 0x99aabbccddeeff00,
            signature: [5u8; 32],
            hardware_backed: false,
        };
        let bytes = handle.to_bytes();
        assert_eq!(bytes.len(), HANDLE_LEN);
        assert_eq!(PasswordHandle::from_bytes(&bytes).unwrap(), handle);
    }

    #[test]
    fn token_sign_and_verify() {
        let crypto: Arc<dyn CryptoProvider> = Arc::new(SoftwareCrypto::new());
        let signer = AuthTokenSigner::new(crypto, MasterKey::from_bytes([1u8; 32]));
        let token = signer.issue(HW_AUTH_PASSWORD, 42, 7, 0, 123456).unwrap();
        let bytes = token.to_bytes();
        assert_eq!(bytes.len(), TOKEN_LEN);
        let parsed = HwAuthToken::from_bytes(&bytes).unwrap();
        assert!(signer.verify(&parsed).unwrap());

        let mut tampered = parsed.clone();
        tampered.challenge ^= 1;
        assert!(!signer.verify(&tampered).unwrap());
    }
}
