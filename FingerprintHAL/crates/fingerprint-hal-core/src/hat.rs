use std::fmt;

use crate::error::HalError;

/// Size of Android's packed `hw_auth_token_t` (69 bytes).
pub const HW_AUTH_TOKEN_SIZE: usize = 69;
/// Length of the unsigned prefix covered by the HMAC.
pub const HW_AUTH_TOKEN_UNSIGNED_LEN: usize = 37;
pub const HW_AUTH_PASSWORD: u32 = 1;
pub const HW_AUTH_BIOMETRIC: u32 = 2;

/// Authority that verifies framework-issued HAT tokens and re-signs tokens
/// produced by the fingerprint engine with KanaTEE's shared HAT key.
pub trait HatAuthority: Send + Sync {
    fn verify(&self, token: &HwAuthToken) -> Result<bool, HalError>;
    fn resign(&self, token: &HwAuthToken) -> Result<HwAuthToken, HalError>;
}

/// Android `hw_auth_token_t`, shared byte-for-byte with Gatekeeper/Keymaster
/// and KanaTEE (`kana-tee-core::hat::HwAuthToken`).
///
/// Field layout: `version:1 || challenge:8 || user_id:8 ||
/// authenticator_id:8 || authenticator_type:4 || timestamp:8 || hmac:32`.
/// Like AOSP's `hidlVec2AuthToken`/`authToken2HidlVec`, challenge/user_id/
/// authenticator_id are little-endian while type and timestamp are big-endian.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HwAuthToken([u8; HW_AUTH_TOKEN_SIZE]);

impl HwAuthToken {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HalError> {
        let array: [u8; HW_AUTH_TOKEN_SIZE] = bytes.try_into().map_err(|_| {
            HalError::InvalidArgument(format!(
                "hw_auth_token_t must be {HW_AUTH_TOKEN_SIZE} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(array))
    }

    pub fn as_bytes(&self) -> &[u8; HW_AUTH_TOKEN_SIZE] {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; HW_AUTH_TOKEN_SIZE] {
        self.0
    }

    pub fn version(&self) -> u8 {
        self.0[0]
    }

    pub fn challenge(&self) -> u64 {
        read_u64_le(&self.0, 1)
    }

    pub fn user_id(&self) -> u64 {
        read_u64_le(&self.0, 9)
    }

    pub fn authenticator_id(&self) -> u64 {
        read_u64_le(&self.0, 17)
    }

    pub fn authenticator_type(&self) -> u32 {
        u32::from_be_bytes(self.0[25..29].try_into().expect("fixed offset"))
    }

    pub fn timestamp(&self) -> u64 {
        read_u64(&self.0, 29)
    }

    pub fn hmac(&self) -> &[u8] {
        &self.0[37..]
    }

    /// The 37-byte prefix signed by the HAT key.
    pub fn unsigned_bytes(&self) -> [u8; HW_AUTH_TOKEN_UNSIGNED_LEN] {
        let mut out = [0u8; HW_AUTH_TOKEN_UNSIGNED_LEN];
        out.copy_from_slice(&self.0[..HW_AUTH_TOKEN_UNSIGNED_LEN]);
        out
    }

    /// Builds a token with a zeroed HMAC. Useful for mocks and tests; real
    /// tokens are signed by KanaTEE's [`AuthTokenSigner`].
    pub fn unsigned(
        challenge: u64,
        user_id: u64,
        authenticator_id: u64,
        authenticator_type: u32,
        timestamp: u64,
    ) -> Self {
        let mut bytes = [0u8; HW_AUTH_TOKEN_SIZE];
        bytes[1..9].copy_from_slice(&challenge.to_le_bytes());
        bytes[9..17].copy_from_slice(&user_id.to_le_bytes());
        bytes[17..25].copy_from_slice(&authenticator_id.to_le_bytes());
        bytes[25..29].copy_from_slice(&authenticator_type.to_be_bytes());
        bytes[29..37].copy_from_slice(&timestamp.to_be_bytes());
        Self(bytes)
    }

    /// Builds a fully populated token, including the 32-byte HMAC.
    pub fn signed(
        challenge: u64,
        user_id: u64,
        authenticator_id: u64,
        authenticator_type: u32,
        timestamp: u64,
        hmac: [u8; 32],
    ) -> Self {
        let mut token = Self::unsigned(
            challenge,
            user_id,
            authenticator_id,
            authenticator_type,
            timestamp,
        );
        token.0[37..69].copy_from_slice(&hmac);
        token
    }
}

fn read_u64(bytes: &[u8; HW_AUTH_TOKEN_SIZE], offset: usize) -> u64 {
    u64::from_be_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("fixed offset"),
    )
}

fn read_u64_le(bytes: &[u8; HW_AUTH_TOKEN_SIZE], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("fixed offset"),
    )
}

impl fmt::Debug for HwAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HwAuthToken")
            .field("version", &self.version())
            .field("challenge", &self.challenge())
            .field("user_id", &self.user_id())
            .field("authenticator_id", &self.authenticator_id())
            .field("authenticator_type", &self.authenticator_type())
            .field("timestamp", &self.timestamp())
            .field("hmac", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_endian_layout_matches_aosp_hidl_conversion() {
        let token = HwAuthToken::signed(
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            0x2122_2324_2526_2728,
            HW_AUTH_BIOMETRIC,
            0x3132_3334_3536_3738,
            [0xaa; 32],
        );
        let bytes = token.to_bytes();
        assert_eq!(bytes.len(), 69);
        assert_eq!(bytes[0], 0);
        assert_eq!(&bytes[1..9], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&bytes[9..17], &[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
        assert_eq!(&bytes[25..29], &[0, 0, 0, 2]);
        assert_eq!(&bytes[37..69], &[0xaa; 32]);

        let parsed = HwAuthToken::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, token);
        assert_eq!(parsed.authenticator_type(), HW_AUTH_BIOMETRIC);
        assert_eq!(&parsed.unsigned_bytes()[..], &bytes[..37]);
        assert_eq!(parsed.hmac(), &[0xaa; 32]);
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(HwAuthToken::from_bytes(&[0u8; 68]).is_err());
        assert!(HwAuthToken::from_bytes(&[0u8; 70]).is_err());
    }
}
