use crate::hat::HwAuthToken;

/// Raw acquisition quality codes delivered over the legacy HAL callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquiredInfo {
    Good,
    Partial,
    Insufficient,
    ImagerDirty,
    TooSlow,
    TooFast,
    Vendor(u32),
    Unknown(u32),
}

impl AcquiredInfo {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Good,
            1 => Self::Partial,
            2 => Self::Insufficient,
            3 => Self::ImagerDirty,
            4 => Self::TooSlow,
            5 => Self::TooFast,
            1000.. => Self::Vendor(raw),
            other => Self::Unknown(other),
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            Self::Good => 0,
            Self::Partial => 1,
            Self::Insufficient => 2,
            Self::ImagerDirty => 3,
            Self::TooSlow => 4,
            Self::TooFast => 5,
            Self::Vendor(code) | Self::Unknown(code) => code,
        }
    }
}

/// Error codes delivered over the legacy HAL callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintError {
    HardwareUnavailable,
    UnableToProcess,
    Timeout,
    NoSpace,
    Canceled,
    Lockout,
    Vendor(u32),
    Other(u32),
}

impl FingerprintError {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::HardwareUnavailable,
            2 => Self::UnableToProcess,
            3 => Self::Timeout,
            4 => Self::NoSpace,
            5 => Self::Canceled,
            7 => Self::Lockout,
            1000.. => Self::Vendor(raw),
            other => Self::Other(other),
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            Self::HardwareUnavailable => 1,
            Self::UnableToProcess => 2,
            Self::Timeout => 3,
            Self::NoSpace => 4,
            Self::Canceled => 5,
            Self::Lockout => 7,
            Self::Vendor(code) | Self::Other(code) => code,
        }
    }
}

/// Events emitted asynchronously to the framework callback
/// (`fingerprint_notify_t` in `fingerprint_msg_t`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FingerprintEvent {
    Error(FingerprintError),
    Acquired(AcquiredInfo),
    Enroll {
        gid: u32,
        fid: u32,
        remaining: u32,
    },
    Removed {
        gid: u32,
        fid: u32,
        remaining: u32,
    },
    Authenticated {
        gid: u32,
        fid: u32,
        token: Option<HwAuthToken>,
    },
    Enumerated {
        gid: u32,
        fid: u32,
        remaining: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_codes_roundtrip() {
        for raw in [0u32, 1, 2, 3, 4, 5, 6, 42, 1000, 0xdead_beef] {
            assert_eq!(AcquiredInfo::from_raw(raw).raw(), raw);
        }
        for raw in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 1000, 0xdead_beef] {
            assert_eq!(FingerprintError::from_raw(raw).raw(), raw);
        }
        assert_eq!(
            AcquiredInfo::from_raw(0x1337),
            AcquiredInfo::Vendor(0x1337)
        );
        assert_eq!(
            FingerprintError::from_raw(0x1337),
            FingerprintError::Vendor(0x1337)
        );
    }
}
