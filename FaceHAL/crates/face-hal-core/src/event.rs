use crate::hat::HwAuthToken;

/// Raw error code delivered over the legacy Samsung face HAL callback.
///
/// The stock callback wrapper collapses engine errors to `1` or `0x3ec`, so
/// the core keeps the wire value intact instead of inventing a lossy enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaceError(u32);

impl FaceError {
    pub const HARDWARE_UNAVAILABLE: Self = Self(1);
    pub const VENDOR_ERROR: Self = Self(0x3ec);

    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Raw acquisition code delivered over the legacy Samsung face HAL callback.
///
/// Observed vendor codes include `0x3e9`/`0x3ea` (SSRM start/stop) and engine
/// status values passed through by `FaceServiceCallback::sendAcquired`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcquiredInfo(u32);

impl AcquiredInfo {
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Events emitted asynchronously to `faced` through
/// `face_notify_t(const face_msg_t *)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaceEvent {
    Error(FaceError),
    Acquired(AcquiredInfo),
    Enrolling {
        gid: u32,
        fid: u32,
        progress: u32,
        /// 64-bit tail field at `face_msg_t + 0x18`.
        timestamp: u64,
    },
    Removed {
        gid: u32,
        fid: u32,
    },
    Authenticated {
        gid: u32,
        fid: u32,
        token: Option<HwAuthToken>,
        /// Opaque vendor payload carried at `face_msg_t + 0x58/+0x5c`.
        wrapped_object: Vec<u8>,
    },
    Broadcast(u32),
    Enumerated {
        gid: u32,
        fid: u32,
        remaining: u32,
    },
}
