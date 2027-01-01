//! C-layout `fingerprint_msg_t` shared with the framework callback and the
//! vendor `libbauthserver.so` notify bridge.
//!
//! The layout was recovered from
//! `vendor.samsung.hardware.biometrics.fingerprint@3.0-service`:
//! `type` is at +0x00, the union starts at +0x08 (it is 8-byte aligned in the
//! vendor compilation unit), and the union payloads are:
//!
//! * error:     `error` u32 at +0x08
//! * acquired:  `acquired_info` u32 at +0x08
//! * enrolling: `gid` +0x08, `fid` +0x0c, `remaining` +0x10
//! * removed:   same as enrolling
//! * enumerated: same as enrolling
//! * auth:      `gid` +0x08, `fid` +0x0c, `hw_auth_token_t` (69 bytes) +0x10

use crate::event::{AcquiredInfo, FingerprintError, FingerprintEvent};
use crate::hat::HwAuthToken;

pub const FINGERPRINT_ERROR: i32 = -1;
pub const FINGERPRINT_ACQUIRED: i32 = 1;
pub const FINGERPRINT_TEMPLATE_ENROLLING: i32 = 3;
pub const FINGERPRINT_TEMPLATE_REMOVED: i32 = 4;
pub const FINGERPRINT_AUTHENTICATED: i32 = 5;
pub const FINGERPRINT_TEMPLATE_ENUMERATING: i32 = 6;

/// Packed `hw_auth_token_t` length, re-exported for FFI callers.
pub const TOKEN_SIZE: usize = crate::hat::HW_AUTH_TOKEN_SIZE;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FingerprintErrorData {
    pub error: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FingerprintAcquiredData {
    pub acquired_info: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FingerprintEnrolledData {
    pub gid: u32,
    pub fid: u32,
    pub remaining: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FingerprintAuthenticatedData {
    pub gid: u32,
    pub fid: u32,
    pub hw_auth_token: HwAuthToken,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union FingerprintMsgData {
    pub error: FingerprintErrorData,
    pub acquired: FingerprintAcquiredData,
    pub enrolled: FingerprintEnrolledData,
    pub removed: FingerprintEnrolledData,
    pub enumerated: FingerprintEnrolledData,
    pub authenticated: FingerprintAuthenticatedData,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FingerprintMsg {
    pub msg_type: i32,
    pub reserved: i32,
    pub data: FingerprintMsgData,
}

/// Converts a core event into the C message the framework expects.
pub fn encode_event(event: &FingerprintEvent) -> FingerprintMsg {
    match event {
        FingerprintEvent::Error(error) => FingerprintMsg {
            msg_type: FINGERPRINT_ERROR,
            reserved: 0,
            data: FingerprintMsgData {
                error: FingerprintErrorData {
                    error: error.raw(),
                },
            },
        },
        FingerprintEvent::Acquired(info) => FingerprintMsg {
            msg_type: FINGERPRINT_ACQUIRED,
            reserved: 0,
            data: FingerprintMsgData {
                acquired: FingerprintAcquiredData {
                    acquired_info: info.raw(),
                },
            },
        },
        FingerprintEvent::Enroll {
            gid,
            fid,
            remaining,
        } => FingerprintMsg {
            msg_type: FINGERPRINT_TEMPLATE_ENROLLING,
            reserved: 0,
            data: FingerprintMsgData {
                enrolled: FingerprintEnrolledData {
                    gid: *gid,
                    fid: *fid,
                    remaining: *remaining,
                },
            },
        },
        FingerprintEvent::Removed {
            gid,
            fid,
            remaining,
        } => FingerprintMsg {
            msg_type: FINGERPRINT_TEMPLATE_REMOVED,
            reserved: 0,
            data: FingerprintMsgData {
                removed: FingerprintEnrolledData {
                    gid: *gid,
                    fid: *fid,
                    remaining: *remaining,
                },
            },
        },
        FingerprintEvent::Enumerated {
            gid,
            fid,
            remaining,
        } => FingerprintMsg {
            msg_type: FINGERPRINT_TEMPLATE_ENUMERATING,
            reserved: 0,
            data: FingerprintMsgData {
                enumerated: FingerprintEnrolledData {
                    gid: *gid,
                    fid: *fid,
                    remaining: *remaining,
                },
            },
        },
        FingerprintEvent::Authenticated { gid, fid, token } => FingerprintMsg {
            msg_type: FINGERPRINT_AUTHENTICATED,
            reserved: 0,
            data: FingerprintMsgData {
                authenticated: FingerprintAuthenticatedData {
                    gid: *gid,
                    fid: *fid,
                    hw_auth_token: token.unwrap_or_else(|| HwAuthToken::unsigned(0, 0, 0, 0, 0)),
                },
            },
        },
    }
}

/// Decodes a callback message emitted by a vendor backend.
pub fn decode_event(msg: &FingerprintMsg) -> Option<FingerprintEvent> {
    match msg.msg_type {
        FINGERPRINT_ERROR => {
            let data = unsafe { msg.data.error };
            Some(FingerprintEvent::Error(FingerprintError::from_raw(data.error)))
        }
        FINGERPRINT_ACQUIRED => {
            let data = unsafe { msg.data.acquired };
            Some(FingerprintEvent::Acquired(AcquiredInfo::from_raw(
                data.acquired_info,
            )))
        }
        FINGERPRINT_TEMPLATE_ENROLLING => {
            let data = unsafe { msg.data.enrolled };
            Some(FingerprintEvent::Enroll {
                gid: data.gid,
                fid: data.fid,
                remaining: data.remaining,
            })
        }
        FINGERPRINT_TEMPLATE_REMOVED => {
            let data = unsafe { msg.data.removed };
            Some(FingerprintEvent::Removed {
                gid: data.gid,
                fid: data.fid,
                remaining: data.remaining,
            })
        }
        FINGERPRINT_TEMPLATE_ENUMERATING => {
            let data = unsafe { msg.data.enumerated };
            Some(FingerprintEvent::Enumerated {
                gid: data.gid,
                fid: data.fid,
                remaining: data.remaining,
            })
        }
        FINGERPRINT_AUTHENTICATED => {
            let data = unsafe { msg.data.authenticated };
            Some(FingerprintEvent::Authenticated {
                gid: data.gid,
                fid: data.fid,
                token: Some(data.hw_auth_token),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hat::HW_AUTH_BIOMETRIC;

    #[test]
    fn message_layout_matches_service_offsets() {
        assert_eq!(core::mem::offset_of!(FingerprintMsg, msg_type), 0x00);
        assert_eq!(core::mem::offset_of!(FingerprintMsg, data), 0x08);
        assert_eq!(
            core::mem::offset_of!(FingerprintAuthenticatedData, hw_auth_token),
            0x08
        );
        assert_eq!(core::mem::size_of::<HwAuthToken>(), 69);
    }

    #[test]
    fn event_roundtrip() {
        let token = HwAuthToken::signed(1, 2, 3, HW_AUTH_BIOMETRIC, 4, [7; 32]);
        let events = [
            FingerprintEvent::Error(FingerprintError::Timeout),
            FingerprintEvent::Acquired(AcquiredInfo::Partial),
            FingerprintEvent::Enroll {
                gid: 10,
                fid: 11,
                remaining: 12,
            },
            FingerprintEvent::Removed {
                gid: 20,
                fid: 21,
                remaining: 22,
            },
            FingerprintEvent::Enumerated {
                gid: 30,
                fid: 31,
                remaining: 32,
            },
            FingerprintEvent::Authenticated {
                gid: 40,
                fid: 41,
                token: Some(token),
            },
        ];
        for event in events {
            let msg = encode_event(&event);
            assert_eq!(decode_event(&msg), Some(event));
        }
    }

}
