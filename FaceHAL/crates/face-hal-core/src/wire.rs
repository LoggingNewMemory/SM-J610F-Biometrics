//! C-layout `face_msg_t` shared with `faced` and the vendor
//! `libFaceService.so` notify bridge.
//!
//! Layout recovered from `FaceServiceCallback` in `libFaceService.so` and
//! `FaceDaemonProxy::hal_notify_callback` in `faced`:
//!
//! ```text
//! +0x00 type: i32
//! +0x04 padding
//! +0x08 union {
//!   error:       error u32                         (-1)
//!   acquired:    acquired_info u32                 (1)
//!   enrolling:   gid u32, fid u32, progress u32,   (3)
//!                padding u32, timestamp u64 @+0x18
//!   removed:     gid u32, fid u32                  (4)
//!   auth:        gid u32, fid u32,                 (5)
//!                hw_auth_token_t @+0x10 (69 bytes),
//!                wrapped_object ptr @+0x58,
//!                wrapped_object_length u32 @+0x5c
//!   broadcast:   event u32                         (6)
//!   enumerated:  gid u32, fid u32, remaining u32   (7)
//! }
//! ```
//!
//! The overall message is `0x60` bytes on 32-bit ARM.

use std::ptr;

use crate::event::{AcquiredInfo, FaceError, FaceEvent};
use crate::hat::HwAuthToken;

pub const FACE_ERROR: i32 = -1;
pub const FACE_ACQUIRED: i32 = 1;
pub const FACE_ENROLLING: i32 = 3;
pub const FACE_REMOVED: i32 = 4;
pub const FACE_AUTHENTICATED: i32 = 5;
pub const FACE_BROADCAST: i32 = 6;
pub const FACE_ENUMERATED: i32 = 7;

/// Packed `hw_auth_token_t` length, re-exported for FFI callers.
pub const TOKEN_SIZE: usize = crate::hat::HW_AUTH_TOKEN_SIZE;

/// Upper bound for copying an opaque wrapped-object buffer from a vendor
/// callback. Prevents a corrupt length from causing an unbounded read.
pub const MAX_WRAPPED_OBJECT_LEN: usize = 16 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaceErrorData {
    pub error: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaceAcquiredData {
    pub acquired_info: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaceEnrollingData {
    pub gid: u32,
    pub fid: u32,
    pub progress: u32,
    pub reserved: u32,
    pub timestamp: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaceRemovedData {
    pub gid: u32,
    pub fid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FaceAuthenticatedData {
    pub gid: u32,
    pub fid: u32,
    pub hw_auth_token: HwAuthToken,
    pub padding: [u8; 3],
    pub wrapped_object: *const u8,
    pub wrapped_object_length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaceBroadcastData {
    pub event: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FaceEnumeratedData {
    pub gid: u32,
    pub fid: u32,
    pub remaining: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union FaceMsgData {
    pub error: FaceErrorData,
    pub acquired: FaceAcquiredData,
    pub enrolling: FaceEnrollingData,
    pub removed: FaceRemovedData,
    pub authenticated: FaceAuthenticatedData,
    pub broadcast: FaceBroadcastData,
    pub enumerated: FaceEnumeratedData,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FaceMsg {
    pub msg_type: i32,
    pub reserved: i32,
    pub data: FaceMsgData,
}

/// Owns the backing storage for `FaceAuthenticatedData::wrapped_object` while
/// the message is being delivered to the framework callback.
pub struct EncodedEvent {
    msg: FaceMsg,
    _wrapped: Option<Vec<u8>>,
}

impl EncodedEvent {
    pub fn msg(&self) -> &FaceMsg {
        &self.msg
    }
}

/// Converts a core event into the C message the daemon expects.
pub fn encode_event(event: &FaceEvent) -> EncodedEvent {
    let mut wrapped = None;
    let msg = match event {
        FaceEvent::Error(error) => FaceMsg {
            msg_type: FACE_ERROR,
            reserved: 0,
            data: FaceMsgData {
                error: FaceErrorData { error: error.raw() },
            },
        },
        FaceEvent::Acquired(info) => FaceMsg {
            msg_type: FACE_ACQUIRED,
            reserved: 0,
            data: FaceMsgData {
                acquired: FaceAcquiredData {
                    acquired_info: info.raw(),
                },
            },
        },
        FaceEvent::Enrolling {
            gid,
            fid,
            progress,
            timestamp,
        } => FaceMsg {
            msg_type: FACE_ENROLLING,
            reserved: 0,
            data: FaceMsgData {
                enrolling: FaceEnrollingData {
                    gid: *gid,
                    fid: *fid,
                    progress: *progress,
                    reserved: 0,
                    timestamp: *timestamp,
                },
            },
        },
        FaceEvent::Removed { gid, fid } => FaceMsg {
            msg_type: FACE_REMOVED,
            reserved: 0,
            data: FaceMsgData {
                removed: FaceRemovedData {
                    gid: *gid,
                    fid: *fid,
                },
            },
        },
        FaceEvent::Authenticated {
            gid,
            fid,
            token,
            wrapped_object,
        } => {
            let buffer = if wrapped_object.is_empty() {
                None
            } else {
                Some(wrapped_object.clone())
            };
            let (ptr, len) = match buffer.as_ref() {
                Some(bytes) => (bytes.as_ptr(), bytes.len() as u32),
                None => (ptr::null(), 0),
            };
            let data = FaceAuthenticatedData {
                gid: *gid,
                fid: *fid,
                hw_auth_token: token.unwrap_or_else(|| {
                    HwAuthToken::unsigned(0, 0, 0, crate::hat::HW_AUTH_BIOMETRIC, 0)
                }),
                padding: [0; 3],
                wrapped_object: ptr,
                wrapped_object_length: len,
            };
            wrapped = buffer;
            FaceMsg {
                msg_type: FACE_AUTHENTICATED,
                reserved: 0,
                data: FaceMsgData {
                    authenticated: data,
                },
            }
        }
        FaceEvent::Broadcast(event) => FaceMsg {
            msg_type: FACE_BROADCAST,
            reserved: 0,
            data: FaceMsgData {
                broadcast: FaceBroadcastData { event: *event },
            },
        },
        FaceEvent::Enumerated {
            gid,
            fid,
            remaining,
        } => FaceMsg {
            msg_type: FACE_ENUMERATED,
            reserved: 0,
            data: FaceMsgData {
                enumerated: FaceEnumeratedData {
                    gid: *gid,
                    fid: *fid,
                    remaining: *remaining,
                },
            },
        },
    };
    EncodedEvent {
        msg,
        _wrapped: wrapped,
    }
}

/// Decodes a callback message emitted by a vendor backend.
pub fn decode_event(msg: &FaceMsg) -> Option<FaceEvent> {
    match msg.msg_type {
        FACE_ERROR => {
            let data = unsafe { msg.data.error };
            Some(FaceEvent::Error(FaceError::from_raw(data.error)))
        }
        FACE_ACQUIRED => {
            let data = unsafe { msg.data.acquired };
            Some(FaceEvent::Acquired(AcquiredInfo::from_raw(
                data.acquired_info,
            )))
        }
        FACE_ENROLLING => {
            let data = unsafe { msg.data.enrolling };
            Some(FaceEvent::Enrolling {
                gid: data.gid,
                fid: data.fid,
                progress: data.progress,
                timestamp: data.timestamp,
            })
        }
        FACE_REMOVED => {
            let data = unsafe { msg.data.removed };
            Some(FaceEvent::Removed {
                gid: data.gid,
                fid: data.fid,
            })
        }
        FACE_AUTHENTICATED => {
            let data = unsafe { msg.data.authenticated };
            let len = data.wrapped_object_length as usize;
            let wrapped_object =
                if len == 0 || data.wrapped_object.is_null() || len > MAX_WRAPPED_OBJECT_LEN {
                    Vec::new()
                } else {
                    unsafe { std::slice::from_raw_parts(data.wrapped_object, len) }.to_vec()
                };
            Some(FaceEvent::Authenticated {
                gid: data.gid,
                fid: data.fid,
                token: Some(data.hw_auth_token),
                wrapped_object,
            })
        }
        FACE_BROADCAST => {
            let data = unsafe { msg.data.broadcast };
            Some(FaceEvent::Broadcast(data.event))
        }
        FACE_ENUMERATED => {
            let data = unsafe { msg.data.enumerated };
            Some(FaceEvent::Enumerated {
                gid: data.gid,
                fid: data.fid,
                remaining: data.remaining,
            })
        }
        _ => None,
    }
}

#[cfg(target_pointer_width = "32")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<FaceMsg>() == 0x60);
    assert!(offset_of!(FaceMsg, msg_type) == 0x00);
    assert!(offset_of!(FaceMsg, data) == 0x08);
    assert!(size_of::<FaceEnrollingData>() == 0x18);
    assert!(offset_of!(FaceEnrollingData, gid) == 0x00);
    assert!(offset_of!(FaceEnrollingData, fid) == 0x04);
    assert!(offset_of!(FaceEnrollingData, progress) == 0x08);
    assert!(offset_of!(FaceEnrollingData, timestamp) == 0x10);
    assert!(offset_of!(FaceAuthenticatedData, gid) == 0x00);
    assert!(offset_of!(FaceAuthenticatedData, fid) == 0x04);
    assert!(offset_of!(FaceAuthenticatedData, hw_auth_token) == 0x08);
    assert!(offset_of!(FaceAuthenticatedData, wrapped_object) == 0x50);
    assert!(offset_of!(FaceAuthenticatedData, wrapped_object_length) == 0x54);
    assert!(size_of::<FaceAuthenticatedData>() == 0x58);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hat::HW_AUTH_BIOMETRIC;

    #[test]
    fn event_roundtrip() {
        let token = HwAuthToken::signed(1, 2, 3, HW_AUTH_BIOMETRIC, 4, [7; 32]);
        let events = [
            FaceEvent::Error(FaceError::VENDOR_ERROR),
            FaceEvent::Acquired(AcquiredInfo::from_raw(0x3e9)),
            FaceEvent::Enrolling {
                gid: 10,
                fid: 11,
                progress: 100,
                timestamp: 12,
            },
            FaceEvent::Removed { gid: 20, fid: 21 },
            FaceEvent::Authenticated {
                gid: 40,
                fid: 41,
                token: Some(token),
                wrapped_object: b"wrapped".to_vec(),
            },
            FaceEvent::Broadcast(1),
            FaceEvent::Enumerated {
                gid: 30,
                fid: 31,
                remaining: 32,
            },
        ];
        for event in events {
            let encoded = encode_event(&event);
            assert_eq!(decode_event(encoded.msg()), Some(event));
        }
    }

    #[test]
    fn null_token_encodes_unsigned_token() {
        let encoded = encode_event(&FaceEvent::Authenticated {
            gid: 1,
            fid: 2,
            token: None,
            wrapped_object: Vec::new(),
        });
        match decode_event(encoded.msg()).unwrap() {
            FaceEvent::Authenticated { token, .. } => {
                let token = token.unwrap();
                assert_eq!(token.authenticator_type(), HW_AUTH_BIOMETRIC);
                assert_eq!(token.hmac(), &[0u8; 32]);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
