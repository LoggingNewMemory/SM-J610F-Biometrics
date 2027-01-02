//! Backend decorator that makes the face engine participate in KanaTEE's
//! shared hardware-auth-token authority.

use std::sync::Arc;

use crate::backend::{EventSink, FaceBackend};
use crate::error::HalError;
use crate::event::{FaceError, FaceEvent};
use crate::hat::{HatAuthority, HwAuthToken};

/// Wraps a backend so enrollment HAT tokens are verified against KanaTEE's HAT
/// key and authentication tokens are re-signed with that same key before
/// reaching `faced`.
pub struct HatProtectedBackend<B> {
    inner: B,
    authority: Arc<dyn HatAuthority>,
}

impl<B> HatProtectedBackend<B> {
    pub fn new(inner: B, authority: Arc<dyn HatAuthority>) -> Self {
        Self { inner, authority }
    }
}

struct HatEventSink {
    inner: Arc<dyn EventSink>,
    authority: Arc<dyn HatAuthority>,
}

impl EventSink for HatEventSink {
    fn emit(&self, event: FaceEvent) {
        let event = match event {
            FaceEvent::Authenticated {
                gid,
                fid,
                token: Some(token),
                wrapped_object,
            } => match self.authority.resign(&token) {
                Ok(token) => FaceEvent::Authenticated {
                    gid,
                    fid,
                    token: Some(token),
                    wrapped_object,
                },
                Err(_) => FaceEvent::Error(FaceError::VENDOR_ERROR),
            },
            other => other,
        };
        self.inner.emit(event);
    }
}

impl<B: FaceBackend> FaceBackend for HatProtectedBackend<B> {
    fn open(&mut self, sink: Arc<dyn EventSink>) -> Result<(), HalError> {
        let sink: Arc<dyn EventSink> = Arc::new(HatEventSink {
            inner: sink,
            authority: self.authority.clone(),
        });
        self.inner.open(sink)
    }

    fn close(&mut self) -> Result<(), HalError> {
        self.inner.close()
    }

    fn set_notify(&mut self) -> Result<(), HalError> {
        self.inner.set_notify()
    }

    fn pre_enroll(&mut self) -> Result<u64, HalError> {
        self.inner.pre_enroll()
    }

    fn enroll(
        &mut self,
        hat: Option<&HwAuthToken>,
        gid: u32,
        timeout_sec: u32,
        flag: u32,
    ) -> Result<(), HalError> {
        if let Some(token) = hat {
            if !self.authority.verify(token)? {
                return Err(HalError::InvalidArgument(
                    "KanaTEE HAT verification failed".into(),
                ));
            }
            self.inner.enroll(Some(token), gid, timeout_sec, flag)
        } else if flag == 0 {
            Err(HalError::InvalidArgument(
                "missing HAT token for face enrollment".into(),
            ))
        } else {
            self.inner.enroll(None, gid, timeout_sec, flag)
        }
    }

    fn post_enroll(&mut self) -> Result<(), HalError> {
        self.inner.post_enroll()
    }

    fn get_authenticator_id(&mut self) -> Result<u64, HalError> {
        self.inner.get_authenticator_id()
    }

    fn cancel(&mut self) -> Result<(), HalError> {
        self.inner.cancel()
    }

    fn enumerate(&mut self) -> Result<(), HalError> {
        self.inner.enumerate()
    }

    fn cancel_enumeration(&mut self) -> Result<(), HalError> {
        self.inner.cancel_enumeration()
    }

    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError> {
        self.inner.remove(gid, fid)
    }

    fn set_active_group(&mut self, gid: u32, store_path: &str) -> Result<(), HalError> {
        self.inner.set_active_group(gid, store_path)
    }

    fn authenticate(
        &mut self,
        operation_id: u64,
        gid: u32,
        secure_level: u32,
        data: &[u8],
    ) -> Result<(), HalError> {
        self.inner.authenticate(operation_id, gid, secure_level, data)
    }

    fn request(
        &mut self,
        cmd: u32,
        input: &[u8],
        output: &mut [u8],
        arg: u32,
    ) -> Result<i32, HalError> {
        self.inner.request(cmd, input, output, arg)
    }

    fn process_front_image(
        &mut self,
        data: &[u8],
        width: i32,
        height: i32,
        rotation: i32,
        format: i32,
    ) -> Result<i32, HalError> {
        self.inner
            .process_front_image(data, width, height, rotation, format)
    }
}
