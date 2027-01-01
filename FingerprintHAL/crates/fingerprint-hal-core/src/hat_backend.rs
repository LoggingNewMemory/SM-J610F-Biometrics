//! Backend decorator that makes a fingerprint engine participate in KanaTEE's
//! shared hardware-auth-token authority.

use std::sync::Arc;

use crate::backend::{EventSink, FingerprintBackend};
use crate::error::HalError;
use crate::event::{FingerprintError, FingerprintEvent};
use crate::hat::{HatAuthority, HwAuthToken};

/// Wraps a backend so enrollment tokens are verified against KanaTEE's HAT key
/// and authentication tokens are re-signed with that same key before reaching
/// the Android framework.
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
    fn emit(&self, event: FingerprintEvent) {
        let event = match event {
            FingerprintEvent::Authenticated {
                gid,
                fid,
                token: Some(token),
            } => match self.authority.resign(&token) {
                Ok(token) => FingerprintEvent::Authenticated {
                    gid,
                    fid,
                    token: Some(token),
                },
                Err(_) => FingerprintEvent::Error(FingerprintError::UnableToProcess),
            },
            other => other,
        };
        self.inner.emit(event);
    }
}

impl<B: FingerprintBackend> FingerprintBackend for HatProtectedBackend<B> {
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

    fn enroll(&mut self, hat: &HwAuthToken, gid: u32, timeout_sec: u32) -> Result<(), HalError> {
        if !self.authority.verify(hat)? {
            return Err(HalError::InvalidArgument(
                "KanaTEE HAT verification failed".into(),
            ));
        }
        self.inner.enroll(hat, gid, timeout_sec)
    }

    fn post_enroll(&mut self) -> Result<(), HalError> {
        self.inner.post_enroll()
    }

    fn get_authenticator_id(&mut self) -> Result<u64, HalError> {
        self.inner.get_authenticator_id()
    }

    fn set_active_group(&mut self, gid: u32, store_path: &str) -> Result<(), HalError> {
        self.inner.set_active_group(gid, store_path)
    }

    fn authenticate(&mut self, operation_id: u64, gid: u32) -> Result<(), HalError> {
        self.inner.authenticate(operation_id, gid)
    }

    fn cancel(&mut self) -> Result<(), HalError> {
        self.inner.cancel()
    }

    fn enumerate(&mut self) -> Result<(), HalError> {
        self.inner.enumerate()
    }

    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError> {
        self.inner.remove(gid, fid)
    }

    fn request(
        &mut self,
        op: u32,
        input: &[u8],
        output: &mut [u8],
        arg: u32,
    ) -> Result<i32, HalError> {
        self.inner.request(op, input, output, arg)
    }
}
