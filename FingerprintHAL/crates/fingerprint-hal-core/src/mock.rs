use std::collections::BTreeMap;
use std::sync::Arc;

use crate::backend::{EventSink, FingerprintBackend};
use crate::error::HalError;
use crate::event::{AcquiredInfo, FingerprintError, FingerprintEvent};
use crate::hat::{HwAuthToken, HW_AUTH_BIOMETRIC};

/// In-memory reference backend. It models the observable HAL behavior without
/// touching `/dev/esfp0` or the vendor TEE stack, which makes it useful for
/// host tests and for validating the ABI on a live device.
pub struct MockBackend {
    sink: Option<Arc<dyn EventSink>>,
    opened: bool,
    notify_registered: bool,
    challenge: u64,
    authenticator_id: u64,
    next_fid: u32,
    active_group: u32,
    templates: BTreeMap<u32, Vec<u32>>,
}

impl MockBackend {
    pub fn new() -> Self {
        Self {
            sink: None,
            opened: false,
            notify_registered: false,
            challenge: 0,
            authenticator_id: 1,
            next_fid: 1,
            active_group: 0,
            templates: BTreeMap::new(),
        }
    }

    fn sender(&self) -> Result<Arc<dyn EventSink>, HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        self.sink
            .clone()
            .ok_or_else(|| HalError::Backend("mock backend has no event sink".into()))
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FingerprintBackend for MockBackend {
    fn open(&mut self, sink: Arc<dyn EventSink>) -> Result<(), HalError> {
        if self.opened {
            return Err(HalError::Backend("mock backend already open".into()));
        }
        self.sink = Some(sink);
        self.opened = true;
        Ok(())
    }

    fn close(&mut self) -> Result<(), HalError> {
        self.sink = None;
        self.opened = false;
        self.notify_registered = false;
        Ok(())
    }

    fn set_notify(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        self.notify_registered = true;
        Ok(())
    }

    fn pre_enroll(&mut self) -> Result<u64, HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        self.challenge = self.challenge.wrapping_add(1);
        Ok(self.challenge)
    }

    fn enroll(&mut self, _hat: &HwAuthToken, gid: u32, _timeout_sec: u32) -> Result<(), HalError> {
        let sink = self.sender()?;
        let fid = self.next_fid;
        self.next_fid = self.next_fid.wrapping_add(1).max(1);
        self.templates.entry(gid).or_default().push(fid);
        self.authenticator_id = self.authenticator_id.wrapping_add(1);
        sink.emit(FingerprintEvent::Acquired(AcquiredInfo::Good));
        sink.emit(FingerprintEvent::Enroll {
            gid,
            fid,
            remaining: 0,
        });
        Ok(())
    }

    fn post_enroll(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        Ok(())
    }

    fn get_authenticator_id(&mut self) -> Result<u64, HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        Ok(self.authenticator_id)
    }

    fn set_active_group(&mut self, gid: u32, _store_path: &str) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        self.active_group = gid;
        Ok(())
    }

    fn authenticate(&mut self, operation_id: u64, gid: u32) -> Result<(), HalError> {
        let sink = self.sender()?;
        let fid = self
            .templates
            .get(&gid)
            .and_then(|ids| ids.first())
            .copied();
        match fid {
            Some(fid) => {
                let token = HwAuthToken::unsigned(
                    operation_id,
                    u64::from(gid),
                    self.authenticator_id,
                    HW_AUTH_BIOMETRIC,
                    0,
                );
                sink.emit(FingerprintEvent::Acquired(AcquiredInfo::Good));
                sink.emit(FingerprintEvent::Authenticated {
                    gid,
                    fid,
                    token: Some(token),
                });
            }
            None => sink.emit(FingerprintEvent::Error(
                FingerprintError::UnableToProcess,
            )),
        }
        Ok(())
    }

    fn cancel(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        Ok(())
    }

    fn enumerate(&mut self) -> Result<(), HalError> {
        let sink = self.sender()?;
        let gid = self.active_group;
        let count = self.templates.get(&gid).map_or(0, Vec::len);
        let fids = self.templates.get(&gid).cloned().unwrap_or_default();
        for (index, fid) in fids.into_iter().enumerate() {
            sink.emit(FingerprintEvent::Enumerated {
                gid,
                fid,
                remaining: (count - index - 1) as u32,
            });
        }
        Ok(())
    }

    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError> {
        let sink = self.sender()?;
        let remaining = match self.templates.get_mut(&gid) {
            Some(ids) => {
                ids.retain(|candidate| *candidate != fid);
                ids.len() as u32
            }
            None => 0,
        };
        sink.emit(FingerprintEvent::Removed {
            gid,
            fid,
            remaining,
        });
        Ok(())
    }

    fn request(
        &mut self,
        _op: u32,
        input: &[u8],
        output: &mut [u8],
        _arg: u32,
    ) -> Result<i32, HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        let written = input.len().min(output.len());
        output[..written].copy_from_slice(&input[..written]);
        Ok(written as i32)
    }
}
