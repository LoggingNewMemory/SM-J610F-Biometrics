use std::collections::BTreeMap;
use std::sync::Arc;

use crate::backend::{EventSink, FaceBackend};
use crate::error::HalError;
use crate::event::{AcquiredInfo, FaceError, FaceEvent};
use crate::hat::{HwAuthToken, HW_AUTH_BIOMETRIC};

struct PendingEnroll {
    gid: u32,
    flag: u32,
}

struct PendingAuthenticate {
    operation_id: u64,
    gid: u32,
    _secure_level: u32,
    _data: Vec<u8>,
}

enum Pending {
    Enroll(PendingEnroll),
    Authenticate(PendingAuthenticate),
}

/// In-memory reference backend. It models the observable HAL state machine
/// without touching the camera, `/dev/esfp*`, or the vendor TEE stack, which
/// makes it useful for host tests and on-device ABI validation.
pub struct MockBackend {
    sink: Option<Arc<dyn EventSink>>,
    opened: bool,
    notify_registered: bool,
    challenge: u64,
    authenticator_id: u64,
    next_fid: u32,
    active_group: Option<u32>,
    templates: BTreeMap<u32, Vec<u32>>,
    pending: Option<Pending>,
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
            active_group: None,
            templates: BTreeMap::new(),
            pending: None,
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

impl FaceBackend for MockBackend {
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
        self.pending = None;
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

    fn enroll(
        &mut self,
        hat: Option<&HwAuthToken>,
        gid: u32,
        _timeout_sec: u32,
        flag: u32,
    ) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        if flag > 1 || (hat.is_none() && flag == 0) {
            return Err(HalError::Vendor(-2));
        }
        if self.active_group != Some(gid) {
            return Err(HalError::Vendor(-2));
        }
        self.pending = Some(Pending::Enroll(PendingEnroll { gid, flag }));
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

    fn cancel(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        self.pending = None;
        Ok(())
    }

    fn enumerate(&mut self) -> Result<(), HalError> {
        let sink = self.sender()?;
        let Some(gid) = self.active_group else {
            return Ok(());
        };
        let fids = self.templates.get(&gid).cloned().unwrap_or_default();
        let count = fids.len();
        for (index, fid) in fids.into_iter().enumerate() {
            sink.emit(FaceEvent::Enumerated {
                gid,
                fid,
                remaining: (count - index - 1) as u32,
            });
        }
        Ok(())
    }

    fn cancel_enumeration(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        Ok(())
    }

    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError> {
        let sink = self.sender()?;
        if self.active_group != Some(gid) {
            return Ok(());
        }
        if fid == 0 {
            self.templates.remove(&gid);
        } else if let Some(fids) = self.templates.get_mut(&gid) {
            fids.retain(|candidate| *candidate != fid);
        }
        sink.emit(FaceEvent::Removed { gid, fid });
        Ok(())
    }

    fn set_active_group(&mut self, gid: u32, _store_path: &str) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        self.active_group = Some(gid);
        Ok(())
    }

    fn authenticate(
        &mut self,
        operation_id: u64,
        gid: u32,
        secure_level: u32,
        data: &[u8],
    ) -> Result<(), HalError> {
        if !self.opened {
            return Err(HalError::NotOpen);
        }
        if self.active_group != Some(gid) {
            return Ok(());
        }
        if self.templates.get(&gid).map_or(true, Vec::is_empty) {
            let sink = self.sender()?;
            sink.emit(FaceEvent::Error(FaceError::VENDOR_ERROR));
            return Ok(());
        }
        self.pending = Some(Pending::Authenticate(PendingAuthenticate {
            operation_id,
            gid,
            _secure_level: secure_level,
            _data: data.to_vec(),
        }));
        Ok(())
    }

    fn request(
        &mut self,
        _cmd: u32,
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

    fn process_front_image(
        &mut self,
        _data: &[u8],
        _width: i32,
        _height: i32,
        _rotation: i32,
        _format: i32,
    ) -> Result<i32, HalError> {
        let sink = self.sender()?;
        match self.pending.take() {
            Some(Pending::Enroll(PendingEnroll { gid, flag })) => {
                let fid = if flag == 0 {
                    let fid = self.next_fid;
                    self.next_fid = self.next_fid.wrapping_add(1).max(1);
                    self.templates.entry(gid).or_default().push(fid);
                    self.authenticator_id = self.authenticator_id.wrapping_add(1);
                    fid
                } else {
                    0
                };
                sink.emit(FaceEvent::Enrolling {
                    gid,
                    fid,
                    progress: 100,
                    timestamp: 0,
                });
                Ok(0)
            }
            Some(Pending::Authenticate(pending)) => {
                let fid = self
                    .templates
                    .get(&pending.gid)
                    .and_then(|fids| fids.first())
                    .copied();
                match fid {
                    Some(fid) => {
                        let token = HwAuthToken::unsigned(
                            pending.operation_id,
                            u64::from(pending.gid),
                            self.authenticator_id,
                            HW_AUTH_BIOMETRIC,
                            0,
                        );
                        sink.emit(FaceEvent::Acquired(AcquiredInfo::from_raw(0x3e9)));
                        sink.emit(FaceEvent::Authenticated {
                            gid: pending.gid,
                            fid,
                            token: Some(token),
                            wrapped_object: b"mock-wrapped".to_vec(),
                        });
                    }
                    None => sink.emit(FaceEvent::Error(FaceError::VENDOR_ERROR)),
                }
                Ok(0)
            }
            None => Ok(1),
        }
    }
}
