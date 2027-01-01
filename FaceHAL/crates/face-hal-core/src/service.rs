use std::sync::{Arc, Mutex};

use crate::backend::{EventSink, FaceBackend};
use crate::error::HalError;
use crate::event::FaceEvent;
use crate::hat::HwAuthToken;

/// Receives HAL events and forwards them to the framework callback.
pub trait Notifier: Send {
    fn notify(&self, event: &FaceEvent);
}

/// Thread-safe fan-out point between a backend and the current notifier.
pub struct EventDispatcher {
    notifier: Mutex<Option<Box<dyn Notifier>>>,
}

impl EventDispatcher {
    pub fn new() -> Self {
        Self {
            notifier: Mutex::new(None),
        }
    }

    pub fn set_notifier(&self, notifier: Box<dyn Notifier>) {
        *self
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(notifier);
    }

    pub fn clear_notifier(&self) {
        *self
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

impl Default for EventDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl EventSink for EventDispatcher {
    fn emit(&self, event: FaceEvent) {
        let guard = self
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(notifier) = guard.as_ref() {
            notifier.notify(&event);
        }
    }
}

/// Stateful HAL facade: validates inputs and owns the backend lifecycle.
/// All framework-facing calls go through here so the backend stays replaceable.
pub struct FaceService {
    backend: Box<dyn FaceBackend>,
    dispatcher: Arc<EventDispatcher>,
    opened: bool,
}

impl FaceService {
    pub fn new(backend: Box<dyn FaceBackend>) -> Self {
        Self {
            backend,
            dispatcher: Arc::new(EventDispatcher::new()),
            opened: false,
        }
    }

    pub fn open(&mut self) -> Result<(), HalError> {
        if self.opened {
            return Ok(());
        }
        self.backend.open(self.dispatcher.clone())?;
        self.opened = true;
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Ok(());
        }
        self.dispatcher.clear_notifier();
        let result = self.backend.close();
        self.opened = false;
        result
    }

    pub fn set_notify(&mut self, notifier: Box<dyn Notifier>) -> Result<(), HalError> {
        self.ensure_open()?;
        self.dispatcher.set_notifier(notifier);
        self.backend.set_notify()
    }

    pub fn clear_notify(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        self.dispatcher.clear_notifier();
        Ok(())
    }

    pub fn pre_enroll(&mut self) -> Result<u64, HalError> {
        self.ensure_open()?;
        self.backend.pre_enroll()
    }

    pub fn enroll(
        &mut self,
        hat: Option<&HwAuthToken>,
        gid: u32,
        timeout_sec: u32,
        flag: u32,
    ) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend.enroll(hat, gid, timeout_sec, flag)
    }

    pub fn post_enroll(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend.post_enroll()
    }

    pub fn get_authenticator_id(&mut self) -> Result<u64, HalError> {
        self.ensure_open()?;
        self.backend.get_authenticator_id()
    }

    pub fn cancel(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend.cancel()
    }

    pub fn enumerate(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend.enumerate()
    }

    pub fn cancel_enumeration(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend.cancel_enumeration()
    }

    pub fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend.remove(gid, fid)
    }

    pub fn set_active_group(&mut self, gid: u32, store_path: &str) -> Result<(), HalError> {
        self.ensure_open()?;
        if store_path.is_empty() || store_path.len() >= 4096 {
            return Err(HalError::InvalidArgument(
                "face store path is empty or too long".into(),
            ));
        }
        self.backend.set_active_group(gid, store_path)
    }

    pub fn authenticate(
        &mut self,
        operation_id: u64,
        gid: u32,
        secure_level: u32,
        data: &[u8],
    ) -> Result<(), HalError> {
        self.ensure_open()?;
        self.backend
            .authenticate(operation_id, gid, secure_level, data)
    }

    pub fn request(
        &mut self,
        cmd: u32,
        input: &[u8],
        output: &mut [u8],
        arg: u32,
    ) -> Result<i32, HalError> {
        self.ensure_open()?;
        self.backend.request(cmd, input, output, arg)
    }

    pub fn process_front_image(
        &mut self,
        data: &[u8],
        width: i32,
        height: i32,
        rotation: i32,
        format: i32,
    ) -> Result<i32, HalError> {
        self.ensure_open()?;
        self.backend
            .process_front_image(data, width, height, rotation, format)
    }

    fn ensure_open(&self) -> Result<(), HalError> {
        if self.opened {
            Ok(())
        } else {
            Err(HalError::NotOpen)
        }
    }
}
