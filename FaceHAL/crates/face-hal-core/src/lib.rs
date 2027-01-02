//! Domain layer for the legacy Samsung face-unlock HAL (`face.default.so`).
//!
//! This crate is platform- and FFI-free. It defines the contracts a face
//! backend must satisfy, the HAL event model, the shared `hw_auth_token_t`
//! encoding, and a reference software backend used by tests and for ABI
//! validation on device.

pub mod backend;
pub mod error;
pub mod event;
pub mod hat;
pub mod hat_backend;
pub mod mock;
pub mod service;
pub mod wire;

pub use backend::{EventSink, FaceBackend};
pub use error::HalError;
pub use event::{AcquiredInfo, FaceError, FaceEvent};
pub use hat::{HatAuthority, HwAuthToken};
pub use hat_backend::HatProtectedBackend;
pub use mock::MockBackend;
pub use service::{EventDispatcher, FaceService, Notifier};
pub use wire::{EncodedEvent, FaceMsg};
