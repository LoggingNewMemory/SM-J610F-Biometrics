//! Domain layer for KanaTEE's legacy Android fingerprint HAL.
//!
//! This crate is platform- and FFI-free. It defines the contracts a
//! fingerprint backend must satisfy, the HAL event model, the shared
//! `hw_auth_token_t` encoding, and a reference software backend used by tests
//! and for ABI validation on device.

pub mod backend;
pub mod error;
pub mod event;
pub mod hat;
pub mod mock;
pub mod service;
pub mod wire;

pub use backend::{EventSink, FingerprintBackend};
pub use error::HalError;
pub use event::{AcquiredInfo, FingerprintError, FingerprintEvent};
pub use hat::HwAuthToken;
pub use mock::MockBackend;
pub use service::{EventDispatcher, FingerprintService, Notifier};
pub use wire::FingerprintMsg;
