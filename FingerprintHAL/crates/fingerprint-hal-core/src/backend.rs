use std::sync::Arc;

use crate::error::HalError;
use crate::event::FingerprintEvent;
use crate::hat::HwAuthToken;

/// Destination for asynchronous fingerprint events. Kept as a narrow contract
/// so backends can be tested without Android or a vendor library.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: FingerprintEvent);
}

/// Contract for the engine behind the HAL.
///
/// The legacy HAL maps one-to-one onto these operations; the vendor
/// `libbauthserver.so` adapter and the in-memory mock both implement it.
/// Events (`onAcquired`, `onEnrollResult`, ...) are delivered through the sink
/// passed to [`FingerprintBackend::open`].
pub trait FingerprintBackend: Send {
    fn open(&mut self, sink: Arc<dyn EventSink>) -> Result<(), HalError>;
    fn close(&mut self) -> Result<(), HalError>;

    /// Registers the backend's native callback bridge after the framework has
    /// installed its notification callback.
    fn set_notify(&mut self) -> Result<(), HalError>;

    fn pre_enroll(&mut self) -> Result<u64, HalError>;
    fn enroll(&mut self, hat: &HwAuthToken, gid: u32, timeout_sec: u32) -> Result<(), HalError>;
    fn post_enroll(&mut self) -> Result<(), HalError>;
    fn get_authenticator_id(&mut self) -> Result<u64, HalError>;
    fn set_active_group(&mut self, gid: u32, store_path: &str) -> Result<(), HalError>;
    fn authenticate(&mut self, operation_id: u64, gid: u32) -> Result<(), HalError>;
    fn cancel(&mut self) -> Result<(), HalError>;
    fn enumerate(&mut self) -> Result<(), HalError>;
    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError>;

    /// Samsung's vendor extension (`sehRequest`, device slot 0x6c). Returns the
    /// backend's raw non-negative result or a HAL error.
    fn request(
        &mut self,
        op: u32,
        input: &[u8],
        output: &mut [u8],
        arg: u32,
    ) -> Result<i32, HalError>;
}
