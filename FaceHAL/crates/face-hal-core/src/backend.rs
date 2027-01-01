use std::sync::Arc;

use crate::error::HalError;
use crate::event::FaceEvent;
use crate::hat::HwAuthToken;

/// Destination for asynchronous face events. Kept as a narrow contract so
/// backends can be tested without Android or a vendor library.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: FaceEvent);
}

/// Contract for the engine behind the Samsung face HAL.
///
/// The legacy `face.default.so` forwards each method directly to the
/// `ss_face_*` wrappers in `libFaceService.so`. The vendor adapter and the
/// in-memory mock both implement this contract.
pub trait FaceBackend: Send {
    fn open(&mut self, sink: Arc<dyn EventSink>) -> Result<(), HalError>;
    fn close(&mut self) -> Result<(), HalError>;

    /// Registers the backend's native callback bridge after the daemon has
    /// installed its notification callback.
    fn set_notify(&mut self) -> Result<(), HalError>;

    fn pre_enroll(&mut self) -> Result<u64, HalError>;

    /// `hat` is optional because the vendor API allows a NULL token when
    /// `flag == 1` (interim enrollment).
    fn enroll(
        &mut self,
        hat: Option<&HwAuthToken>,
        gid: u32,
        timeout_sec: u32,
        flag: u32,
    ) -> Result<(), HalError>;

    fn post_enroll(&mut self) -> Result<(), HalError>;
    fn get_authenticator_id(&mut self) -> Result<u64, HalError>;
    fn cancel(&mut self) -> Result<(), HalError>;
    fn enumerate(&mut self) -> Result<(), HalError>;
    fn cancel_enumeration(&mut self) -> Result<(), HalError>;
    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError>;
    fn set_active_group(&mut self, gid: u32, store_path: &str) -> Result<(), HalError>;
    fn authenticate(
        &mut self,
        operation_id: u64,
        gid: u32,
        secure_level: u32,
        data: &[u8],
    ) -> Result<(), HalError>;

    /// Samsung extension (`request` at device slot `0x70`). Returns the raw
    /// non-negative vendor result or a HAL error.
    fn request(
        &mut self,
        cmd: u32,
        input: &[u8],
        output: &mut [u8],
        arg: u32,
    ) -> Result<i32, HalError>;

    /// Samsung camera frame delivery (`processFrontImage` at slot `0x74`).
    /// The vendor implementation receives fixed 640x480 dimensions internally
    /// but the HAL still forwards the caller's metadata unchanged.
    fn process_front_image(
        &mut self,
        data: &[u8],
        width: i32,
        height: i32,
        rotation: i32,
        format: i32,
    ) -> Result<i32, HalError>;
}
