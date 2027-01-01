//! Adapter over Samsung's system `libFaceService.so` (`ss_face_*`).
//!
//! The stock `face.default.so` is a thin shim over these symbols. We resolve
//! them at runtime because the vendor library only exists on the device, so
//! the Rust HAL can be built on a host without a stub `libFaceService.so`.

use std::ffi::{c_char, c_int, c_void, CString};
use std::ptr;
use std::sync::{Arc, Mutex};

use face_hal_core::wire::{decode_event, FaceMsg};
use face_hal_core::{EventSink, FaceBackend, FaceEvent, HalError, HwAuthToken};

type VendorNotify = unsafe extern "C" fn(*const FaceMsg);

type FnOpen = unsafe extern "C" fn() -> c_int;
type FnClose = unsafe extern "C" fn() -> c_int;
type FnPreEnroll = unsafe extern "C" fn() -> u64;
type FnEnroll = unsafe extern "C" fn(*const HwAuthToken, u32, u32, u32) -> c_int;
type FnPostEnroll = unsafe extern "C" fn() -> c_int;
type FnGetAuthId = unsafe extern "C" fn() -> u64;
type FnCancel = unsafe extern "C" fn() -> c_int;
type FnEnumerate = unsafe extern "C" fn() -> c_int;
type FnCancelEnumeration = unsafe extern "C" fn() -> c_int;
type FnRemove = unsafe extern "C" fn(u32, u32) -> c_int;
type FnSetActiveGroup = unsafe extern "C" fn(u32, *const c_char) -> c_int;
type FnAuthenticate = unsafe extern "C" fn(u64, u32, u32, *const u8, u32) -> c_int;
type FnRequest = unsafe extern "C" fn(u32, *const u8, u32, *mut u8, u32, u32) -> c_int;
type FnProcessFrontImage =
    unsafe extern "C" fn(*const u8, c_int, c_int, c_int, c_int, c_int) -> c_int;
type FnSetNotify = unsafe extern "C" fn(Option<VendorNotify>) -> c_int;

/// The vendor library has no user-data argument on its notify callback, so the
/// active sink is published here while a backend is open.
static ACTIVE_SINK: Mutex<Option<Arc<dyn EventSink>>> = Mutex::new(None);

unsafe extern "C" fn vendor_notify(msg: *const FaceMsg) {
    if msg.is_null() {
        return;
    }
    let event: FaceEvent = match decode_event(&*msg) {
        Some(event) => event,
        None => return,
    };
    let sink = ACTIVE_SINK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(sink) = sink {
        sink.emit(event);
    }
}

struct Register {
    open: FnOpen,
    close: FnClose,
    pre_enroll: FnPreEnroll,
    enroll: FnEnroll,
    post_enroll: FnPostEnroll,
    get_auth_id: FnGetAuthId,
    cancel: FnCancel,
    enumerate: FnEnumerate,
    cancel_enumeration: FnCancelEnumeration,
    remove: FnRemove,
    set_active_group: FnSetActiveGroup,
    authenticate: FnAuthenticate,
    request: FnRequest,
    process_front_image: FnProcessFrontImage,
    set_notify: FnSetNotify,
}

pub struct VendorBackend {
    handle: *mut c_void,
    symbols: Register,
    opened: bool,
}

// The handle is only used through the backend; HAL calls are serialized by the
// ABI service mutex.
unsafe impl Send for VendorBackend {}

impl VendorBackend {
    pub fn load() -> Result<Self, HalError> {
        let names = [
            b"libFaceService.so\0".as_slice(),
            b"/system/lib/libFaceService.so\0".as_slice(),
        ];
        let mut last_error = String::from("libFaceService.so not loaded");
        for name in names {
            let handle = unsafe {
                libc::dlopen(
                    name.as_ptr() as *const c_char,
                    libc::RTLD_NOW | libc::RTLD_GLOBAL,
                )
            };
            if handle.is_null() {
                last_error = last_dlerror();
                continue;
            }
            match unsafe { Self::resolve(handle) } {
                Ok(backend) => return Ok(backend),
                Err(err) => {
                    unsafe { libc::dlclose(handle) };
                    last_error = err.to_string();
                }
            }
        }
        Err(HalError::Backend(format!(
            "failed to load libFaceService.so: {last_error}"
        )))
    }

    unsafe fn resolve(handle: *mut c_void) -> Result<Self, HalError> {
        let symbols = Register {
            open: load_sym(handle, b"ss_face_open\0")?,
            close: load_sym(handle, b"ss_face_close\0")?,
            pre_enroll: load_sym(handle, b"ss_face_pre_enroll\0")?,
            enroll: load_sym(handle, b"ss_face_enroll\0")?,
            post_enroll: load_sym(handle, b"ss_face_post_enroll\0")?,
            get_auth_id: load_sym(handle, b"ss_face_get_auth_id\0")?,
            cancel: load_sym(handle, b"ss_face_cancel\0")?,
            enumerate: load_sym(handle, b"ss_face_enumerate\0")?,
            cancel_enumeration: load_sym(handle, b"ss_face_cancelEnumeration\0")?,
            remove: load_sym(handle, b"ss_face_remove\0")?,
            set_active_group: load_sym(handle, b"ss_face_set_active_group\0")?,
            authenticate: load_sym(handle, b"ss_face_authenticate\0")?,
            request: load_sym(handle, b"ss_face_request\0")?,
            process_front_image: load_sym(handle, b"ss_face_processFrontImage\0")?,
            set_notify: load_sym(handle, b"ss_set_notify_callback\0")?,
        };
        Ok(Self {
            handle,
            symbols,
            opened: false,
        })
    }

    fn ensure_open(&self) -> Result<(), HalError> {
        if self.opened {
            Ok(())
        } else {
            Err(HalError::NotOpen)
        }
    }
}

impl FaceBackend for VendorBackend {
    fn open(&mut self, sink: Arc<dyn EventSink>) -> Result<(), HalError> {
        if self.opened {
            return Err(HalError::Backend("vendor backend already open".into()));
        }
        let status = unsafe { (self.symbols.open)() };
        if status < 0 {
            return Err(HalError::Vendor(status));
        }
        *ACTIVE_SINK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sink);
        self.opened = true;
        Ok(())
    }

    fn close(&mut self) -> Result<(), HalError> {
        if !self.opened {
            return Ok(());
        }
        self.opened = false;
        *ACTIVE_SINK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        let status = unsafe { (self.symbols.close)() };
        if status < 0 {
            return Err(HalError::Vendor(status));
        }
        Ok(())
    }

    fn set_notify(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        let status = unsafe { (self.symbols.set_notify)(Some(vendor_notify)) };
        if status < 0 {
            return Err(HalError::Vendor(status));
        }
        Ok(())
    }

    fn pre_enroll(&mut self) -> Result<u64, HalError> {
        self.ensure_open()?;
        Ok(unsafe { (self.symbols.pre_enroll)() })
    }

    fn enroll(
        &mut self,
        hat: Option<&HwAuthToken>,
        gid: u32,
        timeout_sec: u32,
        flag: u32,
    ) -> Result<(), HalError> {
        self.ensure_open()?;
        let hat_ptr = hat.map_or(ptr::null(), |token| token as *const HwAuthToken);
        status_to_result(unsafe { (self.symbols.enroll)(hat_ptr, gid, timeout_sec, flag) })
    }

    fn post_enroll(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        status_to_result(unsafe { (self.symbols.post_enroll)() })
    }

    fn get_authenticator_id(&mut self) -> Result<u64, HalError> {
        self.ensure_open()?;
        Ok(unsafe { (self.symbols.get_auth_id)() })
    }

    fn cancel(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        status_to_result(unsafe { (self.symbols.cancel)() })
    }

    fn enumerate(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        status_to_result(unsafe { (self.symbols.enumerate)() })
    }

    fn cancel_enumeration(&mut self) -> Result<(), HalError> {
        self.ensure_open()?;
        status_to_result(unsafe { (self.symbols.cancel_enumeration)() })
    }

    fn remove(&mut self, gid: u32, fid: u32) -> Result<(), HalError> {
        self.ensure_open()?;
        status_to_result(unsafe { (self.symbols.remove)(gid, fid) })
    }

    fn set_active_group(&mut self, gid: u32, store_path: &str) -> Result<(), HalError> {
        self.ensure_open()?;
        let path = CString::new(store_path)
            .map_err(|_| HalError::InvalidArgument("store path contains NUL".into()))?;
        status_to_result(unsafe { (self.symbols.set_active_group)(gid, path.as_ptr()) })
    }

    fn authenticate(
        &mut self,
        operation_id: u64,
        gid: u32,
        secure_level: u32,
        data: &[u8],
    ) -> Result<(), HalError> {
        self.ensure_open()?;
        let data_ptr = if data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr()
        };
        let status = unsafe {
            (self.symbols.authenticate)(
                operation_id,
                gid,
                secure_level,
                data_ptr,
                data.len() as u32,
            )
        };
        if status < 0 {
            Err(HalError::Vendor(status))
        } else {
            Ok(())
        }
    }

    fn request(
        &mut self,
        cmd: u32,
        input: &[u8],
        output: &mut [u8],
        arg: u32,
    ) -> Result<i32, HalError> {
        self.ensure_open()?;
        let input_ptr = if input.is_empty() {
            ptr::null()
        } else {
            input.as_ptr()
        };
        let output_ptr = if output.is_empty() {
            ptr::null_mut()
        } else {
            output.as_mut_ptr()
        };
        let status = unsafe {
            (self.symbols.request)(
                cmd,
                input_ptr,
                input.len() as u32,
                output_ptr,
                output.len() as u32,
                arg,
            )
        };
        if status < 0 {
            Err(HalError::Vendor(status))
        } else {
            Ok(status)
        }
    }

    fn process_front_image(
        &mut self,
        data: &[u8],
        width: i32,
        height: i32,
        rotation: i32,
        format: i32,
    ) -> Result<i32, HalError> {
        self.ensure_open()?;
        let data_ptr = if data.is_empty() {
            ptr::null()
        } else {
            data.as_ptr()
        };
        let status = unsafe {
            (self.symbols.process_front_image)(
                data_ptr,
                data.len() as c_int,
                width as c_int,
                height as c_int,
                rotation as c_int,
                format as c_int,
            )
        };
        if status < 0 {
            Err(HalError::Vendor(status))
        } else {
            Ok(status)
        }
    }
}

impl Drop for VendorBackend {
    fn drop(&mut self) {
        if self.opened {
            let _ = self.close();
        }
        if !self.handle.is_null() {
            unsafe { libc::dlclose(self.handle) };
        }
    }
}

fn status_to_result(status: c_int) -> Result<(), HalError> {
    if status < 0 {
        Err(HalError::Vendor(status))
    } else {
        Ok(())
    }
}

unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Result<T, HalError> {
    assert!(std::mem::size_of::<T>() == std::mem::size_of::<*mut c_void>());
    let symbol = libc::dlsym(handle, name.as_ptr() as *const c_char);
    if symbol.is_null() {
        return Err(HalError::Backend(format!(
            "missing vendor symbol {}",
            String::from_utf8_lossy(&name[..name.len() - 1])
        )));
    }
    Ok(std::mem::transmute_copy(&symbol))
}

fn last_dlerror() -> String {
    unsafe {
        let err = libc::dlerror();
        if err.is_null() {
            "unknown error".into()
        } else {
            std::ffi::CStr::from_ptr(err).to_string_lossy().into_owned()
        }
    }
}
