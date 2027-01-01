//! Legacy Android fingerprint HAL (`fingerprint.default.so`) implemented in
//! Rust.
//!
//! The exported `HMI` (`hw_module_t`) and the device table match the layout
//! recovered from the stock Samsung HAL:
//!
//! * `hw_module_t` is `0x80` bytes; `methods` is at `+0x14`.
//! * `hw_device_t` is `0x40` bytes; `reserved[12]` is at `+0x0c`, `close` at
//!   `+0x3c`.
//! * The Samsung `fingerprint_device_t` is `0x80` bytes: callback storage at
//!   `+0x40`, then `set_notify` (+0x44), `pre_enroll` (+0x48), `enroll`
//!   (+0x4c), `post_enroll` (+0x50), `get_auth_id` (+0x54), `cancel` (+0x58),
//!   `enumerate` (+0x5c), `remove` (+0x60), `set_active_group` (+0x64),
//!   `authenticate` (+0x68), Samsung `request`/`sehRequest` (+0x6c).

use std::cell::UnsafeCell;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr;
use std::sync::Mutex;

use fingerprint_hal_core::wire::{encode_event, FingerprintMsg};
use fingerprint_hal_core::{
    FingerprintBackend, FingerprintEvent, FingerprintService, HalError, HwAuthToken, Notifier,
};
#[cfg(all(not(feature = "mock-backend"), target_os = "android"))]
use fingerprint_hal_core::HatProtectedBackend;
#[cfg(any(feature = "mock-backend", not(target_os = "android")))]
use fingerprint_hal_core::MockBackend;
#[cfg(all(not(feature = "mock-backend"), target_os = "android"))]
use fingerprint_hal_kana::KanaTeeHat;
#[cfg(all(not(feature = "mock-backend"), target_os = "android"))]
use std::sync::Arc;
#[cfg(all(not(feature = "mock-backend"), target_os = "android"))]
use fingerprint_hal_vendor::VendorBackend;

pub const HARDWARE_MODULE_TAG: u32 = 0x4857_4d54;
pub const FINGERPRINT_DEVICE_TAG: u32 = 0x4857_4454;
pub const FINGERPRINT_MODULE_API_VERSION: u16 = 0x0300;
pub const HARDWARE_HAL_API_VERSION: u16 = 0x0100;
pub const FINGERPRINT_DEVICE_VERSION: u32 = 0x0300;

const FINGERPRINT_HARDWARE_MODULE_ID: &[u8] = b"fingerprint\0";
const FINGERPRINT_HAL_NAME: &[u8] = b"KanaTEE Fingerprint HAL\0";
const FINGERPRINT_HAL_AUTHOR: &[u8] = b"KanaTEE\0";

pub type FingerprintNotify = unsafe extern "C" fn(*const FingerprintMsg);

#[repr(C)]
pub struct HwModuleMethods {
    pub open: Option<
        unsafe extern "C" fn(*const HwModule, *const c_char, *mut *mut HwDevice) -> c_int,
    >,
}

// Static module metadata contains borrowed C pointers; it is immutable.
unsafe impl Sync for HwModule {}
unsafe impl Sync for HwModuleMethods {}

#[repr(C)]
pub struct HwModule {
    pub tag: u32,
    pub module_api_version: u16,
    pub hal_api_version: u16,
    pub id: *const c_char,
    pub name: *const c_char,
    pub author: *const c_char,
    pub methods: *const HwModuleMethods,
    pub dso: *mut c_void,
    pub reserved: [u32; 25],
}

static HMI_METHODS: HwModuleMethods = HwModuleMethods {
    open: Some(hal_open),
};

/// `libhardware` writes into `hw_module_t::dso` when loading a module, so the
/// exported HMI must live in writable storage (stock modules keep it in
/// `.data`). The transparent wrapper keeps the symbol address identical to the
/// start of `HwModule`.
#[repr(transparent)]
pub struct SyncHwModule(UnsafeCell<HwModule>);
unsafe impl Sync for SyncHwModule {}

impl SyncHwModule {
    pub fn get(&self) -> *mut HwModule {
        self.0.get()
    }
}

#[no_mangle]
pub static HMI: SyncHwModule = SyncHwModule(UnsafeCell::new(HwModule {
    tag: HARDWARE_MODULE_TAG,
    module_api_version: FINGERPRINT_MODULE_API_VERSION,
    hal_api_version: HARDWARE_HAL_API_VERSION,
    id: FINGERPRINT_HARDWARE_MODULE_ID.as_ptr() as *const c_char,
    name: FINGERPRINT_HAL_NAME.as_ptr() as *const c_char,
    author: FINGERPRINT_HAL_AUTHOR.as_ptr() as *const c_char,
    methods: &HMI_METHODS as *const HwModuleMethods,
    dso: ptr::null_mut(),
    reserved: [0; 25],
}));

#[repr(C)]
pub struct HwDevice {
    pub tag: u32,
    pub version: u32,
    pub module: *const HwModule,
    pub reserved: [u32; 12],
    pub close: Option<unsafe extern "C" fn(*mut HwDevice) -> c_int>,
}

#[repr(C)]
pub struct FingerprintDevice {
    pub common: HwDevice,
    pub notify: Option<FingerprintNotify>,
    pub set_notify: Option<unsafe extern "C" fn(*mut FingerprintDevice, Option<FingerprintNotify>) -> c_int>,
    pub pre_enroll: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> u64>,
    pub enroll: Option<unsafe extern "C" fn(*mut FingerprintDevice, *const HwAuthToken, u32, u32) -> c_int>,
    pub post_enroll: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> c_int>,
    pub get_authenticator_id: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> u64>,
    pub cancel: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> c_int>,
    pub enumerate: Option<unsafe extern "C" fn(*mut FingerprintDevice) -> c_int>,
    pub remove: Option<unsafe extern "C" fn(*mut FingerprintDevice, u32, u32) -> c_int>,
    pub set_active_group:
        Option<unsafe extern "C" fn(*mut FingerprintDevice, u32, *const c_char) -> c_int>,
    pub authenticate: Option<unsafe extern "C" fn(*mut FingerprintDevice, u64, u32) -> c_int>,
    pub request: Option<
        unsafe extern "C" fn(
            *mut FingerprintDevice,
            u32,
            *mut u8,
            u32,
            *mut u8,
            u32,
            u32,
        ) -> c_int,
    >,
    pub reserved_tail: [u32; 4],
}

// The exact ABI offsets only apply to the 32-bit ARM target this HAL ships on;
// 64-bit hosts lay out pointer fields differently.
#[cfg(target_pointer_width = "32")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<HwModule>() == 0x80);
    assert!(offset_of!(HwModule, methods) == 0x14);
    assert!(size_of::<HwDevice>() == 0x40);
    assert!(offset_of!(HwDevice, close) == 0x3c);
    assert!(size_of::<FingerprintDevice>() == 0x80);
    assert!(offset_of!(FingerprintDevice, notify) == 0x40);
    assert!(offset_of!(FingerprintDevice, set_notify) == 0x44);
    assert!(offset_of!(FingerprintDevice, pre_enroll) == 0x48);
    assert!(offset_of!(FingerprintDevice, enroll) == 0x4c);
    assert!(offset_of!(FingerprintDevice, post_enroll) == 0x50);
    assert!(offset_of!(FingerprintDevice, get_authenticator_id) == 0x54);
    assert!(offset_of!(FingerprintDevice, cancel) == 0x58);
    assert!(offset_of!(FingerprintDevice, enumerate) == 0x5c);
    assert!(offset_of!(FingerprintDevice, remove) == 0x60);
    assert!(offset_of!(FingerprintDevice, set_active_group) == 0x64);
    assert!(offset_of!(FingerprintDevice, authenticate) == 0x68);
    assert!(offset_of!(FingerprintDevice, request) == 0x6c);
};

struct Session {
    service: FingerprintService,
}

// C callbacks enter here without any user-data pointer, so the single active
// device lives in one process-global session.
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

struct CallbackNotifier {
    notify: FingerprintNotify,
}

impl Notifier for CallbackNotifier {
    fn notify(&self, event: &FingerprintEvent) {
        let msg = encode_event(event);
        unsafe { (self.notify)(&msg) };
    }
}

fn with_session<T>(
    f: impl FnOnce(&mut FingerprintService) -> Result<T, HalError>,
) -> Result<T, HalError> {
    let mut guard = SESSION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let session = guard.as_mut().ok_or(HalError::NotOpen)?;
    f(&mut session.service)
}

fn create_backend() -> Result<Box<dyn FingerprintBackend>, HalError> {
    #[cfg(feature = "mock-backend")]
    {
        Ok(Box::new(MockBackend::new()))
    }
    #[cfg(all(not(feature = "mock-backend"), target_os = "android"))]
    {
        let vendor = VendorBackend::load()?;
        Ok(Box::new(HatProtectedBackend::new(
            vendor,
            Arc::new(KanaTeeHat::from_env()),
        )))
    }
    #[cfg(all(not(feature = "mock-backend"), not(target_os = "android")))]
    {
        Ok(Box::new(MockBackend::new()))
    }
}

fn status(result: Result<(), HalError>) -> c_int {
    match result {
        Ok(()) => 0,
        Err(err) => err.status(),
    }
}

unsafe extern "C" fn hal_open(
    module: *const HwModule,
    _id: *const c_char,
    device: *mut *mut HwDevice,
) -> c_int {
    if device.is_null() {
        return -22;
    }
    *device = ptr::null_mut();

    let backend = match create_backend() {
        Ok(backend) => backend,
        Err(err) => return err.status(),
    };
    let mut service = FingerprintService::new(backend);
    if let Err(err) = service.open() {
        return err.status();
    }

    let mut guard = SESSION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_some() {
        drop(guard);
        let _ = service.close();
        return -16; // EBUSY
    }

    let module = if module.is_null() {
        HMI.get() as *const HwModule
    } else {
        module
    };
    let dev = Box::new(FingerprintDevice {
        common: HwDevice {
            tag: FINGERPRINT_DEVICE_TAG,
            version: FINGERPRINT_DEVICE_VERSION,
            module,
            reserved: [0; 12],
            close: Some(hal_close),
        },
        notify: None,
        set_notify: Some(hal_set_notify),
        pre_enroll: Some(hal_pre_enroll),
        enroll: Some(hal_enroll),
        post_enroll: Some(hal_post_enroll),
        get_authenticator_id: Some(hal_get_authenticator_id),
        cancel: Some(hal_cancel),
        enumerate: Some(hal_enumerate),
        remove: Some(hal_remove),
        set_active_group: Some(hal_set_active_group),
        authenticate: Some(hal_authenticate),
        request: Some(hal_request),
        reserved_tail: [0; 4],
    });
    let raw = Box::into_raw(dev);
    *device = raw as *mut HwDevice;
    *guard = Some(Session { service });
    0
}

unsafe extern "C" fn hal_close(dev: *mut HwDevice) -> c_int {
    if dev.is_null() {
        return -1;
    }
    {
        let mut guard = SESSION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut session) = guard.take() {
            let _ = session.service.close();
        }
    }
    drop(Box::from_raw(dev as *mut FingerprintDevice));
    0
}

unsafe extern "C" fn hal_set_notify(
    dev: *mut FingerprintDevice,
    notify: Option<FingerprintNotify>,
) -> c_int {
    if dev.is_null() {
        return -22;
    }
    (*dev).notify = notify;
    match notify {
        Some(callback) => status(with_session(|service| {
            service.set_notify(Box::new(CallbackNotifier { notify: callback }))
        })),
        None => status(with_session(|service| service.clear_notify())),
    }
}

unsafe extern "C" fn hal_pre_enroll(dev: *mut FingerprintDevice) -> u64 {
    if dev.is_null() {
        return 0;
    }
    with_session(|service| service.pre_enroll()).unwrap_or(0)
}

unsafe extern "C" fn hal_enroll(
    dev: *mut FingerprintDevice,
    hat: *const HwAuthToken,
    gid: u32,
    timeout_sec: u32,
) -> c_int {
    if dev.is_null() || hat.is_null() {
        return -22;
    }
    let bytes = std::slice::from_raw_parts(hat as *const u8, fingerprint_hal_core::wire::TOKEN_SIZE);
    status(with_session(|service| service.enroll(bytes, gid, timeout_sec)))
}

unsafe extern "C" fn hal_post_enroll(dev: *mut FingerprintDevice) -> c_int {
    if dev.is_null() {
        return -22;
    }
    status(with_session(|service| service.post_enroll()))
}

unsafe extern "C" fn hal_get_authenticator_id(dev: *mut FingerprintDevice) -> u64 {
    if dev.is_null() {
        return 0;
    }
    with_session(|service| service.get_authenticator_id()).unwrap_or(0)
}

unsafe extern "C" fn hal_cancel(dev: *mut FingerprintDevice) -> c_int {
    if dev.is_null() {
        return -22;
    }
    status(with_session(|service| service.cancel()))
}

unsafe extern "C" fn hal_enumerate(dev: *mut FingerprintDevice) -> c_int {
    if dev.is_null() {
        return -22;
    }
    status(with_session(|service| service.enumerate()))
}

unsafe extern "C" fn hal_remove(dev: *mut FingerprintDevice, gid: u32, fid: u32) -> c_int {
    if dev.is_null() {
        return -22;
    }
    status(with_session(|service| service.remove(gid, fid)))
}

unsafe extern "C" fn hal_set_active_group(
    dev: *mut FingerprintDevice,
    gid: u32,
    store_path: *const c_char,
) -> c_int {
    if dev.is_null() || store_path.is_null() {
        return -22;
    }
    let path = match CStr::from_ptr(store_path).to_str() {
        Ok(path) => path,
        Err(_) => return -22,
    };
    status(with_session(|service| service.set_active_group(gid, path)))
}

unsafe extern "C" fn hal_authenticate(
    dev: *mut FingerprintDevice,
    operation_id: u64,
    gid: u32,
) -> c_int {
    if dev.is_null() {
        return -22;
    }
    status(with_session(|service| service.authenticate(operation_id, gid)))
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn hal_request(
    dev: *mut FingerprintDevice,
    op: u32,
    input: *mut u8,
    in_len: u32,
    output: *mut u8,
    out_len: u32,
    arg: u32,
) -> c_int {
    if dev.is_null() || (in_len > 0 && input.is_null()) || (out_len > 0 && output.is_null()) {
        return -22;
    }
    let input_slice: &[u8] = if in_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(input, in_len as usize)
    };
    let output_slice: &mut [u8] = if out_len == 0 {
        &mut []
    } else {
        std::slice::from_raw_parts_mut(output, out_len as usize)
    };
    match with_session(|service| service.request(op, input_slice, output_slice, arg)) {
        Ok(result) => result,
        Err(err) => err.status(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fingerprint_hal_core::wire::decode_event;
    use std::mem::offset_of;

    static TEST_EVENTS: Mutex<Vec<FingerprintEvent>> = Mutex::new(Vec::new());

    unsafe extern "C" fn test_notify(msg: *const FingerprintMsg) {
        if msg.is_null() {
            return;
        }
        if let Some(event) = decode_event(&*msg) {
            TEST_EVENTS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(event);
        }
    }

    #[test]
    fn module_metadata_matches_stock_hal() {
        assert_eq!(offset_of!(HwModule, tag), 0x00);
        assert_eq!(offset_of!(HwModule, module_api_version), 0x04);
        assert_eq!(offset_of!(HwModule, hal_api_version), 0x06);
        let hmi = unsafe { &*HMI.get() };
        assert_eq!(hmi.tag, HARDWARE_MODULE_TAG);
        assert_eq!(hmi.module_api_version, FINGERPRINT_MODULE_API_VERSION);
        assert_eq!(hmi.hal_api_version, HARDWARE_HAL_API_VERSION);
        let id = unsafe { CStr::from_ptr(hmi.id) };
        assert_eq!(id.to_bytes(), b"fingerprint");

        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(size_of::<HwModule>(), 0x80);
            assert_eq!(offset_of!(HwModule, methods), 0x14);
            assert_eq!(size_of::<HwDevice>(), 0x40);
            assert_eq!(offset_of!(HwDevice, reserved), 0x0c);
            assert_eq!(offset_of!(HwDevice, close), 0x3c);
            assert_eq!(size_of::<FingerprintDevice>(), 0x80);
            assert_eq!(offset_of!(FingerprintDevice, notify), 0x40);
            assert_eq!(offset_of!(FingerprintDevice, set_notify), 0x44);
            assert_eq!(offset_of!(FingerprintDevice, pre_enroll), 0x48);
            assert_eq!(offset_of!(FingerprintDevice, enroll), 0x4c);
            assert_eq!(offset_of!(FingerprintDevice, post_enroll), 0x50);
            assert_eq!(offset_of!(FingerprintDevice, get_authenticator_id), 0x54);
            assert_eq!(offset_of!(FingerprintDevice, cancel), 0x58);
            assert_eq!(offset_of!(FingerprintDevice, enumerate), 0x5c);
            assert_eq!(offset_of!(FingerprintDevice, remove), 0x60);
            assert_eq!(offset_of!(FingerprintDevice, set_active_group), 0x64);
            assert_eq!(offset_of!(FingerprintDevice, authenticate), 0x68);
            assert_eq!(offset_of!(FingerprintDevice, request), 0x6c);
        }
    }

    #[test]
    fn open_notify_session_and_close() {
        TEST_EVENTS.lock().unwrap().clear();
        let mut dev: *mut HwDevice = ptr::null_mut();
        let rc = unsafe { hal_open(HMI.get(), ptr::null(), &mut dev) };
        assert_eq!(rc, 0);
        assert!(!dev.is_null());

        let fp = dev as *mut FingerprintDevice;
        unsafe {
            assert_eq!((*fp).common.tag, FINGERPRINT_DEVICE_TAG);
            assert_eq!((*fp).common.version, FINGERPRINT_DEVICE_VERSION);
            assert_eq!((*fp).common.module, HMI.get() as *const HwModule);

            let set_notify = (*fp).set_notify.unwrap();
            assert_eq!(set_notify(fp, Some(test_notify)), 0);

            let pre_enroll = (*fp).pre_enroll.unwrap();
            assert_eq!(pre_enroll(fp), 1);

            let set_group = (*fp).set_active_group.unwrap();
            let path = b"/data/vendor/biometrics/fp\0";
            assert_eq!(set_group(fp, 0, path.as_ptr() as *const c_char), 0);

            let hat = HwAuthToken::unsigned(7, 0, 0, 2, 0);
            let enroll = (*fp).enroll.unwrap();
            assert_eq!(enroll(fp, &hat, 0, 30), 0);

            let authenticate = (*fp).authenticate.unwrap();
            assert_eq!(authenticate(fp, 7, 0), 0);

            let enumerate = (*fp).enumerate.unwrap();
            assert_eq!(enumerate(fp), 0);

            let request = (*fp).request.unwrap();
            let input = [1u8, 2, 3, 4];
            let mut output = [0u8; 8];
            let written = request(
                fp,
                1,
                input.as_ptr() as *mut u8,
                input.len() as u32,
                output.as_mut_ptr(),
                output.len() as u32,
                9,
            );
            assert_eq!(written, 4);
            assert_eq!(&output[..4], &input);

            let close = (*fp).common.close.unwrap();
            assert_eq!(close(dev), 0);
        }

        let events = TEST_EVENTS.lock().unwrap();
        assert!(events.iter().any(|event| matches!(
            event,
            FingerprintEvent::Enroll { gid: 0, fid: 1, .. }
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            FingerprintEvent::Authenticated { gid: 0, fid: 1, .. }
        )));
    }
}
