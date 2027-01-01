//! PIN/Pattern/Password Android Gatekeeper HAL (`gatekeeper.<name>.so`)
//! backed by KanaTEE's `kanateed`.
//!
//! Android converts PIN, pattern, and password credentials into credential
//! bytes before calling Gatekeeper, so this single HAL serves all three lock
//! screen types. `android.hardware.gatekeeper@1.0-service` loads this module
//! through `hw_get_module("gatekeeper", ...)` and forwards `IGatekeeper` calls
//! here. The exported symbols and struct layouts mirror AOSP
//! `hardware/gatekeeper.h` for the 32-bit ARM ABI used by the SM-J610F.

#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::slice;

use kana_tee_client::{hex_decode, hex_encode, KanaTeeClient};
use serde_json::{json, Value};

const HARDWARE_MODULE_TAG: u32 = 0x4857_4d54; // 'HWMT'
const HARDWARE_DEVICE_TAG: u32 = 0x4857_4454; // 'HWDT'
const HARDWARE_HAL_API_VERSION: u16 = 0x0100;
const GATEKEEPER_MODULE_API_VERSION_0_1: u16 = 0x0001;

const EINVAL: c_int = 22;
const ENOMEM: c_int = 12;
const EPERM: c_int = 1;

type OpenFn = unsafe extern "C" fn(
    module: *const HwModule,
    id: *const c_char,
    device: *mut *mut HwDevice,
) -> c_int;

type CloseFn = unsafe extern "C" fn(device: *mut HwDevice) -> c_int;

type EnrollFn = unsafe extern "C" fn(
    dev: *const GatekeeperDevice,
    uid: u32,
    current_password_handle: *const u8,
    current_password_handle_length: u32,
    current_password: *const u8,
    current_password_length: u32,
    desired_password: *const u8,
    desired_password_length: u32,
    enrolled_password_handle: *mut *mut u8,
    enrolled_password_handle_length: *mut u32,
) -> c_int;

type VerifyFn = unsafe extern "C" fn(
    dev: *const GatekeeperDevice,
    uid: u32,
    challenge: u64,
    enrolled_password_handle: *const u8,
    enrolled_password_handle_length: u32,
    provided_password: *const u8,
    provided_password_length: u32,
    auth_token: *mut *mut u8,
    auth_token_length: *mut u32,
    request_reenroll: *mut bool,
) -> c_int;

type DeleteUserFn = unsafe extern "C" fn(dev: *const GatekeeperDevice, uid: u32) -> c_int;
type DeleteAllUsersFn = unsafe extern "C" fn(dev: *const GatekeeperDevice) -> c_int;

#[repr(C)]
pub struct HwModuleMethods {
    open: Option<OpenFn>,
}

#[repr(C)]
pub struct HwModule {
    tag: u32,
    module_api_version: u16,
    hal_api_version: u16,
    id: *const c_char,
    name: *const c_char,
    author: *const c_char,
    methods: *mut HwModuleMethods,
    dso: *mut c_void,
    reserved: [usize; 25],
}

#[repr(C)]
pub struct HwDevice {
    tag: u32,
    version: u32,
    module: *mut HwModule,
    reserved: [usize; 12],
    close: Option<CloseFn>,
}

#[repr(C)]
pub struct GatekeeperDevice {
    common: HwDevice,
    enroll: Option<EnrollFn>,
    verify: Option<VerifyFn>,
    delete_user: Option<DeleteUserFn>,
    delete_all_users: Option<DeleteAllUsersFn>,
}

// Raw-pointer ABI structs are only touched through C entry points; the module
// singleton is initialized once before dlopen hands it to the framework.
unsafe impl Sync for HwModuleMethods {}
unsafe impl Sync for HwModule {}

static ID: &[u8] = b"gatekeeper\0";
static NAME: &[u8] = b"PIN Gatekeeper HAL (KanaTEE)\0";
static AUTHOR: &[u8] = b"Kana Wesley Yamada\0";

#[no_mangle]
pub static mut HMI: HwModule = HwModule {
    tag: HARDWARE_MODULE_TAG,
    module_api_version: GATEKEEPER_MODULE_API_VERSION_0_1,
    hal_api_version: HARDWARE_HAL_API_VERSION,
    id: ID.as_ptr() as *const c_char,
    name: NAME.as_ptr() as *const c_char,
    author: AUTHOR.as_ptr() as *const c_char,
    methods: ptr::null_mut(),
    dso: ptr::null_mut(),
    reserved: [0; 25],
};

static mut METHODS: HwModuleMethods = HwModuleMethods {
    open: Some(hal_open),
};

// Initialize the self-referential `methods` pointer at load time without a
// constructor: `hal_open` is reached only through `HMI.methods`, so patch it
// lazily from the exported accessor used by the dynamic linker.
#[used]
#[link_section = ".init_array"]
static INIT: unsafe extern "C" fn() = init_module;

unsafe extern "C" fn init_module() {
    let hmi = ptr::addr_of_mut!(HMI);
    (*hmi).methods = ptr::addr_of_mut!(METHODS);
}

unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: u32) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    Some(slice::from_raw_parts(ptr, len as usize))
}

unsafe fn service(request: &Value) -> Result<Value, ()> {
    KanaTeeClient::from_env().request(request).map_err(|_| ())
}

unsafe fn write_output(bytes: &[u8], out_ptr: *mut *mut u8, out_len: *mut u32) -> c_int {
    if out_ptr.is_null() || out_len.is_null() {
        return -EINVAL;
    }
    let allocation = libc::malloc(bytes.len().max(1)) as *mut u8;
    if allocation.is_null() {
        return -ENOMEM;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), allocation, bytes.len());
    *out_ptr = allocation;
    *out_len = bytes.len() as u32;
    0
}

unsafe extern "C" fn hal_open(
    module: *const HwModule,
    id: *const c_char,
    device: *mut *mut HwDevice,
) -> c_int {
    if module.is_null() || device.is_null() {
        return -EINVAL;
    }
    if !id.is_null() {
        let requested = std::ffi::CStr::from_ptr(id).to_bytes();
        if requested != b"gatekeeper" && requested != b"default" {
            return -EINVAL;
        }
    }

    let mut boxed = Box::new(GatekeeperDevice {
        common: HwDevice {
            tag: HARDWARE_DEVICE_TAG,
            version: 0,
            module: module as *mut HwModule,
            reserved: [0; 12],
            close: Some(hal_close),
        },
        enroll: Some(hal_enroll),
        verify: Some(hal_verify),
        delete_user: Some(hal_delete_user),
        delete_all_users: Some(hal_delete_all_users),
    });
    boxed.common.module = module as *mut HwModule;
    *device = &mut boxed.common as *mut HwDevice;
    std::mem::forget(boxed);
    0
}

unsafe extern "C" fn hal_close(device: *mut HwDevice) -> c_int {
    if device.is_null() {
        return -EINVAL;
    }
    drop(Box::from_raw(device as *mut GatekeeperDevice));
    0
}

unsafe extern "C" fn hal_enroll(
    _dev: *const GatekeeperDevice,
    uid: u32,
    current_password_handle: *const u8,
    current_password_handle_length: u32,
    current_password: *const u8,
    current_password_length: u32,
    desired_password: *const u8,
    desired_password_length: u32,
    enrolled_password_handle: *mut *mut u8,
    enrolled_password_handle_length: *mut u32,
) -> c_int {
    let Some(desired) = bytes_from_raw(desired_password, desired_password_length) else {
        return -EINVAL;
    };
    if desired.is_empty() {
        return -EINVAL;
    }

    let mut request = json!({
        "op": "gatekeeper.enroll",
        "uid": uid,
        "password_hex": hex_encode(desired),
    });
    if current_password_handle_length > 0 {
        let Some(handle) = bytes_from_raw(current_password_handle, current_password_handle_length)
        else {
            return -EINVAL;
        };
        let Some(current) = bytes_from_raw(current_password, current_password_length) else {
            return -EINVAL;
        };
        request["current_handle_hex"] = Value::String(hex_encode(handle));
        request["current_password_hex"] = Value::String(hex_encode(current));
    }

    let response = match service(&request) {
        Ok(response) => response,
        Err(()) => return -EPERM,
    };
    let Some(handle_hex) = response.get("handle_hex").and_then(Value::as_str) else {
        return -EPERM;
    };
    let Ok(handle) = hex_decode(handle_hex) else {
        return -EPERM;
    };
    write_output(
        &handle,
        enrolled_password_handle,
        enrolled_password_handle_length,
    )
}

unsafe extern "C" fn hal_verify(
    _dev: *const GatekeeperDevice,
    uid: u32,
    challenge: u64,
    enrolled_password_handle: *const u8,
    enrolled_password_handle_length: u32,
    provided_password: *const u8,
    provided_password_length: u32,
    auth_token: *mut *mut u8,
    auth_token_length: *mut u32,
    request_reenroll: *mut bool,
) -> c_int {
    let Some(handle) = bytes_from_raw(enrolled_password_handle, enrolled_password_handle_length)
    else {
        return -EINVAL;
    };
    let Some(password) = bytes_from_raw(provided_password, provided_password_length) else {
        return -EINVAL;
    };
    let request = json!({
        "op": "gatekeeper.verify",
        "uid": uid,
        "challenge": challenge,
        "handle_hex": hex_encode(handle),
        "password_hex": hex_encode(password),
    });

    let response = match service(&request) {
        Ok(response) => response,
        Err(()) => return -EPERM,
    };
    let Some(token_hex) = response.get("token_hex").and_then(Value::as_str) else {
        return -EPERM;
    };
    let Ok(token) = hex_decode(token_hex) else {
        return -EPERM;
    };
    let rc = write_output(&token, auth_token, auth_token_length);
    if rc != 0 {
        return rc;
    }
    if !request_reenroll.is_null() {
        *request_reenroll = response
            .get("request_reenroll")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
    0
}

unsafe extern "C" fn hal_delete_user(_dev: *const GatekeeperDevice, uid: u32) -> c_int {
    match service(&json!({"op": "gatekeeper.delete_user", "uid": uid})) {
        Ok(_) => 0,
        Err(()) => -EPERM,
    }
}

unsafe extern "C" fn hal_delete_all_users(_dev: *const GatekeeperDevice) -> c_int {
    match service(&json!({"op": "gatekeeper.delete_all"})) {
        Ok(_) => 0,
        Err(()) => -EPERM,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;

    #[test]
    fn c_abi_enroll_verify_delete_against_daemon_api() {
        let dir = std::env::temp_dir().join(format!("kana-gk-hal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("control.sock");
        std::env::set_var("KANATEE_SOCKET", &socket);
        let listener = UnixListener::bind(&socket).unwrap();

        let core = Arc::new(kana_tee_core::crypto::SoftwareCrypto::new());
        let crypto: Arc<dyn kana_tee_core::crypto::CryptoProvider> = core.clone();
        let gk = kana_tee_core::gatekeeper::SoftwareGatekeeper::new(
            crypto.clone(),
            kana_tee_core::sealing::MasterKey::from_bytes([1u8; 32]),
            kana_tee_core::sealing::MasterKey::from_bytes([2u8; 32]),
            Arc::new(kana_tee_core::gatekeeper::SystemClock),
            kana_tee_core::gatekeeper::GatekeeperPolicy::default(),
        );
        let sealer = kana_tee_core::sealing::AesGcmSealer::new(
            crypto.clone(),
            kana_tee_core::sealing::MasterKey::from_bytes([3u8; 32]),
        );
        let km = kana_tee_core::keymaster::SoftwareKeymaster::new(
            crypto.clone(),
            Arc::new(sealer),
            dir.join("keys"),
        )
        .unwrap();
        let hat = Arc::new(kana_tee_core::hat::AuthTokenSigner::new(
            crypto,
            kana_tee_core::sealing::MasterKey::from_bytes([4u8; 32]),
        ));
        let api = Arc::new(kana_tee_core::api::KanaTeeApi::new(
            Arc::new(gk),
            Arc::new(km),
            hat,
        ));

        let server = std::thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let request: Value = serde_json::from_str(line.trim()).unwrap();
                let response = api.handle(&request);
                serde_json::to_writer(&mut stream, &response).unwrap();
                stream.write_all(b"\n").unwrap();
            }
        });

        unsafe {
            init_module();
            assert!(!HMI.methods.is_null());
            let mut device: *mut HwDevice = ptr::null_mut();
            let rc = hal_open(
                ptr::addr_of!(HMI),
                b"gatekeeper\0".as_ptr() as *const c_char,
                &mut device,
            );
            assert_eq!(rc, 0);
            let gk_dev = device as *mut GatekeeperDevice;

            let mut handle_ptr: *mut u8 = ptr::null_mut();
            let mut handle_len = 0u32;
            let desired = b"1234";
            let rc = hal_enroll(
                gk_dev,
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                desired.as_ptr(),
                desired.len() as u32,
                &mut handle_ptr,
                &mut handle_len,
            );
            assert_eq!(rc, 0);
            assert_eq!(handle_len, 58);
            let handle_bytes = slice::from_raw_parts(handle_ptr, handle_len as usize).to_vec();

            let mut token_ptr: *mut u8 = ptr::null_mut();
            let mut token_len = 0u32;
            let mut reenroll = true;
            let rc = hal_verify(
                gk_dev,
                0,
                42,
                handle_bytes.as_ptr(),
                handle_bytes.len() as u32,
                desired.as_ptr(),
                desired.len() as u32,
                &mut token_ptr,
                &mut token_len,
                &mut reenroll,
            );
            assert_eq!(rc, 0);
            assert_eq!(token_len, 69);
            assert!(!reenroll);
            let token = kana_tee_core::hat::HwAuthToken::from_bytes(slice::from_raw_parts(
                token_ptr,
                token_len as usize,
            ))
            .unwrap();
            assert_eq!(token.challenge, 42);
            assert_eq!(
                token.authenticator_type,
                kana_tee_core::hat::HW_AUTH_PASSWORD
            );

            let wrong = b"0000";
            let mut token_ptr2: *mut u8 = ptr::null_mut();
            let mut token_len2 = 0u32;
            let rc = hal_verify(
                gk_dev,
                0,
                43,
                handle_bytes.as_ptr(),
                handle_bytes.len() as u32,
                wrong.as_ptr(),
                wrong.len() as u32,
                &mut token_ptr2,
                &mut token_len2,
                &mut reenroll,
            );
            assert_ne!(rc, 0);

            assert_eq!(hal_delete_user(gk_dev, 0), 0);
            assert_eq!(hal_delete_all_users(gk_dev), 0);
            assert_eq!(hal_close(device), 0);

            libc::free(handle_ptr as *mut c_void);
            libc::free(token_ptr as *mut c_void);
        }

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
