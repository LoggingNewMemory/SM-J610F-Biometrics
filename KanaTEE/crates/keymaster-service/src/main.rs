//! Standalone KanaTEE Keymaster 3.0 HIDL service.
//!
//! The binary is intentionally thin and AOSP-header-free:
//! 1. Loads the KanaTEE Keymaster 2 legacy HAL module (`libkeymaster_kana.so`)
//!    and opens its `keymaster2_device_t`.
//! 2. Calls the platform's `keymaster2ng::CreateKeymasterDevice` to wrap that
//!    device in the AOSP Keymaster 3.0 HIDL implementation.
//! 3. Registers the resulting `IKeymasterDevice` with `hwservicemanager` as
//!    `android.hardware.keymaster@3.0::IKeymasterDevice/<instance>`.
//!
//! No stock `android.hardware.keymaster@3.0-impl.so` patch or passthrough
//! lookup is involved; the service owns its implementation path and process.

use std::env;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::process::ExitCode;
use std::ptr;

const HARDWARE_MODULE_TAG: u32 = 0x4857_4d54;
const DEFAULT_MODULE_PATHS: &[&str] = &["/vendor/lib/libkeymaster_kana.so", "libkeymaster_kana.so"];
const DEFAULT_SAMSUNG_WRAPPER_PATHS: &[&str] = &[
    "libskeymaster3device.so",
    "/vendor/lib/libskeymaster3device.so",
];
const DEFAULT_AOSP_WRAPPER_PATHS: &[&str] = &[
    "libkeymaster3device.so",
    "/vendor/lib/libkeymaster3device.so",
    "/system/lib/libkeymaster3device.so",
];
const DEFAULT_HIDL_BASE_PATHS: &[&str] = &["libhidlbase.so", "/system/lib/libhidlbase.so"];
const DEFAULT_INTERFACE_PATHS: &[&str] = &[
    "android.hardware.keymaster@3.0.so",
    "/system/lib/android.hardware.keymaster@3.0.so",
];

const CREATE_KEYMASTER_SYMBOL: &[u8] =
    b"_ZN9keymaster2ng21CreateKeymasterDeviceEP17keymaster2_device\0";
const CREATE_SKEYMASTER_SYMBOL: &[u8] =
    b"_ZN10skeymaster2ng22CreateSKeymasterDeviceEP17keymaster2_device\0";
const CONFIGURE_RPC_SYMBOL: &[u8] = b"_ZN7android8hardware22configureRpcThreadpoolEjb\0";
const JOIN_RPC_SYMBOL: &[u8] = b"_ZN7android8hardware17joinRpcThreadpoolEv\0";
const REGISTER_AS_SERVICE_SYMBOL: &[u8] =
    b"_ZN7android8hardware9keymaster4V3_016IKeymasterDevice17registerAsServiceERKNSt3__112basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEE\0";

#[repr(C)]
struct HwModuleMethods {
    open: Option<unsafe extern "C" fn(*const HwModule, *const c_char, *mut *mut c_void) -> c_int>,
}

#[repr(C)]
struct HwModule {
    tag: u32,
    module_api_version: u16,
    hal_api_version: u16,
    id: *const c_char,
    name: *const c_char,
    author: *const c_char,
    methods: *const HwModuleMethods,
    dso: *mut c_void,
    reserved: [usize; 25],
}

/// 32-bit libc++ `std::string` small-string layout. All service/instance names
/// used here are <= 10 bytes so the inline representation is exact.
#[repr(C)]
struct StdString {
    bytes: [u8; 12],
}

impl StdString {
    fn new(text: &str) -> Result<Self, String> {
        let bytes = text.as_bytes();
        if bytes.len() > 10 {
            return Err(format!(
                "instance name '{text}' is too long for the 32-bit inline std::string layout"
            ));
        }
        let mut out = [0u8; 12];
        out[0] = (bytes.len() as u8) << 1;
        out[1..1 + bytes.len()].copy_from_slice(bytes);
        Ok(Self { bytes: out })
    }
}

fn log(message: &str) {
    eprintln!("kanatee-keymaster: {message}");
    unsafe {
        let handle = dlopen(b"liblog.so\0".as_ptr() as *const c_char, RTLD_NOW);
        if !handle.is_null() {
            let symbol = dlsym(handle, b"__android_log_print\0".as_ptr() as *const c_char);
            if !symbol.is_null() {
                let log_fn: unsafe extern "C" fn(
                    c_int,
                    *const c_char,
                    *const c_char,
                    ...
                ) -> c_int = std::mem::transmute(symbol);
                let tag = CString::new("kanatee-keymaster").unwrap();
                let fmt = CString::new("%s").unwrap();
                let text =
                    CString::new(message).unwrap_or_else(|_| CString::new("message").unwrap());
                log_fn(4, tag.as_ptr(), fmt.as_ptr(), text.as_ptr());
            }
        }
    }
}

const RTLD_NOW: c_int = 2;

extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

fn last_dl_error() -> String {
    unsafe {
        let err = dlerror();
        if err.is_null() {
            "unknown dl error".into()
        } else {
            CStr::from_ptr(err).to_string_lossy().into_owned()
        }
    }
}

fn dlopen_any(paths: &[&str]) -> Result<(*mut c_void, String), String> {
    let mut last_error = String::new();
    for path in paths {
        let Ok(c_path) = CString::new(*path) else {
            continue;
        };
        let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW) };
        if !handle.is_null() {
            return Ok((handle, (*path).to_string()));
        }
        last_error = format!("{path}: {}", last_dl_error());
    }
    Err(last_error)
}

unsafe fn resolve<T: Copy>(handle: *mut c_void, name: &[u8]) -> Result<T, String> {
    let symbol = dlsym(handle, name.as_ptr() as *const c_char);
    if symbol.is_null() {
        return Err(format!(
            "missing symbol {} ({})",
            String::from_utf8_lossy(&name[..name.len() - 1]),
            last_dl_error()
        ));
    }
    Ok(std::mem::transmute_copy(&symbol))
}

fn create_aosp_keymaster_device(legacy_device: *mut c_void) -> Result<*mut c_void, String> {
    let (wrapper_handle, wrapper_path) = dlopen_any(DEFAULT_AOSP_WRAPPER_PATHS)
        .map_err(|err| format!("failed to load libkeymaster3device.so: {err}"))?;
    let create: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
        unsafe { resolve(wrapper_handle, CREATE_KEYMASTER_SYMBOL) }
            .map_err(|err| format!("CreateKeymasterDevice unavailable: {err}"))?;
    let hidl_device = unsafe { create(legacy_device) };
    if hidl_device.is_null() {
        return Err("keymaster2ng::CreateKeymasterDevice returned null".into());
    }
    log(&format!(
        "wrapped legacy keymaster2 device with {wrapper_path}"
    ));
    Ok(hidl_device)
}

fn run() -> Result<(), String> {
    let instance = env::var("KANATEE_KEYMASTER_INSTANCE").unwrap_or_else(|_| "default".to_string());
    let instance_cstr = StdString::new(&instance)?;

    let module_override = env::var("KANATEE_KEYMASTER_MODULE").ok();
    let module_paths: Vec<&str> = match module_override.as_deref() {
        Some(path) => vec![path],
        None => DEFAULT_MODULE_PATHS.to_vec(),
    };
    let (module_handle, module_path) = dlopen_any(&module_paths)
        .map_err(|err| format!("failed to load KanaTEE Keymaster HAL module: {err}"))?;
    let module = unsafe { resolve::<*const HwModule>(module_handle, b"HMI\0") }
        .map_err(|err| format!("HAL module has no HMI: {err}"))?;
    if module.is_null() {
        return Err("HMI symbol is null".into());
    }
    let (tag, api_version, hal_version, id) = unsafe {
        (
            (*module).tag,
            (*module).module_api_version,
            (*module).hal_api_version,
            (*module).id,
        )
    };
    if tag != HARDWARE_MODULE_TAG || api_version != 0x0200 || hal_version != 0x0100 {
        return Err(format!(
            "unexpected HMI metadata: tag=0x{tag:08x} api=0x{api_version:04x} hal=0x{hal_version:04x}"
        ));
    }
    let id_text = unsafe { CStr::from_ptr(id) }.to_string_lossy();
    log(&format!(
        "loaded {module_path}: id={id_text} api=0x{api_version:04x}"
    ));

    let methods = unsafe { (*module).methods };
    if methods.is_null() {
        return Err("HMI methods pointer is null".into());
    }
    let open = unsafe { (*methods).open }.ok_or("HMI has no open method")?;
    let mut legacy_device: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        open(
            module,
            b"keymaster\0".as_ptr() as *const c_char,
            &mut legacy_device,
        )
    };
    if rc != 0 || legacy_device.is_null() {
        return Err(format!("keymaster module open failed: {rc}"));
    }

    // Prefer Samsung's SKeymaster3Device wrapper: it routes the vendor
    // encrypt_password_hwkey_v2 begin purpose (0x65/0x66) to our legacy HAL
    // module's reserved vendor hook, while normal Keymaster requests still go
    // through AOSP keymaster2ng to KanaTEE.
    let hidl_device = if let Ok((wrapper_handle, wrapper_path)) =
        dlopen_any(DEFAULT_SAMSUNG_WRAPPER_PATHS)
    {
        match unsafe { resolve::<unsafe extern "C" fn(*mut c_void) -> *mut c_void>(
            wrapper_handle,
            CREATE_SKEYMASTER_SYMBOL,
        ) } {
            Ok(create) => {
                let device = unsafe { create(legacy_device) };
                if device.is_null() {
                    return Err("skeymaster2ng::CreateSKeymasterDevice returned null".into());
                }
                log(&format!(
                    "wrapped legacy keymaster2 device with {wrapper_path} (Samsung vendor operations)"
                ));
                device
            }
            Err(err) => {
                log(&format!(
                    "Samsung wrapper {wrapper_path} unavailable ({err}); falling back to AOSP keymaster2ng"
                ));
                create_aosp_keymaster_device(legacy_device)?
            }
        }
    } else {
        log("Samsung libskeymaster3device.so unavailable; using AOSP keymaster2ng");
        create_aosp_keymaster_device(legacy_device)?
    };

    let (hidl_handle, _) = dlopen_any(DEFAULT_HIDL_BASE_PATHS)
        .map_err(|err| format!("failed to load libhidlbase.so: {err}"))?;
    let configure: unsafe extern "C" fn(usize, u8) =
        unsafe { resolve(hidl_handle, CONFIGURE_RPC_SYMBOL) }
            .map_err(|err| format!("configureRpcThreadpool unavailable: {err}"))?;
    let join: unsafe extern "C" fn() = unsafe { resolve(hidl_handle, JOIN_RPC_SYMBOL) }
        .map_err(|err| format!("joinRpcThreadpool unavailable: {err}"))?;

    let (interface_handle, _) = dlopen_any(DEFAULT_INTERFACE_PATHS)
        .map_err(|err| format!("failed to load android.hardware.keymaster@3.0.so: {err}"))?;
    let register: unsafe extern "C" fn(*mut c_void, *const StdString) -> c_int =
        unsafe { resolve(interface_handle, REGISTER_AS_SERVICE_SYMBOL) }
            .map_err(|err| format!("registerAsService unavailable: {err}"))?;

    unsafe { configure(1, 1) };
    let result = unsafe { register(hidl_device, &instance_cstr) };
    if result != 0 {
        return Err(format!("registerAsService({instance}) failed: {result}"));
    }
    log(&format!(
        "registered android.hardware.keymaster@3.0::IKeymasterDevice/{instance}"
    ));
    unsafe { join() };
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            log(&format!("fatal: {err}"));
            ExitCode::FAILURE
        }
    }
}
