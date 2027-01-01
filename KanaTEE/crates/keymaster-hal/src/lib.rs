//! Legacy Android Keymaster 2 HAL (`keymaster.default.so`) backed by
//! `kanateed`.
//!
//! The standalone KanaTEE Keymaster HIDL service loads this module, opens a
//! `keymaster2_device_t`, and wraps it with AOSP's `keymaster2ng` HIDL
//! translation layer. All persistent key material and cryptographic operations
//! live behind the `kanateed` control socket.

#![allow(clippy::missing_safety_doc)]

pub mod abi;
pub mod params;
pub mod service;

use std::cell::UnsafeCell;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr;
use std::slice;

use kana_tee_client::KanaTeeClient;

use abi::*;
use params::*;
use service::KeymasterContext;

static MODULE_METHODS: HwModuleMethods = HwModuleMethods {
    open: Some(hal_open),
};

static MODULE_ID: &[u8] = b"keymaster\0";
// Samsung's SKeymaster3Device only routes the vendor
// encrypt_password_hwkey_v2 begin purpose (0x65/0x66) to a legacy Keymaster2
// module when its hw_module_t name starts with "Keymaster MDFPP" and
// reserved[0] points at a vendor-ops table whose +0x10 slot is the hook.
static MODULE_NAME: &[u8] = b"Keymaster MDFPP KanaTEE\0";
static MODULE_AUTHOR: &[u8] = b"KanaTEE\0";

pub type EncryptPasswordHwKeyV2Fn = unsafe extern "C" fn(
    *const Keymaster2Device,
    *const u8,
    u32,
    *const u8,
    *const u8,
    u32,
    *mut u8,
    u32,
    *const u8,
    *const u8,
    *mut u8,
    *mut u8,
    c_int,
) -> c_int;

#[repr(C)]
pub struct KeymasterVendorOps {
    pub reserved_before_hook: [usize; 4],
    pub encrypt_password_hwkey_v2: Option<EncryptPasswordHwKeyV2Fn>,
}

static VENDOR_OPS: KeymasterVendorOps = KeymasterVendorOps {
    reserved_before_hook: [0; 4],
    encrypt_password_hwkey_v2: Some(hal_encrypt_password_hwkey_v2),
};

unsafe impl Sync for HwModule {}
unsafe impl Sync for KeymasterVendorOps {}

/// Wrapper that lets `hal_open` publish the process-local vendor-ops pointer
/// into the exported `HMI` structure without making the symbol itself mutable
/// to callers.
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
    module_api_version: KEYMASTER_MODULE_API_VERSION_2_0,
    hal_api_version: HARDWARE_HAL_API_VERSION,
    id: MODULE_ID.as_ptr() as *const c_char,
    name: MODULE_NAME.as_ptr() as *const c_char,
    author: MODULE_AUTHOR.as_ptr() as *const c_char,
    methods: &MODULE_METHODS as *const HwModuleMethods,
    dso: ptr::null_mut(),
    reserved: [0; 25],
}));

unsafe fn context_from_device<'a>(dev: *const Keymaster2Device) -> Option<&'a KeymasterContext> {
    if dev.is_null() {
        return None;
    }
    let context = (*dev).context as *const KeymasterContext;
    if context.is_null() {
        None
    } else {
        Some(&*context)
    }
}

unsafe extern "C" fn hal_open(
    module: *const HwModule,
    id: *const c_char,
    device: *mut *mut HwDevice,
) -> c_int {
    if module.is_null() || device.is_null() {
        return -22;
    }
    if !id.is_null() {
        let requested = CStr::from_ptr(id).to_bytes();
        if requested != b"keymaster" && requested != b"default" {
            return -22;
        }
    }
    *device = ptr::null_mut();

    unsafe {
        (*HMI.get()).reserved[0] = &VENDOR_OPS as *const KeymasterVendorOps as usize;
    }
    let context = Box::into_raw(Box::new(KeymasterContext::new(KanaTeeClient::from_env())));
    let dev = Box::new(Keymaster2Device {
        common: HwDevice {
            tag: HARDWARE_DEVICE_TAG,
            version: KEYMASTER_DEVICE_API_VERSION_2_0,
            module: module as *mut HwModule,
            reserved: [0; 12],
            close: Some(hal_close),
        },
        context: context as *mut c_void,
        flags: KEYMASTER_SOFTWARE_ONLY,
        configure: Some(hal_configure),
        add_rng_entropy: Some(hal_add_rng_entropy),
        generate_key: Some(hal_generate_key),
        get_key_characteristics: Some(hal_get_key_characteristics),
        import_key: Some(hal_import_key),
        export_key: Some(hal_export_key),
        attest_key: Some(hal_attest_key),
        upgrade_key: Some(hal_upgrade_key),
        delete_key: Some(hal_delete_key),
        delete_all_keys: Some(hal_delete_all_keys),
        begin: Some(hal_begin),
        update: Some(hal_update),
        finish: Some(hal_finish),
        abort: Some(hal_abort),
    });
    let raw = Box::into_raw(dev);
    *device = raw as *mut HwDevice;
    0
}

unsafe extern "C" fn hal_close(device: *mut HwDevice) -> c_int {
    if device.is_null() {
        return -22;
    }
    let dev = device as *mut Keymaster2Device;
    let context = (*dev).context as *mut KeymasterContext;
    if !context.is_null() {
        drop(Box::from_raw(context));
        (*dev).context = ptr::null_mut();
    }
    drop(Box::from_raw(dev));
    0
}

unsafe extern "C" fn hal_configure(
    dev: *const Keymaster2Device,
    params: *const KeymasterKeyParamSet,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let params = match params_from_c(params) {
        Ok(params) => params,
        Err(err) => return err,
    };
    context.configure(&params)
}

unsafe extern "C" fn hal_add_rng_entropy(
    dev: *const Keymaster2Device,
    data: *const u8,
    data_length: usize,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    if data_length > 0 && data.is_null() {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    let data = if data_length == 0 {
        &[]
    } else {
        slice::from_raw_parts(data, data_length)
    };
    context.add_rng_entropy(data)
}

unsafe extern "C" fn hal_encrypt_password_hwkey_v2(
    dev: *const Keymaster2Device,
    password: *const u8,
    password_len: u32,
    salt: *const u8,
    data: *const u8,
    data_len: u32,
    out: *mut u8,
    out_len: u32,
    iv: *const u8,
    aad: *const u8,
    tag: *mut u8,
    out_tag: *mut u8,
    mode: c_int,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    if password.is_null()
        || salt.is_null()
        || iv.is_null()
        || aad.is_null()
        || tag.is_null()
        || out_tag.is_null()
        || (data_len > 0 && data.is_null())
        || (out_len > 0 && out.is_null())
    {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    let password = slice::from_raw_parts(password, password_len as usize);
    let salt = slice::from_raw_parts(salt, 16);
    let data = if data_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(data, data_len as usize)
    };
    let iv = slice::from_raw_parts(iv, 16);
    let aad = slice::from_raw_parts(aad, 16);
    let tag = slice::from_raw_parts_mut(tag, 16);
    let out_tag = slice::from_raw_parts_mut(out_tag, 16);
    if out_len < data_len {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    let out = slice::from_raw_parts_mut(out, data_len as usize);
    context.password_hwkey(
        mode,
        password,
        salt,
        data,
        iv,
        aad,
        out,
        tag,
        out_tag,
    )
}

unsafe extern "C" fn hal_generate_key(
    dev: *const Keymaster2Device,
    params: *const KeymasterKeyParamSet,
    key_blob: *mut KeymasterKeyBlob,
    characteristics: *mut KeymasterKeyCharacteristics,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let params = match params_from_c(params) {
        Ok(params) => params,
        Err(err) => return err,
    };
    context.generate_key(&params, key_blob, characteristics)
}

unsafe extern "C" fn hal_get_key_characteristics(
    dev: *const Keymaster2Device,
    key_blob: *const KeymasterKeyBlob,
    client_id: *const KeymasterBlob,
    app_data: *const KeymasterBlob,
    characteristics: *mut KeymasterKeyCharacteristics,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let blob = match key_blob_from_c(key_blob) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    let client_id = match blob_from_c(client_id) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    let app_data = match blob_from_c(app_data) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    context.get_key_characteristics(&blob, &client_id, &app_data, characteristics)
}

unsafe extern "C" fn hal_import_key(
    dev: *const Keymaster2Device,
    params: *const KeymasterKeyParamSet,
    key_format: c_int,
    key_data: *const KeymasterBlob,
    key_blob: *mut KeymasterKeyBlob,
    characteristics: *mut KeymasterKeyCharacteristics,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let params = match params_from_c(params) {
        Ok(params) => params,
        Err(err) => return err,
    };
    let key_data = match blob_from_c(key_data) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    context.import_key(&params, key_format, &key_data, key_blob, characteristics)
}

unsafe extern "C" fn hal_export_key(
    dev: *const Keymaster2Device,
    export_format: c_int,
    _key_to_export: *const KeymasterKeyBlob,
    _client_id: *const KeymasterBlob,
    _app_data: *const KeymasterBlob,
    export_data: *mut KeymasterBlob,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    if export_data.is_null() {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }
    *export_data = empty_blob();
    context.export_key(export_format)
}

unsafe extern "C" fn hal_attest_key(
    dev: *const Keymaster2Device,
    _key_to_attest: *const KeymasterKeyBlob,
    _attest_params: *const KeymasterKeyParamSet,
    cert_chain: *mut KeymasterCertChain,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    if !cert_chain.is_null() {
        (*cert_chain).entries = ptr::null_mut();
        (*cert_chain).entry_count = 0;
    }
    context.attest_key()
}

unsafe extern "C" fn hal_upgrade_key(
    dev: *const Keymaster2Device,
    key_to_upgrade: *const KeymasterKeyBlob,
    _upgrade_params: *const KeymasterKeyParamSet,
    upgraded_key: *mut KeymasterKeyBlob,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    if upgraded_key.is_null() {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }
    *upgraded_key = empty_key_blob();
    let blob = match key_blob_from_c(key_to_upgrade) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    let upgraded = match context.upgrade_key(&blob) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    match alloc_key_blob(&upgraded) {
        Ok(allocated) => {
            *upgraded_key = allocated;
            KM_ERROR_OK
        }
        Err(err) => err,
    }
}

unsafe extern "C" fn hal_delete_key(
    dev: *const Keymaster2Device,
    key: *const KeymasterKeyBlob,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let blob = match key_blob_from_c(key) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    context.delete_key(&blob)
}

unsafe extern "C" fn hal_delete_all_keys(dev: *const Keymaster2Device) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    context.delete_all_keys()
}

unsafe extern "C" fn hal_begin(
    dev: *const Keymaster2Device,
    purpose: c_int,
    key: *const KeymasterKeyBlob,
    in_params: *const KeymasterKeyParamSet,
    out_params: *mut KeymasterKeyParamSet,
    operation_handle: *mut u64,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let blob = match key_blob_from_c(key) {
        Ok(blob) => blob,
        Err(err) => return err,
    };
    let params = match params_from_c(in_params) {
        Ok(params) => params,
        Err(err) => return err,
    };
    context.begin(purpose, &blob, &params, out_params, operation_handle)
}

unsafe extern "C" fn hal_update(
    dev: *const Keymaster2Device,
    operation_handle: u64,
    in_params: *const KeymasterKeyParamSet,
    input: *const KeymasterBlob,
    input_consumed: *mut usize,
    out_params: *mut KeymasterKeyParamSet,
    output: *mut KeymasterBlob,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let params = match params_from_c(in_params) {
        Ok(params) => params,
        Err(err) => return err,
    };
    let input = match blob_from_c(input) {
        Ok(input) => input,
        Err(err) => return err,
    };
    context.update(
        operation_handle,
        &params,
        &input,
        input_consumed,
        out_params,
        output,
    )
}

unsafe extern "C" fn hal_finish(
    dev: *const Keymaster2Device,
    operation_handle: u64,
    in_params: *const KeymasterKeyParamSet,
    input: *const KeymasterBlob,
    signature: *const KeymasterBlob,
    out_params: *mut KeymasterKeyParamSet,
    output: *mut KeymasterBlob,
) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    let params = match params_from_c(in_params) {
        Ok(params) => params,
        Err(err) => return err,
    };
    let input = match blob_from_c(input) {
        Ok(input) => input,
        Err(err) => return err,
    };
    let signature = match blob_from_c(signature) {
        Ok(signature) => signature,
        Err(err) => return err,
    };
    context.finish(
        operation_handle,
        &params,
        &input,
        &signature,
        out_params,
        output,
    )
}

unsafe extern "C" fn hal_abort(dev: *const Keymaster2Device, operation_handle: u64) -> c_int {
    let Some(context) = context_from_device(dev) else {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    };
    context.abort(operation_handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn start_test_server(
        dir: &std::path::Path,
    ) -> (std::path::PathBuf, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let socket = dir.join("control.sock");
        std::env::set_var("KANATEE_SOCKET", &socket);
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();

        let core = Arc::new(kana_tee_core::crypto::SoftwareCrypto::new());
        let crypto: Arc<dyn kana_tee_core::crypto::CryptoProvider> = core;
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

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let server = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut line = String::new();
                        if BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line)
                            .is_err()
                        {
                            continue;
                        }
                        let response = match serde_json::from_str::<serde_json::Value>(line.trim())
                        {
                            Ok(request) => api.handle(&request),
                            Err(_) => serde_json::json!({"ok": false, "error": "bad json"}),
                        };
                        let _ = serde_json::to_writer(&mut stream, &response);
                        let _ = stream.write_all(b"\n");
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        (socket, stop, server)
    }

    unsafe fn begin_operation(
        dev: *mut Keymaster2Device,
        purpose: c_int,
        blob: &[u8],
        in_params: &[OwnedParam],
    ) -> (c_int, Option<Vec<OwnedParam>>, u64) {
        let key = KeymasterKeyBlob {
            key_material: blob.as_ptr(),
            key_material_size: blob.len(),
        };
        let set = write_param_set(in_params).unwrap();
        let mut out_params = empty_param_set();
        let mut handle = 0u64;
        let rc = (*dev).begin.unwrap()(dev, purpose, &key, &set, &mut out_params, &mut handle);
        free_param_set(set);
        let out = if out_params.params.is_null() {
            None
        } else {
            let owned = params_from_c(&out_params).unwrap();
            free_param_set(out_params);
            Some(owned)
        };
        (rc, out, handle)
    }

    #[test]
    fn c_abi_aes_gcm_and_hmac_against_daemon_api() {
        let dir = std::env::temp_dir().join(format!("kana-km-hal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (socket, stop, server) = start_test_server(&dir);

        unsafe {
            let module = HMI.get() as *const HwModule;
            let mut device: *mut HwDevice = ptr::null_mut();
            let open = (*module).methods.as_ref().unwrap().open.unwrap();
            assert_eq!(
                open(
                    module,
                    b"keymaster\0".as_ptr() as *const c_char,
                    &mut device
                ),
                0
            );
            assert!(!device.is_null());
            let dev = device as *mut Keymaster2Device;
            assert_eq!((*dev).common.tag, HARDWARE_DEVICE_TAG);
            assert_eq!((*dev).common.version, KEYMASTER_DEVICE_API_VERSION_2_0);
            assert_eq!((*dev).flags, KEYMASTER_SOFTWARE_ONLY);

            let config = write_param_set(&[
                OwnedParam::u32(KM_TAG_OS_VERSION, 10),
                OwnedParam::u32(KM_TAG_OS_PATCHLEVEL, 202601),
            ])
            .unwrap();
            assert_eq!((*dev).configure.unwrap()(dev, &config), KM_ERROR_OK);
            free_param_set(config);

            let gen_params = write_param_set(&[
                OwnedParam::u32(KM_TAG_ALGORITHM, KM_ALGORITHM_AES),
                OwnedParam::u32(KM_TAG_PURPOSE, KM_PURPOSE_ENCRYPT as u32),
                OwnedParam::u32(KM_TAG_PURPOSE, KM_PURPOSE_DECRYPT as u32),
                OwnedParam::u32(KM_TAG_KEY_SIZE, 256),
                OwnedParam::u32(KM_TAG_BLOCK_MODE, KM_MODE_GCM),
                OwnedParam::u32(KM_TAG_PADDING, KM_PAD_NONE),
                OwnedParam::bool(KM_TAG_NO_AUTH_REQUIRED, true),
            ])
            .unwrap();
            let mut key_blob = empty_key_blob();
            let mut characteristics = KeymasterKeyCharacteristics {
                hw_enforced: empty_param_set(),
                sw_enforced: empty_param_set(),
            };
            assert_eq!(
                (*dev).generate_key.unwrap()(dev, &gen_params, &mut key_blob, &mut characteristics,),
                KM_ERROR_OK
            );
            free_param_set(gen_params);
            let blob =
                slice::from_raw_parts(key_blob.key_material, key_blob.key_material_size).to_vec();
            assert!(characteristics.sw_enforced.length > 0);
            free_param_set(characteristics.sw_enforced);

            let (rc, out_params, handle) = begin_operation(dev, KM_PURPOSE_ENCRYPT, &blob, &[]);
            assert_eq!(rc, KM_ERROR_OK);
            let nonce = find_blob(&out_params.unwrap(), KM_TAG_NONCE)
                .unwrap()
                .to_vec();
            assert_eq!(nonce.len(), 12);

            let plaintext = b"hello kana";
            let input = KeymasterBlob {
                data: plaintext.as_ptr(),
                data_length: plaintext.len(),
            };
            let mut consumed = 0usize;
            let mut update_out = empty_blob();
            let mut update_params = empty_param_set();
            assert_eq!(
                (*dev).update.unwrap()(
                    dev,
                    handle,
                    ptr::null(),
                    &input,
                    &mut consumed,
                    &mut update_params,
                    &mut update_out,
                ),
                KM_ERROR_OK
            );
            assert_eq!(consumed, plaintext.len());

            let mut ciphertext = empty_blob();
            let mut finish_params = empty_param_set();
            assert_eq!(
                (*dev).finish.unwrap()(
                    dev,
                    handle,
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    &mut finish_params,
                    &mut ciphertext,
                ),
                KM_ERROR_OK
            );
            let ct = slice::from_raw_parts(ciphertext.data, ciphertext.data_length).to_vec();
            assert!(ct.len() > plaintext.len());

            let nonce_param = [OwnedParam::blob(KM_TAG_NONCE, nonce.clone())];
            let (rc, _out, handle) = begin_operation(dev, KM_PURPOSE_DECRYPT, &blob, &nonce_param);
            assert_eq!(rc, KM_ERROR_OK);
            let ct_blob = KeymasterBlob {
                data: ct.as_ptr(),
                data_length: ct.len(),
            };
            let mut plain = empty_blob();
            let mut finish_params = empty_param_set();
            assert_eq!(
                (*dev).finish.unwrap()(
                    dev,
                    handle,
                    ptr::null(),
                    &ct_blob,
                    ptr::null(),
                    &mut finish_params,
                    &mut plain,
                ),
                KM_ERROR_OK
            );
            let recovered = slice::from_raw_parts(plain.data, plain.data_length);
            assert_eq!(recovered, plaintext);

            libc::free(ciphertext.data as *mut c_void);
            libc::free(plain.data as *mut c_void);
            libc::free(key_blob.key_material as *mut c_void);

            let hmac_params = write_param_set(&[
                OwnedParam::u32(KM_TAG_ALGORITHM, KM_ALGORITHM_HMAC),
                OwnedParam::u32(KM_TAG_PURPOSE, KM_PURPOSE_SIGN as u32),
                OwnedParam::u32(KM_TAG_PURPOSE, KM_PURPOSE_VERIFY as u32),
                OwnedParam::u32(KM_TAG_KEY_SIZE, 256),
                OwnedParam::u32(KM_TAG_DIGEST, KM_DIGEST_SHA_2_256),
                OwnedParam::u32(KM_TAG_MIN_MAC_LENGTH, 256),
                OwnedParam::bool(KM_TAG_NO_AUTH_REQUIRED, true),
            ])
            .unwrap();
            let mut hmac_blob = empty_key_blob();
            let mut hmac_chars = KeymasterKeyCharacteristics {
                hw_enforced: empty_param_set(),
                sw_enforced: empty_param_set(),
            };
            assert_eq!(
                (*dev).generate_key.unwrap()(dev, &hmac_params, &mut hmac_blob, &mut hmac_chars,),
                KM_ERROR_OK
            );
            free_param_set(hmac_params);
            free_param_set(hmac_chars.sw_enforced);
            let hb =
                slice::from_raw_parts(hmac_blob.key_material, hmac_blob.key_material_size).to_vec();

            let (rc, _out, handle) = begin_operation(dev, KM_PURPOSE_SIGN, &hb, &[]);
            assert_eq!(rc, KM_ERROR_OK);
            let data = b"message";
            let data_blob = KeymasterBlob {
                data: data.as_ptr(),
                data_length: data.len(),
            };
            let mut sig = empty_blob();
            let mut finish_params = empty_param_set();
            assert_eq!(
                (*dev).finish.unwrap()(
                    dev,
                    handle,
                    ptr::null(),
                    &data_blob,
                    ptr::null(),
                    &mut finish_params,
                    &mut sig,
                ),
                KM_ERROR_OK
            );
            let sig_bytes = slice::from_raw_parts(sig.data, sig.data_length).to_vec();
            assert_eq!(sig_bytes.len(), 32);

            let (rc, _out, handle) = begin_operation(dev, KM_PURPOSE_VERIFY, &hb, &[]);
            assert_eq!(rc, KM_ERROR_OK);
            let sig_input = KeymasterBlob {
                data: sig_bytes.as_ptr(),
                data_length: sig_bytes.len(),
            };
            let mut verify_out = empty_blob();
            let mut finish_params = empty_param_set();
            assert_eq!(
                (*dev).finish.unwrap()(
                    dev,
                    handle,
                    ptr::null(),
                    &data_blob,
                    &sig_input,
                    &mut finish_params,
                    &mut verify_out,
                ),
                KM_ERROR_OK
            );

            let mut bad_sig = sig_bytes.clone();
            bad_sig[0] ^= 0xFF;
            let (rc, _out, handle) = begin_operation(dev, KM_PURPOSE_VERIFY, &hb, &[]);
            assert_eq!(rc, KM_ERROR_OK);
            let bad_input = KeymasterBlob {
                data: bad_sig.as_ptr(),
                data_length: bad_sig.len(),
            };
            assert_eq!(
                (*dev).finish.unwrap()(
                    dev,
                    handle,
                    ptr::null(),
                    &data_blob,
                    &bad_input,
                    ptr::null_mut(),
                    &mut verify_out,
                ),
                KM_ERROR_VERIFICATION_FAILED
            );

            libc::free(sig.data as *mut c_void);
            libc::free(hmac_blob.key_material as *mut c_void);
            assert_eq!((*dev).delete_all_keys.unwrap()(dev), KM_ERROR_OK);
            assert_eq!((*dev).common.close.unwrap()(device), 0);
        }

        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = socket;
    }
}
