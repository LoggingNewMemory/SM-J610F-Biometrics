//! 32-bit Android legacy Keymaster 2 HAL ABI.
//!
//! Layout matches AOSP `hardware/libhardware/include/hardware/keymaster2.h`
//! and `keymaster_defs.h` as compiled for armeabi-v7a.

#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_void};

pub const HARDWARE_MODULE_TAG: u32 = 0x4857_4d54; // 'HWMT'
pub const HARDWARE_DEVICE_TAG: u32 = 0x4857_4454; // 'HWDT'
pub const HARDWARE_HAL_API_VERSION: u16 = 0x0100;

pub const KEYMASTER_MODULE_API_VERSION_2_0: u16 = 0x0200;
pub const KEYMASTER_DEVICE_API_VERSION_2_0: u32 = 0x0200;

pub const KM_ERROR_OK: c_int = 0;
pub const KM_ERROR_UNSUPPORTED_PURPOSE: c_int = -2;
pub const KM_ERROR_INCOMPATIBLE_PURPOSE: c_int = -3;
pub const KM_ERROR_UNSUPPORTED_ALGORITHM: c_int = -4;
pub const KM_ERROR_UNSUPPORTED_KEY_SIZE: c_int = -6;
pub const KM_ERROR_UNSUPPORTED_BLOCK_MODE: c_int = -7;
pub const KM_ERROR_INCOMPATIBLE_BLOCK_MODE: c_int = -8;
pub const KM_ERROR_UNSUPPORTED_MAC_LENGTH: c_int = -9;
pub const KM_ERROR_UNSUPPORTED_PADDING_MODE: c_int = -10;
pub const KM_ERROR_UNSUPPORTED_DIGEST: c_int = -12;
pub const KM_ERROR_UNSUPPORTED_KEY_FORMAT: c_int = -17;
pub const KM_ERROR_INVALID_INPUT_LENGTH: c_int = -21;
pub const KM_ERROR_KEY_EXPORT_OPTIONS_INVALID: c_int = -22;
pub const KM_ERROR_KEY_USER_NOT_AUTHENTICATED: c_int = -26;
pub const KM_ERROR_OUTPUT_PARAMETER_NULL: c_int = -27;
pub const KM_ERROR_INVALID_OPERATION_HANDLE: c_int = -28;
pub const KM_ERROR_VERIFICATION_FAILED: c_int = -30;
pub const KM_ERROR_TOO_MANY_OPERATIONS: c_int = -31;
pub const KM_ERROR_UNEXPECTED_NULL_POINTER: c_int = -32;
pub const KM_ERROR_INVALID_KEY_BLOB: c_int = -33;
pub const KM_ERROR_INVALID_ARGUMENT: c_int = -38;
pub const KM_ERROR_UNSUPPORTED_TAG: c_int = -39;
pub const KM_ERROR_MEMORY_ALLOCATION_FAILED: c_int = -41;
pub const KM_ERROR_CALLER_NONCE_PROHIBITED: c_int = -55;
pub const KM_ERROR_MISSING_NONCE: c_int = -51;
pub const KM_ERROR_INVALID_NONCE: c_int = -52;
pub const KM_ERROR_KEY_REQUIRES_UPGRADE: c_int = -62;
pub const KM_ERROR_KEYMASTER_NOT_CONFIGURED: c_int = -64;
pub const KM_ERROR_UNIMPLEMENTED: c_int = -100;
pub const KM_ERROR_UNKNOWN_ERROR: c_int = -1000;

pub const KM_TAG_TYPE_MASK: u32 = 0xF000_0000;
pub const KM_INVALID_TYPE: u32 = 0 << 28;
pub const KM_ENUM_TYPE: u32 = 1 << 28;
pub const KM_ENUM_REP_TYPE: u32 = 2 << 28;
pub const KM_UINT_TYPE: u32 = 3 << 28;
pub const KM_UINT_REP_TYPE: u32 = 4 << 28;
pub const KM_ULONG_TYPE: u32 = 5 << 28;
pub const KM_DATE_TYPE: u32 = 6 << 28;
pub const KM_BOOL_TYPE: u32 = 7 << 28;
pub const KM_BIGNUM_TYPE: u32 = 8 << 28;
pub const KM_BYTES_TYPE: u32 = 9 << 28;
pub const KM_ULONG_REP_TYPE: u32 = 10 << 28;

pub const KM_TAG_PURPOSE: u32 = KM_ENUM_REP_TYPE | 1;
pub const KM_TAG_ALGORITHM: u32 = KM_ENUM_TYPE | 2;
pub const KM_TAG_KEY_SIZE: u32 = KM_UINT_TYPE | 3;
pub const KM_TAG_BLOCK_MODE: u32 = KM_ENUM_REP_TYPE | 4;
pub const KM_TAG_DIGEST: u32 = KM_ENUM_REP_TYPE | 5;
pub const KM_TAG_PADDING: u32 = KM_ENUM_REP_TYPE | 6;
pub const KM_TAG_CALLER_NONCE: u32 = KM_BOOL_TYPE | 7;
pub const KM_TAG_MIN_MAC_LENGTH: u32 = KM_UINT_TYPE | 8;
pub const KM_TAG_RSA_PUBLIC_EXPONENT: u32 = KM_ULONG_TYPE | 200;
pub const KM_TAG_BLOB_USAGE_REQUIREMENTS: u32 = KM_ENUM_TYPE | 301;
pub const KM_TAG_NO_AUTH_REQUIRED: u32 = KM_BOOL_TYPE | 503;
pub const KM_TAG_USER_SECURE_ID: u32 = KM_ULONG_REP_TYPE | 502;
pub const KM_TAG_USER_AUTH_TYPE: u32 = KM_ENUM_TYPE | 504;
pub const KM_TAG_AUTH_TIMEOUT: u32 = KM_UINT_TYPE | 505;
pub const KM_TAG_APPLICATION_ID: u32 = KM_BYTES_TYPE | 601;
pub const KM_TAG_EXPORTABLE: u32 = KM_BOOL_TYPE | 602;
pub const KM_TAG_APPLICATION_DATA: u32 = KM_BYTES_TYPE | 700;
pub const KM_TAG_CREATION_DATETIME: u32 = KM_DATE_TYPE | 701;
pub const KM_TAG_ORIGIN: u32 = KM_ENUM_TYPE | 702;
pub const KM_TAG_ROLLBACK_RESISTANT: u32 = KM_BOOL_TYPE | 703;
pub const KM_TAG_ROOT_OF_TRUST: u32 = KM_BYTES_TYPE | 704;
pub const KM_TAG_OS_VERSION: u32 = KM_UINT_TYPE | 705;
pub const KM_TAG_OS_PATCHLEVEL: u32 = KM_UINT_TYPE | 706;
pub const KM_TAG_ATTESTATION_CHALLENGE: u32 = KM_BYTES_TYPE | 708;
pub const KM_TAG_ATTESTATION_APPLICATION_ID: u32 = KM_BYTES_TYPE | 709;
pub const KM_TAG_ASSOCIATED_DATA: u32 = KM_BYTES_TYPE | 1000;
pub const KM_TAG_ADDITIONAL_DATA: u32 = KM_TAG_ASSOCIATED_DATA;
pub const KM_TAG_NONCE: u32 = KM_BYTES_TYPE | 1001;
pub const KM_TAG_AUTH_TOKEN: u32 = KM_BYTES_TYPE | 1002;
pub const KM_TAG_MAC_LENGTH: u32 = KM_UINT_TYPE | 1003;

pub const KM_ALGORITHM_RSA: u32 = 1;
pub const KM_ALGORITHM_EC: u32 = 3;
pub const KM_ALGORITHM_AES: u32 = 32;
pub const KM_ALGORITHM_HMAC: u32 = 128;

pub const KM_MODE_ECB: u32 = 1;
pub const KM_MODE_CBC: u32 = 2;
pub const KM_MODE_CTR: u32 = 3;
pub const KM_MODE_GCM: u32 = 32;

pub const KM_PAD_NONE: u32 = 1;
pub const KM_PAD_PKCS7: u32 = 64;

pub const KM_DIGEST_NONE: u32 = 0;
pub const KM_DIGEST_SHA_2_256: u32 = 4;

pub const KM_ORIGIN_GENERATED: u32 = 0;
pub const KM_ORIGIN_IMPORTED: u32 = 2;

pub const KM_PURPOSE_ENCRYPT: c_int = 0;
pub const KM_PURPOSE_DECRYPT: c_int = 1;
pub const KM_PURPOSE_SIGN: c_int = 2;
pub const KM_PURPOSE_VERIFY: c_int = 3;

pub const KM_KEY_FORMAT_X509: c_int = 0;
pub const KM_KEY_FORMAT_PKCS8: c_int = 1;
pub const KM_KEY_FORMAT_RAW: c_int = 3;

pub const KEYMASTER_SOFTWARE_ONLY: u32 = 1;

#[repr(C)]
pub struct HwModuleMethods {
    pub open:
        Option<unsafe extern "C" fn(*const HwModule, *const c_char, *mut *mut HwDevice) -> c_int>,
}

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
    pub reserved: [usize; 25],
}

#[repr(C)]
pub struct HwDevice {
    pub tag: u32,
    pub version: u32,
    pub module: *mut HwModule,
    pub reserved: [usize; 12],
    pub close: Option<unsafe extern "C" fn(*mut HwDevice) -> c_int>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeymasterBlob {
    pub data: *const u8,
    pub data_length: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeymasterKeyBlob {
    pub key_material: *const u8,
    pub key_material_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union KeymasterParamValue {
    pub enumerated: u32,
    /// C `bool` is one byte; stored as `u8` to avoid interpreting arbitrary
    /// memory as a Rust `bool`.
    pub boolean: u8,
    pub integer: u32,
    pub long_integer: u64,
    pub date_time: u64,
    pub blob: KeymasterBlob,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeymasterKeyParam {
    pub tag: u32,
    pub value: KeymasterParamValue,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeymasterKeyParamSet {
    pub params: *mut KeymasterKeyParam,
    pub length: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeymasterKeyCharacteristics {
    pub hw_enforced: KeymasterKeyParamSet,
    pub sw_enforced: KeymasterKeyParamSet,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeymasterCertChain {
    pub entries: *mut KeymasterBlob,
    pub entry_count: usize,
}

type ConfigureFn =
    unsafe extern "C" fn(*const Keymaster2Device, *const KeymasterKeyParamSet) -> c_int;
type AddRngEntropyFn = unsafe extern "C" fn(*const Keymaster2Device, *const u8, usize) -> c_int;
type GenerateKeyFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    *const KeymasterKeyParamSet,
    *mut KeymasterKeyBlob,
    *mut KeymasterKeyCharacteristics,
) -> c_int;
type GetKeyCharacteristicsFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    *const KeymasterKeyBlob,
    *const KeymasterBlob,
    *const KeymasterBlob,
    *mut KeymasterKeyCharacteristics,
) -> c_int;
type ImportKeyFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    *const KeymasterKeyParamSet,
    c_int,
    *const KeymasterBlob,
    *mut KeymasterKeyBlob,
    *mut KeymasterKeyCharacteristics,
) -> c_int;
type ExportKeyFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    c_int,
    *const KeymasterKeyBlob,
    *const KeymasterBlob,
    *const KeymasterBlob,
    *mut KeymasterBlob,
) -> c_int;
type AttestKeyFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    *const KeymasterKeyBlob,
    *const KeymasterKeyParamSet,
    *mut KeymasterCertChain,
) -> c_int;
type UpgradeKeyFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    *const KeymasterKeyBlob,
    *const KeymasterKeyParamSet,
    *mut KeymasterKeyBlob,
) -> c_int;
type DeleteKeyFn = unsafe extern "C" fn(*const Keymaster2Device, *const KeymasterKeyBlob) -> c_int;
type DeleteAllKeysFn = unsafe extern "C" fn(*const Keymaster2Device) -> c_int;
type BeginFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    c_int,
    *const KeymasterKeyBlob,
    *const KeymasterKeyParamSet,
    *mut KeymasterKeyParamSet,
    *mut u64,
) -> c_int;
type UpdateFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    u64,
    *const KeymasterKeyParamSet,
    *const KeymasterBlob,
    *mut usize,
    *mut KeymasterKeyParamSet,
    *mut KeymasterBlob,
) -> c_int;
type FinishFn = unsafe extern "C" fn(
    *const Keymaster2Device,
    u64,
    *const KeymasterKeyParamSet,
    *const KeymasterBlob,
    *const KeymasterBlob,
    *mut KeymasterKeyParamSet,
    *mut KeymasterBlob,
) -> c_int;
type AbortFn = unsafe extern "C" fn(*const Keymaster2Device, u64) -> c_int;

#[repr(C)]
pub struct Keymaster2Device {
    pub common: HwDevice,
    pub context: *mut c_void,
    pub flags: u32,
    pub configure: Option<ConfigureFn>,
    pub add_rng_entropy: Option<AddRngEntropyFn>,
    pub generate_key: Option<GenerateKeyFn>,
    pub get_key_characteristics: Option<GetKeyCharacteristicsFn>,
    pub import_key: Option<ImportKeyFn>,
    pub export_key: Option<ExportKeyFn>,
    pub attest_key: Option<AttestKeyFn>,
    pub upgrade_key: Option<UpgradeKeyFn>,
    pub delete_key: Option<DeleteKeyFn>,
    pub delete_all_keys: Option<DeleteAllKeysFn>,
    pub begin: Option<BeginFn>,
    pub update: Option<UpdateFn>,
    pub finish: Option<FinishFn>,
    pub abort: Option<AbortFn>,
}

#[cfg(target_pointer_width = "32")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<HwModule>() == 0x80);
    assert!(offset_of!(HwModule, methods) == 0x14);
    assert!(size_of::<HwDevice>() == 0x40);
    assert!(offset_of!(HwDevice, close) == 0x3c);
    assert!(size_of::<KeymasterBlob>() == 8);
    assert!(size_of::<KeymasterKeyParam>() == 16);
    assert!(offset_of!(KeymasterKeyParam, value) == 8);
    assert!(size_of::<KeymasterKeyParamSet>() == 8);
    assert!(size_of::<KeymasterKeyCharacteristics>() == 16);
    assert!(size_of::<Keymaster2Device>() == 0x80);
    assert!(offset_of!(Keymaster2Device, context) == 0x40);
    assert!(offset_of!(Keymaster2Device, flags) == 0x44);
    assert!(offset_of!(Keymaster2Device, configure) == 0x48);
    assert!(offset_of!(Keymaster2Device, add_rng_entropy) == 0x4c);
    assert!(offset_of!(Keymaster2Device, generate_key) == 0x50);
    assert!(offset_of!(Keymaster2Device, get_key_characteristics) == 0x54);
    assert!(offset_of!(Keymaster2Device, import_key) == 0x58);
    assert!(offset_of!(Keymaster2Device, export_key) == 0x5c);
    assert!(offset_of!(Keymaster2Device, attest_key) == 0x60);
    assert!(offset_of!(Keymaster2Device, upgrade_key) == 0x64);
    assert!(offset_of!(Keymaster2Device, delete_key) == 0x68);
    assert!(offset_of!(Keymaster2Device, delete_all_keys) == 0x6c);
    assert!(offset_of!(Keymaster2Device, begin) == 0x70);
    assert!(offset_of!(Keymaster2Device, update) == 0x74);
    assert!(offset_of!(Keymaster2Device, finish) == 0x78);
    assert!(offset_of!(Keymaster2Device, abort) == 0x7c);
};
