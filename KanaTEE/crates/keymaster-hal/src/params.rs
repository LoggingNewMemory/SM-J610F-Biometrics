use std::ptr;

use crate::abi::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamValue {
    U32(u32),
    U64(u64),
    Bool(bool),
    Blob(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedParam {
    pub tag: u32,
    pub value: ParamValue,
}

impl OwnedParam {
    pub fn u32(tag: u32, value: u32) -> Self {
        Self {
            tag,
            value: ParamValue::U32(value),
        }
    }

    pub fn u64(tag: u32, value: u64) -> Self {
        Self {
            tag,
            value: ParamValue::U64(value),
        }
    }

    pub fn bool(tag: u32, value: bool) -> Self {
        Self {
            tag,
            value: ParamValue::Bool(value),
        }
    }

    pub fn blob(tag: u32, value: Vec<u8>) -> Self {
        Self {
            tag,
            value: ParamValue::Blob(value),
        }
    }
}

pub fn tag_type(tag: u32) -> u32 {
    tag & KM_TAG_TYPE_MASK
}

pub fn tag_is_blob(tag: u32) -> bool {
    matches!(tag_type(tag), KM_BIGNUM_TYPE | KM_BYTES_TYPE)
}

pub fn find_u32(params: &[OwnedParam], tag: u32) -> Option<u32> {
    params.iter().find_map(|p| {
        if p.tag != tag {
            return None;
        }
        match p.value {
            ParamValue::U32(v) => Some(v),
            ParamValue::U64(v) => Some(v as u32),
            ParamValue::Bool(v) => Some(v as u32),
            ParamValue::Blob(_) => None,
        }
    })
}

pub fn find_u64(params: &[OwnedParam], tag: u32) -> Option<u64> {
    params.iter().find_map(|p| {
        if p.tag != tag {
            return None;
        }
        match p.value {
            ParamValue::U32(v) => Some(u64::from(v)),
            ParamValue::U64(v) => Some(v),
            ParamValue::Bool(v) => Some(u64::from(v)),
            ParamValue::Blob(_) => None,
        }
    })
}

pub fn find_bool(params: &[OwnedParam], tag: u32) -> bool {
    params.iter().any(|p| {
        p.tag == tag
            && match p.value {
                ParamValue::Bool(v) => v,
                ParamValue::U32(v) => v != 0,
                ParamValue::U64(v) => v != 0,
                ParamValue::Blob(_) => false,
            }
    })
}

pub fn find_blob<'a>(params: &'a [OwnedParam], tag: u32) -> Option<&'a [u8]> {
    params.iter().find_map(|p| {
        if p.tag != tag {
            return None;
        }
        match &p.value {
            ParamValue::Blob(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    })
}

pub fn find_all_u32(params: &[OwnedParam], tag: u32) -> Vec<u32> {
    params
        .iter()
        .filter_map(|p| {
            if p.tag != tag {
                return None;
            }
            match p.value {
                ParamValue::U32(v) => Some(v),
                ParamValue::U64(v) => Some(v as u32),
                _ => None,
            }
        })
        .collect()
}

pub fn has_tag(params: &[OwnedParam], tag: u32) -> bool {
    params.iter().any(|p| p.tag == tag)
}

pub unsafe fn params_from_c(
    set: *const KeymasterKeyParamSet,
) -> Result<Vec<OwnedParam>, std::ffi::c_int> {
    if set.is_null() {
        return Ok(Vec::new());
    }
    let set = &*set;
    if set.length == 0 {
        return Ok(Vec::new());
    }
    if set.length > 4096 || set.params.is_null() {
        return Err(KM_ERROR_INVALID_ARGUMENT);
    }
    let raw = std::slice::from_raw_parts(set.params, set.length);
    let mut out = Vec::with_capacity(raw.len());
    for param in raw {
        let tag = param.tag;
        let value = match tag_type(tag) {
            KM_ENUM_TYPE | KM_ENUM_REP_TYPE | KM_UINT_TYPE | KM_UINT_REP_TYPE => {
                ParamValue::U32(unsafe { param.value.enumerated })
            }
            KM_ULONG_TYPE | KM_ULONG_REP_TYPE => {
                ParamValue::U64(unsafe { param.value.long_integer })
            }
            KM_DATE_TYPE => ParamValue::U64(unsafe { param.value.date_time }),
            KM_BOOL_TYPE => ParamValue::Bool(unsafe { param.value.boolean != 0 }),
            KM_BIGNUM_TYPE | KM_BYTES_TYPE => {
                let blob = unsafe { param.value.blob };
                if blob.data_length > 16 * 1024 * 1024 {
                    return Err(KM_ERROR_INVALID_ARGUMENT);
                }
                let bytes = if blob.data_length == 0 {
                    Vec::new()
                } else {
                    if blob.data.is_null() {
                        return Err(KM_ERROR_UNEXPECTED_NULL_POINTER);
                    }
                    unsafe { std::slice::from_raw_parts(blob.data, blob.data_length) }.to_vec()
                };
                ParamValue::Blob(bytes)
            }
            KM_INVALID_TYPE => continue,
            _ => return Err(KM_ERROR_UNSUPPORTED_TAG),
        };
        out.push(OwnedParam { tag, value });
    }
    Ok(out)
}

pub unsafe fn blob_from_c(blob: *const KeymasterBlob) -> Result<Vec<u8>, std::ffi::c_int> {
    if blob.is_null() {
        return Ok(Vec::new());
    }
    let blob = &*blob;
    if blob.data_length == 0 {
        return Ok(Vec::new());
    }
    if blob.data.is_null() || blob.data_length > 16 * 1024 * 1024 {
        return Err(KM_ERROR_UNEXPECTED_NULL_POINTER);
    }
    Ok(std::slice::from_raw_parts(blob.data, blob.data_length).to_vec())
}

pub unsafe fn key_blob_from_c(blob: *const KeymasterKeyBlob) -> Result<Vec<u8>, std::ffi::c_int> {
    if blob.is_null() {
        return Err(KM_ERROR_UNEXPECTED_NULL_POINTER);
    }
    let blob = &*blob;
    if blob.key_material_size == 0 {
        return Err(KM_ERROR_INVALID_KEY_BLOB);
    }
    if blob.key_material.is_null() || blob.key_material_size > 4 * 1024 * 1024 {
        return Err(KM_ERROR_INVALID_KEY_BLOB);
    }
    Ok(std::slice::from_raw_parts(blob.key_material, blob.key_material_size).to_vec())
}

pub fn alloc_bytes(bytes: &[u8]) -> Result<*mut u8, std::ffi::c_int> {
    if bytes.is_empty() {
        return Ok(ptr::null_mut());
    }
    let ptr = unsafe { libc::malloc(bytes.len()) as *mut u8 };
    if ptr.is_null() {
        return Err(KM_ERROR_MEMORY_ALLOCATION_FAILED);
    }
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    Ok(ptr)
}

pub fn free_blob(ptr: *mut u8) {
    if !ptr.is_null() {
        unsafe { libc::free(ptr as *mut libc::c_void) };
    }
}

pub fn alloc_blob(bytes: &[u8]) -> Result<KeymasterBlob, std::ffi::c_int> {
    let data = alloc_bytes(bytes)?;
    Ok(KeymasterBlob {
        data,
        data_length: bytes.len(),
    })
}

pub fn alloc_key_blob(bytes: &[u8]) -> Result<KeymasterKeyBlob, std::ffi::c_int> {
    let data = alloc_bytes(bytes)?;
    Ok(KeymasterKeyBlob {
        key_material: data,
        key_material_size: bytes.len(),
    })
}

pub fn empty_key_blob() -> KeymasterKeyBlob {
    KeymasterKeyBlob {
        key_material: ptr::null(),
        key_material_size: 0,
    }
}

pub fn empty_blob() -> KeymasterBlob {
    KeymasterBlob {
        data: ptr::null(),
        data_length: 0,
    }
}

pub fn empty_param_set() -> KeymasterKeyParamSet {
    KeymasterKeyParamSet {
        params: ptr::null_mut(),
        length: 0,
    }
}

/// Allocates an array of C keymaster parameters. Blob payloads are separately
/// malloc'd because the framework's `keymaster_free_param_set` frees each
/// `KM_BYTES`/`KM_BIGNUM` data pointer and then the array itself.
pub fn write_param_set(params: &[OwnedParam]) -> Result<KeymasterKeyParamSet, std::ffi::c_int> {
    if params.is_empty() {
        return Ok(empty_param_set());
    }
    let array = unsafe {
        libc::malloc(params.len() * std::mem::size_of::<KeymasterKeyParam>())
            as *mut KeymasterKeyParam
    };
    if array.is_null() {
        return Err(KM_ERROR_MEMORY_ALLOCATION_FAILED);
    }
    unsafe {
        ptr::write_bytes(
            array as *mut u8,
            0,
            params.len() * std::mem::size_of::<KeymasterKeyParam>(),
        )
    };

    for (index, param) in params.iter().enumerate() {
        let slot = unsafe { array.add(index) };
        unsafe {
            ptr::write(
                slot,
                KeymasterKeyParam {
                    tag: param.tag,
                    value: KeymasterParamValue { long_integer: 0 },
                },
            )
        };
        match &param.value {
            ParamValue::U32(value) => unsafe { (*slot).value.enumerated = *value },
            ParamValue::U64(value) => unsafe { (*slot).value.long_integer = *value },
            ParamValue::Bool(value) => unsafe { (*slot).value.boolean = u8::from(*value) },
            ParamValue::Blob(value) => {
                let data = match alloc_bytes(value) {
                    Ok(data) => data,
                    Err(err) => {
                        unsafe {
                            free_param_set(KeymasterKeyParamSet {
                                params: array,
                                length: index,
                            });
                        }
                        return Err(err);
                    }
                };
                unsafe {
                    (*slot).value.blob = KeymasterBlob {
                        data,
                        data_length: value.len(),
                    }
                };
            }
        }
    }
    Ok(KeymasterKeyParamSet {
        params: array,
        length: params.len(),
    })
}

pub unsafe fn free_param_set(mut set: KeymasterKeyParamSet) {
    if set.params.is_null() {
        return;
    }
    for i in 0..set.length {
        let param = &mut *set.params.add(i);
        if tag_is_blob((*param).tag) {
            let data = param.value.blob.data as *mut u8;
            free_blob(data);
        }
    }
    libc::free(set.params as *mut libc::c_void);
    let _ = &mut set;
}

/// Writes characteristics into `out` with all entries in `sw_enforced`
/// (software keymaster) and an empty `hw_enforced`.
pub unsafe fn write_characteristics(
    params: &[OwnedParam],
    out: *mut KeymasterKeyCharacteristics,
) -> Result<(), std::ffi::c_int> {
    if out.is_null() {
        return Err(KM_ERROR_OUTPUT_PARAMETER_NULL);
    }
    let sw = write_param_set(params)?;
    (*out).hw_enforced = empty_param_set();
    (*out).sw_enforced = sw;
    Ok(())
}

const KEYBLOB_MAGIC: &[u8; 4] = b"KKM2";

pub fn encode_keyblob(key_id: &[u8; 16], params: &[OwnedParam]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(KEYBLOB_MAGIC);
    out.extend_from_slice(key_id);
    out.extend_from_slice(&(params.len() as u32).to_le_bytes());
    for param in params {
        out.extend_from_slice(&param.tag.to_le_bytes());
        match &param.value {
            ParamValue::U32(v) => {
                out.extend_from_slice(&u64::from(*v).to_le_bytes());
            }
            ParamValue::U64(v) => out.extend_from_slice(&v.to_le_bytes()),
            ParamValue::Bool(v) => out.extend_from_slice(&u64::from(*v).to_le_bytes()),
            ParamValue::Blob(bytes) => {
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
    }
    out
}

pub fn decode_keyblob(blob: &[u8]) -> Option<([u8; 16], Vec<OwnedParam>)> {
    if blob.len() < 24 || &blob[..4] != KEYBLOB_MAGIC {
        return None;
    }
    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&blob[4..20]);
    let count = u32::from_le_bytes(blob[20..24].try_into().ok()?) as usize;
    if count > 4096 {
        return None;
    }
    let mut offset = 24usize;
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        if offset + 4 > blob.len() {
            return None;
        }
        let tag = u32::from_le_bytes(blob[offset..offset + 4].try_into().ok()?);
        offset += 4;
        let value = match tag_type(tag) {
            KM_ENUM_TYPE | KM_ENUM_REP_TYPE | KM_UINT_TYPE | KM_UINT_REP_TYPE => {
                if offset + 8 > blob.len() {
                    return None;
                }
                let v = u64::from_le_bytes(blob[offset..offset + 8].try_into().ok()?);
                offset += 8;
                ParamValue::U32(v as u32)
            }
            KM_ULONG_TYPE | KM_ULONG_REP_TYPE | KM_DATE_TYPE => {
                if offset + 8 > blob.len() {
                    return None;
                }
                let v = u64::from_le_bytes(blob[offset..offset + 8].try_into().ok()?);
                offset += 8;
                ParamValue::U64(v)
            }
            KM_BOOL_TYPE => {
                if offset + 8 > blob.len() {
                    return None;
                }
                let v = u64::from_le_bytes(blob[offset..offset + 8].try_into().ok()?);
                offset += 8;
                ParamValue::Bool(v != 0)
            }
            KM_BIGNUM_TYPE | KM_BYTES_TYPE => {
                if offset + 4 > blob.len() {
                    return None;
                }
                let len = u32::from_le_bytes(blob[offset..offset + 4].try_into().ok()?) as usize;
                offset += 4;
                if len > 16 * 1024 * 1024 || offset + len > blob.len() {
                    return None;
                }
                let bytes = blob[offset..offset + len].to_vec();
                offset += len;
                ParamValue::Blob(bytes)
            }
            _ => return None,
        };
        params.push(OwnedParam { tag, value });
    }
    if offset != blob.len() {
        return None;
    }
    Some((key_id, params))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyblob_roundtrip() {
        let id = [7u8; 16];
        let params = vec![
            OwnedParam::u32(KM_TAG_ALGORITHM, KM_ALGORITHM_AES),
            OwnedParam::u32(KM_TAG_PURPOSE, KM_PURPOSE_ENCRYPT as u32),
            OwnedParam::u32(KM_TAG_PURPOSE, KM_PURPOSE_DECRYPT as u32),
            OwnedParam::u32(KM_TAG_KEY_SIZE, 256),
            OwnedParam::u32(KM_TAG_BLOCK_MODE, KM_MODE_GCM),
            OwnedParam::bool(KM_TAG_CALLER_NONCE, false),
            OwnedParam::u64(KM_TAG_CREATION_DATETIME, 123456),
            OwnedParam::blob(KM_TAG_APPLICATION_ID, b"app".to_vec()),
        ];
        let blob = encode_keyblob(&id, &params);
        let (decoded_id, decoded_params) = decode_keyblob(&blob).unwrap();
        assert_eq!(decoded_id, id);
        assert_eq!(decoded_params, params);
        assert!(decode_keyblob(&blob[..blob.len() - 1]).is_none());
    }
}
