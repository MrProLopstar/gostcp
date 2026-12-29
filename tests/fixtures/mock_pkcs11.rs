//! Minimal mock PKCS#11 shared library used by gostcp unit tests.
//! Compile with: rustc --edition 2021 --crate-type cdylib mock_pkcs11.rs -o mock_pkcs11.dll
#![allow(non_snake_case, dead_code, private_interfaces)]

use std::ffi::c_void;
use std::os::raw::c_ulong;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

type Ul = c_ulong;
const OK: Ul = 0;
const CKR_ATTRIBUTE_SENSITIVE: Ul = 0x11;
const CKR_ATTRIBUTE_TYPE_INVALID: Ul = 0x12;
const CKR_ATTRIBUTE_VALUE_INVALID: Ul = 0x13;
const CKR_SLOT_ID_INVALID: Ul = 0x54;
const CKR_MECHANISM_INVALID: Ul = 0x70;
const CKR_PIN_INCORRECT: Ul = 0xA0;
const CKR_USER_NOT_LOGGED_IN: Ul = 0x101;
const CKR_BUFFER_TOO_SMALL: Ul = 0x150;

const CKA_CLASS: Ul = 0x0;
const CKA_LABEL: Ul = 0x3;
const CKA_VALUE: Ul = 0x11;
const CKA_ID: Ul = 0x102;
const CKA_SIGN: Ul = 0x108;

const CKO_CERTIFICATE: Ul = 0x0;
const CKO_PRIVATE_KEY: Ul = 0x3;

const CKM_GOSTR3410: Ul = 0x1201;
const CKM_GOSTR3410_512: Ul = 0xD4321006;
const CKM_GOSTR3410_HASH_256: Ul = 0xD4321008;
const CKM_GOSTR3410_HASH_512: Ul = 0xD4321009;

const CERT_HANDLE: Ul = 100;
const KEY_HANDLE: Ul = 101;

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static LOGGED_IN: AtomicBool = AtomicBool::new(false);
static SIGN_MECH: AtomicU64 = AtomicU64::new(0);
static SIGN_KEY: AtomicU64 = AtomicU64::new(0);
static FOUND: Mutex<Vec<Ul>> = Mutex::new(Vec::new());
static FOUND_POS: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct CkVersion {
    major: u8,
    minor: u8,
}

#[repr(C)]
struct CkInfo {
    cryptoki_version: CkVersion,
    manufacturer_id: [u8; 32],
    flags: Ul,
    library_description: [u8; 32],
    library_version: CkVersion,
}

#[repr(C)]
struct CkSlotInfo {
    slot_description: [u8; 64],
    manufacturer_id: [u8; 32],
    flags: Ul,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
}

#[repr(C)]
struct CkTokenInfo {
    label: [u8; 32],
    manufacturer_id: [u8; 32],
    model: [u8; 16],
    serial_number: [u8; 16],
    flags: Ul,
    ul_max_session_count: Ul,
    ul_session_count: Ul,
    ul_max_rw_session_count: Ul,
    ul_rw_session_count: Ul,
    ul_max_pin_len: Ul,
    ul_min_pin_len: Ul,
    ul_total_public_memory: Ul,
    ul_free_public_memory: Ul,
    ul_total_private_memory: Ul,
    ul_free_private_memory: Ul,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
    utc_time: [u8; 16],
}

#[repr(C)]
struct CkAttribute {
    attr_type: Ul,
    p_value: *mut c_void,
    ul_value_len: Ul,
}

#[repr(C)]
struct CkMechanism {
    mechanism: Ul,
    p_parameter: *mut c_void,
    ul_parameter_len: Ul,
}

#[repr(C)]
struct CkMechanismInfo {
    min_key_size: Ul,
    max_key_size: Ul,
    flags: Ul,
}

fn copy_fixed(dst: &mut [u8], s: &[u8]) {
    for b in dst.iter_mut() {
        *b = b' ';
    }
    let n = s.len().min(dst.len());
    dst[..n].copy_from_slice(&s[..n]);
}

fn cert_data() -> &'static [u8] {
    static CERT: OnceLock<Vec<u8>> = OnceLock::new();
    CERT.get_or_init(|| {
        std::env::var("MOCK_PKCS11_CERT")
            .ok()
            .and_then(|p| std::fs::read(p).ok())
            .unwrap_or_else(|| b"MOCK-CERT-DER".to_vec())
    })
}

unsafe fn attr_bytes<'a>(attr: &CkAttribute) -> &'a [u8] {
    if attr.p_value.is_null() || attr.ul_value_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(attr.p_value as *const u8, attr.ul_value_len as usize)
    }
}

fn attr_ulong(attr: &CkAttribute) -> Option<Ul> {
    let b = unsafe { attr_bytes(attr) };
    if b.len() != std::mem::size_of::<Ul>() {
        return None;
    }
    let mut v: Ul = 0;
    unsafe {
        std::ptr::copy_nonoverlapping(b.as_ptr(), &mut v as *mut Ul as *mut u8, b.len());
    }
    Some(v)
}

#[no_mangle]
pub unsafe extern "C" fn C_Initialize(_reserved: *mut c_void) -> Ul {
    INITIALIZED.store(true, Ordering::SeqCst);
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Finalize(_reserved: *mut c_void) -> Ul {
    INITIALIZED.store(false, Ordering::SeqCst);
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInfo(info: *mut CkInfo) -> Ul {
    if info.is_null() {
        return 0x7;
    }
    let i = &mut *info;
    i.cryptoki_version = CkVersion { major: 2, minor: 40 };
    copy_fixed(&mut i.manufacturer_id, b"gostcp mock");
    i.flags = 0;
    copy_fixed(&mut i.library_description, b"gostcp mock PKCS#11");
    i.library_version = CkVersion { major: 1, minor: 0 };
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotList(
    _token_present: u8,
    list: *mut Ul,
    count: *mut Ul,
) -> Ul {
    if count.is_null() {
        return 0x7;
    }
    if list.is_null() {
        *count = 1;
        return OK;
    }
    if *count < 1 {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    *list = 1;
    *count = 1;
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotInfo(slot: Ul, info: *mut CkSlotInfo) -> Ul {
    if slot != 1 {
        return CKR_SLOT_ID_INVALID;
    }
    if info.is_null() {
        return 0x7;
    }
    let i = &mut *info;
    copy_fixed(&mut i.slot_description, b"gostcp mock slot");
    copy_fixed(&mut i.manufacturer_id, b"gostcp");
    i.flags = 0x1; // CKF_TOKEN_PRESENT
    i.hardware_version = CkVersion { major: 1, minor: 0 };
    i.firmware_version = CkVersion { major: 1, minor: 0 };
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetTokenInfo(slot: Ul, info: *mut CkTokenInfo) -> Ul {
    if slot != 1 {
        return CKR_SLOT_ID_INVALID;
    }
    if info.is_null() {
        return 0x7;
    }
    let i = &mut *info;
    std::ptr::write_bytes(i as *mut CkTokenInfo as *mut u8, 0, std::mem::size_of::<CkTokenInfo>());
    copy_fixed(&mut i.label, b"Mock GOST Token");
    copy_fixed(&mut i.manufacturer_id, b"gostcp");
    copy_fixed(&mut i.model, b"MockToken");
    copy_fixed(&mut i.serial_number, b"MOCK-001");
    i.flags = 0x4 | 0x8 | 0x400; // LOGIN_REQUIRED | USER_PIN_INITIALIZED | TOKEN_INITIALIZED
    i.ul_max_session_count = 4;
    i.ul_max_rw_session_count = 4;
    i.ul_max_pin_len = 16;
    i.ul_min_pin_len = 4;
    OK
}

const MECHS: [Ul; 4] = [
    CKM_GOSTR3410,
    CKM_GOSTR3410_512,
    CKM_GOSTR3410_HASH_256,
    CKM_GOSTR3410_HASH_512,
];

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismList(
    slot: Ul,
    list: *mut Ul,
    count: *mut Ul,
) -> Ul {
    if slot != 1 {
        return CKR_SLOT_ID_INVALID;
    }
    if count.is_null() {
        return 0x7;
    }
    if list.is_null() {
        *count = MECHS.len() as Ul;
        return OK;
    }
    let cap = *count as usize;
    let n = cap.min(MECHS.len());
    for i in 0..n {
        *list.add(i) = MECHS[i];
    }
    *count = n as Ul;
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slot: Ul,
    mech: Ul,
    info: *mut CkMechanismInfo,
) -> Ul {
    if slot != 1 {
        return CKR_SLOT_ID_INVALID;
    }
    if !MECHS.contains(&mech) {
        return CKR_MECHANISM_INVALID;
    }
    if info.is_null() {
        return 0x7;
    }
    let i = &mut *info;
    i.min_key_size = 256;
    i.max_key_size = 512;
    i.flags = 0x800; // CKF_SIGN
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_OpenSession(
    slot: Ul,
    _flags: Ul,
    _app: *mut c_void,
    _notify: *mut c_void,
    handle: *mut Ul,
) -> Ul {
    if slot != 1 {
        return CKR_SLOT_ID_INVALID;
    }
    if handle.is_null() {
        return 0x7;
    }
    *handle = 1;
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseSession(_handle: Ul) -> Ul {
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseAllSessions(_slot: Ul) -> Ul {
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_Login(
    _handle: Ul,
    _user_type: Ul,
    pin: *mut u8,
    pin_len: Ul,
) -> Ul {
    if pin.is_null() {
        return 0x7;
    }
    let bytes = std::slice::from_raw_parts(pin, pin_len as usize);
    if bytes == b"1234" {
        LOGGED_IN.store(true, Ordering::SeqCst);
        OK
    } else {
        CKR_PIN_INCORRECT
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_Logout(_handle: Ul) -> Ul {
    LOGGED_IN.store(false, Ordering::SeqCst);
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_SetPIN(
    _handle: Ul,
    old_pin: *mut u8,
    old_len: Ul,
    _new_pin: *mut u8,
    _new_len: Ul,
) -> Ul {
    if old_pin.is_null() {
        return 0x7;
    }
    let bytes = std::slice::from_raw_parts(old_pin, old_len as usize);
    if bytes == b"1234" {
        OK
    } else {
        CKR_PIN_INCORRECT
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsInit(
    _handle: Ul,
    template: *mut CkAttribute,
    count: Ul,
) -> Ul {
    let attrs = if count == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(template, count as usize)
    };
    let mut class: Option<Ul> = None;
    let mut id: Option<Vec<u8>> = None;
    let mut label: Option<Vec<u8>> = None;
    for a in attrs {
        match a.attr_type {
            CKA_CLASS => class = attr_ulong(a),
            CKA_ID => id = Some(attr_bytes(a).to_vec()),
            CKA_LABEL => label = Some(attr_bytes(a).to_vec()),
            _ => {}
        }
    }
    let mut found = Vec::new();
    let class = class.unwrap_or(u32::MAX as Ul);
    let matches = |obj_handle: Ul, obj_id: &[u8], obj_label: &[u8]| -> bool {
        if obj_handle == KEY_HANDLE && !LOGGED_IN.load(Ordering::SeqCst) {
            return false;
        }
        if let Some(want_id) = &id {
            if want_id.as_slice() != obj_id {
                return false;
            }
        }
        if let Some(want_label) = &label {
            if want_label.as_slice() != obj_label {
                return false;
            }
        }
        true
    };
    if class == CKO_CERTIFICATE && matches(CERT_HANDLE, &[1, 2], b"mock-cert") {
        found.push(CERT_HANDLE);
    }
    if class == CKO_PRIVATE_KEY && matches(KEY_HANDLE, &[1, 2], b"mock-key") {
        found.push(KEY_HANDLE);
    }
    *FOUND.lock().unwrap() = found;
    FOUND_POS.store(0, Ordering::SeqCst);
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjects(
    _handle: Ul,
    out: *mut Ul,
    max_count: Ul,
    count: *mut Ul,
) -> Ul {
    if count.is_null() {
        return 0x7;
    }
    let found = FOUND.lock().unwrap();
    let pos = FOUND_POS.load(Ordering::SeqCst);
    let n = (found.len().saturating_sub(pos)).min(max_count as usize);
    for i in 0..n {
        *out.add(i) = found[pos + i];
    }
    FOUND_POS.store(pos + n, Ordering::SeqCst);
    *count = n as Ul;
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsFinal(_handle: Ul) -> Ul {
    FOUND.lock().unwrap().clear();
    FOUND_POS.store(0, Ordering::SeqCst);
    OK
}

unsafe fn object_attr(obj: Ul, typ: Ul) -> Option<Vec<u8>> {
    match (obj, typ) {
        (CERT_HANDLE, CKA_CLASS) => Some((CKO_CERTIFICATE as Ul).to_ne_bytes().to_vec()),
        (CERT_HANDLE, CKA_ID) => Some(vec![1, 2]),
        (CERT_HANDLE, CKA_LABEL) => Some(b"mock-cert".to_vec()),
        (CERT_HANDLE, CKA_VALUE) => Some(cert_data().to_vec()),
        (KEY_HANDLE, CKA_CLASS) => Some((CKO_PRIVATE_KEY as Ul).to_ne_bytes().to_vec()),
        (KEY_HANDLE, CKA_ID) => Some(vec![1, 2]),
        (KEY_HANDLE, CKA_LABEL) => Some(b"mock-key".to_vec()),
        (KEY_HANDLE, CKA_SIGN) => Some(vec![1]),
        _ => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_GetAttributeValue(
    _handle: Ul,
    obj: Ul,
    attrs: *mut CkAttribute,
    count: Ul,
) -> Ul {
    let list = std::slice::from_raw_parts_mut(attrs, count as usize);
    for a in list.iter_mut() {
        if obj == KEY_HANDLE && a.attr_type == CKA_VALUE {
            a.ul_value_len = Ul::MAX;
            return CKR_ATTRIBUTE_SENSITIVE;
        }
        let Some(val) = object_attr(obj, a.attr_type) else {
            a.ul_value_len = Ul::MAX;
            return CKR_ATTRIBUTE_TYPE_INVALID;
        };
        if a.p_value.is_null() {
            a.ul_value_len = val.len() as Ul;
            continue;
        }
        if (a.ul_value_len as usize) < val.len() {
            a.ul_value_len = val.len() as Ul;
            return CKR_BUFFER_TOO_SMALL;
        }
        std::ptr::copy_nonoverlapping(val.as_ptr(), a.p_value as *mut u8, val.len());
        a.ul_value_len = val.len() as Ul;
    }
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_CreateObject(
    _handle: Ul,
    _template: *mut CkAttribute,
    _count: Ul,
    out: *mut Ul,
) -> Ul {
    if !LOGGED_IN.load(Ordering::SeqCst) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if out.is_null() {
        return 0x7;
    }
    *out = 102;
    OK
}

#[no_mangle]
pub unsafe extern "C" fn C_SignInit(
    _handle: Ul,
    mech: *mut CkMechanism,
    key: Ul,
) -> Ul {
    if !LOGGED_IN.load(Ordering::SeqCst) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if key != KEY_HANDLE {
        return 0x30;
    }
    if mech.is_null() {
        return 0x7;
    }
    let m = (*mech).mechanism;
    if !MECHS.contains(&m) {
        return CKR_MECHANISM_INVALID;
    }
    SIGN_MECH.store(m as u64, Ordering::SeqCst);
    SIGN_KEY.store(key as u64, Ordering::SeqCst);
    OK
}

fn sig_len_for(mech: Ul) -> usize {
    match mech {
        CKM_GOSTR3410 | CKM_GOSTR3410_HASH_256 => 64,
        CKM_GOSTR3410_512 | CKM_GOSTR3410_HASH_512 => 128,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn C_Sign(
    _handle: Ul,
    data: *mut u8,
    data_len: Ul,
    sig: *mut u8,
    sig_len: *mut Ul,
) -> Ul {
    if sig_len.is_null() {
        return 0x7;
    }
    if !LOGGED_IN.load(Ordering::SeqCst) {
        return CKR_USER_NOT_LOGGED_IN;
    }
    let mech = SIGN_MECH.load(Ordering::SeqCst) as Ul;
    let need = sig_len_for(mech);
    if need == 0 {
        return CKR_MECHANISM_INVALID;
    }
    if sig.is_null() {
        *sig_len = need as Ul;
        return OK;
    }
    if (*sig_len as usize) < need {
        *sig_len = need as Ul;
        return CKR_BUFFER_TOO_SMALL;
    }
    let input = if data_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(data, data_len as usize)
    };
    let out = std::slice::from_raw_parts_mut(sig, need);
    for b in out.iter_mut() {
        *b = 0;
    }
    out[0] = mech as u8;
    if !input.is_empty() {
        out[1] = input[0];
        out[2] = input[input.len() - 1];
        out[3] = input.len() as u8;
    }
    *sig_len = need as Ul;
    OK
}
