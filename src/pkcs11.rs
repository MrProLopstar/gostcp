//! Minimal PKCS#11 (Cryptoki) client for GOST tokens and HSMs.
//!
//! Loads a PKCS#11 shared library at runtime and supports:
//! * token/slot/mechanism enumeration;
//! * certificate listing and export (`CKO_CERTIFICATE`, `CKA_VALUE`);
//! * signing with private keys on the token using GOST R 34.10 mechanisms
//!   (`CKM_GOSTR3410`, `CKM_GOSTR3410_512`, `CKM_GOSTR3410_WITH_GOSTR3411_12_256/512`).

use std::ffi::c_void;
use std::os::raw::c_ulong;
use std::path::Path;

use crate::x509::Certificate;

/// Minimal dynamic library loader (written from scratch, no external crates).
mod dynlib {
    use std::ffi::{c_void, CString};
    use std::path::Path;

    #[cfg(windows)]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }
    #[cfg(unix)]
    unsafe extern "C" {
        fn dlopen(filename: *const i8, flag: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const i8) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
        fn dlerror() -> *const i8;
    }

    pub struct Library(*mut c_void);

    impl Library {
        pub fn new(path: &Path) -> Result<Self, String> {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
                wide.push(0);
                let h = unsafe { LoadLibraryW(wide.as_ptr()) };
                if h.is_null() {
                    return Err(format!(
                        "LoadLibraryW failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                Ok(Library(h))
            }
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let c = CString::new(path.as_os_str().as_bytes())
                    .map_err(|_| "path contains NUL byte".to_string())?;
                let h = unsafe { dlopen(c.as_ptr(), 2 /* RTLD_NOW */) };
                if h.is_null() {
                    let msg = unsafe {
                        let e = dlerror();
                        if e.is_null() {
                            "dlopen failed".to_string()
                        } else {
                            std::ffi::CStr::from_ptr(e).to_string_lossy().into_owned()
                        }
                    };
                    return Err(msg);
                }
                Ok(Library(h))
            }
            #[cfg(not(any(windows, unix)))]
            {
                let _ = path;
                Err("dynamic loading is not supported on this platform".into())
            }
        }

        pub unsafe fn get<T: Copy>(&self, name: &str) -> Result<T, String> {
            let c = CString::new(name).map_err(|_| "symbol contains NUL byte".to_string())?;
            #[cfg(windows)]
            let p = GetProcAddress(self.0, c.as_ptr() as *const u8);
            #[cfg(unix)]
            let p = dlsym(self.0, c.as_ptr());
            if p.is_null() {
                Err(format!("symbol {} not found", name))
            } else {
                Ok(std::mem::transmute_copy(&p))
            }
        }
    }

    impl Drop for Library {
        fn drop(&mut self) {
            #[cfg(windows)]
            unsafe {
                FreeLibrary(self.0);
            }
            #[cfg(unix)]
            unsafe {
                dlclose(self.0);
            }
        }
    }
}

use dynlib::Library;

pub type CkByte = u8;
pub type CkUlong = c_ulong;
pub type CkRv = CkUlong;
pub type CkFlags = CkUlong;
pub type CkSlotId = CkUlong;
pub type CkSessionHandle = CkUlong;
pub type CkObjectHandle = CkUlong;
pub type CkObjectClass = CkUlong;
pub type CkAttributeType = CkUlong;
pub type CkMechanismType = CkUlong;
pub type CkUserType = CkUlong;
pub type CkBool = u8;

// Return values
const CKR_OK: CkRv = 0x0;
const CKR_ATTRIBUTE_SENSITIVE: CkRv = 0x11;
const CKR_ATTRIBUTE_TYPE_INVALID: CkRv = 0x12;
const CKR_ATTRIBUTE_VALUE_INVALID: CkRv = 0x13;
const CKR_TOKEN_NOT_PRESENT: CkRv = 0xE0;
const CKR_USER_ALREADY_LOGGED_IN: CkRv = 0x100;
const CKR_CRYPTOKI_ALREADY_INITIALIZED: CkRv = 0x191;

// Slot / token / session flags
const CKF_RW_SESSION: CkFlags = 0x2;
const CKF_SERIAL_SESSION: CkFlags = 0x4;

// Object classes (PKCS#11: CKO_DATA = 0x0, CKO_CERTIFICATE = 0x1)
pub const CKO_CERTIFICATE: CkObjectClass = 0x1;
pub const CKO_PRIVATE_KEY: CkObjectClass = 0x3;

// Attributes
const CKA_CLASS: CkAttributeType = 0x0;
const CKA_TOKEN: CkAttributeType = 0x1;
const CKA_PRIVATE: CkAttributeType = 0x2;
const CKA_LABEL: CkAttributeType = 0x3;
const CKA_VALUE: CkAttributeType = 0x11;
const CKA_CERTIFICATE_TYPE: CkAttributeType = 0x80;
const CKA_SUBJECT: CkAttributeType = 0x101;
const CKA_ID: CkAttributeType = 0x102;
const CKA_SIGN: CkAttributeType = 0x108;
const CKC_X_509: CkUlong = 0x0;

// User types
const CKU_USER: CkUserType = 1;

// GOST mechanisms
pub const CKM_GOSTR3410: CkMechanismType = 0x1201;
pub const CKM_GOSTR3410_WITH_GOSTR3411: CkMechanismType = 0x1202;
const CK_VENDOR_PKCS11_RU_TEAM_TK26: CkMechanismType = 0xD432_1000;
pub const CKM_GOSTR3410_512: CkMechanismType = CK_VENDOR_PKCS11_RU_TEAM_TK26 | 0x006;
pub const CKM_GOSTR3410_WITH_GOSTR3411_12_256: CkMechanismType =
    CK_VENDOR_PKCS11_RU_TEAM_TK26 | 0x008;
pub const CKM_GOSTR3410_WITH_GOSTR3411_12_512: CkMechanismType =
    CK_VENDOR_PKCS11_RU_TEAM_TK26 | 0x009;

pub fn mechanism_name(code: CkMechanismType) -> String {
    match code {
        CKM_GOSTR3410 => "CKM_GOSTR3410".into(),
        CKM_GOSTR3410_WITH_GOSTR3411 => "CKM_GOSTR3410_WITH_GOSTR3411".into(),
        CKM_GOSTR3410_512 => "CKM_GOSTR3410_512".into(),
        CKM_GOSTR3410_WITH_GOSTR3411_12_256 => {
            "CKM_GOSTR3410_WITH_GOSTR3411_2012_256".into()
        }
        CKM_GOSTR3410_WITH_GOSTR3411_12_512 => {
            "CKM_GOSTR3410_WITH_GOSTR3411_2012_512".into()
        }
        0xD432_1012 => "CKM_GOSTR3411_2012_256".into(),
        0xD432_1013 => "CKM_GOSTR3411_2012_512".into(),
        0x1087 => "CKM_SHA256".into(),
        0x1088 => "CKM_SHA384".into(),
        0x1089 => "CKM_SHA512".into(),
        0x1041 => "CKM_SHA_1".into(),
        0x1080 => "CKM_SHA256_RSA_PKCS".into(),
        0x1081 => "CKM_SHA384_RSA_PKCS".into(),
        0x1082 => "CKM_SHA512_RSA_PKCS".into(),
        0x0001 => "CKM_RSA_PKCS_KEY_PAIR_GEN".into(),
        0x0009 => "CKM_RSA_PKCS".into(),
        0x000D => "CKM_EC_KEY_PAIR_GEN".into(),
        0x1002 => "CKM_ECDSA".into(),
        0x1042 => "CKM_ECDSA_SHA1".into(),
        other => format!("0x{:08x}", other),
    }
}

fn rv_name(rv: CkRv) -> String {
    let name = match rv {
        CKR_OK => "CKR_OK",
        CKR_ATTRIBUTE_SENSITIVE => "CKR_ATTRIBUTE_SENSITIVE",
        CKR_ATTRIBUTE_TYPE_INVALID => "CKR_ATTRIBUTE_TYPE_INVALID",
        CKR_ATTRIBUTE_VALUE_INVALID => "CKR_ATTRIBUTE_VALUE_INVALID",
        CKR_TOKEN_NOT_PRESENT => "CKR_TOKEN_NOT_PRESENT",
        CKR_USER_ALREADY_LOGGED_IN => "CKR_USER_ALREADY_LOGGED_IN",
        CKR_CRYPTOKI_ALREADY_INITIALIZED => "CKR_CRYPTOKI_ALREADY_INITIALIZED",
        0x5 => "CKR_GENERAL_ERROR",
        0x6 => "CKR_FUNCTION_FAILED",
        0x7 => "CKR_ARGUMENTS_BAD",
        0x20 => "CKR_ATTRIBUTE_READ_ONLY",
        0x30 => "CKR_OBJECT_HANDLE_INVALID",
        0x40 => "CKR_FUNCTION_NOT_SUPPORTED",
        0x50 => "CKR_SLOT_ID_INVALID",
        0x54 => "CKR_TOKEN_NOT_RECOGNIZED",
        0x60 => "CKR_SESSION_HANDLE_INVALID",
        0xB3 => "CKR_SESSION_READ_ONLY",
        0x101 => "CKR_USER_NOT_LOGGED_IN",
        0x102 => "CKR_USER_PIN_NOT_INITIALIZED",
        0xA0 => "CKR_PIN_INCORRECT",
        0xA1 => "CKR_PIN_INVALID",
        0xA2 => "CKR_PIN_LEN_RANGE",
        0xA3 => "CKR_PIN_EXPIRED",
        0xA4 => "CKR_PIN_LOCKED",
        0xC0 => "CKR_SESSION_CLOSED",
        0xC1 => "CKR_SESSION_COUNT",
        0xE1 => "CKR_SESSION_READ_ONLY_EXISTS",
        0x170 => "CKR_MECHANISM_INVALID",
        0x171 => "CKR_MECHANISM_PARAM_INVALID",
        0x190 => "CKR_CRYPTOKI_NOT_INITIALIZED",
        0x150 => "CKR_BUFFER_TOO_SMALL",
        _ => "CKR_OTHER",
    };
    if name == "CKR_OTHER" {
        format!("CKR_OTHER(0x{:x})", rv)
    } else {
        format!("{} (0x{:x})", name, rv)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CkVersion {
    pub major: CkByte,
    pub minor: CkByte,
}

#[repr(C)]
struct CkInfo {
    cryptoki_version: CkVersion,
    manufacturer_id: [CkByte; 32],
    flags: CkFlags,
    library_description: [CkByte; 32],
    library_version: CkVersion,
}

#[repr(C)]
struct CkSlotInfo {
    slot_description: [CkByte; 64],
    manufacturer_id: [CkByte; 32],
    flags: CkFlags,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
}

#[repr(C)]
struct CkTokenInfo {
    label: [CkByte; 32],
    manufacturer_id: [CkByte; 32],
    model: [CkByte; 16],
    serial_number: [CkByte; 16],
    flags: CkFlags,
    ul_max_session_count: CkUlong,
    ul_session_count: CkUlong,
    ul_max_rw_session_count: CkUlong,
    ul_rw_session_count: CkUlong,
    ul_max_pin_len: CkUlong,
    ul_min_pin_len: CkUlong,
    ul_total_public_memory: CkUlong,
    ul_free_public_memory: CkUlong,
    ul_total_private_memory: CkUlong,
    ul_free_private_memory: CkUlong,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
    utc_time: [CkByte; 16],
}

#[repr(C)]
struct CkAttribute {
    attr_type: CkAttributeType,
    p_value: *mut c_void,
    ul_value_len: CkUlong,
}

#[repr(C)]
struct CkMechanism {
    mechanism: CkMechanismType,
    p_parameter: *mut c_void,
    ul_parameter_len: CkUlong,
}

#[repr(C)]
struct CkMechanismInfo {
    ul_min_key_size: CkUlong,
    ul_max_key_size: CkUlong,
    flags: CkFlags,
}

type FnInitialize = unsafe extern "C" fn(*mut c_void) -> CkRv;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> CkRv;
type FnGetInfo = unsafe extern "C" fn(*mut CkInfo) -> CkRv;
type FnGetSlotList = unsafe extern "C" fn(CkBool, *mut CkSlotId, *mut CkUlong) -> CkRv;
type FnGetSlotInfo = unsafe extern "C" fn(CkSlotId, *mut CkSlotInfo) -> CkRv;
type FnGetTokenInfo = unsafe extern "C" fn(CkSlotId, *mut CkTokenInfo) -> CkRv;
type FnGetMechanismList =
    unsafe extern "C" fn(CkSlotId, *mut CkMechanismType, *mut CkUlong) -> CkRv;
type FnGetMechanismInfo =
    unsafe extern "C" fn(CkSlotId, CkMechanismType, *mut CkMechanismInfo) -> CkRv;
type FnOpenSession = unsafe extern "C" fn(
    CkSlotId,
    CkFlags,
    *mut c_void,
    *mut c_void,
    *mut CkSessionHandle,
) -> CkRv;
type FnCloseSession = unsafe extern "C" fn(CkSessionHandle) -> CkRv;
type FnLogin =
    unsafe extern "C" fn(CkSessionHandle, CkUserType, *mut CkByte, CkUlong) -> CkRv;
type FnLogout = unsafe extern "C" fn(CkSessionHandle) -> CkRv;
type FnFindObjectsInit =
    unsafe extern "C" fn(CkSessionHandle, *mut CkAttribute, CkUlong) -> CkRv;
type FnFindObjects = unsafe extern "C" fn(
    CkSessionHandle,
    *mut CkObjectHandle,
    CkUlong,
    *mut CkUlong,
) -> CkRv;
type FnFindObjectsFinal = unsafe extern "C" fn(CkSessionHandle) -> CkRv;
type FnGetAttributeValue = unsafe extern "C" fn(
    CkSessionHandle,
    CkObjectHandle,
    *mut CkAttribute,
    CkUlong,
) -> CkRv;
type FnSignInit =
    unsafe extern "C" fn(CkSessionHandle, *mut CkMechanism, CkObjectHandle) -> CkRv;
type FnSign = unsafe extern "C" fn(
    CkSessionHandle,
    *mut CkByte,
    CkUlong,
    *mut CkByte,
    *mut CkUlong,
) -> CkRv;
type FnSetPin = unsafe extern "C" fn(
    CkSessionHandle,
    *mut CkByte,
    CkUlong,
    *mut CkByte,
    CkUlong,
) -> CkRv;
type FnCreateObject = unsafe extern "C" fn(
    CkSessionHandle,
    *mut CkAttribute,
    CkUlong,
    *mut CkObjectHandle,
) -> CkRv;

#[derive(Clone, Debug, Default)]
pub struct ModuleInfo {
    pub cryptoki_version: String,
    pub manufacturer: String,
    pub description: String,
}

#[derive(Clone, Debug, Default)]
pub struct TokenInfo {
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub flags: u64,
    pub flags_text: String,
    pub min_pin_len: u64,
    pub max_pin_len: u64,
    pub utc_time: String,
}

#[derive(Clone, Debug, Default)]
pub struct MechanismInfo {
    pub code: u64,
    pub name: String,
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
    pub flags_text: String,
}

#[derive(Clone, Debug, Default)]
pub struct SlotInfo {
    pub id: u64,
    pub description: String,
    pub manufacturer: String,
    pub flags: u64,
    pub token: Option<TokenInfo>,
    pub mechanisms: Vec<MechanismInfo>,
}

#[derive(Clone, Debug)]
pub struct TokenCertificate {
    pub id: Vec<u8>,
    pub label: String,
    pub der: Vec<u8>,
    pub certificate: Option<Certificate>,
}

#[derive(Clone, Debug)]
pub struct Attribute {
    pub typ: CkAttributeType,
    pub value: Vec<u8>,
}

impl Attribute {
    pub fn ulong(typ: CkAttributeType, v: CkUlong) -> Self {
        Attribute {
            typ,
            value: v.to_ne_bytes().to_vec(),
        }
    }

    pub fn bool(typ: CkAttributeType, v: bool) -> Self {
        Attribute {
            typ,
            value: vec![v as u8],
        }
    }

    pub fn bytes(typ: CkAttributeType, v: &[u8]) -> Self {
        Attribute {
            typ,
            value: v.to_vec(),
        }
    }
}

fn fixed_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

fn token_flags_text(flags: u64) -> String {
    let mut parts = Vec::new();
    let known: &[(u64, &str)] = &[
        (0x1, "RNG"),
        (0x2, "WRITE_PROTECTED"),
        (0x4, "LOGIN_REQUIRED"),
        (0x8, "USER_PIN_INITIALIZED"),
        (0x20, "RESTORE_KEY_NOT_NEEDED"),
        (0x40, "CLOCK_ON_TOKEN"),
        (0x100, "PROTECTED_AUTHENTICATION_PATH"),
        (0x200, "DUAL_CRYPTO_OPERATIONS"),
        (0x400, "TOKEN_INITIALIZED"),
        (0x800, "SECONDARY_AUTHENTICATION"),
        (0x10000, "USER_PIN_COUNT_LOW"),
        (0x20000, "USER_PIN_FINAL_TRY"),
        (0x40000, "USER_PIN_LOCKED"),
        (0x80000, "USER_PIN_TO_BE_CHANGED"),
        (0x100000, "SO_PIN_COUNT_LOW"),
        (0x200000, "SO_PIN_FINAL_TRY"),
        (0x400000, "SO_PIN_LOCKED"),
        (0x800000, "SO_PIN_TO_BE_CHANGED"),
        (0x1000000, "ERROR_STATE"),
    ];
    for (bit, name) in known {
        if flags & bit != 0 {
            parts.push(*name);
        }
    }
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join("|")
    }
}

fn mech_flags_text(flags: u64) -> String {
    let known: &[(u64, &str)] = &[
        (0x1, "HW"),
        (0x100, "ENCRYPT"),
        (0x200, "DECRYPT"),
        (0x400, "DIGEST"),
        (0x800, "SIGN"),
        (0x1000, "SIGN_RECOVER"),
        (0x2000, "VERIFY"),
        (0x4000, "VERIFY_RECOVER"),
        (0x8000, "GENERATE"),
        (0x10000, "GENERATE_KEY_PAIR"),
        (0x20000, "WRAP"),
        (0x40000, "UNWRAP"),
        (0x80000, "DERIVE"),
    ];
    let mut parts = Vec::new();
    for (bit, name) in known {
        if flags & bit != 0 {
            parts.push(*name);
        }
    }
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join("|")
    }
}

unsafe fn load_sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
    let s = std::str::from_utf8(name).map_err(|_| "bad symbol name".to_string())?;
    lib.get::<T>(s)
        .map_err(|e| format!("PKCS#11: {}", e))
}

/// A loaded PKCS#11 module (library stays loaded while the module lives).
pub struct Module {
    _lib: Library,
    c_finalize: FnFinalize,
    c_get_info: FnGetInfo,
    c_get_slot_list: FnGetSlotList,
    c_get_slot_info: FnGetSlotInfo,
    c_get_token_info: FnGetTokenInfo,
    c_get_mechanism_list: FnGetMechanismList,
    c_get_mechanism_info: FnGetMechanismInfo,
    c_open_session: FnOpenSession,
    c_close_session: FnCloseSession,
    c_login: FnLogin,
    c_logout: FnLogout,
    c_find_objects_init: FnFindObjectsInit,
    c_find_objects: FnFindObjects,
    c_find_objects_final: FnFindObjectsFinal,
    c_get_attribute_value: FnGetAttributeValue,
    c_sign_init: FnSignInit,
    c_sign: FnSign,
    c_set_pin: FnSetPin,
    c_create_object: FnCreateObject,
    owns_init: bool,
}

impl Module {
    pub fn load(path: &Path) -> Result<Self, String> {
        let lib = Library::new(path)
            .map_err(|e| format!("PKCS#11: cannot load module {}: {}", path.display(), e))?;
        unsafe {
            let c_initialize: FnInitialize = load_sym(&lib, b"C_Initialize")?;
            let c_finalize: FnFinalize = load_sym(&lib, b"C_Finalize")?;
            let c_get_info: FnGetInfo = load_sym(&lib, b"C_GetInfo")?;
            let c_get_slot_list: FnGetSlotList = load_sym(&lib, b"C_GetSlotList")?;
            let c_get_slot_info: FnGetSlotInfo = load_sym(&lib, b"C_GetSlotInfo")?;
            let c_get_token_info: FnGetTokenInfo = load_sym(&lib, b"C_GetTokenInfo")?;
            let c_get_mechanism_list: FnGetMechanismList = load_sym(&lib, b"C_GetMechanismList")?;
            let c_get_mechanism_info: FnGetMechanismInfo = load_sym(&lib, b"C_GetMechanismInfo")?;
            let c_open_session: FnOpenSession = load_sym(&lib, b"C_OpenSession")?;
            let c_close_session: FnCloseSession = load_sym(&lib, b"C_CloseSession")?;
            let c_login: FnLogin = load_sym(&lib, b"C_Login")?;
            let c_logout: FnLogout = load_sym(&lib, b"C_Logout")?;
            let c_find_objects_init: FnFindObjectsInit =
                load_sym(&lib, b"C_FindObjectsInit")?;
            let c_find_objects: FnFindObjects = load_sym(&lib, b"C_FindObjects")?;
            let c_find_objects_final: FnFindObjectsFinal =
                load_sym(&lib, b"C_FindObjectsFinal")?;
            let c_get_attribute_value: FnGetAttributeValue =
                load_sym(&lib, b"C_GetAttributeValue")?;
            let c_sign_init: FnSignInit = load_sym(&lib, b"C_SignInit")?;
            let c_sign: FnSign = load_sym(&lib, b"C_Sign")?;
            let c_set_pin: FnSetPin = load_sym(&lib, b"C_SetPIN")?;
            let c_create_object: FnCreateObject = load_sym(&lib, b"C_CreateObject")?;
            let rv = c_initialize(std::ptr::null_mut());
            let owns_init = if rv == CKR_OK {
                true
            } else if rv == CKR_CRYPTOKI_ALREADY_INITIALIZED {
                false
            } else {
                return Err(format!("PKCS#11: C_Initialize failed: {}", rv_name(rv)));
            };
            Ok(Module {
                _lib: lib,
                c_finalize,
                c_get_info,
                c_get_slot_list,
                c_get_slot_info,
                c_get_token_info,
                c_get_mechanism_list,
                c_get_mechanism_info,
                c_open_session,
                c_close_session,
                c_login,
                c_logout,
                c_find_objects_init,
                c_find_objects,
                c_find_objects_final,
                c_get_attribute_value,
                c_sign_init,
                c_sign,
                c_set_pin,
                c_create_object,
                owns_init,
            })
        }
    }

    pub fn info(&self) -> Result<ModuleInfo, String> {
        let mut info = CkInfo {
            cryptoki_version: CkVersion::default(),
            manufacturer_id: [0u8; 32],
            flags: 0,
            library_description: [0u8; 32],
            library_version: CkVersion::default(),
        };
        let rv = unsafe { (self.c_get_info)(&mut info) };
        if rv != CKR_OK {
            return Err(format!("PKCS#11: C_GetInfo failed: {}", rv_name(rv)));
        }
        Ok(ModuleInfo {
            cryptoki_version: format!(
                "{}.{}",
                info.cryptoki_version.major, info.cryptoki_version.minor
            ),
            manufacturer: fixed_cstr(&info.manufacturer_id),
            description: fixed_cstr(&info.library_description),
        })
    }

    pub fn slots(&self, token_present_only: bool) -> Result<Vec<SlotInfo>, String> {
        let present = if token_present_only { 1 } else { 0 };
        let mut count: CkUlong = 0;
        let rv = unsafe {
            (self.c_get_slot_list)(present, std::ptr::null_mut(), &mut count)
        };
        if rv != CKR_OK {
            return Err(format!("PKCS#11: C_GetSlotList failed: {}", rv_name(rv)));
        }
        let mut ids = vec![0 as CkSlotId; count as usize];
        if count > 0 {
            let rv = unsafe {
                (self.c_get_slot_list)(present, ids.as_mut_ptr(), &mut count)
            };
            if rv != CKR_OK {
                return Err(format!("PKCS#11: C_GetSlotList failed: {}", rv_name(rv)));
            }
            ids.truncate(count as usize);
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.slot_info(id)?);
        }
        Ok(out)
    }

    pub fn slot_info(&self, slot_id: CkSlotId) -> Result<SlotInfo, String> {
        let mut si = CkSlotInfo {
            slot_description: [0u8; 64],
            manufacturer_id: [0u8; 32],
            flags: 0,
            hardware_version: CkVersion::default(),
            firmware_version: CkVersion::default(),
        };
        let rv = unsafe { (self.c_get_slot_info)(slot_id, &mut si) };
        if rv != CKR_OK {
            return Err(format!("PKCS#11: C_GetSlotInfo failed: {}", rv_name(rv)));
        }
        let mut token = None;
        let mut ti = CkTokenInfo {
            label: [0u8; 32],
            manufacturer_id: [0u8; 32],
            model: [0u8; 16],
            serial_number: [0u8; 16],
            flags: 0,
            ul_max_session_count: 0,
            ul_session_count: 0,
            ul_max_rw_session_count: 0,
            ul_rw_session_count: 0,
            ul_max_pin_len: 0,
            ul_min_pin_len: 0,
            ul_total_public_memory: 0,
            ul_free_public_memory: 0,
            ul_total_private_memory: 0,
            ul_free_private_memory: 0,
            hardware_version: CkVersion::default(),
            firmware_version: CkVersion::default(),
            utc_time: [0u8; 16],
        };
        let trv = unsafe { (self.c_get_token_info)(slot_id, &mut ti) };
        if trv == CKR_OK {
            let flags = ti.flags as u64;
            token = Some(TokenInfo {
                label: fixed_cstr(&ti.label),
                manufacturer: fixed_cstr(&ti.manufacturer_id),
                model: fixed_cstr(&ti.model),
                serial: fixed_cstr(&ti.serial_number),
                flags,
                flags_text: token_flags_text(flags),
                min_pin_len: ti.ul_min_pin_len as u64,
                max_pin_len: ti.ul_max_pin_len as u64,
                utc_time: fixed_cstr(&ti.utc_time),
            });
        } else if trv != CKR_TOKEN_NOT_PRESENT {
            // Some modules return other errors for empty slots; keep token=None.
        }
        let mut mechanisms = Vec::new();
        if token.is_some() {
            let mut n: CkUlong = 0;
            let mrv = unsafe {
                (self.c_get_mechanism_list)(slot_id, std::ptr::null_mut(), &mut n)
            };
            if mrv == CKR_OK && n > 0 {
                let mut list = vec![0 as CkMechanismType; n as usize];
                let mrv = unsafe {
                    (self.c_get_mechanism_list)(slot_id, list.as_mut_ptr(), &mut n)
                };
                if mrv == CKR_OK {
                    list.truncate(n as usize);
                    for m in list {
                        let mut mi = CkMechanismInfo {
                            ul_min_key_size: 0,
                            ul_max_key_size: 0,
                            flags: 0,
                        };
                        let irv = unsafe { (self.c_get_mechanism_info)(slot_id, m, &mut mi) };
                        let (min, max, flags) = if irv == CKR_OK {
                            (
                                mi.ul_min_key_size as u64,
                                mi.ul_max_key_size as u64,
                                mi.flags as u64,
                            )
                        } else {
                            (0, 0, 0)
                        };
                        mechanisms.push(MechanismInfo {
                            code: m as u64,
                            name: mechanism_name(m),
                            min_key_size: min,
                            max_key_size: max,
                            flags,
                            flags_text: mech_flags_text(flags),
                        });
                    }
                }
            }
        }
        Ok(SlotInfo {
            id: slot_id as u64,
            description: fixed_cstr(&si.slot_description),
            manufacturer: fixed_cstr(&si.manufacturer_id),
            flags: si.flags as u64,
            token,
            mechanisms,
        })
    }

    pub fn open_session(&self, slot_id: u64, read_only: bool) -> Result<Session<'_>, String> {
        self.open_session_raw(slot_id as CkSlotId, read_only)
    }

    /// Create an X.509 certificate object on the token (requires a writable
    /// token; `pin` is used to log in when non-empty).
    pub fn import_certificate(
        &self,
        slot_id: u64,
        pin: &str,
        cert: &Certificate,
        der: &[u8],
        id: Option<&[u8]>,
        label: Option<&str>,
    ) -> Result<CkObjectHandle, String> {
        Certificate::from_der(der)?;
        let mut session = self.open_session(slot_id, false)?;
        if !pin.is_empty() {
            session.login_user(pin)?;
        }
        let mut template = vec![
            Attribute::ulong(CKA_CLASS, CKO_CERTIFICATE),
            Attribute::ulong(CKA_CERTIFICATE_TYPE, CKC_X_509),
            Attribute::bool(CKA_TOKEN, true),
            Attribute::bool(CKA_PRIVATE, false),
            Attribute::bytes(CKA_VALUE, der),
            Attribute::bytes(CKA_SUBJECT, &cert.subject.raw),
        ];
        if let Some(id) = id {
            if !id.is_empty() {
                template.push(Attribute::bytes(CKA_ID, id));
            }
        }
        if let Some(label) = label {
            if !label.is_empty() {
                template.push(Attribute::bytes(CKA_LABEL, label.as_bytes()));
            }
        }
        session.create_object(&template)
    }

    pub fn open_session_raw(
        &self,
        slot_id: CkSlotId,
        read_only: bool,
    ) -> Result<Session<'_>, String> {
        let mut flags = CKF_SERIAL_SESSION;
        if !read_only {
            flags |= CKF_RW_SESSION;
        }
        let mut handle: CkSessionHandle = 0;
        let rv = unsafe {
            (self.c_open_session)(
                slot_id,
                flags,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut handle,
            )
        };
        if rv != CKR_OK {
            return Err(format!("PKCS#11: C_OpenSession failed: {}", rv_name(rv)));
        }
        Ok(Session {
            module: self,
            handle,
            logged_in: false,
        })
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        if self.owns_init {
            unsafe {
                let _ = (self.c_finalize)(std::ptr::null_mut());
            }
        }
    }
}

pub struct Session<'a> {
    module: &'a Module,
    handle: CkSessionHandle,
    logged_in: bool,
}

impl<'a> Session<'a> {
    pub fn login_user(&mut self, pin: &str) -> Result<(), String> {
        let rv = unsafe {
            (self.module.c_login)(
                self.handle,
                CKU_USER,
                pin.as_ptr() as *mut CkByte,
                pin.len() as CkUlong,
            )
        };
        if rv == CKR_OK || rv == CKR_USER_ALREADY_LOGGED_IN {
            self.logged_in = true;
            Ok(())
        } else {
            Err(format!("PKCS#11: C_Login failed: {}", rv_name(rv)))
        }
    }

    pub fn logout(&mut self) -> Result<(), String> {
        if !self.logged_in {
            return Ok(());
        }
        let rv = unsafe { (self.module.c_logout)(self.handle) };
        self.logged_in = false;
        if rv == CKR_OK {
            Ok(())
        } else {
            Err(format!("PKCS#11: C_Logout failed: {}", rv_name(rv)))
        }
    }

    fn get_attribute_opt(
        &self,
        object: CkObjectHandle,
        typ: CkAttributeType,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut attr = CkAttribute {
            attr_type: typ,
            p_value: std::ptr::null_mut(),
            ul_value_len: 0,
        };
        let rv = unsafe {
            (self.module.c_get_attribute_value)(self.handle, object, &mut attr, 1)
        };
        if rv == CKR_ATTRIBUTE_TYPE_INVALID
            || rv == CKR_ATTRIBUTE_SENSITIVE
            || rv == CKR_ATTRIBUTE_VALUE_INVALID
        {
            return Ok(None);
        }
        if rv != CKR_OK {
            return Err(format!(
                "PKCS#11: C_GetAttributeValue(0x{:x}) failed: {}",
                typ,
                rv_name(rv)
            ));
        }
        let len = attr.ul_value_len as usize;
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        if len > 32 * 1024 * 1024 {
            return Err("PKCS#11: attribute value is too large".into());
        }
        let mut buf = vec![0u8; len];
        let mut attr = CkAttribute {
            attr_type: typ,
            p_value: buf.as_mut_ptr() as *mut c_void,
            ul_value_len: len as CkUlong,
        };
        let rv = unsafe {
            (self.module.c_get_attribute_value)(self.handle, object, &mut attr, 1)
        };
        if rv != CKR_OK {
            return Err(format!(
                "PKCS#11: C_GetAttributeValue(0x{:x}) failed: {}",
                typ,
                rv_name(rv)
            ));
        }
        let actual = (attr.ul_value_len as usize).min(len);
        buf.truncate(actual);
        Ok(Some(buf))
    }

    pub fn find_objects(&self, template: &[Attribute]) -> Result<Vec<CkObjectHandle>, String> {
        let mut attrs: Vec<CkAttribute> = template
            .iter()
            .map(|a| CkAttribute {
                attr_type: a.typ,
                p_value: a.value.as_ptr() as *mut c_void,
                ul_value_len: a.value.len() as CkUlong,
            })
            .collect();
        let rv = unsafe {
            (self.module.c_find_objects_init)(
                self.handle,
                attrs.as_mut_ptr(),
                attrs.len() as CkUlong,
            )
        };
        if rv != CKR_OK {
            return Err(format!(
                "PKCS#11: C_FindObjectsInit failed: {}",
                rv_name(rv)
            ));
        }
        let mut out = Vec::new();
        let mut error: Option<String> = None;
        loop {
            let mut batch = [0 as CkObjectHandle; 32];
            let mut count: CkUlong = 0;
            let rv = unsafe {
                (self.module.c_find_objects)(
                    self.handle,
                    batch.as_mut_ptr(),
                    batch.len() as CkUlong,
                    &mut count,
                )
            };
            if rv != CKR_OK {
                error = Some(format!(
                    "PKCS#11: C_FindObjects failed: {}",
                    rv_name(rv)
                ));
                break;
            }
            let n = (count as usize).min(batch.len());
            if n == 0 {
                break;
            }
            out.extend_from_slice(&batch[..n]);
            if n < batch.len() {
                break;
            }
        }
        let frv = unsafe { (self.module.c_find_objects_final)(self.handle) };
        if let Some(e) = error {
            return Err(e);
        }
        if frv != CKR_OK {
            return Err(format!(
                "PKCS#11: C_FindObjectsFinal failed: {}",
                rv_name(frv)
            ));
        }
        Ok(out)
    }

    /// Some vendor libraries return CKR_ATTRIBUTE_VALUE_INVALID for a
    /// non-empty search template on a token with no matching objects; fall
    /// back to enumerating all objects and filtering them by the template.
    fn find_objects_compat(&self, template: &[Attribute]) -> Result<Vec<CkObjectHandle>, String> {
        match self.find_objects(template) {
            Ok(v) => Ok(v),
            Err(e) if e.contains("CKR_ATTRIBUTE_VALUE_INVALID") => {
                let all = self.find_objects(&[])?;
                let mut out = Vec::new();
                for h in all {
                    let mut matches = true;
                    for a in template {
                        let val = self.get_attribute_opt(h, a.typ)?;
                        if val.as_deref() != Some(a.value.as_slice()) {
                            matches = false;
                            break;
                        }
                    }
                    if matches {
                        out.push(h);
                    }
                }
                Ok(out)
            }
            Err(e) => Err(e),
        }
    }

    pub fn list_certificates(&self) -> Result<Vec<TokenCertificate>, String> {
        let template = [Attribute::ulong(CKA_CLASS, CKO_CERTIFICATE)];
        let handles = self.find_objects_compat(&template)?;
        let mut out = Vec::new();
        for h in handles {
            let Some(der) = self.get_attribute_opt(h, CKA_VALUE)? else {
                continue;
            };
            if der.is_empty() {
                continue;
            }
            let id = self.get_attribute_opt(h, CKA_ID)?.unwrap_or_default();
            let label = self
                .get_attribute_opt(h, CKA_LABEL)?
                .map(|b| fixed_cstr(&b))
                .unwrap_or_default();
            let certificate = Certificate::from_der(&der).ok();
            out.push(TokenCertificate {
                id,
                label,
                der,
                certificate,
            });
        }
        Ok(out)
    }

    pub fn find_private_key(
        &self,
        id: Option<&[u8]>,
        label: Option<&str>,
    ) -> Result<CkObjectHandle, String> {
        if id.is_none() && label.is_none() {
            return Err("PKCS#11: private key selector (id or label) is required".into());
        }
        let mut template = vec![Attribute::ulong(CKA_CLASS, CKO_PRIVATE_KEY)];
        if let Some(id) = id {
            template.push(Attribute::bytes(CKA_ID, id));
        }
        if let Some(label) = label {
            template.push(Attribute::bytes(CKA_LABEL, label.as_bytes()));
        }
        let handles = self.find_objects_compat(&template)?;
        handles
            .first()
            .copied()
            .ok_or_else(|| "PKCS#11: matching private key not found on token".into())
    }

    pub fn sign(
        &self,
        key: CkObjectHandle,
        mechanism: CkMechanismType,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut mech = CkMechanism {
            mechanism,
            p_parameter: std::ptr::null_mut(),
            ul_parameter_len: 0,
        };
        let rv = unsafe { (self.module.c_sign_init)(self.handle, &mut mech, key) };
        if rv != CKR_OK {
            return Err(format!(
                "PKCS#11: C_SignInit({}) failed: {}",
                mechanism_name(mechanism),
                rv_name(rv)
            ));
        }
        let mut sig_len: CkUlong = 0;
        let rv = unsafe {
            (self.module.c_sign)(
                self.handle,
                data.as_ptr() as *mut CkByte,
                data.len() as CkUlong,
                std::ptr::null_mut(),
                &mut sig_len,
            )
        };
        if rv != CKR_OK {
            return Err(format!(
                "PKCS#11: C_Sign(length) failed: {}",
                rv_name(rv)
            ));
        }
        let len = sig_len as usize;
        if len == 0 || len > 1024 * 1024 {
            return Err("PKCS#11: C_Sign returned an invalid signature length".into());
        }
        let mut sig = vec![0u8; len];
        let rv = unsafe {
            (self.module.c_sign)(
                self.handle,
                data.as_ptr() as *mut CkByte,
                data.len() as CkUlong,
                sig.as_mut_ptr(),
                &mut sig_len,
            )
        };
        if rv != CKR_OK {
            return Err(format!("PKCS#11: C_Sign failed: {}", rv_name(rv)));
        }
        sig.truncate((sig_len as usize).min(len));
        Ok(sig)
    }

    fn get_attribute_opt_pub(
        &self,
        object: CkObjectHandle,
        typ: CkAttributeType,
    ) -> Result<Option<Vec<u8>>, String> {
        self.get_attribute_opt(object, typ)
    }

    pub fn is_logged_in(&self) -> bool {
        self.logged_in
    }

    /// Create an object on the token from the given attribute template.
    pub fn create_object(&self, template: &[Attribute]) -> Result<CkObjectHandle, String> {
        let mut attrs: Vec<CkAttribute> = template
            .iter()
            .map(|a| CkAttribute {
                attr_type: a.typ,
                p_value: a.value.as_ptr() as *mut c_void,
                ul_value_len: a.value.len() as CkUlong,
            })
            .collect();
        let mut handle: CkObjectHandle = 0;
        let rv = unsafe {
            (self.module.c_create_object)(
                self.handle,
                attrs.as_mut_ptr(),
                attrs.len() as CkUlong,
                &mut handle,
            )
        };
        if rv == CKR_OK {
            Ok(handle)
        } else {
            Err(format!("PKCS#11: C_CreateObject failed: {}", rv_name(rv)))
        }
    }

    /// Change the user PIN (requires a read-write session).
    pub fn set_pin(&self, old_pin: &str, new_pin: &str) -> Result<(), String> {
        let rv = unsafe {
            (self.module.c_set_pin)(
                self.handle,
                old_pin.as_ptr() as *mut CkByte,
                old_pin.len() as CkUlong,
                new_pin.as_ptr() as *mut CkByte,
                new_pin.len() as CkUlong,
            )
        };
        if rv == CKR_OK {
            Ok(())
        } else {
            Err(format!("PKCS#11: C_SetPIN failed: {}", rv_name(rv)))
        }
    }
}

impl<'a> Drop for Session<'a> {
    fn drop(&mut self) {
        if self.logged_in {
            unsafe {
                let _ = (self.module.c_logout)(self.handle);
            }
        }
        unsafe {
            let _ = (self.module.c_close_session)(self.handle);
        }
    }
}

/// Convenience: parse PKCS#11 private key attributes (CKA_SIGN flag check).
pub fn private_key_can_sign(session: &Session<'_>, key: CkObjectHandle) -> Option<bool> {
    session
        .get_attribute_opt_pub(key, CKA_SIGN)
        .ok()
        .flatten()
        .and_then(|v| v.first().map(|&b| b != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::gost::PrivateKey;
    use crate::x509;
    use std::process::Command;

    fn build_mock_module(out_dir: &Path) -> std::path::PathBuf {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let source = manifest.join("tests").join("fixtures").join("mock_pkcs11.rs");
        let ext = if cfg!(windows) {
            "dll"
        } else if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let out = out_dir.join(format!("mock_pkcs11.{}", ext));
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        let status = Command::new(&rustc)
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "cdylib",
                source.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .status()
            .expect("failed to run rustc for mock PKCS#11 module");
        assert!(status.success(), "mock PKCS#11 module build failed");
        out
    }

    #[test]
    fn mock_pkcs11_slots_certs_and_sign() {
        let tmp = std::env::temp_dir().join(format!("gostcp-pkcs11-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dll = build_mock_module(&tmp);

        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert_der = x509::create_self_signed(&key, "CN=Mock Token Cert, O=gostcp, C=RU", 30, false)
            .unwrap();
        let cert_path = tmp.join("mock-cert.der");
        std::fs::write(&cert_path, &cert_der).unwrap();
        std::env::set_var("MOCK_PKCS11_CERT", &cert_path);

        let module = Module::load(&dll).unwrap();
        let info = module.info().unwrap();
        assert_eq!(info.cryptoki_version, "2.40");
        assert!(info.manufacturer.contains("gostcp mock"));

        let slots = module.slots(true).unwrap();
        assert_eq!(slots.len(), 1);
        let slot = &slots[0];
        assert_eq!(slot.id, 1);
        let token = slot.token.as_ref().expect("token info");
        assert_eq!(token.label, "Mock GOST Token");
        assert_eq!(token.serial, "MOCK-001");
        assert!(token.flags_text.contains("LOGIN_REQUIRED"));
        assert_eq!(slot.mechanisms.len(), 4);
        let names: Vec<&str> = slot.mechanisms.iter().map(|m| m.name.as_str()).collect();
        assert!(names.contains(&"CKM_GOSTR3410"));
        assert!(names.contains(&"CKM_GOSTR3410_512"));
        assert!(names.contains(&"CKM_GOSTR3410_WITH_GOSTR3411_2012_256"));
        assert!(names.contains(&"CKM_GOSTR3410_WITH_GOSTR3411_2012_512"));

        let mut session = module.open_session(1, true).unwrap();
        let certs = session.list_certificates().unwrap();
        assert_eq!(certs.len(), 1);
        let tc = &certs[0];
        assert_eq!(tc.label, "mock-cert");
        assert_eq!(tc.id, vec![1, 2]);
        assert_eq!(tc.der, cert_der);
        let parsed = tc.certificate.as_ref().expect("parsed X.509 certificate");
        assert!(parsed.subject.to_string_ldap().contains("Mock Token Cert"));

        // Private key is hidden until login; wrong PIN must fail.
        assert!(session.find_private_key(Some(&[1, 2]), None).is_err());
        assert!(session.login_user("0000").is_err());
        session.login_user("1234").unwrap();
        let key_handle = session.find_private_key(Some(&[1, 2]), None).unwrap();
        assert_eq!(key_handle, 101);
        assert_eq!(session.find_private_key(None, Some("mock-key")).unwrap(), 101);
        assert!(session.find_private_key(None, Some("other-key")).is_err());
        assert_eq!(private_key_can_sign(&session, key_handle), Some(true));

        let digest32 = vec![0x11u8; 32];
        let sig = session
            .sign(key_handle, CKM_GOSTR3410, &digest32)
            .unwrap();
        assert_eq!(sig.len(), 64);
        assert_eq!(sig[0], (CKM_GOSTR3410 & 0xff) as u8);
        assert_eq!(sig[1], 0x11);
        assert_eq!(sig[2], 0x11);
        assert_eq!(sig[3], 32);

        let digest64 = vec![0x22u8; 64];
        let sig512 = session
            .sign(key_handle, CKM_GOSTR3410_512, &digest64)
            .unwrap();
        assert_eq!(sig512.len(), 128);
        assert_eq!(sig512[0], (CKM_GOSTR3410_512 & 0xff) as u8);
        assert_eq!(sig512[1], 0x22);

        let sig_hash = session
            .sign(key_handle, CKM_GOSTR3410_WITH_GOSTR3411_12_256, b"hello")
            .unwrap();
        assert_eq!(sig_hash.len(), 64);
        assert_eq!(&sig_hash[1..4], &[b'h', b'o', 5]);

        // Import certificate (C_CreateObject) with the token's PIN.
        let import_handle = module
            .import_certificate(1, "1234", parsed, &cert_der, Some(&[1, 2]), Some("imported"))
            .unwrap();
        assert_eq!(import_handle, 102);
        assert!(module
            .import_certificate(1, "0000", parsed, &cert_der, Some(&[1, 2]), None)
            .is_err());

        // PIN change (C_SetPIN) with correct old PIN succeeds.
        assert!(session.set_pin("1234", "5678").is_ok());
        assert!(session.set_pin("0000", "5678").is_err());

        session.logout().unwrap();
        drop(session);
        std::env::remove_var("MOCK_PKCS11_CERT");
    }
}
