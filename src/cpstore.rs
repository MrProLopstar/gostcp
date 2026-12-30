//! Discovery of CryptoPro CSP classic containers on disk, in the Windows
//! registry and on Rutoken smart cards. Read-only, no CryptoPro libraries.

use std::path::{Path, PathBuf};

use crate::cpcontainer::{ContainerInfo, KeyKind, RawContainer};
use crate::pcsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Disk,
    Registry,
    Token,
    Windows,
    Pkcs11,
}

impl Carrier {
    pub fn key(self) -> &'static str {
        match self {
            Carrier::Disk => "disk",
            Carrier::Registry => "registry",
            Carrier::Token => "token",
            Carrier::Windows => "windows",
            Carrier::Pkcs11 => "pkcs11",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Carrier::Disk => "Диск",
            Carrier::Registry => "Реестр",
            Carrier::Token => "Токен",
            Carrier::Windows => "Windows",
            Carrier::Pkcs11 => "PKCS#11",
        }
    }
}

#[derive(Clone, Debug)]
pub struct StoreEntry {
    pub id: String,
    pub carrier: Carrier,
    pub location: String,
    pub raw: RawContainer,
    pub info: ContainerInfo,
    /// For tokens: explanation why private key files could not be read
    /// (usually a required PIN).
    pub key_error: Option<String>,
}

fn make_entry(
    id: String,
    carrier: Carrier,
    location: String,
    raw: RawContainer,
    key_error: Option<String>,
) -> Result<StoreEntry, String> {
    let info = raw.info()?;
    Ok(StoreEntry {
        id,
        carrier,
        location,
        raw,
        info,
        key_error,
    })
}

// ---------------------------------------------------------------------------
// Disk folders
// ---------------------------------------------------------------------------

fn find_container_dirs(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if RawContainer::is_container_dir(dir) {
        out.push(dir.to_path_buf());
        return;
    }
    if depth >= max_depth {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    for sub in subdirs {
        find_container_dirs(&sub, depth + 1, max_depth, out);
    }
}

pub fn default_disk_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Crypto Pro"));
    }
    roots
}

/// Scan folders for CryptoPro containers (a folder itself or nested up to 4 levels).
pub fn scan_disk(roots: &[PathBuf]) -> Vec<StoreEntry> {
    let mut dirs = Vec::new();
    for root in roots {
        if root.is_dir() {
            find_container_dirs(root, 0, 4, &mut dirs);
        }
    }
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for dir in dirs {
        let key = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(key) {
            continue;
        }
        if let Ok(raw) = RawContainer::from_disk_dir(&dir) {
            let id = format!("disk:{}", dir.display());
            if let Ok(entry) = make_entry(id, Carrier::Disk, dir.display().to_string(), raw, None) {
                entries.push(entry);
            }
        }
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

// ---------------------------------------------------------------------------
// Windows registry
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod regwin {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::null_mut;

    type HKEY = isize;
    type LSTATUS = i32;
    const HKEY_LOCAL_MACHINE: HKEY = 0x80000002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const KEY_DELETE: u32 = 0x00010000;
    const KEY_WOW64_32KEY: u32 = 0x0200;
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const ERROR_SUCCESS: LSTATUS = 0;
    const ERROR_NO_MORE_ITEMS: LSTATUS = 259;
    const ERROR_MORE_DATA: LSTATUS = 234;
    const REG_BINARY: u32 = 3;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: HKEY,
            sub_key: *const u16,
            options: u32,
            sam: u32,
            result: *mut HKEY,
        ) -> LSTATUS;
        fn RegCloseKey(hkey: HKEY) -> LSTATUS;
        fn RegEnumKeyExW(
            hkey: HKEY,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            last_write: *mut c_void,
        ) -> LSTATUS;
        fn RegQueryValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> LSTATUS;
        fn RegCreateKeyExW(
            hkey: HKEY,
            sub_key: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            sa: *const c_void,
            result: *mut HKEY,
            disposition: *mut u32,
        ) -> LSTATUS;
        fn RegSetValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> LSTATUS;
        fn RegDeleteTreeW(hkey: HKEY, sub_key: *const u16) -> LSTATUS;
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn current_user_sid() -> Result<String, String> {
        unsafe {
            let mut token: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
                return Err("OpenProcessToken failed".into());
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, 1 /* TokenUser */, null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token as *mut c_void);
                return Err("GetTokenInformation(TokenUser) failed".into());
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                1,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            );
            CloseHandle(token as *mut c_void);
            if ok == 0 {
                return Err("GetTokenInformation(TokenUser) failed".into());
            }
            // TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; ... }
            let sid = *(buf.as_ptr() as *const *mut c_void);
            let mut sid_str: *mut u16 = null_mut();
            if ConvertSidToStringSidW(sid, &mut sid_str) == 0 || sid_str.is_null() {
                return Err("ConvertSidToStringSidW failed".into());
            }
            let mut len = 0usize;
            while *sid_str.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str, len));
            LocalFree(sid_str as *mut c_void);
            Ok(s)
        }
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open_key(root: HKEY, subkey: &str, sam: u32) -> Option<Key> {
        let w = wide(subkey);
        let mut h: HKEY = 0;
        let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, sam, &mut h) };
        if rc == ERROR_SUCCESS && h != 0 {
            Some(Key(h))
        } else {
            None
        }
    }

    fn enum_subkeys(key: &Key) -> Vec<String> {
        let mut out = Vec::new();
        for idx in 0..4096u32 {
            let mut name = vec![0u16; 512];
            let mut name_len = name.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    key.0,
                    idx,
                    name.as_mut_ptr(),
                    &mut name_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..name_len as usize]));
        }
        out
    }

    fn query_value(key: &Key, name: &str) -> Option<Vec<u8>> {
        let w = wide(name);
        let mut typ: u32 = 0;
        let mut len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(key.0, w.as_ptr(), null_mut(), &mut typ, null_mut(), &mut len)
        };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return None;
        }
        if len > 64 * 1024 * 1024 {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }
        let mut data = vec![0u8; len as usize];
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                w.as_ptr(),
                null_mut(),
                &mut typ,
                data.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        if typ != REG_BINARY && typ != 0 {
            return None;
        }
        data.truncate(len as usize);
        Some(data)
    }

    fn read_container_from_key(key: &Key) -> Result<RawContainer, String> {
        let header = query_value(key, "header.key").ok_or("no header.key value")?;
        let masks = query_value(key, "masks.key").ok_or("no masks.key value")?;
        let primary = query_value(key, "primary.key").ok_or("no primary.key value")?;
        Ok(RawContainer {
            header,
            masks,
            primary,
            masks2: query_value(key, "masks2.key"),
            primary2: query_value(key, "primary2.key"),
            name: query_value(key, "name.key"),
        })
    }

    fn candidate_roots() -> Vec<(String, u32)> {
        let sid = match current_user_sid() {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let base = format!("SOFTWARE\\Crypto Pro\\Settings\\Users\\{}\\Keys", sid);
        let mut roots = vec![
            (format!("SOFTWARE\\WOW6432Node\\Crypto Pro\\Settings\\Users\\{}\\Keys", sid), KEY_READ | KEY_WOW64_64KEY),
            (format!("SOFTWARE\\Crypto Pro\\Settings\\Users\\{}\\Keys", sid), KEY_READ | KEY_WOW64_32KEY),
            (base, KEY_READ | KEY_WOW64_64KEY),
            ("SOFTWARE\\WOW6432Node\\Crypto Pro\\Settings\\Keys".to_string(), KEY_READ | KEY_WOW64_64KEY),
            ("SOFTWARE\\Crypto Pro\\Settings\\Keys".to_string(), KEY_READ | KEY_WOW64_32KEY),
        ];
        roots.dedup_by(|a, b| a.0 == b.0);
        roots
    }

    fn scan_registry_root(
        root_hive: HKEY,
        hive_name: &str,
        root_path: &str,
        sam: u32,
        seen: &mut std::collections::HashSet<String>,
        entries: &mut Vec<StoreEntry>,
    ) {
        let Some(root) = open_key(root_hive, root_path, sam) else {
            return;
        };
        for name in enum_subkeys(&root) {
            if !seen.insert(name.clone()) {
                continue;
            }
            let Some(ckey) = open_key(root_hive, &format!("{}\\{}", root_path, name), sam) else {
                continue;
            };
            let Ok(raw) = read_container_from_key(&ckey) else {
                continue;
            };
            let id = format!("registry:{}", name);
            let location = format!("{}\\{}\\{}", hive_name, root_path, name);
            if let Ok(e) = make_entry(id, Carrier::Registry, location, raw, None) {
                entries.push(e);
            }
        }
    }

    pub fn scan_registry() -> Vec<StoreEntry> {
        let mut entries = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (root_path, sam) in candidate_roots() {
            scan_registry_root(
                HKEY_LOCAL_MACHINE,
                "HKLM",
                &root_path,
                sam,
                &mut seen,
                &mut entries,
            );
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        entries
    }

    pub fn read_registry_by_name(name: &str) -> Result<RawContainer, String> {
        for (root_path, sam) in candidate_roots() {
            let Some(root) = open_key(HKEY_LOCAL_MACHINE, &root_path, sam) else {
                continue;
            };
            // Make sure the key is directly present (avoid names with backslashes).
            if !enum_subkeys(&root).iter().any(|n| n == name) {
                continue;
            }
            if let Some(ckey) = open_key(HKEY_LOCAL_MACHINE, &format!("{}\\{}", root_path, name), sam) {
                if let Ok(raw) = read_container_from_key(&ckey) {
                    return Ok(raw);
                }
            }
        }
        Err(format!("контейнер реестра '{}' не найден", name))
    }

    fn create_key(hkey: HKEY, subkey: &str, sam: u32) -> Result<Key, String> {
        let w = wide(subkey);
        let mut h: HKEY = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                hkey,
                w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                sam,
                std::ptr::null(),
                &mut h,
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW({}): error {}", subkey, rc));
        }
        Ok(Key(h))
    }

    fn set_binary(key: &Key, name: &str, data: &[u8]) -> Result<(), String> {
        let w = wide(name);
        let rc = unsafe {
            RegSetValueExW(key.0, w.as_ptr(), 0, REG_BINARY, data.as_ptr(), data.len() as u32)
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW({}): error {}", name, rc))
        }
    }

    fn write_container_to_key(key: &Key, raw: &RawContainer) -> Result<(), String> {
        set_binary(key, "header.key", &raw.header)?;
        set_binary(key, "masks.key", &raw.masks)?;
        set_binary(key, "primary.key", &raw.primary)?;
        if let Some(v) = &raw.masks2 {
            set_binary(key, "masks2.key", v)?;
        }
        if let Some(v) = &raw.primary2 {
            set_binary(key, "primary2.key", v)?;
        }
        if let Some(v) = &raw.name {
            set_binary(key, "name.key", v)?;
        }
        Ok(())
    }

    pub fn save_registry_container(
        name: &str,
        raw: &RawContainer,
        force: bool,
    ) -> Result<String, String> {
        let clean = name.trim();
        if clean.is_empty() || clean.contains('\\') || clean.contains('/') || clean == "." || clean == ".." {
            return Err("недопустимое имя контейнера реестра".into());
        }
        let sid = current_user_sid()?;
        let keys_path = format!(
            "SOFTWARE\\WOW6432Node\\Crypto Pro\\Settings\\Users\\{}\\Keys",
            sid
        );
        let full_path = format!("{}\\{}", keys_path, clean);
        let sam = KEY_READ | KEY_WRITE | KEY_DELETE;
        if open_key(HKEY_LOCAL_MACHINE, &full_path, KEY_READ).is_some() {
            if !force {
                return Err(format!(
                    "контейнер реестра '{}' уже существует (используйте --force для перезаписи)",
                    clean
                ));
            }
            if let Some(parent) = open_key(HKEY_LOCAL_MACHINE, &keys_path, sam) {
                let wname = wide(clean);
                let rc = unsafe { RegDeleteTreeW(parent.0, wname.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != 2 {
                    return Err(format!("RegDeleteTreeW({}): error {}", clean, rc));
                }
            }
        }
        // Make sure the Keys parent exists (create it if missing).
        let _keys = create_key(HKEY_LOCAL_MACHINE, &keys_path, sam)?;
        let ckey = create_key(HKEY_LOCAL_MACHINE, &full_path, sam)?;
        write_container_to_key(&ckey, raw)?;
        Ok(format!("HKLM\\{}", full_path))
    }

    pub fn delete_registry_container(name: &str) -> Result<(), String> {
        let clean = name.trim();
        if clean.is_empty() || clean.contains('\\') || clean.contains('/') || clean == "." || clean == ".." {
            return Err("недопустимое имя контейнера реестра".into());
        }
        let sid = current_user_sid()?;
        let keys_path = format!(
            "SOFTWARE\\WOW6432Node\\Crypto Pro\\Settings\\Users\\{}\\Keys",
            sid
        );
        let Some(parent) = open_key(
            HKEY_LOCAL_MACHINE,
            &keys_path,
            KEY_READ | KEY_WRITE | KEY_DELETE,
        ) else {
            return Err("ветка контейнеров реестра не найдена".into());
        };
        let wname = wide(clean);
        let rc = unsafe { RegDeleteTreeW(parent.0, wname.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == 2 {
            Ok(())
        } else {
            Err(format!("RegDeleteTreeW({}): error {}", clean, rc))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::der;
        use crate::gost::curve::Curve;
        use crate::gost::PrivateKey;
        use crate::x509;

        const HKEY_CURRENT_USER: HKEY = 0x80000001u32 as i32 as isize;
        const KEY_WRITE: u32 = 0x20006;

        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn RegCreateKeyExW(
                hkey: HKEY,
                sub_key: *const u16,
                reserved: u32,
                class: *const u16,
                options: u32,
                sam: u32,
                sa: *const c_void,
                result: *mut HKEY,
                disposition: *mut u32,
            ) -> LSTATUS;
            fn RegSetValueExW(
                hkey: HKEY,
                value_name: *const u16,
                reserved: u32,
                value_type: u32,
                data: *const u8,
                data_len: u32,
            ) -> LSTATUS;
            fn RegDeleteTreeW(hkey: HKEY, sub_key: *const u16) -> LSTATUS;
        }

        fn set_value(key: HKEY, name: &str, data: &[u8]) -> LSTATUS {
            let w = wide(name);
            unsafe { RegSetValueExW(key, w.as_ptr(), 0, REG_BINARY, data.as_ptr(), data.len() as u32) }
        }

        #[test]
        fn registry_container_roundtrip() {
            let base = format!(
                "Software\\gostcp_registry_test_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let keys_path = format!("{}\\Keys", base);
            let container_path = format!("{}\\TestContainer", keys_path);
            let mut hbase: HKEY = 0;
            let wbase = wide(&container_path);
            let rc = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wbase.as_ptr(),
                    0,
                    null_mut(),
                    0,
                    KEY_READ | KEY_WRITE,
                    null_mut(),
                    &mut hbase,
                    null_mut(),
                )
            };
            assert_eq!(rc, ERROR_SUCCESS, "RegCreateKeyExW failed: {}", rc);

            let key = PrivateKey::generate(Curve::P256A).unwrap();
            let cert = x509::create_self_signed(&key, "CN=Registry Test", 10, false).unwrap();
            let pub_bytes = key.public_key().to_bytes_le();
            let inner = der::seq(&[der::tlv(0x85, &cert), der::tlv(0x8a, &pub_bytes[..8])]);
            let header = der::seq(&[inner, der::octet_string(&[0u8; 4])]);
            let name_blob = der::seq(&[der::tlv(0x16, b"registry-test")]);
            let masks = der::seq(&[der::octet_string(&[1u8; 32])]);
            let primary = der::seq(&[der::octet_string(&[2u8; 32])]);
            assert_eq!(set_value(hbase, "header.key", &header), ERROR_SUCCESS);
            assert_eq!(set_value(hbase, "name.key", &name_blob), ERROR_SUCCESS);
            assert_eq!(set_value(hbase, "masks.key", &masks), ERROR_SUCCESS);
            assert_eq!(set_value(hbase, "primary.key", &primary), ERROR_SUCCESS);
            // RegCreateKeyExW returned the container key; close it before opening the tree.
            unsafe {
                RegCloseKey(hbase);
            }

            let mut entries = Vec::new();
            let mut seen = std::collections::HashSet::new();
            scan_registry_root(
                HKEY_CURRENT_USER,
                "HKCU",
                &keys_path,
                KEY_READ,
                &mut seen,
                &mut entries,
            );
            let wbase_cleanup = wide(&base);
            unsafe {
                RegDeleteTreeW(HKEY_CURRENT_USER, wbase_cleanup.as_ptr());
            }
            assert_eq!(entries.len(), 1, "expected one test registry container");
            assert_eq!(entries[0].info.name, "registry-test");
            assert!(entries[0].info.certificate.is_some());
            assert_eq!(entries[0].raw.header, header);
            assert_eq!(entries[0].raw.masks, masks);
            assert_eq!(entries[0].raw.primary, primary);
        }
    }
}

#[cfg(not(windows))]
mod regwin {
    use super::*;
    pub fn scan_registry() -> Vec<StoreEntry> {
        Vec::new()
    }
    pub fn read_registry_by_name(_name: &str) -> Result<RawContainer, String> {
        Err("реестр CryptoPro доступен только в Windows".into())
    }
    pub fn save_registry_container(
        _name: &str,
        _raw: &RawContainer,
        _force: bool,
    ) -> Result<String, String> {
        Err("реестр CryptoPro доступен только в Windows".into())
    }
    pub fn delete_registry_container(_name: &str) -> Result<(), String> {
        Err("реестр CryptoPro доступен только в Windows".into())
    }
}

pub fn scan_registry() -> Vec<StoreEntry> {
    regwin::scan_registry()
}

pub fn save_registry_container(
    name: &str,
    raw: &RawContainer,
    force: bool,
) -> Result<String, String> {
    regwin::save_registry_container(name, raw, force)
}

pub fn delete_registry_container(name: &str) -> Result<(), String> {
    regwin::delete_registry_container(name)
}

/// Write the six container files into a new/empty folder (or overwrite with `force`).
pub fn export_container_to_dir(raw: &RawContainer, dir: &Path, force: bool) -> Result<(), String> {
    if dir.exists() {
        let non_empty = std::fs::read_dir(dir)
            .map(|mut it| it.next().is_some())
            .unwrap_or(false);
        if non_empty && !force {
            return Err(format!(
                "папка {} уже существует и не пуста (используйте --force)",
                dir.display()
            ));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    let write = |name: &str, data: &[u8]| -> Result<(), String> {
        std::fs::write(dir.join(name), data)
            .map_err(|e| format!("{}\\{}: {}", dir.display(), name, e))
    };
    write("header.key", &raw.header)?;
    write("masks.key", &raw.masks)?;
    write("primary.key", &raw.primary)?;
    if let Some(v) = &raw.masks2 {
        write("masks2.key", v)?;
    }
    if let Some(v) = &raw.primary2 {
        write("primary2.key", v)?;
    }
    if let Some(v) = &raw.name {
        write("name.key", v)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

fn token_entries(read: pcsc::TokenRead) -> Option<StoreEntry> {
    let path = read.path_string();
    let id = format!("token:{}", path);
    let location = format!("{} / {}", read.reader, path);
    let header = read.header?;
    let raw = RawContainer {
        header,
        masks: read.masks.unwrap_or_default(),
        primary: read.primary.unwrap_or_default(),
        masks2: read.masks2,
        primary2: read.primary2,
        name: read.name,
    };
    make_entry(id, Carrier::Token, location, raw, read.key_error).ok()
}

/// Scan PC/SC readers for Rutoken-style CryptoPro containers. `pin` is only
/// used if the token's file ACL requires it; empty/None never sends VERIFY.
pub fn scan_tokens(pin: Option<&str>) -> Result<Vec<StoreEntry>, String> {
    let reads = pcsc::scan_tokens(pin)?;
    Ok(reads.into_iter().filter_map(token_entries).collect())
}

/// Enumerate GOST certificates from the Windows "MY" certificate store and
/// resolve each one to a container available on disk, in the registry or on a
/// connected token (matched by the exact certificate DER).
pub fn scan_windows_certs(
    custom_disk: &[PathBuf],
    pin: Option<&str>,
) -> Result<Vec<StoreEntry>, String> {
    let certs = crate::wincerts::enum_current_user_my()?;
    let mut roots = default_disk_roots();
    roots.extend(custom_disk.iter().cloned());
    let mut containers = scan_disk(&roots);
    containers.extend(scan_registry());
    if let Ok(t) = scan_tokens(pin) {
        containers.extend(t);
    }
    let mut out = Vec::new();
    for wc in certs {
        let Ok(cert) = crate::x509::Certificate::from_der(&wc.der) else {
            continue;
        };
        let matched = containers
            .iter()
            .find(|e| e.info.cert_der.as_deref() == Some(wc.der.as_slice()));
        let (info, raw, key_error) = if let Some(m) = matched {
            (
                m.info.clone(),
                m.raw.clone(),
                m.key_error.clone(),
            )
        } else {
            let name = wc
                .friendly_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    cert.subject
                        .attrs
                        .iter()
                        .find(|(oid, _)| oid == "2.5.4.3")
                        .map(|(_, v)| v.clone())
                })
                .unwrap_or_else(|| "сертификат".to_string());
            let reason = match &wc.container {
                Some(link) => format!("контейнер не найден ({})", link),
                None => "нет привязки к контейнеру".to_string(),
            };
            (
                ContainerInfo {
                    name,
                    cert_der: Some(wc.der.clone()),
                    certificate: Some(cert.clone()),
                    curve: Some(cert.public_key.curve),
                    key_kind: KeyKind::Unknown,
                    primary_fp: None,
                },
                RawContainer::default(),
                Some(reason),
            )
        };
        let mut location = "Windows MY".to_string();
        if let Some(link) = &wc.container {
            location.push_str(": ");
            location.push_str(link);
        } else {
            location.push_str(": без привязки к контейнеру");
        }
        if let Some(m) = matched {
            location.push_str(&format!(
                "  ->  [{}] {}",
                m.carrier.label(),
                m.location
            ));
        }
        out.push(StoreEntry {
            id: format!("windows:{}", wc.thumbprint),
            carrier: Carrier::Windows,
            location,
            raw,
            info,
            key_error,
        });
    }
    // Currently valid certificates first; within the group by expiry descending.
    out.sort_by(|a, b| {
        let now = crate::der::now_unix();
        let va = a
            .info
            .certificate
            .as_ref()
            .map(|c| c.not_after >= now)
            .unwrap_or(false);
        let vb = b
            .info
            .certificate
            .as_ref()
            .map(|c| c.not_after >= now)
            .unwrap_or(false);
        vb.cmp(&va).then_with(|| {
            let ta = a.info.certificate.as_ref().map(|c| c.not_after).unwrap_or(0);
            let tb = b.info.certificate.as_ref().map(|c| c.not_after).unwrap_or(0);
            tb.cmp(&ta)
        })
    });
    Ok(out)
}

pub fn windows_cert_der(thumbprint: &str) -> Result<Vec<u8>, String> {
    crate::wincerts::find_by_thumbprint(thumbprint)
        .map(|c| c.der)
        .ok_or_else(|| format!("сертификат Windows '{}' не найден", thumbprint))
}

/// Load a container by the id printed by `cpstore list`.
pub fn load_by_id(id: &str, pin: Option<&str>) -> Result<RawContainer, String> {
    if let Some(path) = id.strip_prefix("disk:") {
        return RawContainer::from_disk_dir(Path::new(path));
    }
    if let Some(name) = id.strip_prefix("registry:") {
        return regwin::read_registry_by_name(name);
    }
    if let Some(path) = id.strip_prefix("token:") {
        let fids = pcsc::parse_path_string(path)?;
        let read = pcsc::read_token_container(&fids, pin)?;
        if let Some(e) = read.key_error {
            return Err(e);
        }
        return Ok(RawContainer {
            header: read.header.ok_or("на токене не прочитан header.key")?,
            masks: read.masks.unwrap_or_default(),
            primary: read.primary.unwrap_or_default(),
            masks2: read.masks2,
            primary2: read.primary2,
            name: read.name,
        });
    }
    if let Some(thumb) = id.strip_prefix("windows:") {
        let wc = crate::wincerts::find_by_thumbprint(thumb)
            .ok_or_else(|| format!("сертификат Windows '{}' не найден", thumb))?;
        let mut containers = scan_disk(&default_disk_roots());
        containers.extend(scan_registry());
        if let Ok(t) = scan_tokens(pin) {
            containers.extend(t);
        }
        if let Some(m) = containers
            .iter()
            .find(|e| e.info.cert_der.as_deref() == Some(wc.der.as_slice()))
        {
            if let Some(e) = &m.key_error {
                return Err(e.clone());
            }
            return Ok(m.raw.clone());
        }
        return Err(match &wc.container {
            Some(link) => format!("контейнер сертификата не найден ({})", link),
            None => "у сертификата нет привязанного контейнера".into(),
        });
    }
    Err(format!("неизвестный идентификатор контейнера: {}", id))
}

/// Cached entries for a carrier (used by the GUI refresh).
pub fn scan_carrier(carrier: Carrier, custom_disk: &[PathBuf], pin: Option<&str>) -> Result<Vec<StoreEntry>, String> {
    match carrier {
        Carrier::Disk => {
            let mut roots = default_disk_roots();
            roots.extend(custom_disk.iter().cloned());
            Ok(scan_disk(&roots))
        }
        Carrier::Registry => Ok(scan_registry()),
        Carrier::Token => scan_tokens(pin),
        Carrier::Windows => scan_windows_certs(custom_disk, pin),
        Carrier::Pkcs11 => Ok(Vec::new()),
    }
}

/// Certificates exposed by the loaded PKCS#11 module (all slots with a token).
pub fn scan_pkcs11(module_path: &str, pin: Option<&str>) -> Vec<StoreEntry> {
    if module_path.trim().is_empty() {
        return Vec::new();
    }
    let Ok(module) = crate::pkcs11::Module::load(Path::new(module_path)) else {
        return Vec::new();
    };
    let Ok(slots) = module.slots(true) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut index = 0usize;
    for s in slots {
        let Some(token) = &s.token else { continue };
        let Ok(mut session) = module.open_session(s.id, true) else {
            continue;
        };
        if let Some(pin) = pin {
            if !pin.is_empty() {
                let _ = session.login_user(pin);
            }
        }
        let Ok(certs) = session.list_certificates() else {
            continue;
        };
        for c in certs {
            index += 1;
            let Some(cert) = c.certificate.clone() else {
                continue;
            };
            let name = if !c.label.is_empty() {
                c.label.clone()
            } else {
                cert.subject
                    .attrs
                    .iter()
                    .find(|(oid, _)| oid == "2.5.4.3")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| format!("PKCS#11 certificate {}", index))
            };
            let info = ContainerInfo {
                name,
                cert_der: Some(c.der.clone()),
                certificate: Some(cert.clone()),
                curve: Some(cert.public_key.curve),
                key_kind: KeyKind::Unknown,
                primary_fp: None,
            };
            out.push(StoreEntry {
                id: format!("pkcs11:{}:{}", s.id, index),
                carrier: Carrier::Pkcs11,
                location: format!("PKCS#11: {} (слот {})", token.label, s.id),
                raw: RawContainer::default(),
                info,
                key_error: Some(
                    "подпись через PKCS#11-модуль в GUI не реализована (см. gostcp pkcs11 sign)"
                        .into(),
                ),
            });
        }
    }
    out
}

/// Unified scan: CryptoPro containers (disk, registry, token), PKCS#11
/// certificates, and Windows certificate store entries not already matched to
/// an available container.
pub fn scan_all(
    custom_disk: &[PathBuf],
    pin: Option<&str>,
    pkcs11_module: &str,
) -> Vec<StoreEntry> {
    let mut roots = default_disk_roots();
    roots.extend(custom_disk.iter().cloned());
    let mut out = scan_disk(&roots);
    out.extend(scan_registry());
    if let Ok(t) = scan_tokens(pin) {
        out.extend(t);
    }
    out.extend(scan_pkcs11(pkcs11_module, pin));
    if let Ok(win) = scan_windows_certs(custom_disk, pin) {
        for e in win {
            let already = e.info.cert_der.as_deref().map_or(false, |d| {
                out.iter().any(|x| x.info.cert_der.as_deref() == Some(d))
            });
            if !already {
                // Windows-only certificate has no CryptoPro/PKCS#11 key container.
                let mut entry = e;
                if entry.key_error.is_none() {
                    entry.key_error = Some("ключ доступен только через Windows-хранилище".into());
                }
                entry.raw = RawContainer::default();
                out.push(entry);
            }
        }
    }
    out
}
