//! Read-only enumeration of certificates in the Windows "Personal" (MY)
//! certificate store with their CryptoAPI container links. Uses crypt32.dll
//! directly (OS API only).

#[derive(Clone, Debug)]
pub struct WinCert {
    pub thumbprint: String,
    pub der: Vec<u8>,
    pub container: Option<String>,
    pub provider: Option<String>,
    pub friendly_name: Option<String>,
}

#[cfg(windows)]
mod win {
    use super::WinCert;
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null_mut, read_unaligned};

    type HCERTSTORE = *mut c_void;
    type CertContextPtr = *const CERT_CONTEXT;
    type BOOL = i32;
    type DWORD = u32;

    #[repr(C)]
    struct CERT_CONTEXT {
        dw_cert_encoding_type: DWORD,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: DWORD,
        p_cert_info: *mut c_void,
        h_cert_store: HCERTSTORE,
    }

    #[repr(C)]
    struct CRYPT_KEY_PROV_INFO {
        container_name: *const u16,
        prov_name: *const u16,
        prov_type: DWORD,
        flags: DWORD,
        c_prov_param: DWORD,
        rg_prov_param: *mut c_void,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertOpenSystemStoreW(hprov: usize, name: *const u16) -> HCERTSTORE;
        fn CertCloseStore(store: HCERTSTORE, flags: DWORD) -> BOOL;
        fn CertEnumCertificatesInStore(store: HCERTSTORE, prev: CertContextPtr) -> CertContextPtr;
        fn CertGetCertificateContextProperty(
            ctx: CertContextPtr,
            prop: DWORD,
            data: *mut c_void,
            size: *mut DWORD,
        ) -> BOOL;
    }

    const CERT_KEY_PROV_INFO_PROP_ID: DWORD = 2;
    const CERT_SHA1_HASH_PROP_ID: DWORD = 3;
    const CERT_FRIENDLY_NAME_PROP_ID: DWORD = 11;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn ptr_to_string(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 4096 && *p.add(len) != 0 {
            len += 1;
        }
        if len == 0 {
            return None;
        }
        let os = OsString::from_wide(std::slice::from_raw_parts(p, len));
        Some(os.to_string_lossy().into_owned())
    }

    unsafe fn get_prop(ctx: CertContextPtr, prop: DWORD) -> Option<Vec<u8>> {
        let mut size: DWORD = 0;
        if CertGetCertificateContextProperty(ctx, prop, null_mut(), &mut size) == 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if CertGetCertificateContextProperty(
            ctx,
            prop,
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
        ) == 0
        {
            return None;
        }
        buf.truncate(size as usize);
        Some(buf)
    }

    pub fn enum_my_certs() -> Result<Vec<WinCert>, String> {
        let name = wide("MY");
        let store = unsafe { CertOpenSystemStoreW(0, name.as_ptr()) };
        if store.is_null() {
            return Err("CertOpenSystemStoreW(MY) failed".into());
        }
        let mut out = Vec::new();
        let mut ctx: CertContextPtr = null_mut();
        loop {
            ctx = unsafe { CertEnumCertificatesInStore(store, ctx) };
            if ctx.is_null() {
                break;
            }
            unsafe {
                let c = &*ctx;
                if c.pb_cert_encoded.is_null() || c.cb_cert_encoded == 0 {
                    continue;
                }
                let der = std::slice::from_raw_parts(c.pb_cert_encoded, c.cb_cert_encoded as usize)
                    .to_vec();
                let thumbprint = get_prop(ctx, CERT_SHA1_HASH_PROP_ID)
                    .map(|b| hex::encode_upper(&b))
                    .unwrap_or_default();
                let mut container = None;
                let mut provider = None;
                if let Some(info) = get_prop(ctx, CERT_KEY_PROV_INFO_PROP_ID) {
                    if info.len() >= std::mem::size_of::<CRYPT_KEY_PROV_INFO>() {
                        let kpi = read_unaligned(info.as_ptr() as *const CRYPT_KEY_PROV_INFO);
                        container = ptr_to_string(kpi.container_name);
                        provider = ptr_to_string(kpi.prov_name);
                    }
                }
                let friendly_name = get_prop(ctx, CERT_FRIENDLY_NAME_PROP_ID).and_then(|b| {
                    let u16s: Vec<u16> = b
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    ptr_to_string(u16s.as_ptr())
                });
                out.push(WinCert {
                    thumbprint,
                    der,
                    container,
                    provider,
                    friendly_name,
                });
            }
        }
        unsafe {
            CertCloseStore(store, 0);
        }
        Ok(out)
    }
}

#[cfg(not(windows))]
mod win {
    use super::WinCert;
    pub fn enum_my_certs() -> Result<Vec<WinCert>, String> {
        Ok(Vec::new())
    }
}

pub fn enum_current_user_my() -> Result<Vec<WinCert>, String> {
    win::enum_my_certs()
}

pub fn find_by_thumbprint(thumbprint: &str) -> Option<WinCert> {
    let want = thumbprint.trim().to_ascii_uppercase();
    enum_current_user_my()
        .ok()?
        .into_iter()
        .find(|c| c.thumbprint.eq_ignore_ascii_case(&want))
}
