//! Simple native Windows GUI for PKCS#11 tokens (Rutoken, JaCarta, etc.).
//! Implemented from scratch on top of Win32/GDI (no third-party UI libraries).

pub fn run(initial_module: Option<String>) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::run(initial_module)
    }
    #[cfg(not(windows))]
    {
        let _ = initial_module;
        Err("GUI is currently implemented for Windows only".into())
    }
}

#[cfg(windows)]
mod win {
    #![allow(non_snake_case)]

    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::path::Path;
    use std::ptr::null_mut;

    use crate::cpstore::{self, StoreEntry};
    use crate::pkcs11::{self, Module, ModuleInfo, SlotInfo, TokenCertificate};

    type HWND = *mut c_void;
    type HINSTANCE = *mut c_void;
    type HMENU = *mut c_void;
    type HDC = *mut c_void;
    type HBRUSH = *mut c_void;
    type HFONT = *mut c_void;
    type HPEN = *mut c_void;
    type HICON = *mut c_void;
    type HCURSOR = *mut c_void;
    type HGDIOBJ = *mut c_void;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    type UINT = u32;
    type DWORD = u32;
    type INT = i32;
    type BOOL = i32;
    type COLORREF = u32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MSG {
        hwnd: HWND,
        message: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
        time: DWORD,
        pt: POINT,
        l_private: DWORD,
    }

    #[repr(C)]
    struct WNDCLASSEXW {
        cb_size: UINT,
        style: UINT,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>,
        cb_cls_extra: INT,
        cb_wnd_extra: INT,
        h_instance: HINSTANCE,
        h_icon: HICON,
        h_cursor: HCURSOR,
        hbr_background: HBRUSH,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: HICON,
    }

    #[repr(C)]
    struct PAINTSTRUCT {
        hdc: HDC,
        f_erase: BOOL,
        rc_paint: RECT,
        f_restore: BOOL,
        f_inc_update: BOOL,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct DRAWITEMSTRUCT {
        ctl_type: UINT,
        ctl_id: UINT,
        item_id: UINT,
        item_action: UINT,
        item_state: UINT,
        hwnd_item: HWND,
        hdc: HDC,
        rc_item: RECT,
        item_data: usize,
    }

    #[repr(C)]
    struct OPENFILENAMEW {
        l_struct_size: DWORD,
        hwnd_owner: HWND,
        h_instance: HINSTANCE,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: DWORD,
        n_filter_index: DWORD,
        lpstr_file: *mut u16,
        n_max_file: DWORD,
        lpstr_file_title: *mut u16,
        n_max_file_title: DWORD,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: DWORD,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: LPARAM,
        lpfn_hook: *const c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: DWORD,
        flags_ex: DWORD,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassExW(wc: *const WNDCLASSEXW) -> u16;
        fn CreateWindowExW(
            ex_style: DWORD,
            class_name: *const u16,
            window_name: *const u16,
            style: DWORD,
            x: INT,
            y: INT,
            width: INT,
            height: INT,
            parent: HWND,
            menu: HMENU,
            instance: HINSTANCE,
            param: *mut c_void,
        ) -> HWND;
        fn DestroyWindow(hwnd: HWND) -> BOOL;
        fn DefWindowProcW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
        fn ShowWindow(hwnd: HWND, cmd: INT) -> BOOL;
        fn UpdateWindow(hwnd: HWND) -> BOOL;
        fn GetMessageW(msg: *mut MSG, hwnd: HWND, min: UINT, max: UINT) -> BOOL;
        fn TranslateMessage(msg: *const MSG) -> BOOL;
        fn DispatchMessageW(msg: *const MSG) -> LRESULT;
        fn PostQuitMessage(code: INT);
        fn LoadCursorW(instance: HINSTANCE, name: *const u16) -> HCURSOR;
        fn LoadIconW(instance: HINSTANCE, name: *const u16) -> HICON;
        fn LoadImageW(
            instance: HINSTANCE,
            name: *const u16,
            typ: UINT,
            cx: INT,
            cy: INT,
            flags: UINT,
        ) -> *mut c_void;
        fn AdjustWindowRectEx(rect: *mut RECT, style: DWORD, menu: BOOL, ex_style: DWORD) -> BOOL;
        fn GetClientRect(hwnd: HWND, rect: *mut RECT) -> BOOL;
        fn BeginPaint(hwnd: HWND, ps: *mut PAINTSTRUCT) -> HDC;
        fn EndPaint(hwnd: HWND, ps: *const PAINTSTRUCT) -> BOOL;
        fn InvalidateRect(hwnd: HWND, rect: *const RECT, erase: BOOL) -> BOOL;
        fn SetWindowTextW(hwnd: HWND, text: *const u16) -> BOOL;
        fn GetWindowTextW(hwnd: HWND, buf: *mut u16, max: INT) -> INT;
        fn GetWindowTextLengthW(hwnd: HWND) -> INT;
        fn SendMessageW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
        fn EnableWindow(hwnd: HWND, enable: BOOL) -> BOOL;
        fn GetDC(hwnd: HWND) -> HDC;
        fn ReleaseDC(hwnd: HWND, hdc: HDC) -> INT;
        fn GetSystemMetrics(index: INT) -> INT;
        fn FillRect(hdc: HDC, rect: *const RECT, brush: HBRUSH) -> INT;
        fn GetStockObject(index: INT) -> HGDIOBJ;
        fn SetProcessDPIAware() -> BOOL;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateFontW(
            height: INT,
            width: INT,
            escapement: INT,
            orientation: INT,
            weight: INT,
            italic: DWORD,
            underline: DWORD,
            strikeout: DWORD,
            charset: DWORD,
            out_precision: DWORD,
            clip_precision: DWORD,
            quality: DWORD,
            pitch_and_family: DWORD,
            face: *const u16,
        ) -> HFONT;
        fn CreateSolidBrush(color: COLORREF) -> HBRUSH;
        fn CreatePen(style: INT, width: INT, color: COLORREF) -> HPEN;
        fn SelectObject(hdc: HDC, obj: HGDIOBJ) -> HGDIOBJ;
        fn DeleteObject(obj: HGDIOBJ) -> BOOL;
        fn SetBkMode(hdc: HDC, mode: INT) -> INT;
        fn SetBkColor(hdc: HDC, color: COLORREF) -> COLORREF;
        fn SetTextColor(hdc: HDC, color: COLORREF) -> COLORREF;
        fn DrawTextW(hdc: HDC, text: *const u16, len: INT, rect: *mut RECT, flags: UINT) -> INT;
        fn RoundRect(hdc: HDC, left: INT, top: INT, right: INT, bottom: INT, w: INT, h: INT) -> BOOL;
        fn GetDeviceCaps(hdc: HDC, index: INT) -> INT;
    }

    #[repr(C)]
    struct BROWSEINFOW {
        hwnd_owner: HWND,
        pidl_root: *const c_void,
        psz_display_name: *mut u16,
        lpsz_title: *const u16,
        ul_flags: UINT,
        lpfn: *const c_void,
        l_param: LPARAM,
        i_image: INT,
    }

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetOpenFileNameW(ofn: *mut OPENFILENAMEW) -> BOOL;
        fn GetSaveFileNameW(ofn: *mut OPENFILENAMEW) -> BOOL;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHBrowseForFolderW(bi: *mut BROWSEINFOW) -> *mut c_void;
        fn SHGetPathFromIDListW(pidl: *const c_void, path: *mut u16) -> BOOL;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, coinit: DWORD) -> i32;
        fn CoTaskMemFree(pv: *mut c_void);
    }

    // Styles / messages / notifications
    const WS_OVERLAPPED: DWORD = 0;
    const WS_CAPTION: DWORD = 0x00C0_0000;
    const WS_SYSMENU: DWORD = 0x0008_0000;
    const WS_MINIMIZEBOX: DWORD = 0x0002_0000;
    const WS_CHILD: DWORD = 0x4000_0000;
    const WS_VSCROLL: DWORD = 0x0020_0000;
    const WS_HSCROLL: DWORD = 0x0010_0000;
    const WS_TABSTOP: DWORD = 0x0001_0000;
    const WS_EX_CLIENTEDGE: DWORD = 0x0000_0200;
    const SW_HIDE: INT = 0;
    const SW_SHOW: INT = 5;
    const IMAGE_ICON: UINT = 1;
    const LR_DEFAULTSIZE: UINT = 0x0040;
    const LR_SHARED: UINT = 0x8000;
    const IDI_APPLICATION: *const u16 = 32512 as *const u16;
    const APP_ICON_ID: *const u16 = 1 as *const u16;

    const WM_CREATE: UINT = 0x0001;
    const WM_DESTROY: UINT = 0x0002;
    const WM_PAINT: UINT = 0x000F;
    const WM_CLOSE: UINT = 0x0010;
    const WM_ERASEBKGND: UINT = 0x0014;
    const WM_DRAWITEM: UINT = 0x002B;
    const WM_COMMAND: UINT = 0x0111;
    const WM_CTLCOLOREDIT: UINT = 0x0133;
    const WM_CTLCOLORLISTBOX: UINT = 0x0134;
    const WM_CTLCOLORBTN: UINT = 0x0135;
    const WM_SETFONT: UINT = 0x0030;

    const BS_OWNERDRAW: DWORD = 0xB;
    const ES_AUTOHSCROLL: DWORD = 0x80;
    const ES_MULTILINE: DWORD = 0x4;
    const ES_AUTOVSCROLL: DWORD = 0x40;
    const ES_READONLY: DWORD = 0x800;
    const ES_PASSWORD: DWORD = 0x20;
    const LBS_NOTIFY: DWORD = 0x1;
    const CBS_DROPDOWNLIST: DWORD = 0x3;
    const CBS_HASSTRINGS: DWORD = 0x200;

    const CB_ADDSTRING: UINT = 0x0143;
    const CB_GETCURSEL: UINT = 0x0147;
    const CB_RESETCONTENT: UINT = 0x014B;
    const CB_SETCURSEL: UINT = 0x014E;
    const EM_SETCUEBANNER: UINT = 0x1501;
    const LB_ADDSTRING: UINT = 0x0180;
    const LB_GETCURSEL: UINT = 0x0188;
    const LB_RESETCONTENT: UINT = 0x0184;
    const LB_SETCURSEL: UINT = 0x0186;

    const DT_LEFT: UINT = 0x0;
    const DT_CENTER: UINT = 0x1;
    const DT_RIGHT: UINT = 0x2;
    const DT_VCENTER: UINT = 0x4;
    const DT_WORDBREAK: UINT = 0x10;
    const DT_SINGLELINE: UINT = 0x20;
    const DT_NOPREFIX: UINT = 0x800;
    const DT_END_ELLIPSIS: UINT = 0x8000;

    const ODS_SELECTED: UINT = 0x1;
    const ODS_DISABLED: UINT = 0x4;

    const ID_BROWSE: usize = 101;
    const ID_LOAD: usize = 102;
    const ID_TOKEN_COMBO: usize = 103;
    const ID_PATH_EDIT: usize = 104;
    const ID_MECH_EDIT: usize = 105;

    const ID_CHECK_TOKEN: usize = 201;
    const ID_VIEW_CERTS: usize = 202;
    const ID_EXPORT_CERT: usize = 203;
    const ID_CERT_LIST: usize = 204;
    const ID_CERT_ID: usize = 205;
    const ID_CERT_LABEL: usize = 206;
    const ID_IMPORT_CERT: usize = 207;
    const ID_PIN_EDIT: usize = 208;
    const ID_VERIFY_PIN: usize = 209;
    const ID_CHANGE_PIN: usize = 210;

    const ID_TAB_GENERAL: usize = 301;
    const ID_TAB_OPS: usize = 302;
    const ID_TAB_CP: usize = 303;

    const ID_CP_SOURCE: usize = 501;
    const ID_CP_REFRESH: usize = 502;
    const ID_CP_FOLDER: usize = 503;
    const ID_CP_LIST: usize = 504;
    const ID_CP_EXPORT: usize = 505;
    const ID_CP_SIGN: usize = 506;
    const ID_CP_PIN: usize = 507;
    const ID_CP_DETACHED: usize = 508;

    const ID_PIN_OLD: usize = 401;
    const ID_PIN_NEW: usize = 402;
    const ID_PIN_NEW2: usize = 403;
    const ID_PIN_OK: usize = 404;
    const ID_PIN_CANCEL: usize = 405;

    const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    const C_BG: COLORREF = rgb(245, 246, 248);
    const C_WHITE: COLORREF = rgb(255, 255, 255);
    const C_TEXT: COLORREF = rgb(31, 35, 40);
    const C_MUTED: COLORREF = rgb(107, 114, 128);
    const C_GROUP_TITLE: COLORREF = rgb(30, 78, 140);
    const C_BORDER: COLORREF = rgb(210, 215, 222);
    const C_LINE: COLORREF = rgb(217, 222, 229);
    const C_OK: COLORREF = rgb(22, 120, 58);
    const C_ERR: COLORREF = rgb(180, 35, 35);
    const C_BLUE: COLORREF = rgb(37, 99, 235);
    const C_BLUE_DARK: COLORREF = rgb(30, 58, 95);
    const C_SEL_BG: COLORREF = rgb(227, 238, 255);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn px(dpi: i32, v: i32) -> i32 {
        (v * dpi + 48) / 96
    }

    /// Look for an installed PKCS#11 module (CryptoPro CSP / Rutoken / JaCarta)
    /// so the GUI is ready to use right after launch without arguments.
    fn default_module_path() -> Option<String> {
        let mut roots: Vec<std::path::PathBuf> = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            if let Some(v) = std::env::var_os(var) {
                let p = std::path::PathBuf::from(v);
                if !roots.contains(&p) {
                    roots.push(p);
                }
            }
        }
        for root in [r"C:\Program Files", r"C:\Program Files (x86)"] {
            let p = std::path::PathBuf::from(root);
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
        let candidates = [
            r"Crypto Pro\CSP\rtpkcs11ecp.dll",
            r"Aktiv Co\Rutoken ECP\rtpkcs11ecp.dll",
            r"Aktiv Co\Rutoken\rtpkcs11ecp.dll",
            r"Aktiv Co\Rutoken PKCS#11\rtpkcs11ecp.dll",
            r"Aladdin\JaCarta\jcPKCS11-2.dll",
            r"Aladdin\JaCarta\x64\jcPKCS11-2.dll",
            r"Aladdin\JaCarta\x86\jcPKCS11-2.dll",
            r"Aladdin Knowledge Systems\JaCarta\x64\jcPKCS11-2.dll",
            r"Aladdin Knowledge Systems\JaCarta\x86\jcPKCS11-2.dll",
        ];
        for root in &roots {
            for rel in candidates {
                let p = root.join(rel);
                if p.is_file() {
                    return Some(p.display().to_string());
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for name in [
                    "rtpkcs11ecp.dll",
                    "jcPKCS11-2.dll",
                    "pkcs11.dll",
                ] {
                    let p = dir.join(name);
                    if p.is_file() {
                        return Some(p.display().to_string());
                    }
                }
            }
        }
        None
    }

    fn cp_signable(e: &StoreEntry) -> bool {
        e.info.certificate.is_some()
            && e.key_error.is_none()
            && !e.raw.masks.is_empty()
            && !e.raw.primary.is_empty()
    }

    fn cert_short_name(cert: &crate::x509::Certificate) -> String {
        cert.subject
            .attrs
            .iter()
            .find(|(oid, _)| oid == "2.5.4.3")
            .map(|(_, v)| format!("CN={}", v))
            .unwrap_or_else(|| cert.subject.to_string_ldap())
    }

    fn mechanisms_text(slot: &SlotInfo) -> String {
        if slot.mechanisms.is_empty() {
            return "Модуль не сообщил список механизмов для этого токена".into();
        }
        let mut text = String::new();
        for m in &slot.mechanisms {
            text.push_str(&format!(
                "0x{:08x}  {:<42}  {}\r\n",
                m.code, m.name, m.flags_text
            ));
        }
        text
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Tab {
        General,
        Operations,
        CryptoPro,
    }

    #[derive(Clone, Copy)]
    enum MsgKind {
        Ok,
        Err,
        Info,
    }

    fn status_color(kind: MsgKind) -> COLORREF {
        match kind {
            MsgKind::Ok => C_OK,
            MsgKind::Err => C_ERR,
            MsgKind::Info => C_MUTED,
        }
    }

    struct ModuleSnapshot {
        info: ModuleInfo,
        slots: Vec<SlotInfo>,
    }

    struct Fonts {
        head: HFONT,
        group: HFONT,
        ui: HFONT,
        small: HFONT,
        mono: HFONT,
        bold: HFONT,
    }

    impl Fonts {
        unsafe fn create(dpi: i32) -> Fonts {
            let face = wide("Segoe UI");
            let mono_face = wide("Consolas");
            let mk = |height: i32, weight: INT, face: &[u16]| -> HFONT {
                CreateFontW(
                    -px(dpi, height),
                    0,
                    0,
                    0,
                    weight,
                    0,
                    0,
                    0,
                    1, // DEFAULT_CHARSET
                    0,
                    0,
                    5, // CLEARTYPE_QUALITY
                    0,
                    face.as_ptr(),
                )
            };
            Fonts {
                head: mk(20, 600, &face),
                group: mk(15, 600, &face),
                ui: mk(14, 400, &face),
                small: mk(12, 400, &face),
                mono: mk(12, 400, &mono_face),
                bold: mk(14, 600, &face),
            }
        }

        unsafe fn destroy(&self) {
            for f in [self.head, self.group, self.ui, self.small, self.mono, self.bold] {
                DeleteObject(f as HGDIOBJ);
            }
        }
    }

    struct Controls {
        path_edit: HWND,
        token_combo: HWND,
        mech_edit: HWND,
        cert_list: HWND,
        cert_id_edit: HWND,
        cert_label_edit: HWND,
        pin_edit: HWND,
        pin_old_edit: HWND,
        pin_new_edit: HWND,
        pin_new2_edit: HWND,
        btn_export: HWND,
        tab_general: HWND,
        tab_ops: HWND,
        tab_cp: HWND,
        cp_source: HWND,
        cp_pin_edit: HWND,
        cp_list: HWND,
        btn_cp_export: HWND,
        btn_cp_sign: HWND,
        cp_detached: HWND,
        general: Vec<HWND>,
        ops: Vec<HWND>,
        cp: Vec<HWND>,
        tabs: Vec<HWND>,
        modal: Vec<HWND>,
        buttons: Vec<HWND>,
    }

    struct AppState {
        hwnd: HWND,
        dpi: i32,
        fonts: Fonts,
        tab: Tab,
        modal_pin: bool,
        snapshot: Option<ModuleSnapshot>,
        selected_slot: Option<u64>,
        token_slot_ids: Vec<u64>,
        certs: Vec<TokenCertificate>,
        selected_cert: Option<usize>,
        certs_loaded: bool,
        module_path: String,
        cp_entries: Vec<StoreEntry>,
        cp_selected: Option<usize>,
        cp_source: usize,
        cp_custom_dirs: Vec<std::path::PathBuf>,
        cp_loaded: Option<cpstore::Carrier>,
        cp_detached: bool,
        status: Option<(MsgKind, String)>,
        status_tab: Tab,
        pin_status: Option<(MsgKind, String)>,
        pin_dialog_status: Option<(MsgKind, String)>,
        controls: Controls,
    }

    thread_local! {
        static STATE: RefCell<Option<AppState>> = const { RefCell::new(None) };
        static INITIAL_MODULE: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// Run `f` with exclusive access to the application state. The state is
    /// temporarily taken out of the thread-local slot, so Win32 callbacks that
    /// fire synchronously while `f` runs (WM_PAINT, WM_DRAWITEM, notifications)
    /// never see a borrowed RefCell.
    fn take_state<R>(f: impl FnOnce(&mut AppState) -> R) -> Option<R> {
        let mut st = STATE.with(|cell| cell.borrow_mut().take())?;
        let result = f(&mut st);
        STATE.with(|cell| *cell.borrow_mut() = Some(st));
        Some(result)
    }

    unsafe fn get_text(hwnd: HWND) -> String {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as INT);
        from_wide(&buf[..n.max(0) as usize])
    }

    unsafe fn set_text(hwnd: HWND, s: &str) {
        let w = wide(s);
        SetWindowTextW(hwnd, w.as_ptr());
    }

    unsafe fn add_combo_item(combo: HWND, s: &str) {
        let w = wide(s);
        SendMessageW(combo, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
    }

    unsafe fn add_list_item(list: HWND, s: &str) {
        let w = wide(s);
        SendMessageW(list, LB_ADDSTRING, 0, w.as_ptr() as LPARAM);
    }

    impl AppState {
        unsafe fn create(hwnd: HWND) -> AppState {
            let hdc = GetDC(null_mut());
            let dpi = GetDeviceCaps(hdc, 88); // LOGPIXELSX
            ReleaseDC(null_mut(), hdc);
            let dpi = if dpi <= 0 { 96 } else { dpi };
            let fonts = Fonts::create(dpi);
            let mut st = AppState {
                hwnd,
                dpi,
                fonts,
                tab: Tab::General,
                modal_pin: false,
                snapshot: None,
                selected_slot: None,
                token_slot_ids: Vec::new(),
                certs: Vec::new(),
                selected_cert: None,
                certs_loaded: false,
                module_path: String::new(),
                cp_entries: Vec::new(),
                cp_selected: None,
                cp_source: 0,
                cp_custom_dirs: Vec::new(),
                cp_loaded: None,
                cp_detached: false,
                status: None,
                status_tab: Tab::General,
                pin_status: None,
                pin_dialog_status: None,
                controls: Controls {
                    path_edit: null_mut(),
                    token_combo: null_mut(),
                    mech_edit: null_mut(),
                    cert_list: null_mut(),
                    cert_id_edit: null_mut(),
                    cert_label_edit: null_mut(),
                    pin_edit: null_mut(),
                    pin_old_edit: null_mut(),
                    pin_new_edit: null_mut(),
                    pin_new2_edit: null_mut(),
                    btn_export: null_mut(),
                    tab_general: null_mut(),
                    tab_ops: null_mut(),
                    tab_cp: null_mut(),
                    cp_source: null_mut(),
                    cp_pin_edit: null_mut(),
                    cp_list: null_mut(),
                    btn_cp_export: null_mut(),
                    btn_cp_sign: null_mut(),
                    cp_detached: null_mut(),
                    general: Vec::new(),
                    ops: Vec::new(),
                    cp: Vec::new(),
                    tabs: Vec::new(),
                    modal: Vec::new(),
                    buttons: Vec::new(),
                },
            };
            st.build_controls();
            let cue = wide("Путь к DLL PKCS#11 (например, rtpkcs11ecp.dll)");
            SendMessageW(
                st.controls.path_edit,
                EM_SETCUEBANNER,
                1,
                cue.as_ptr() as LPARAM,
            );
            let initial = INITIAL_MODULE
                .with(|m| m.borrow_mut().take())
                .filter(|p| !p.trim().is_empty())
                .or_else(default_module_path);
            if let Some(path) = initial {
                set_text(st.controls.path_edit, &path);
                st.reload_module();
            } else {
                st.set_status(
                    MsgKind::Info,
                    "Укажите путь к DLL PKCS#11 или нажмите «Обзор…»",
                );
            }
            st.update_visibility();
            st
        }

        unsafe fn ctrl(
            &mut self,
            class: &str,
            text: &str,
            style: DWORD,
            ex_style: DWORD,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            id: usize,
            font: HFONT,
        ) -> HWND {
            let cls = wide(class);
            let txt = wide(text);
            let h = CreateWindowExW(
                ex_style,
                cls.as_ptr(),
                txt.as_ptr(),
                style | WS_CHILD,
                px(self.dpi, x),
                px(self.dpi, y),
                px(self.dpi, w),
                px(self.dpi, h),
                self.hwnd,
                id as HMENU,
                null_mut(),
                null_mut(),
            );
            if !h.is_null() && !font.is_null() {
                SendMessageW(h, WM_SETFONT, font as WPARAM, 1);
            }
            h
        }

        unsafe fn build_controls(&mut self) {
            let edge = WS_EX_CLIENTEDGE;
            let btn_style = BS_OWNERDRAW | WS_TABSTOP;
            let edit_style = WS_TABSTOP | ES_AUTOHSCROLL;

            // Header tabs
            self.controls.tab_general = self.ctrl(
                "BUTTON",
                "Общие",
                btn_style,
                0,
                20,
                44,
                108,
                28,
                ID_TAB_GENERAL,
                self.fonts.bold,
            );
            self.controls.tab_ops = self.ctrl(
                "BUTTON",
                "Операции PKCS#11",
                btn_style,
                0,
                134,
                44,
                150,
                28,
                ID_TAB_OPS,
                self.fonts.ui,
            );
            self.controls.tab_cp = self.ctrl(
                "BUTTON",
                "КриптоПро",
                btn_style,
                0,
                292,
                44,
                140,
                28,
                ID_TAB_CP,
                self.fonts.ui,
            );
            self.controls.tabs = vec![
                self.controls.tab_general,
                self.controls.tab_ops,
                self.controls.tab_cp,
            ];
            self.controls.buttons.extend(self.controls.tabs.clone());

            // General tab
            self.controls.path_edit = self.ctrl(
                "EDIT",
                "",
                edit_style,
                edge,
                92,
                122,
                386,
                24,
                ID_PATH_EDIT,
                self.fonts.ui,
            );
            let browse = self.ctrl(
                "BUTTON",
                "Обзор…",
                btn_style,
                0,
                486,
                120,
                88,
                28,
                ID_BROWSE,
                self.fonts.ui,
            );
            let load = self.ctrl(
                "BUTTON",
                "Загрузить",
                btn_style,
                0,
                580,
                120,
                88,
                28,
                ID_LOAD,
                self.fonts.ui,
            );
            self.controls.token_combo = self.ctrl(
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP,
                edge,
                90,
                222,
                360,
                160,
                ID_TOKEN_COMBO,
                self.fonts.ui,
            );
            self.controls.mech_edit = self.ctrl(
                "EDIT",
                "",
                ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_TABSTOP,
                edge,
                28,
                462,
                684,
                112,
                ID_MECH_EDIT,
                self.fonts.mono,
            );
            self.controls.general = vec![
                self.controls.path_edit,
                browse,
                load,
                self.controls.token_combo,
                self.controls.mech_edit,
            ];
            self.controls.buttons.push(browse);
            self.controls.buttons.push(load);

            // Operations tab
            let check = self.ctrl(
                "BUTTON",
                "Проверить",
                btn_style,
                0,
                612,
                114,
                96,
                28,
                ID_CHECK_TOKEN,
                self.fonts.ui,
            );
            let view = self.ctrl(
                "BUTTON",
                "Посмотреть сертификаты",
                btn_style,
                0,
                28,
                200,
                190,
                28,
                ID_VIEW_CERTS,
                self.fonts.ui,
            );
            self.controls.btn_export = self.ctrl(
                "BUTTON",
                "Экспортировать сертификат…",
                btn_style,
                0,
                226,
                200,
                196,
                28,
                ID_EXPORT_CERT,
                self.fonts.ui,
            );
            self.controls.cert_list = self.ctrl(
                "LISTBOX",
                "",
                LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP,
                edge,
                28,
                234,
                684,
                76,
                ID_CERT_LIST,
                self.fonts.ui,
            );
            self.controls.cert_id_edit = self.ctrl(
                "EDIT",
                "",
                edit_style,
                edge,
                92,
                430,
                120,
                24,
                ID_CERT_ID,
                self.fonts.ui,
            );
            self.controls.cert_label_edit = self.ctrl(
                "EDIT",
                "",
                edit_style,
                edge,
                282,
                430,
                180,
                24,
                ID_CERT_LABEL,
                self.fonts.ui,
            );
            let import = self.ctrl(
                "BUTTON",
                "Установить сертификат…",
                btn_style,
                0,
                478,
                428,
                222,
                28,
                ID_IMPORT_CERT,
                self.fonts.ui,
            );
            self.controls.pin_edit = self.ctrl(
                "EDIT",
                "",
                edit_style | ES_PASSWORD,
                edge,
                70,
                536,
                180,
                24,
                ID_PIN_EDIT,
                self.fonts.ui,
            );
            let verify = self.ctrl(
                "BUTTON",
                "Проверить PIN",
                btn_style,
                0,
                262,
                534,
                128,
                28,
                ID_VERIFY_PIN,
                self.fonts.ui,
            );
            let change = self.ctrl(
                "BUTTON",
                "Сменить PIN…",
                btn_style,
                0,
                398,
                534,
                128,
                28,
                ID_CHANGE_PIN,
                self.fonts.ui,
            );
            self.controls.ops = vec![
                check,
                view,
                self.controls.btn_export,
                self.controls.cert_list,
                self.controls.cert_id_edit,
                self.controls.cert_label_edit,
                import,
                self.controls.pin_edit,
                verify,
                change,
            ];
            self.controls.buttons.extend([
                check,
                view,
                self.controls.btn_export,
                import,
                verify,
                change,
            ]);

            // CryptoPro containers tab
            self.controls.cp_source = self.ctrl(
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP,
                edge,
                96,
                124,
                140,
                140,
                ID_CP_SOURCE,
                self.fonts.ui,
            );
            add_combo_item(self.controls.cp_source, "Диск");
            add_combo_item(self.controls.cp_source, "Реестр");
            add_combo_item(self.controls.cp_source, "Токен");
            add_combo_item(self.controls.cp_source, "Windows");
            SendMessageW(self.controls.cp_source, CB_SETCURSEL, 0, 0);
            let cp_refresh = self.ctrl(
                "BUTTON",
                "Обновить",
                btn_style,
                0,
                244,
                122,
                96,
                28,
                ID_CP_REFRESH,
                self.fonts.ui,
            );
            let cp_folder = self.ctrl(
                "BUTTON",
                "Папка…",
                btn_style,
                0,
                348,
                122,
                92,
                28,
                ID_CP_FOLDER,
                self.fonts.ui,
            );
            self.controls.cp_pin_edit = self.ctrl(
                "EDIT",
                "",
                edit_style | ES_PASSWORD,
                edge,
                528,
                124,
                100,
                24,
                ID_CP_PIN,
                self.fonts.ui,
            );
            self.controls.cp_list = self.ctrl(
                "LISTBOX",
                "",
                LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP,
                edge,
                28,
                204,
                684,
                124,
                ID_CP_LIST,
                self.fonts.ui,
            );
            self.controls.btn_cp_export = self.ctrl(
                "BUTTON",
                "Экспортировать сертификат…",
                btn_style,
                0,
                28,
                528,
                222,
                28,
                ID_CP_EXPORT,
                self.fonts.ui,
            );
            self.controls.btn_cp_sign = self.ctrl(
                "BUTTON",
                "Подписать документ…",
                btn_style,
                0,
                258,
                528,
                190,
                28,
                ID_CP_SIGN,
                self.fonts.ui,
            );
            self.controls.cp_detached = self.ctrl(
                "BUTTON",
                "Отсоединённая подпись",
                btn_style,
                0,
                462,
                528,
                240,
                28,
                ID_CP_DETACHED,
                self.fonts.ui,
            );
            self.controls.cp = vec![
                self.controls.cp_source,
                cp_refresh,
                cp_folder,
                self.controls.cp_pin_edit,
                self.controls.cp_list,
                self.controls.btn_cp_export,
                self.controls.btn_cp_sign,
                self.controls.cp_detached,
            ];
            self.controls.buttons.extend([
                cp_refresh,
                cp_folder,
                self.controls.btn_cp_export,
                self.controls.btn_cp_sign,
                self.controls.cp_detached,
            ]);
            EnableWindow(self.controls.btn_cp_export, 0);
            EnableWindow(self.controls.btn_cp_sign, 0);

            // Modal PIN-change controls
            self.controls.pin_old_edit = self.ctrl(
                "EDIT",
                "",
                edit_style | ES_PASSWORD,
                edge,
                330,
                212,
                220,
                24,
                ID_PIN_OLD,
                self.fonts.ui,
            );
            self.controls.pin_new_edit = self.ctrl(
                "EDIT",
                "",
                edit_style | ES_PASSWORD,
                edge,
                330,
                248,
                220,
                24,
                ID_PIN_NEW,
                self.fonts.ui,
            );
            self.controls.pin_new2_edit = self.ctrl(
                "EDIT",
                "",
                edit_style | ES_PASSWORD,
                edge,
                330,
                284,
                220,
                24,
                ID_PIN_NEW2,
                self.fonts.ui,
            );
            let ok = self.ctrl(
                "BUTTON",
                "Сменить",
                btn_style,
                0,
                280,
                348,
                120,
                28,
                ID_PIN_OK,
                self.fonts.ui,
            );
            let cancel = self.ctrl(
                "BUTTON",
                "Отмена",
                btn_style,
                0,
                410,
                348,
                120,
                28,
                ID_PIN_CANCEL,
                self.fonts.ui,
            );
            self.controls.modal = vec![
                self.controls.pin_old_edit,
                self.controls.pin_new_edit,
                self.controls.pin_new2_edit,
                ok,
                cancel,
            ];
            self.controls.buttons.push(ok);
            self.controls.buttons.push(cancel);
            EnableWindow(self.controls.btn_export, 0);
        }

        unsafe fn update_visibility(&self) {
            let show_general = !self.modal_pin && self.tab == Tab::General;
            let show_ops = !self.modal_pin && self.tab == Tab::Operations;
            let show_cp = !self.modal_pin && self.tab == Tab::CryptoPro;
            for &h in &self.controls.general {
                let visible = if h == self.controls.token_combo {
                    show_general && !self.token_slot_ids.is_empty()
                } else {
                    show_general
                };
                ShowWindow(h, if visible { SW_SHOW } else { SW_HIDE });
            }
            for &h in &self.controls.ops {
                ShowWindow(h, if show_ops { SW_SHOW } else { SW_HIDE });
            }
            for &h in &self.controls.cp {
                let visible = if h == self.controls.cp_pin_edit {
                    show_cp && (self.cp_source == 2 || self.cp_source == 3)
                } else {
                    show_cp
                };
                ShowWindow(h, if visible { SW_SHOW } else { SW_HIDE });
            }
            for &h in &self.controls.tabs {
                ShowWindow(h, if self.modal_pin { SW_HIDE } else { SW_SHOW });
            }
            for &h in &self.controls.modal {
                ShowWindow(h, if self.modal_pin { SW_SHOW } else { SW_HIDE });
            }
        }

        unsafe fn invalidate(&self) {
            InvalidateRect(self.hwnd, null_mut(), 0);
            for &b in &self.controls.buttons {
                InvalidateRect(b, null_mut(), 1);
            }
        }

        fn set_status(&mut self, kind: MsgKind, msg: impl Into<String>) {
            self.status = Some((kind, msg.into()));
            self.status_tab = self.tab;
        }

        fn selected_slot_info(&self) -> Option<SlotInfo> {
            let snap = self.snapshot.as_ref()?;
            let id = self.selected_slot?;
            snap.slots.iter().find(|s| s.id == id).cloned()
        }

        fn cp_current(&self) -> Option<&StoreEntry> {
            self.cp_selected.and_then(|i| self.cp_entries.get(i))
        }

        unsafe fn cp_refresh(&mut self) {
            let carrier = match self.cp_source {
                0 => cpstore::Carrier::Disk,
                1 => cpstore::Carrier::Registry,
                2 => cpstore::Carrier::Token,
                _ => cpstore::Carrier::Windows,
            };
            let pin = get_text(self.controls.cp_pin_edit);
            let pin_opt = if pin.is_empty() {
                None
            } else {
                Some(pin.as_str())
            };
            let res = cpstore::scan_carrier(carrier, &self.cp_custom_dirs, pin_opt);
            SendMessageW(self.controls.cp_list, LB_RESETCONTENT, 0, 0);
            self.cp_entries.clear();
            self.cp_selected = None;
            EnableWindow(self.controls.btn_cp_export, 0);
            EnableWindow(self.controls.btn_cp_sign, 0);
            self.cp_loaded = Some(carrier);
            match res {
                Ok(entries) => {
                    let n = entries.len();
                    for e in &entries {
                        let subject = e
                            .info
                            .certificate
                            .as_ref()
                            .map(cert_short_name)
                            .unwrap_or_else(|| "нет сертификата".to_string());
                        let line = format!("{}  —  {}", e.info.name, subject);
                        add_list_item(self.controls.cp_list, &line);
                    }
                    self.cp_entries = entries;
                    if n > 0 {
                        SendMessageW(self.controls.cp_list, LB_SETCURSEL, 0, 0);
                        self.cp_selected = Some(0);
                        let has_cert = self.cp_entries[0].info.certificate.is_some();
                        let signable = cp_signable(&self.cp_entries[0]);
                        EnableWindow(self.controls.btn_cp_export, if has_cert { 1 } else { 0 });
                        EnableWindow(self.controls.btn_cp_sign, if signable { 1 } else { 0 });
                    } else {
                        EnableWindow(self.controls.btn_cp_export, 0);
                        EnableWindow(self.controls.btn_cp_sign, 0);
                    }
                    if carrier == cpstore::Carrier::Disk
                        && n == 0
                        && self.cp_custom_dirs.is_empty()
                    {
                        self.set_status(
                            MsgKind::Info,
                            "Диск: контейнеры не найдены; нажмите «Папка…» и укажите папку с контейнерами",
                        );
                    } else if carrier == cpstore::Carrier::Registry && n == 0 {
                        self.set_status(
                            MsgKind::Info,
                            "Реестр: контейнеры не найдены (ветка Crypto Pro\\Settings\\Users\\<SID>\\Keys)",
                        );
                    } else if carrier == cpstore::Carrier::Token
                        && self.cp_entries.iter().any(|e| e.key_error.is_some())
                    {
                        self.set_status(
                            MsgKind::Info,
                            format!(
                                "Токен: найдено контейнеров: {}; для ключей укажите PIN токена и нажмите «Обновить»",
                                n
                            ),
                        );
                    } else if carrier == cpstore::Carrier::Windows {
                        let signable = self.cp_entries.iter().filter(|e| cp_signable(e)).count();
                        if n == 0 {
                            self.set_status(
                                MsgKind::Info,
                                "Windows: сертификаты не найдены в хранилище «Личное»",
                            );
                        } else {
                            self.set_status(
                                MsgKind::Ok,
                                format!(
                                    "Windows: сертификатов: {}; доступно для подписи: {}",
                                    n, signable
                                ),
                            );
                        }
                    } else {
                        self.set_status(
                            MsgKind::Ok,
                            format!("{}: найдено контейнеров: {}", carrier.label(), n),
                        );
                    }
                }
                Err(e) => self.set_status(MsgKind::Err, e),
            }
        }

        unsafe fn reload_module(&mut self) {
            let path = get_text(self.controls.path_edit).trim().to_string();
            self.module_path = path.clone();
            if path.is_empty() {
                self.set_status(
                    MsgKind::Info,
                    "Укажите путь к DLL PKCS#11 или нажмите «Обзор…»",
                );
                return;
            }
            let loaded = (|| -> Result<(ModuleInfo, Vec<SlotInfo>), String> {
                let module = Module::load(Path::new(&path))?;
                let info = module.info()?;
                let slots = module.slots(true)?;
                Ok((info, slots))
            })();
            match loaded {
                Ok((info, slots)) => {
                    let token_slots: Vec<&SlotInfo> =
                        slots.iter().filter(|s| s.token.is_some()).collect();
                    SendMessageW(self.controls.token_combo, CB_RESETCONTENT, 0, 0);
                    self.token_slot_ids.clear();
                    for s in &token_slots {
                        let label = format!(
                            "Слот {}: {} ({})",
                            s.id,
                            s.token.as_ref().map(|t| t.label.as_str()).unwrap_or(""),
                            s.token.as_ref().map(|t| t.serial.as_str()).unwrap_or("")
                        );
                        add_combo_item(self.controls.token_combo, &label);
                        self.token_slot_ids.push(s.id);
                    }
                    if !self.token_slot_ids.is_empty() {
                        SendMessageW(self.controls.token_combo, CB_SETCURSEL, 0, 0);
                        self.selected_slot = Some(self.token_slot_ids[0]);
                    } else {
                        self.selected_slot = slots.first().map(|s| s.id);
                    }
                    let mech_text = slots
                        .iter()
                        .find(|s| Some(s.id) == self.selected_slot)
                        .map(mechanisms_text)
                        .unwrap_or_default();
                    set_text(self.controls.mech_edit, &mech_text);
                    let token_count = token_slots.len();
                    self.snapshot = Some(ModuleSnapshot { info, slots });
                    self.certs.clear();
                    self.selected_cert = None;
                    self.certs_loaded = false;
                    SendMessageW(self.controls.cert_list, LB_RESETCONTENT, 0, 0);
                    EnableWindow(self.controls.btn_export, 0);
                    self.set_status(
                        MsgKind::Ok,
                        format!("Модуль загружен; найдено токенов: {}", token_count),
                    );
                }
                Err(e) => {
                    self.snapshot = None;
                    self.token_slot_ids.clear();
                    self.selected_slot = None;
                    SendMessageW(self.controls.token_combo, CB_RESETCONTENT, 0, 0);
                    set_text(self.controls.mech_edit, "");
                    self.set_status(MsgKind::Err, e);
                }
            }
        }

        unsafe fn update_mechanisms_text(&mut self) {
            let text = self
                .selected_slot_info()
                .map(|slot| mechanisms_text(&slot))
                .unwrap_or_default();
            set_text(self.controls.mech_edit, &text);
        }

        unsafe fn load_certificates(&mut self) {
            let path = self.module_path.trim().to_string();
            let Some(slot) = self.selected_slot else {
                self.set_status(MsgKind::Err, "Токен не выбран");
                return;
            };
            let pin = get_text(self.controls.pin_edit);
            let result = (|| -> Result<Vec<TokenCertificate>, String> {
                let module = Module::load(Path::new(&path))?;
                let mut session = module.open_session(slot, true)?;
                if !pin.is_empty() {
                    session.login_user(&pin)?;
                }
                session.list_certificates()
            })();
            SendMessageW(self.controls.cert_list, LB_RESETCONTENT, 0, 0);
            match result {
                Ok(certs) => {
                    let n = certs.len();
                    self.certs = certs;
                    self.certs_loaded = true;
                    for (i, c) in self.certs.iter().enumerate() {
                        let id_hex = if c.id.is_empty() {
                            "—".to_string()
                        } else {
                            hex::encode_upper(&c.id)
                        };
                        let subject = c
                            .certificate
                            .as_ref()
                            .map(|cert| cert.subject.to_string_ldap())
                            .unwrap_or_else(|| "(не X.509)".to_string());
                        let line = format!(
                            "ID: {}   {}   {}",
                            id_hex,
                            if c.label.is_empty() { "—" } else { &c.label },
                            subject
                        );
                        add_list_item(self.controls.cert_list, &line);
                        let _ = i;
                    }
                    if n > 0 {
                        SendMessageW(self.controls.cert_list, LB_SETCURSEL, 0, 0);
                        self.selected_cert = Some(0);
                        EnableWindow(self.controls.btn_export, 1);
                    } else {
                        self.selected_cert = None;
                        EnableWindow(self.controls.btn_export, 0);
                    }
                    self.set_status(MsgKind::Ok, format!("Сертификатов на токене: {}", n));
                }
                Err(e) => {
                    self.certs.clear();
                    self.selected_cert = None;
                    self.certs_loaded = false;
                    EnableWindow(self.controls.btn_export, 0);
                    self.set_status(MsgKind::Err, e);
                }
            }
        }

        unsafe fn verify_pin(&mut self) {
            let path = self.module_path.trim().to_string();
            let Some(slot) = self.selected_slot else {
                self.pin_status = Some((MsgKind::Err, "Токен не выбран".into()));
                return;
            };
            let pin = get_text(self.controls.pin_edit);
            let result = (|| -> Result<(), String> {
                let module = Module::load(Path::new(&path))?;
                let mut session = module.open_session(slot, true)?;
                session.login_user(&pin)?;
                session.logout()?;
                Ok(())
            })();
            self.pin_status = Some(match result {
                Ok(()) => (MsgKind::Ok, "PIN верный".into()),
                Err(e) => (MsgKind::Err, e),
            });
        }

        unsafe fn change_pin_apply(&mut self) {
            let old = get_text(self.controls.pin_old_edit);
            let new = get_text(self.controls.pin_new_edit);
            let new2 = get_text(self.controls.pin_new2_edit);
            if new.is_empty() {
                self.pin_dialog_status = Some((MsgKind::Err, "Новый PIN не может быть пустым".into()));
                return;
            }
            if new != new2 {
                self.pin_dialog_status =
                    Some((MsgKind::Err, "Новые PIN-коды не совпадают".into()));
                return;
            }
            let path = self.module_path.trim().to_string();
            let Some(slot) = self.selected_slot else {
                self.pin_dialog_status = Some((MsgKind::Err, "Токен не выбран".into()));
                return;
            };
            let result = (|| -> Result<(), String> {
                let module = Module::load(Path::new(&path))?;
                let session = module.open_session(slot, false)?;
                session.set_pin(&old, &new)
            })();
            match result {
                Ok(()) => {
                    self.modal_pin = false;
                    self.pin_dialog_status = None;
                    self.pin_status = Some((MsgKind::Ok, "PIN изменён".into()));
                    set_text(self.controls.pin_edit, &new);
                    set_text(self.controls.pin_old_edit, "");
                    set_text(self.controls.pin_new_edit, "");
                    set_text(self.controls.pin_new2_edit, "");
                    self.set_status(MsgKind::Ok, "PIN изменён");
                }
                Err(e) => {
                    self.pin_dialog_status = Some((MsgKind::Err, e));
                }
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Action {
        Browse,
        Load,
        CheckToken,
        ViewCerts,
        ExportCert,
        ImportCert,
        VerifyPin,
        ChangePin,
        PinOk,
        PinCancel,
        TabGeneral,
        TabOps,
        TabCp,
        ComboSel,
        CertSel,
        CpRefresh,
        CpFolder,
        CpSourceChange,
        CpListSel,
        CpExport,
        CpSign,
        CpToggleDetached,
    }

    fn command_action(id: usize, code: u16) -> Option<Action> {
        if code == 0 {
            return match id {
                ID_BROWSE => Some(Action::Browse),
                ID_LOAD => Some(Action::Load),
                ID_CHECK_TOKEN => Some(Action::CheckToken),
                ID_VIEW_CERTS => Some(Action::ViewCerts),
                ID_EXPORT_CERT => Some(Action::ExportCert),
                ID_IMPORT_CERT => Some(Action::ImportCert),
                ID_VERIFY_PIN => Some(Action::VerifyPin),
                ID_CHANGE_PIN => Some(Action::ChangePin),
                ID_PIN_OK => Some(Action::PinOk),
                ID_PIN_CANCEL => Some(Action::PinCancel),
                ID_TAB_GENERAL => Some(Action::TabGeneral),
                ID_TAB_OPS => Some(Action::TabOps),
                ID_TAB_CP => Some(Action::TabCp),
                ID_CP_REFRESH => Some(Action::CpRefresh),
                ID_CP_FOLDER => Some(Action::CpFolder),
                ID_CP_EXPORT => Some(Action::CpExport),
                ID_CP_SIGN => Some(Action::CpSign),
                ID_CP_DETACHED => Some(Action::CpToggleDetached),
                _ => None,
            };
        }
        if code == 1 {
            return match id {
                ID_TOKEN_COMBO => Some(Action::ComboSel),
                ID_CERT_LIST => Some(Action::CertSel),
                ID_CP_SOURCE => Some(Action::CpSourceChange),
                ID_CP_LIST => Some(Action::CpListSel),
                _ => None,
            };
        }
        None
    }

    unsafe fn process_action(hwnd: HWND, action: Action) {
        match action {
            Action::Browse => {
                if let Some(path) = open_file_dialog(
                    hwnd,
                    "Выберите модуль PKCS#11",
                    &[
                        ("Библиотека PKCS#11", "*.dll;*.so;*.dylib"),
                        ("Все файлы", "*.*"),
                    ],
                ) {
                    take_state(|st| {
                        set_text(st.controls.path_edit, &path);
                        st.reload_module();
                        st.update_visibility();
                        st.invalidate();
                    });
                }
            }
            Action::Load | Action::CheckToken => {
                take_state(|st| {
                    st.reload_module();
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::TabGeneral => {
                take_state(|st| {
                    st.tab = Tab::General;
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::TabOps => {
                take_state(|st| {
                    st.tab = Tab::Operations;
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::TabCp => {
                take_state(|st| {
                    st.tab = Tab::CryptoPro;
                    let carrier = match st.cp_source {
                        0 => cpstore::Carrier::Disk,
                        1 => cpstore::Carrier::Registry,
                        _ => cpstore::Carrier::Token,
                    };
                    if st.cp_loaded != Some(carrier) {
                        st.cp_refresh();
                    }
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::ComboSel => {
                take_state(|st| {
                    let sel = SendMessageW(st.controls.token_combo, CB_GETCURSEL, 0, 0);
                    if sel >= 0 && (sel as usize) < st.token_slot_ids.len() {
                        st.selected_slot = Some(st.token_slot_ids[sel as usize]);
                        st.certs.clear();
                        st.selected_cert = None;
                        st.certs_loaded = false;
                        SendMessageW(st.controls.cert_list, LB_RESETCONTENT, 0, 0);
                        EnableWindow(st.controls.btn_export, 0);
                        st.update_mechanisms_text();
                        st.invalidate();
                    }
                });
            }
            Action::ViewCerts => {
                take_state(|st| {
                    st.load_certificates();
                    st.invalidate();
                });
            }
            Action::CertSel => {
                take_state(|st| {
                    let sel = SendMessageW(st.controls.cert_list, LB_GETCURSEL, 0, 0);
                    if sel >= 0 {
                        st.selected_cert = Some(sel as usize);
                    } else {
                        st.selected_cert = None;
                    }
                    EnableWindow(
                        st.controls.btn_export,
                        if st.selected_cert.is_some() { 1 } else { 0 },
                    );
                    st.invalidate();
                });
            }
            Action::ExportCert => {
                let cert = take_state(|st| {
                    st.selected_cert.and_then(|i| st.certs.get(i).cloned())
                })
                .flatten();
                let Some(cert) = cert else {
                    take_state(|st| {
                        st.set_status(MsgKind::Err, "Выберите сертификат в списке");
                        st.invalidate();
                    });
                    return;
                };
                let stem = if !cert.label.is_empty() {
                    cert.label
                        .chars()
                        .map(|c| {
                            if c.is_alphanumeric() || c == '-' || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect::<String>()
                } else if !cert.id.is_empty() {
                    format!("cert-{}", hex::encode(&cert.id))
                } else {
                    "certificate".to_string()
                };
                let Some(path) = save_file_dialog(
                    hwnd,
                    "Сохранить сертификат",
                    &[("Сертификат PEM", "*.pem"), ("Сертификат DER", "*.der")],
                    &format!("{}.pem", stem),
                    "pem",
                ) else {
                    return;
                };
                let is_der = path
                    .to_ascii_lowercase()
                    .ends_with(".der");
                let bytes = if is_der {
                    cert.der.clone()
                } else {
                    crate::pem::encode("CERTIFICATE", &cert.der).into_bytes()
                };
                let res = std::fs::write(&path, &bytes);
                take_state(|st| {
                    match res {
                        Ok(()) => st.set_status(
                            MsgKind::Ok,
                            format!("Сертификат сохранён: {}", path),
                        ),
                        Err(e) => st.set_status(
                            MsgKind::Err,
                            format!("Не удалось сохранить {}: {}", path, e),
                        ),
                    }
                    st.invalidate();
                });
            }
            Action::ImportCert => {
                let Some(file) = open_file_dialog(
                    hwnd,
                    "Выберите сертификат",
                    &[
                        ("Сертификат X.509", "*.pem;*.crt;*.cer;*.der"),
                        ("Все файлы", "*.*"),
                    ],
                ) else {
                    return;
                };
                let Some((module_path, slot, pin, id_text, label_text)) = take_state(|st| {
                    (
                        st.module_path.trim().to_string(),
                        st.selected_slot,
                        get_text(st.controls.pin_edit),
                        get_text(st.controls.cert_id_edit),
                        get_text(st.controls.cert_label_edit),
                    )
                }) else {
                    return;
                };
                let result = (|| -> Result<pkcs11::CkObjectHandle, String> {
                    let Some(slot) = slot else {
                        return Err("Токен не выбран".into());
                    };
                    if module_path.is_empty() {
                        return Err("Модуль PKCS#11 не загружен".into());
                    }
                    let raw = std::fs::read(&file)
                        .map_err(|e| format!("Не удалось прочитать {}: {}", file, e))?;
                    let der = crate::pem::der_or_pem(&raw)?;
                    let cert = crate::x509::Certificate::from_der(&der)?;
                    let id = if id_text.trim().is_empty() {
                        None
                    } else {
                        let clean: String = id_text
                            .chars()
                            .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
                            .collect();
                        Some(hex::decode(&clean).map_err(|e| format!("Неверный ID (hex): {}", e))?)
                    };
                    let label = if label_text.trim().is_empty() {
                        None
                    } else {
                        Some(label_text.trim())
                    };
                    let module = Module::load(Path::new(&module_path))?;
                    module.import_certificate(slot, &pin, &cert, &der, id.as_deref(), label)
                })();
                take_state(|st| {
                    match result {
                        Ok(handle) => {
                            if st.certs_loaded {
                                st.load_certificates();
                            }
                            st.set_status(
                                MsgKind::Ok,
                                format!("Сертификат установлен на токен (объект {})", handle),
                            );
                        }
                        Err(e) => st.set_status(MsgKind::Err, e),
                    }
                    st.invalidate();
                });
            }
            Action::VerifyPin => {
                take_state(|st| {
                    st.verify_pin();
                    st.invalidate();
                });
            }
            Action::ChangePin => {
                take_state(|st| {
                    st.modal_pin = true;
                    st.pin_dialog_status = None;
                    set_text(st.controls.pin_old_edit, "");
                    set_text(st.controls.pin_new_edit, "");
                    set_text(st.controls.pin_new2_edit, "");
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::PinOk => {
                take_state(|st| {
                    st.change_pin_apply();
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::PinCancel => {
                take_state(|st| {
                    st.modal_pin = false;
                    st.pin_dialog_status = None;
                    set_text(st.controls.pin_old_edit, "");
                    set_text(st.controls.pin_new_edit, "");
                    set_text(st.controls.pin_new2_edit, "");
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::CpSourceChange => {
                take_state(|st| {
                    let sel = SendMessageW(st.controls.cp_source, CB_GETCURSEL, 0, 0);
                    if sel >= 0 {
                        st.cp_source = sel as usize;
                    }
                    st.cp_refresh();
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::CpRefresh => {
                take_state(|st| {
                    st.cp_refresh();
                    st.update_visibility();
                    st.invalidate();
                });
            }
            Action::CpFolder => {
                if let Some(path) = pick_folder_dialog(hwnd, "Выберите папку с контейнерами КриптоПро") {
                    take_state(|st| {
                        let pb = std::path::PathBuf::from(&path);
                        if !st.cp_custom_dirs.contains(&pb) {
                            st.cp_custom_dirs.push(pb);
                        }
                        st.cp_source = 0;
                        SendMessageW(st.controls.cp_source, CB_SETCURSEL, 0, 0);
                        st.cp_refresh();
                        st.update_visibility();
                        st.invalidate();
                    });
                }
            }
            Action::CpListSel => {
                take_state(|st| {
                    let sel = SendMessageW(st.controls.cp_list, LB_GETCURSEL, 0, 0);
                    if sel >= 0 && (sel as usize) < st.cp_entries.len() {
                        st.cp_selected = Some(sel as usize);
                    } else {
                        st.cp_selected = None;
                    }
                    let has_cert = st
                        .cp_current()
                        .map(|e| e.info.certificate.is_some())
                        .unwrap_or(false);
                    let signable = st.cp_current().map(cp_signable).unwrap_or(false);
                    EnableWindow(st.controls.btn_cp_export, if has_cert { 1 } else { 0 });
                    EnableWindow(st.controls.btn_cp_sign, if signable { 1 } else { 0 });
                    st.invalidate();
                });
            }
            Action::CpExport => {
                let entry = take_state(|st| st.cp_current().cloned()).flatten();
                let Some(entry) = entry else {
                    take_state(|st| {
                        st.set_status(MsgKind::Err, "Выберите контейнер в списке");
                        st.invalidate();
                    });
                    return;
                };
                let Some(der) = entry.info.cert_der.clone() else {
                    take_state(|st| {
                        st.set_status(MsgKind::Err, "В контейнере нет сертификата X.509");
                        st.invalidate();
                    });
                    return;
                };
                let stem: String = entry
                    .info
                    .name
                    .chars()
                    .map(|c| {
                        if c.is_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .take(48)
                    .collect();
                let default_name = format!("{}.pem", if stem.is_empty() { "cert" } else { &stem });
                let Some(path) = save_file_dialog(
                    hwnd,
                    "Сохранить сертификат",
                    &[("Сертификат PEM", "*.pem"), ("Сертификат DER", "*.der")],
                    &default_name,
                    "pem",
                ) else {
                    return;
                };
                let is_der = path.to_ascii_lowercase().ends_with(".der");
                let bytes = if is_der {
                    der
                } else {
                    crate::pem::encode("CERTIFICATE", &der).into_bytes()
                };
                let res = std::fs::write(&path, &bytes);
                take_state(|st| {
                    match res {
                        Ok(()) => st.set_status(
                            MsgKind::Ok,
                            format!("Сертификат сохранён: {}", path),
                        ),
                        Err(e) => st.set_status(
                            MsgKind::Err,
                            format!("Не удалось сохранить {}: {}", path, e),
                        ),
                    }
                    st.invalidate();
                });
            }
            Action::CpToggleDetached => {
                take_state(|st| {
                    st.cp_detached = !st.cp_detached;
                    st.invalidate();
                });
            }
            Action::CpSign => {
                let picked = take_state(|st| st.cp_current().cloned().map(|e| (e, st.cp_detached)))
                    .flatten();
                let Some((entry, detached)) = picked else {
                    take_state(|st| {
                        st.set_status(MsgKind::Err, "Выберите контейнер в списке");
                        st.invalidate();
                    });
                    return;
                };
                if let Some(err) = &entry.key_error {
                    take_state(|st| {
                        st.set_status(
                            MsgKind::Err,
                            format!("Ключ контейнера недоступен: {} (введите PIN и нажмите «Обновить»)", err),
                        );
                        st.invalidate();
                    });
                    return;
                }
                if entry.raw.masks.is_empty() || entry.raw.primary.is_empty() {
                    take_state(|st| {
                        st.set_status(MsgKind::Err, "Ключевые файлы контейнера не прочитаны");
                        st.invalidate();
                    });
                    return;
                }
                if entry.info.certificate.is_none() {
                    take_state(|st| {
                        st.set_status(MsgKind::Err, "В контейнере нет сертификата для подписи");
                        st.invalidate();
                    });
                    return;
                }
                let Some(input) = open_file_dialog(
                    hwnd,
                    "Выберите документ для подписи",
                    &[("Все файлы", "*.*")],
                ) else {
                    return;
                };
                let fname = Path::new(&input)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "document".to_string());
                let default_out = format!("{}.sig", fname);
                let Some(output) = save_file_dialog(
                    hwnd,
                    "Сохранить подпись",
                    &[("Подпись CMS", "*.sig"), ("Все файлы", "*.*")],
                    &default_out,
                    "sig",
                ) else {
                    return;
                };
                let result = (|| -> Result<(String, String), String> {
                    let info = entry.raw.info()?;
                    let cert = info
                        .certificate
                        .clone()
                        .ok_or_else(|| "в контейнере нет сертификата".to_string())?;
                    let key = entry.raw.decrypt_private_key("")?;
                    if cert.public_key != key.public_key() {
                        return Err("открытый ключ контейнера не совпадает с сертификатом".into());
                    }
                    let data = std::fs::read(&input)
                        .map_err(|e| format!("Не удалось прочитать {}: {}", input, e))?;
                    let opts = crate::cms::SignOptions {
                        detached,
                        include_cert: true,
                        no_attrs: false,
                        include_signing_time: true,
                        include_signing_cert_v2: true,
                        cades_strict: false,
                        signing_time: None,
                    };
                    let sig = crate::cms::sign(&key, &cert, &data, &opts)?;
                    std::fs::write(&output, &sig)
                        .map_err(|e| format!("Не удалось сохранить {}: {}", output, e))?;
                    Ok((cert.subject.to_string_ldap(), format!(
                        "Подпись создана: {} ({})",
                        output,
                        if detached { "отсоединённая" } else { "вложенная" }
                    )))
                })();
                take_state(|st| {
                    match result {
                        Ok((_subject, msg)) => st.set_status(MsgKind::Ok, msg),
                        Err(e) => st.set_status(MsgKind::Err, e),
                    }
                    st.invalidate();
                });
            }
        }
    }

    unsafe fn text_draw(
        hdc: HDC,
        st: &AppState,
        text: &str,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        font: HFONT,
        color: COLORREF,
        flags: UINT,
    ) {
        let old = SelectObject(hdc, font as HGDIOBJ);
        SetTextColor(hdc, color);
        SetBkMode(hdc, 1); // TRANSPARENT
        let mut rect = RECT {
            left: px(st.dpi, x),
            top: px(st.dpi, y),
            right: px(st.dpi, x + w),
            bottom: px(st.dpi, y + h),
        };
        let wt = wide(text);
        DrawTextW(
            hdc,
            wt.as_ptr(),
            (wt.len() - 1) as INT,
            &mut rect,
            flags | DT_NOPREFIX,
        );
        SelectObject(hdc, old);
    }

    unsafe fn fill_color(hdc: HDC, dpi: i32, x: i32, y: i32, w: i32, h: i32, color: COLORREF) {
        let brush = CreateSolidBrush(color);
        let rect = RECT {
            left: px(dpi, x),
            top: px(dpi, y),
            right: px(dpi, x + w),
            bottom: px(dpi, y + h),
        };
        FillRect(hdc, &rect, brush);
        DeleteObject(brush as HGDIOBJ);
    }

    unsafe fn paint_group(hdc: HDC, st: &AppState, x: i32, y: i32, w: i32, h: i32, title: &str) {
        let brush = CreateSolidBrush(C_WHITE);
        let pen = CreatePen(0, 1, C_BORDER);
        let old_brush = SelectObject(hdc, brush as HGDIOBJ);
        let old_pen = SelectObject(hdc, pen as HGDIOBJ);
        RoundRect(
            hdc,
            px(st.dpi, x),
            px(st.dpi, y),
            px(st.dpi, x + w),
            px(st.dpi, y + h),
            px(st.dpi, 8),
            px(st.dpi, 8),
        );
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        DeleteObject(brush as HGDIOBJ);
        DeleteObject(pen as HGDIOBJ);
        text_draw(
            hdc,
            st,
            title,
            x + 14,
            y + 8,
            w - 28,
            20,
            st.fonts.group,
            C_GROUP_TITLE,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    unsafe fn paint_general(hdc: HDC, st: &AppState) {
        paint_group(hdc, st, 14, 86, 712, 92, "Модуль PKCS#11");
        let module_text = match &st.snapshot {
            Some(snap) => format!(
                "{} — {} (Cryptoki {})",
                snap.info.manufacturer, snap.info.description, snap.info.cryptoki_version
            ),
            None => "Модуль не загружен".to_string(),
        };
        text_draw(
            hdc,
            st,
            "Путь:",
            28,
            122,
            60,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        text_draw(
            hdc,
            st,
            &module_text,
            28,
            152,
            684,
            18,
            st.fonts.small,
            if st.snapshot.is_some() { C_MUTED } else { C_MUTED },
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        paint_group(hdc, st, 14, 188, 712, 232, "Токен");
        let tokens: Vec<&SlotInfo> = st
            .snapshot
            .as_ref()
            .map(|s| s.slots.iter().filter(|x| x.token.is_some()).collect())
            .unwrap_or_default();
        if tokens.is_empty() {
            text_draw(
                hdc,
                st,
                "Токен не найден. Проверьте модуль PKCS#11 и подключение токена.",
                28,
                226,
                684,
                40,
                st.fonts.ui,
                C_MUTED,
                DT_LEFT | DT_WORDBREAK,
            );
        } else {
            text_draw(
                hdc,
                st,
                "Токен:",
                28,
                222,
                58,
                24,
                st.fonts.ui,
                C_TEXT,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            if let Some(slot) = st
                .selected_slot_info()
                .filter(|s| s.token.is_some())
                .or_else(|| tokens.first().map(|s| (*s).clone()))
            {
                if let Some(t) = &slot.token {
                    let rows: [(&str, String); 6] = [
                        ("Название", if t.label.is_empty() { "—".into() } else { t.label.clone() }),
                        (
                            "Производитель",
                            if t.manufacturer.is_empty() { "—".into() } else { t.manufacturer.clone() },
                        ),
                        ("Модель", if t.model.is_empty() { "—".into() } else { t.model.clone() }),
                        ("Серийный номер", if t.serial.is_empty() { "—".into() } else { t.serial.clone() }),
                        (
                            "PIN",
                            format!("{}–{} символов", t.min_pin_len, t.max_pin_len),
                        ),
                        ("Механизмов", format!("{}", slot.mechanisms.len())),
                    ];
                    let mut y = 256;
                    for (label, value) in &rows {
                        text_draw(
                            hdc,
                            st,
                            label,
                            28,
                            y,
                            130,
                            20,
                            st.fonts.ui,
                            C_MUTED,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                        );
                        text_draw(
                            hdc,
                            st,
                            value,
                            160,
                            y,
                            550,
                            20,
                            st.fonts.ui,
                            C_TEXT,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        y += 20;
                    }
                    let flags_text = format!("Флаги: 0x{:x}  {}", t.flags, t.flags_text);
                    text_draw(
                        hdc,
                        st,
                        &flags_text,
                        28,
                        y + 2,
                        684,
                        34,
                        st.fonts.small,
                        C_MUTED,
                        DT_LEFT | DT_WORDBREAK,
                    );
                }
            }
        }

        paint_group(hdc, st, 14, 430, 712, 158, "Механизмы токена");
    }

    unsafe fn paint_operations(hdc: HDC, st: &AppState) {
        // Group 1: token
        paint_group(hdc, st, 14, 86, 712, 74, "Токен");
        let summary = match (&st.snapshot, st.selected_slot_info()) {
            (None, _) => "Модуль не загружен. Откройте вкладку «Общие» и выберите модуль PKCS#11."
                .to_string(),
            (Some(_), Some(slot)) => match &slot.token {
                Some(t) => format!(
                    "{} — {} {}, серийный номер {}",
                    t.label, t.manufacturer, t.model, t.serial
                ),
                None => "В выбранном слоте нет токена".to_string(),
            },
            _ => "Токен не выбран".to_string(),
        };
        text_draw(
            hdc,
            st,
            &summary,
            28,
            122,
            574,
            20,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Group 2: certificates
        paint_group(hdc, st, 14, 170, 712, 218, "Сертификаты PKCS#11");
        if let Some(i) = st.selected_cert {
            if let Some(c) = st.certs.get(i) {
                let mut lines = Vec::new();
                lines.push(format!(
                    "ID: {}    Метка: {}",
                    if c.id.is_empty() { "—".to_string() } else { hex::encode_upper(&c.id) },
                    if c.label.is_empty() { "—" } else { &c.label }
                ));
                if let Some(cert) = &c.certificate {
                    lines.push(format!("Субъект: {}", cert.subject.to_string_ldap()));
                    lines.push(format!("Издатель: {}", cert.issuer.to_string_ldap()));
                    lines.push(format!(
                        "Серийный номер: {}    Кривая: {}",
                        cert.serial_hex(),
                        cert.public_key.curve.short_name()
                    ));
                } else {
                    lines.push(format!("X.509: не разобран ({} байт DER)", c.der.len()));
                }
                let text = lines.join("\r\n");
                text_draw(
                    hdc,
                    st,
                    &text,
                    28,
                    318,
                    684,
                    66,
                    st.fonts.small,
                    C_TEXT,
                    DT_LEFT | DT_WORDBREAK,
                );
            }
        } else if !st.certs.is_empty() {
            text_draw(
                hdc,
                st,
                "Выберите сертификат в списке",
                28,
                318,
                684,
                20,
                st.fonts.small,
                C_MUTED,
                DT_LEFT | DT_SINGLELINE,
            );
        } else {
            let msg = if st.certs_loaded {
                "PKCS#11-сертификаты на токене не найдены.\r\nСертификаты контейнеров КриптоПро — на вкладке «КриптоПро»."
            } else {
                "Нажмите «Посмотреть сертификаты» (при необходимости укажите PIN ниже).\r\nСертификаты контейнеров КриптоПро — на вкладке «КриптоПро»."
            };
            text_draw(
                hdc,
                st,
                msg,
                28,
                318,
                684,
                44,
                st.fonts.small,
                C_MUTED,
                DT_LEFT | DT_WORDBREAK,
            );
        }

        // Group 3: install certificate
        paint_group(hdc, st, 14, 398, 712, 96, "Сертификат на токен");
        text_draw(
            hdc,
            st,
            "ID (hex):",
            28,
            434,
            60,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        text_draw(
            hdc,
            st,
            "Метка:",
            222,
            434,
            56,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        text_draw(
            hdc,
            st,
            "X.509 (PEM/DER) записывается на токен через C_CreateObject",
            28,
            466,
            440,
            18,
            st.fonts.small,
            C_MUTED,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Group 4: PIN
        paint_group(hdc, st, 14, 504, 712, 104, "PIN-код токена");
        text_draw(
            hdc,
            st,
            "PIN:",
            28,
            536,
            40,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        match &st.pin_status {
            Some((kind, msg)) => {
                let color = status_color(*kind);
                text_draw(
                    hdc,
                    st,
                    msg,
                    28,
                    574,
                    684,
                    24,
                    st.fonts.small,
                    color,
                    DT_LEFT | DT_WORDBREAK,
                );
            }
            None => {
                text_draw(
                    hdc,
                    st,
                    "PIN используется для входа на токен, просмотра закрытых объектов и смены PIN",
                    28,
                    574,
                    684,
                    24,
                    st.fonts.small,
                    C_MUTED,
                    DT_LEFT | DT_WORDBREAK,
                );
            }
        }
    }

    unsafe fn paint_cp(hdc: HDC, st: &AppState) {
        paint_group(hdc, st, 14, 86, 712, 76, "Контейнеры КриптоПро");
        text_draw(
            hdc,
            st,
            "Источник:",
            28,
            127,
            64,
            20,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        if st.cp_source == 2 || st.cp_source == 3 {
            text_draw(
                hdc,
                st,
                "PIN токена:",
                446,
                127,
                78,
                20,
                st.fonts.ui,
                C_TEXT,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        }
        paint_group(hdc, st, 14, 170, 712, 436, "Контейнер и сертификат");
        if let Some(e) = st.cp_current() {
            let mut lines = Vec::new();
            lines.push(format!("Контейнер: {}", e.info.name));
            lines.push(format!("Источник: {}", e.location));
            if let Some(cert) = &e.info.certificate {
                lines.push(format!("Субъект: {}", cert.subject.to_string_ldap()));
                lines.push(format!("Издатель: {}", cert.issuer.to_string_ldap()));
                lines.push(format!(
                    "Серийный номер: {}    Кривая: {}",
                    cert.serial_hex(),
                    cert.public_key.curve.short_name()
                ));
            } else {
                lines.push("Сертификат: отсутствует в header.key".into());
            }
            let kind = e.info.key_kind.label();
            let exchange_note = if e.info.key_kind == crate::cpcontainer::KeyKind::Exchange {
                " (CryptoPro CSP не подписывает таким ключом)"
            } else {
                ""
            };
            let key_line = if let Some(err) = &e.key_error {
                format!("Ключ: {} — недоступен ({}){}", kind, err, exchange_note)
            } else if e.raw.masks.is_empty() || e.raw.primary.is_empty() {
                format!("Ключ: {} — файлы ключа не прочитаны{}", kind, exchange_note)
            } else {
                format!("Ключ: {} — файлы ключа прочитаны{}", kind, exchange_note)
            };
            lines.push(key_line);
            let text = lines.join("\r\n");
            text_draw(
                hdc,
                st,
                &text,
                28,
                340,
                684,
                170,
                st.fonts.small,
                C_TEXT,
                DT_LEFT | DT_WORDBREAK,
            );
        } else {
            let msg = match st.cp_source {
                0 => {
                    if st.cp_custom_dirs.is_empty() {
                        "Контейнеры не найдены. Нажмите «Папка…» и укажите папку с контейнерами КриптоПро (или «Обновить»)."
                    } else {
                        "В выбранных папках контейнеры не найдены. Нажмите «Папка…», чтобы добавить ещё одну папку."
                    }
                }
                1 => "Контейнеры в реестре не найдены (HKLM\\SOFTWARE\\WOW6432Node\\Crypto Pro\\Settings\\Users\\<SID>\\Keys).\r\nСертификаты, установленные с привязкой REGISTRY, смотрите в источнике «Windows».",
                2 => "Контейнеры на токене не найдены. Подключите токен и нажмите «Обновить».",
                _ => "Сертификаты Windows не найдены в хранилище «Личное» (CurrentUser\\My).",
            };
            text_draw(
                hdc,
                st,
                msg,
                28,
                204,
                684,
                70,
                st.fonts.ui,
                C_MUTED,
                DT_LEFT | DT_WORDBREAK,
            );
        }
    }

    unsafe fn paint_modal(hdc: HDC, st: &AppState) {
        paint_group(hdc, st, 160, 150, 420, 300, "Смена PIN");
        text_draw(
            hdc,
            st,
            "Текущий PIN:",
            184,
            214,
            140,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        text_draw(
            hdc,
            st,
            "Новый PIN:",
            184,
            250,
            140,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        text_draw(
            hdc,
            st,
            "Повтор нового:",
            184,
            286,
            140,
            24,
            st.fonts.ui,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        if let Some((kind, msg)) = &st.pin_dialog_status {
            let color = status_color(*kind);
            text_draw(
                hdc,
                st,
                msg,
                184,
                388,
                372,
                42,
                st.fonts.small,
                color,
                DT_LEFT | DT_WORDBREAK,
            );
        }
    }

    unsafe fn paint_main(hwnd: HWND, st: &AppState) {
        let mut ps: PAINTSTRUCT = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        GetClientRect(hwnd, &mut rc);
        let brush = CreateSolidBrush(C_BG);
        FillRect(hdc, &rc, brush);
        DeleteObject(brush as HGDIOBJ);

        // Header
        if st.modal_pin {
            fill_color(hdc, st.dpi, 0, 0, 740, 656, C_BG);
            paint_modal(hdc, st);
        } else {
            text_draw(
                hdc,
                st,
                "Работа с токенами и контейнерами",
                20,
                10,
                520,
                28,
                st.fonts.head,
                C_TEXT,
                DT_LEFT | DT_SINGLELINE,
            );
            text_draw(
                hdc,
                st,
                concat!("gostcp ", env!("CARGO_PKG_VERSION")),
                560,
                16,
                166,
                18,
                st.fonts.small,
                C_MUTED,
                DT_RIGHT | DT_SINGLELINE,
            );
            fill_color(hdc, st.dpi, 14, 82, 712, 1, C_LINE);
            match st.tab {
                Tab::General => paint_general(hdc, st),
                Tab::Operations => paint_operations(hdc, st),
                Tab::CryptoPro => paint_cp(hdc, st),
            }
        }

        // Status bar
        fill_color(hdc, st.dpi, 14, 620, 712, 1, C_LINE);
        match &st.status {
            Some((kind, msg)) if st.status_tab == st.tab => {
                let color = status_color(*kind);
                text_draw(
                    hdc,
                    st,
                    msg,
                    20,
                    628,
                    700,
                    18,
                    st.fonts.small,
                    color,
                    DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
            _ => text_draw(
                hdc,
                st,
                "Готово",
                20,
                628,
                700,
                18,
                st.fonts.small,
                C_MUTED,
                DT_LEFT | DT_SINGLELINE,
            ),
        }
        EndPaint(hwnd, &ps);
    }

    unsafe fn paint_button(dis: &DRAWITEMSTRUCT, st: &AppState) {
        let hdc = dis.hdc;
        let rc = dis.rc_item;
        let id = dis.ctl_id as usize;
        let disabled = dis.item_state & ODS_DISABLED != 0;
        let pressed = dis.item_state & ODS_SELECTED != 0;
        let is_tab = id == ID_TAB_GENERAL || id == ID_TAB_OPS || id == ID_TAB_CP;
        let selected_tab = (id == ID_TAB_GENERAL && st.tab == Tab::General)
            || (id == ID_TAB_OPS && st.tab == Tab::Operations)
            || (id == ID_TAB_CP && st.tab == Tab::CryptoPro);
        let is_toggle = id == ID_CP_DETACHED;
        let toggle_on = is_toggle && st.cp_detached;
        let (fill, border, text_color) = if (is_tab && selected_tab) || toggle_on {
            (C_SEL_BG, C_BLUE, C_BLUE_DARK)
        } else if disabled {
            (rgb(245, 246, 248), rgb(220, 224, 230), rgb(160, 166, 175))
        } else if pressed {
            (rgb(232, 240, 254), C_BLUE, C_BLUE_DARK)
        } else {
            (C_WHITE, rgb(190, 198, 210), C_BLUE_DARK)
        };
        let brush = CreateSolidBrush(fill);
        FillRect(hdc, &rc, brush);
        DeleteObject(brush as HGDIOBJ);
        let pen = CreatePen(0, 1, border);
        let old_pen = SelectObject(hdc, pen as HGDIOBJ);
        let old_brush = SelectObject(hdc, GetStockObject(5) as HGDIOBJ);
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, px(st.dpi, 6), px(st.dpi, 6));
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        DeleteObject(pen as HGDIOBJ);

        let mut buf = [0u16; 512];
        let n = GetWindowTextW(dis.hwnd_item, buf.as_mut_ptr(), buf.len() as INT);
        let text = from_wide(&buf[..n.max(0) as usize]);
        let wt = wide(&text);
        let font = if is_tab && selected_tab {
            st.fonts.bold
        } else {
            st.fonts.ui
        };
        let old_font = SelectObject(hdc, font as HGDIOBJ);
        SetBkMode(hdc, 1);
        SetTextColor(hdc, text_color);
        let mut r = rc;
        r.left += px(st.dpi, 4);
        r.right -= px(st.dpi, 4);
        DrawTextW(
            hdc,
            wt.as_ptr(),
            (wt.len() - 1) as INT,
            &mut r,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        SelectObject(hdc, old_font);
    }

    fn build_filter(pairs: &[(&str, &str)]) -> Vec<u16> {
        let mut out = Vec::new();
        for (desc, pat) in pairs {
            out.extend(desc.encode_utf16());
            out.push(0);
            out.extend(pat.encode_utf16());
            out.push(0);
        }
        out.push(0);
        out
    }

    unsafe fn file_dialog(
        hwnd: HWND,
        title: &str,
        pairs: &[(&str, &str)],
        default_name: Option<&str>,
        default_ext: Option<&str>,
        save: bool,
    ) -> Option<String> {
        let filter = build_filter(pairs);
        let wt = wide(title);
        let wdef = default_name.map(wide);
        let wext = default_ext.map(wide);
        let mut file = [0u16; 1024];
        if let Some(name) = &wdef {
            let n = name.len().min(file.len() - 1);
            file[..n].copy_from_slice(&name[..n]);
        }
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.l_struct_size = std::mem::size_of::<OPENFILENAMEW>() as DWORD;
        ofn.hwnd_owner = hwnd;
        ofn.lpstr_filter = filter.as_ptr();
        ofn.n_filter_index = 1;
        ofn.lpstr_file = file.as_mut_ptr();
        ofn.n_max_file = file.len() as DWORD;
        ofn.lpstr_title = wt.as_ptr();
        if let Some(e) = &wext {
            ofn.lpstr_def_ext = e.as_ptr();
        }
        ofn.flags = if save {
            0x2 | 0x800 | 0x8 // OVERWRITEPROMPT | PATHMUSTEXIST | NOCHANGEDIR
        } else {
            0x1000 | 0x800 | 0x8 // FILEMUSTEXIST | PATHMUSTEXIST | NOCHANGEDIR
        };
        let ok = if save {
            GetSaveFileNameW(&mut ofn)
        } else {
            GetOpenFileNameW(&mut ofn)
        };
        if ok == 0 {
            None
        } else {
            Some(from_wide(&file))
        }
    }

    unsafe fn open_file_dialog(
        hwnd: HWND,
        title: &str,
        pairs: &[(&str, &str)],
    ) -> Option<String> {
        file_dialog(hwnd, title, pairs, None, None, false)
    }

    unsafe fn pick_folder_dialog(hwnd: HWND, title: &str) -> Option<String> {
        let wt = wide(title);
        let mut display = vec![0u16; 260];
        let mut bi = BROWSEINFOW {
            hwnd_owner: hwnd,
            pidl_root: std::ptr::null(),
            psz_display_name: display.as_mut_ptr(),
            lpsz_title: wt.as_ptr(),
            ul_flags: 0x0001 | 0x0010 | 0x0040, // RETURNONLYFSDIRS | EDITBOX | NEWDIALOGSTYLE
            lpfn: std::ptr::null(),
            l_param: 0,
            i_image: 0,
        };
        let pidl = SHBrowseForFolderW(&mut bi);
        if pidl.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let ok = SHGetPathFromIDListW(pidl, buf.as_mut_ptr());
        CoTaskMemFree(pidl);
        if ok == 0 {
            return None;
        }
        Some(from_wide(&buf))
    }

    unsafe fn save_file_dialog(
        hwnd: HWND,
        title: &str,
        pairs: &[(&str, &str)],
        default_name: &str,
        default_ext: &str,
    ) -> Option<String> {
        file_dialog(hwnd, title, pairs, Some(default_name), Some(default_ext), true)
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CREATE => {
                let st = AppState::create(hwnd);
                STATE.with(|cell| *cell.borrow_mut() = Some(st));
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let painted = STATE.with(|cell| {
                    let mut done = false;
                    if let Some(st) = cell.borrow().as_ref() {
                        paint_main(hwnd, st);
                        done = true;
                    }
                    done
                });
                if !painted {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let hdc = BeginPaint(hwnd, &mut ps);
                    let mut rc = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    GetClientRect(hwnd, &mut rc);
                    let brush = CreateSolidBrush(C_BG);
                    FillRect(hdc, &rc, brush);
                    DeleteObject(brush as HGDIOBJ);
                    EndPaint(hwnd, &ps);
                }
                0
            }
            WM_DRAWITEM => {
                let dis = &*(lparam as *const DRAWITEMSTRUCT);
                STATE.with(|cell| {
                    if let Some(st) = cell.borrow().as_ref() {
                        paint_button(dis, st);
                    }
                });
                0
            }
            WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX | WM_CTLCOLORBTN => {
                let hdc = wparam as HDC;
                SetBkColor(hdc, C_WHITE);
                SetTextColor(hdc, C_TEXT);
                GetStockObject(0) as LRESULT // WHITE_BRUSH
            }
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as usize;
                let code = ((wparam >> 16) & 0xFFFF) as u16;
                if let Some(action) = command_action(id, code) {
                    process_action(hwnd, action);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run(initial_module: Option<String>) -> Result<(), String> {
        unsafe {
            let _ = CoInitializeEx(null_mut(), 2); // COINIT_APARTMENTTHREADED for shell dialogs
            SetProcessDPIAware();
            let hdc = GetDC(null_mut());
            let dpi_raw = GetDeviceCaps(hdc, 88);
            ReleaseDC(null_mut(), hdc);
            let dpi = if dpi_raw <= 0 { 96 } else { dpi_raw };

            INITIAL_MODULE.with(|m| *m.borrow_mut() = initial_module);

            let hinst = {
                extern "system" {
                    fn GetModuleHandleW(name: *const u16) -> HINSTANCE;
                }
                GetModuleHandleW(null_mut())
            };
            let icon = {
                let h = LoadImageW(
                    hinst,
                    APP_ICON_ID,
                    IMAGE_ICON,
                    0,
                    0,
                    LR_DEFAULTSIZE | LR_SHARED,
                );
                if h.is_null() {
                    LoadIconW(null_mut(), IDI_APPLICATION)
                } else {
                    h
                }
            };
            let icon_sm = {
                let h = LoadImageW(
                    hinst,
                    APP_ICON_ID,
                    IMAGE_ICON,
                    GetSystemMetrics(49),
                    GetSystemMetrics(50),
                    LR_SHARED,
                );
                if h.is_null() {
                    icon
                } else {
                    h
                }
            };
            let cls_name = wide("GostcpTokenUi");
            let wc = WNDCLASSEXW {
                cb_size: std::mem::size_of::<WNDCLASSEXW>() as UINT,
                style: 0x3, // CS_VREDRAW | CS_HREDRAW
                lpfn_wnd_proc: Some(wndproc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: icon,
                h_cursor: LoadCursorW(null_mut(), 32512 as *const u16),
                hbr_background: null_mut(),
                lpsz_menu_name: null_mut(),
                lpsz_class_name: cls_name.as_ptr(),
                h_icon_sm: icon_sm,
            };
            if RegisterClassExW(&wc) == 0 {
                return Err("GUI: RegisterClassExW failed".into());
            }
            let title = wide("gostcp — работа с токенами и контейнерами");
            let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: px(dpi, 740),
                bottom: px(dpi, 656),
            };
            AdjustWindowRectEx(&mut rect, style, 0, 0);
            let w = rect.right - rect.left;
            let h = rect.bottom - rect.top;
            let sw = GetSystemMetrics(0);
            let sh = GetSystemMetrics(1);
            let x = ((sw - w) / 2).max(0);
            let y = ((sh - h) / 2).max(0);
            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                title.as_ptr(),
                style,
                x,
                y,
                w,
                h,
                null_mut(),
                null_mut(),
                hinst,
                null_mut(),
            );
            if hwnd.is_null() {
                return Err("GUI: CreateWindowExW failed".into());
            }
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            STATE.with(|cell| {
                if let Some(st) = cell.borrow_mut().take() {
                    st.fonts.destroy();
                }
            });
            Ok(())
        }
    }
}
