//! Standalone Windows GUI executable for PKCS#11 tokens (no console window).
//! Launch without arguments, pass `--module <dll>`, or drop a PKCS#11 DLL onto it.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::ptr::null_mut;

fn parse_module() -> Option<String> {
    let mut args = std::env::args_os().skip(1);
    let mut module = None;
    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        if s == "--module" || s == "-m" {
            module = args.next().map(|p| p.to_string_lossy().into_owned());
        } else if let Some(rest) = s.strip_prefix("--module=") {
            module = Some(rest.to_string());
        } else if !s.starts_with('-') {
            module = Some(s.into_owned());
        }
    }
    module
}

#[cfg(windows)]
fn show_error(msg: &str) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    let text: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let caption: Vec<u16> = "gostcp".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(null_mut(), text.as_ptr(), caption.as_ptr(), 0x10);
    }
}

fn main() {
    if let Err(err) = gostcp::gui::run(parse_module()) {
        #[cfg(windows)]
        show_error(&err);
        #[cfg(not(windows))]
        eprintln!("gostcp-ui: {err}");
    }
}
