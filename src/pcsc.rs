//! Read-only PC/SC access to CryptoPro classic containers stored on
//! Rutoken Lite/ECP smart cards (ISO 7816 file system, T=1).
//!
//! Uses the Windows smart-card API (`winscard.dll`) directly, no CryptoPro
//! libraries and no third-party crates.

use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct TokenRead {
    pub reader: String,
    pub path: Vec<u16>,
    pub header: Option<Vec<u8>>,
    pub name: Option<Vec<u8>>,
    pub masks: Option<Vec<u8>>,
    pub primary: Option<Vec<u8>>,
    pub masks2: Option<Vec<u8>>,
    pub primary2: Option<Vec<u8>>,
    pub key_error: Option<String>,
}

impl TokenRead {
    pub fn path_string(&self) -> String {
        self.path
            .iter()
            .map(|p| format!("{:04X}", p))
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[cfg(windows)]
mod win {
    use super::TokenRead;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type DWORD = u32;
    type LONG = i32;
    type SCARDHANDLE = usize;
    type LPCWSTR = *const u16;

    #[repr(C)]
    struct SCARD_IO_REQUEST {
        dw_protocol: DWORD,
        cb_pci_length: DWORD,
    }

    #[link(name = "winscard")]
    extern "system" {
        fn SCardEstablishContext(
            scope: DWORD,
            reserved1: *const c_void,
            reserved2: *const c_void,
            context: *mut usize,
        ) -> LONG;
        fn SCardReleaseContext(context: usize) -> LONG;
        fn SCardListReadersW(
            context: usize,
            groups: LPCWSTR,
            readers: *mut u16,
            len: *mut DWORD,
        ) -> LONG;
        fn SCardConnectW(
            context: usize,
            reader: LPCWSTR,
            share_mode: DWORD,
            preferred_protocols: DWORD,
            card: *mut SCARDHANDLE,
            active_protocol: *mut DWORD,
        ) -> LONG;
        fn SCardDisconnect(card: SCARDHANDLE, disposition: DWORD) -> LONG;
        fn SCardTransmit(
            card: SCARDHANDLE,
            send_pci: *const SCARD_IO_REQUEST,
            send_buffer: *const u8,
            send_length: DWORD,
            recv_pci: *mut SCARD_IO_REQUEST,
            recv_buffer: *mut u8,
            recv_length: *mut DWORD,
        ) -> LONG;
    }

    const SCARD_SCOPE_USER: DWORD = 0;
    const SCARD_SHARE_SHARED: DWORD = 2;
    const SCARD_PROTOCOL_T1: DWORD = 2;
    const SCARD_E_NO_READERS_AVAILABLE: LONG = 0x8010002E_u32 as i32;
    const SCARD_E_INSUFFICIENT_BUFFER: LONG = 0x80100008_u32 as i32;
    const SW_OK: u16 = 0x9000;
    const SW_FILE_NOT_FOUND: u16 = 0x6A82;
    const SW_SECURITY_STATUS: u16 = 0x6982;
    const SW_EOF_WARNING: u16 = 0x6282;
    const MF: u16 = 0x3F00;
    const MAX_DEPTH: usize = 5;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn rc_text(rc: LONG) -> String {
        format!("PC/SC error 0x{:08X}", rc as u32)
    }

    struct Context(usize);
    impl Context {
        fn establish() -> Result<Self, String> {
            let mut ctx = 0usize;
            let rc = unsafe {
                SCardEstablishContext(SCARD_SCOPE_USER, null(), null(), &mut ctx)
            };
            if rc != 0 {
                return Err(format!("SCardEstablishContext: {}", rc_text(rc)));
            }
            Ok(Context(ctx))
        }
        fn readers(&self) -> Result<Vec<String>, String> {
            let mut cap = 4096usize;
            for _ in 0..4 {
                let mut buf = vec![0u16; cap];
                let mut len = cap as DWORD;
                let rc = unsafe {
                    SCardListReadersW(self.0, null(), buf.as_mut_ptr(), &mut len)
                };
                if rc == SCARD_E_NO_READERS_AVAILABLE {
                    return Ok(Vec::new());
                }
                if rc == SCARD_E_INSUFFICIENT_BUFFER {
                    cap = (len as usize).max(1024) + 2;
                    continue;
                }
                if rc != 0 {
                    return Err(format!("SCardListReadersW: {}", rc_text(rc)));
                }
                let n = (len as usize).min(buf.len());
                // Multi-string: one NUL after each reader, double NUL at end.
                let mut out = Vec::new();
                let mut start = 0usize;
                while start < n {
                    let end = buf[start..n]
                        .iter()
                        .position(|&c| c == 0)
                        .map(|i| start + i)
                        .unwrap_or(n);
                    if end == start {
                        break;
                    }
                    out.push(String::from_utf16_lossy(&buf[start..end]));
                    start = end + 1;
                }
                return Ok(out);
            }
            Err("SCardListReadersW: buffer too small".into())
        }
    }
    impl Drop for Context {
        fn drop(&mut self) {
            unsafe {
                SCardReleaseContext(self.0);
            }
        }
    }

    struct Card {
        handle: SCARDHANDLE,
        proto: DWORD,
    }
    impl Card {
        fn connect(ctx: &Context, reader: &str) -> Result<Self, String> {
            let r = wide(reader);
            let mut handle: SCARDHANDLE = 0;
            let mut proto: DWORD = SCARD_PROTOCOL_T1;
            let rc = unsafe {
                SCardConnectW(
                    ctx.0,
                    r.as_ptr(),
                    SCARD_SHARE_SHARED,
                    SCARD_PROTOCOL_T1,
                    &mut handle,
                    &mut proto,
                )
            };
            if rc != 0 {
                return Err(rc_text(rc));
            }
            Ok(Card { handle, proto })
        }

        fn transmit(&self, apdu: &[u8]) -> Result<(Vec<u8>, u16), String> {
            let send_pci = SCARD_IO_REQUEST {
                dw_protocol: self.proto,
                cb_pci_length: std::mem::size_of::<SCARD_IO_REQUEST>() as DWORD,
            };
            let mut recv = vec![0u8; 4096];
            let mut recv_len = recv.len() as DWORD;
            let rc = unsafe {
                SCardTransmit(
                    self.handle,
                    &send_pci,
                    apdu.as_ptr(),
                    apdu.len() as DWORD,
                    null_mut(),
                    recv.as_mut_ptr(),
                    &mut recv_len,
                )
            };
            if rc != 0 {
                return Err(format!("SCardTransmit: {}", rc_text(rc)));
            }
            let n = recv_len as usize;
            if n < 2 || n > recv.len() {
                return Err(format!("SCardTransmit: short response ({} bytes)", n));
            }
            let sw = ((recv[n - 2] as u16) << 8) | recv[n - 1] as u16;
            recv.truncate(n - 2);
            Ok((recv, sw))
        }

        fn select_fid(&self, fid: u16) -> Result<Fcp, u16> {
            let apdu = [
                0x00,
                0xA4,
                0x00,
                0x00,
                0x02,
                (fid >> 8) as u8,
                fid as u8,
                0x00,
            ];
            let (data, sw) = self.transmit(&apdu).map_err(|_| 0x6F00u16)?;
            if sw == SW_OK {
                Ok(parse_fcp(&data).unwrap_or_default())
            } else if sw == SW_FILE_NOT_FOUND {
                Err(sw)
            } else {
                Err(sw)
            }
        }

        fn select_mf(&self) -> Result<(), String> {
            match self.select_fid(MF) {
                Ok(_) => Ok(()),
                Err(sw) => Err(sw_text("SELECT MF", sw)),
            }
        }

        fn select_path(&self, path: &[u16]) -> Result<(), String> {
            self.select_mf()?;
            for &fid in path {
                match self.select_fid(fid) {
                    Ok(_) => {}
                    Err(sw) => return Err(sw_text(&format!("SELECT {:04X}", fid), sw)),
                }
            }
            Ok(())
        }

        fn select_parent(&self) -> Result<(), String> {
            let (_, sw) = self.transmit(&[0x00, 0xA4, 0x03, 0x00, 0x00])?;
            if sw == SW_OK {
                Ok(())
            } else {
                Err(sw_text("SELECT PARENT", sw))
            }
        }

        fn list_dir(&self, path: &[u16]) -> Result<Vec<Fcp>, String> {
            self.select_path(path)?;
            let mut out = Vec::new();
            let mut prev: Option<u16> = None;
            let mut prev_was_df = false;
            for _ in 0..256 {
                if prev_was_df {
                    self.select_parent()?;
                }
                let (data, sw) = if let Some(fid) = prev {
                    self.transmit(&[
                        0x00,
                        0xA4,
                        0x00,
                        0x02,
                        0x02,
                        (fid >> 8) as u8,
                        fid as u8,
                        0x00,
                    ])?
                } else {
                    self.transmit(&[0x00, 0xA4, 0x00, 0x00, 0x00])?
                };
                if sw == SW_FILE_NOT_FOUND {
                    break;
                }
                if sw != SW_OK {
                    return Err(sw_text("SELECT (list)", sw));
                }
                let fcp = parse_fcp(&data)?;
                let Some(fid) = fcp.fid else { break };
                prev = Some(fid);
                prev_was_df = fcp.is_dir();
                out.push(fcp);
            }
            Ok(out)
        }

        fn read_current_ef(&self, size: Option<usize>) -> Result<Vec<u8>, (String, u16)> {
            let mut out = Vec::with_capacity(size.unwrap_or(256));
            let mut offset = 0usize;
            loop {
                if let Some(size) = size {
                    if offset >= size {
                        break;
                    }
                }
                if offset > 0x7fff {
                    return Err(("EF is too large for short READ BINARY".into(), 0));
                }
                let wanted = size
                    .map(|s| (s - offset).min(0xff))
                    .unwrap_or(0xff);
                if wanted == 0 {
                    break;
                }
                let apdu = [
                    0x00,
                    0xB0,
                    ((offset >> 8) & 0x7f) as u8,
                    (offset & 0xff) as u8,
                    wanted as u8,
                ];
                let (mut data, mut sw) = self
                    .transmit(&apdu)
                    .map_err(|e| (e, 0u16))?;
                if sw & 0xff00 == 0x6c00 {
                    let suggested = (sw & 0xff) as usize;
                    let le = if suggested == 0 { 0 } else { suggested.min(0xff) as u8 };
                    let retry = [
                        0x00,
                        0xB0,
                        ((offset >> 8) & 0x7f) as u8,
                        (offset & 0xff) as u8,
                        le,
                    ];
                    let (d2, s2) = self.transmit(&retry).map_err(|e| (e, 0u16))?;
                    data = d2;
                    sw = s2;
                }
                match sw {
                    SW_OK | SW_EOF_WARNING => {}
                    0x6B00 => {
                        if size.is_none() {
                            break;
                        }
                        return Err((sw_text("READ BINARY", sw), sw));
                    }
                    _ => return Err((sw_text("READ BINARY", sw), sw)),
                }
                if data.is_empty() {
                    break;
                }
                offset += data.len();
                out.extend_from_slice(&data);
                if sw == SW_EOF_WARNING {
                    break;
                }
                if size.is_none() && data.len() < wanted {
                    break;
                }
            }
            if let Some(size) = size {
                if out.len() < size {
                    return Err((
                        format!("short EF read: got {}, expected {}", out.len(), size),
                        0,
                    ));
                }
                out.truncate(size);
            }
            Ok(out)
        }

        /// Select path + EF, optionally VERIFY for its read condition, and read.
        fn read_ef(
            &self,
            path: &[u16],
            fid: u16,
            pin: Option<&str>,
        ) -> Result<Vec<u8>, String> {
            self.select_path(path)?;
            let fcp = match self.select_fid(fid) {
                Ok(f) => f,
                Err(sw) => return Err(sw_text(&format!("SELECT {:04X}", fid), sw)),
            };
            if fcp.is_dir() {
                return Err(format!("{:04X} is a directory", fid));
            }
            let chv = read_condition(&fcp.sec_attr);
            let mut verified = false;
            match chv {
                ReadCond::None => {}
                ReadCond::Never => {
                    return Err(format!(
                        "чтение {:04X} запрещено политикой токена",
                        fid
                    ))
                }
                ReadCond::Chv(r) => {
                    let password = pin.unwrap_or("");
                    if password.is_empty() {
                        return Err(format!(
                            "токен требует PIN (CHV{}) для чтения ключевых файлов контейнера",
                            r
                        ));
                    }
                    self.verify(r, password)?;
                    verified = true;
                }
                ReadCond::Unknown(v) => {
                    return Err(format!("неизвестное условие доступа 0x{:02X}", v));
                }
            }
            match self.read_current_ef(fcp.size) {
                Ok(data) => Ok(data),
                Err((e, sw)) if sw == SW_SECURITY_STATUS || sw == 0x6F86 => {
                    if verified {
                        return Err(e);
                    }
                    // Re-select, verify once, retry the read once.
                    self.select_path(path)?;
                    let _ = self.select_fid(fid);
                    let password = pin.unwrap_or("");
                    if chv == ReadCond::Chv(1) || chv == ReadCond::Chv(2) {
                        if password.is_empty() {
                            return Err(e);
                        }
                        self.verify(if chv == ReadCond::Chv(1) { 1 } else { 2 }, password)?;
                        self.read_current_ef(fcp.size).map_err(|(e, _)| e)
                    } else {
                        Err(e)
                    }
                }
                Err((e, _)) => Err(e),
            }
        }

        fn verify(&self, reference: u8, pin: &str) -> Result<(), String> {
            if reference != 1 && reference != 2 {
                return Err(format!("неподдерживаемая ссылка CHV{}", reference));
            }
            let bytes = pin.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err("недопустимая длина PIN".into());
            }
            let mut apdu = Vec::with_capacity(5 + bytes.len());
            apdu.extend_from_slice(&[0x00, 0x20, 0x00, reference, bytes.len() as u8]);
            apdu.extend_from_slice(bytes);
            let sw = self.transmit(&apdu)?.1;
            if sw == 0x6F86 {
                // Rutoken quirk: one LOGOUT and exactly one repeat of the same VERIFY.
                let (_, lsw) = self.transmit(&[0x80, 0x40, 0x00, 0x00])?;
                if lsw != SW_OK {
                    return Err(sw_text("LOGOUT", lsw));
                }
                let sw2 = self.transmit(&apdu)?.1;
                return verify_result(reference, sw2, true);
            }
            verify_result(reference, sw, false)
        }
    }
    impl Drop for Card {
        fn drop(&mut self) {
            unsafe {
                SCardDisconnect(self.handle, 0);
            }
        }
    }

    #[derive(Clone, Debug, Default)]
    struct Fcp {
        fid: Option<u16>,
        size: Option<usize>,
        descriptor: Option<u8>,
        sec_attr: Vec<u8>,
    }
    impl Fcp {
        fn is_dir(&self) -> bool {
            self.descriptor == Some(0x38)
        }
        fn is_ef(&self) -> bool {
            self.descriptor == Some(0x01)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ReadCond {
        None,
        Chv(u8),
        Never,
        Unknown(u8),
    }

    fn read_condition(sec_attr: &[u8]) -> ReadCond {
        if sec_attr.is_empty() || (sec_attr[0] & 0x01) == 0 {
            return ReadCond::None;
        }
        if sec_attr.len() < 2 {
            return ReadCond::Unknown(0xfe);
        }
        match sec_attr[1] {
            0x00 => ReadCond::None,
            0x01 => ReadCond::Chv(1),
            0x02 => ReadCond::Chv(2),
            0xff => ReadCond::Never,
            v => ReadCond::Unknown(v),
        }
    }

    fn verify_result(reference: u8, sw: u16, after_retry: bool) -> Result<(), String> {
        match sw {
            SW_OK => Ok(()),
            0x6983 => Err(format!("PIN CHV{} заблокирован (SW=6983)", reference)),
            s if s & 0xFFF0 == 0x63C0 => Err(format!(
                "неверный PIN CHV{}; осталось попыток: {} (повтор не отправлялся)",
                reference,
                s & 0x000F
            )),
            0x6300 => Err(format!("неверный PIN CHV{} (SW=6300)", reference)),
            0x6F86 if after_retry => Err(format!(
                "токен снова вернул SW=6F86 после LOGOUT и повтора VERIFY CHV{}",
                reference
            )),
            s => Err(sw_text(&format!("VERIFY CHV{}", reference), s)),
        }
    }

    fn sw_text(op: &str, sw: u16) -> String {
        let meaning = match sw {
            0x6300 => "ошибка аутентификации",
            0x6700 => "неверная длина",
            0x6982 => "требуется аутентификация (security status not satisfied)",
            0x6983 => "метод аутентификации заблокирован",
            0x6985 => "команда не разрешена",
            0x6986 => "не выбран текущий EF",
            0x6A80 => "неверные параметры данных",
            0x6A81 => "функция не поддерживается",
            0x6A82 => "файл не найден",
            0x6A86 => "неверные P1/P2",
            0x6B00 => "смещение за пределами файла",
            0x6D00 => "команда не поддерживается",
            _ => "статус токена",
        };
        format!("{}: SW={:04X} ({})", op, sw, meaning)
    }

    fn parse_fcp(data: &[u8]) -> Result<Fcp, String> {
        let fid = match find_tag(data, 0x83) {
            Some(v) if v.len() == 2 => Some(((v[0] as u16) << 8) | v[1] as u16),
            Some(v) => return Err(format!("FCP tag 0x83 length {}", v.len())),
            None => None,
        };
        let size = match find_tag(data, 0x80) {
            Some(v) if v.len() == 2 => Some(((v[0] as usize) << 8) | v[1] as usize),
            Some(v) if v.len() == 1 => Some(v[0] as usize),
            Some(v) => return Err(format!("FCP tag 0x80 length {}", v.len())),
            None => None,
        };
        let descriptor = find_tag(data, 0x82).and_then(|v| v.first().copied());
        let sec_attr = find_tag(data, 0x86).unwrap_or_default();
        Ok(Fcp {
            fid,
            size,
            descriptor,
            sec_attr,
        })
    }

    /// Find a BER TLV (recursing into constructed tags) and return its value.
    fn find_tag(data: &[u8], wanted: u8) -> Option<Vec<u8>> {
        let mut pos = 0usize;
        while pos + 2 <= data.len() {
            let tag = data[pos];
            pos += 1;
            let first = data[pos];
            pos += 1;
            let len = if first & 0x80 == 0 {
                first as usize
            } else {
                let n = (first & 0x7f) as usize;
                if n == 0 || n > 4 || pos + n > data.len() {
                    return None;
                }
                let mut l = 0usize;
                for &b in &data[pos..pos + n] {
                    l = (l << 8) | b as usize;
                }
                pos += n;
                l
            };
            let end = pos.checked_add(len)?;
            if end > data.len() {
                return None;
            }
            let value = &data[pos..end];
            if tag == wanted {
                return Some(value.to_vec());
            }
            if tag & 0x20 != 0 {
                if let Some(found) = find_tag(value, wanted) {
                    return Some(found);
                }
            }
            pos = end;
        }
        None
    }

    fn scan_reader(card: &Card, reader: &str, pin: Option<&str>) -> Result<Vec<TokenRead>, String> {
        let mut out = Vec::new();
        let mut path = Vec::new();
        let mut fatal = false;
        walk_dir(card, reader, pin, &mut path, 0, &mut out, &mut fatal)?;
        Ok(out)
    }

    fn walk_dir(
        card: &Card,
        reader: &str,
        pin: Option<&str>,
        path: &mut Vec<u16>,
        depth: usize,
        out: &mut Vec<TokenRead>,
        fatal: &mut bool,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH || *fatal {
            return Ok(());
        }
        let entries = match card.list_dir(path) {
            Ok(e) => e,
            Err(_) => return Ok(()),
        };
        let ef_lows: Vec<u8> = entries
            .iter()
            .filter(|e| e.is_ef())
            .filter_map(|e| e.fid.map(|f| (f & 0xff) as u8))
            .collect();
        if ef_lows.contains(&1) && ef_lows.contains(&2) && ef_lows.contains(&3) {
            if let Ok(t) = read_container_at(card, reader, path, &entries, pin) {
                *fatal = pin_fatal(&t);
                out.push(t);
            }
            return Ok(());
        }
        for e in entries {
            if *fatal {
                break;
            }
            if e.is_dir() {
                if let Some(fid) = e.fid {
                    path.push(fid);
                    let _ = walk_dir(card, reader, pin, path, depth + 1, out, fatal);
                    path.pop();
                }
            }
        }
        Ok(())
    }

    fn ef_for_low(entries: &[Fcp], low: u8) -> Option<&Fcp> {
        entries
            .iter()
            .find(|e| e.is_ef() && e.fid.map(|f| (f & 0xff) as u8) == Some(low))
    }

    fn read_container_at(
        card: &Card,
        reader: &str,
        path: &[u16],
        entries: &[Fcp],
        pin: Option<&str>,
    ) -> Result<TokenRead, String> {
        let mut tr = TokenRead {
            reader: reader.to_string(),
            path: path.to_vec(),
            ..Default::default()
        };
        let mut key_error = None;
        let read_opt = |low: u8, pin: Option<&str>| -> Result<Option<Vec<u8>>, String> {
            let Some(f) = ef_for_low(entries, low) else {
                return Ok(None);
            };
            card.read_ef(path, f.fid.unwrap(), pin).map(Some)
        };
        match read_opt(3, pin) {
            Ok(v) => tr.header = v,
            Err(e) => return Err(e),
        }
        tr.name = read_opt(6, pin).ok().flatten();
        for (low, slot) in [
            (1u8, 0u8),
            (2, 1),
            (4, 2),
            (5, 3),
        ] {
            match read_opt(low, pin) {
                Ok(Some(v)) => match slot {
                    0 => tr.masks = Some(v),
                    1 => tr.primary = Some(v),
                    2 => tr.masks2 = Some(v),
                    _ => tr.primary2 = Some(v),
                },
                Ok(None) => {}
                Err(e) => {
                    let fatal = e.contains("неверный PIN")
                        || e.contains("заблокирован")
                        || e.contains("VERIFY")
                        || e.contains("требует PIN");
                    if slot < 2 || fatal {
                        key_error = Some(e);
                    }
                    // Never try another key file after an auth error: this
                    // prevents extra VERIFY attempts with a wrong/absent PIN.
                    if slot < 2 || fatal {
                        break;
                    }
                }
            }
        }
        tr.key_error = key_error;
        Ok(tr)
    }

    fn pin_fatal(tr: &TokenRead) -> bool {
        tr.key_error
            .as_deref()
            .map(|e| {
                e.contains("неверный PIN")
                    || e.contains("заблокирован")
                    || e.contains("SW=63")
            })
            .unwrap_or(false)
    }

    pub fn scan(pin: Option<&str>) -> Result<Vec<TokenRead>, String> {
        let ctx = Context::establish()?;
        let readers = ctx.readers()?;
        let mut out = Vec::new();
        let mut errors = Vec::new();
        for reader in readers {
            let Ok(card) = Card::connect(&ctx, &reader) else {
                continue;
            };
            match scan_reader(&card, &reader, pin) {
                Ok(mut v) => {
                    let fatal = has_fatal_pin(&v);
                    out.append(&mut v);
                    if fatal {
                        break;
                    }
                }
                Err(e) => errors.push(format!("{}: {}", reader, e)),
            }
        }
        if out.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(out)
    }

    fn has_fatal_pin(entries: &[TokenRead]) -> bool {
        entries.iter().any(pin_fatal)
    }

    pub fn read_path(path: &[u16], pin: Option<&str>) -> Result<TokenRead, String> {
        let ctx = Context::establish()?;
        let readers = ctx.readers()?;
        let mut last_err = String::from("токен не найден");
        for reader in readers {
            let Ok(card) = Card::connect(&ctx, &reader) else {
                continue;
            };
            let entries = match card.list_dir(path) {
                Ok(e) => e,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let has = [1u8, 2, 3]
                .iter()
                .all(|&low| ef_for_low(&entries, low).is_some());
            if !has {
                last_err = format!("контейнер {} не найден", path_string(path));
                continue;
            }
            return read_container_at(&card, &reader, path, &entries, pin);
        }
        Err(last_err)
    }

    pub fn path_string(path: &[u16]) -> String {
        path.iter()
            .map(|p| format!("{:04X}", p))
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[cfg(not(windows))]
mod win {
    use super::TokenRead;
    pub fn scan(_pin: Option<&str>) -> Result<Vec<TokenRead>, String> {
        Ok(Vec::new())
    }
    pub fn read_path(_path: &[u16], _pin: Option<&str>) -> Result<TokenRead, String> {
        Err("PC/SC доступен только в Windows".into())
    }
}

/// Parse `1000/1003/0A00` into FID values.
pub fn parse_path_string(text: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in text.split(['/', ':', '\\']).filter(|s| !s.is_empty()) {
        let clean = part.trim().trim_start_matches("0x").trim_start_matches("0X");
        let v = u16::from_str_radix(clean, 16)
            .map_err(|_| format!("неверный FID '{}' в пути токена", part))?;
        out.push(v);
    }
    if out.is_empty() {
        return Err("пустой путь контейнера на токене".into());
    }
    Ok(out)
}

/// List all CryptoPro containers on connected PC/SC tokens (read-only).
pub fn scan_tokens(pin: Option<&str>) -> Result<Vec<TokenRead>, String> {
    win::scan(pin)
}

/// Read one container by its FID path (e.g. `1000/1003/0A00`).
pub fn read_token_container(path: &[u16], pin: Option<&str>) -> Result<TokenRead, String> {
    win::read_path(path, pin)
}

#[allow(dead_code)]
fn _unused_path(_: &Path) {}
