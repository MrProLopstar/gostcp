//! Minimal DER encoder/parser, enough for X.509, CMS and PKCS#8.

#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub full: &'a [u8],
}

pub fn parse_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    if input.len() < 2 {
        return Err("DER: truncated header".into());
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return Err("DER: multi-byte tags not supported".into());
    }
    let (len, hdr) = if input[1] & 0x80 == 0 {
        (input[1] as usize, 2)
    } else {
        let n = (input[1] & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("DER: bad length".into());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + n] {
            l = (l << 8) | b as usize;
        }
        (l, 2 + n)
    };
    if input.len() < hdr + len {
        return Err(format!(
            "DER: truncated value (need {} bytes, have {})",
            len,
            input.len() - hdr
        ));
    }
    let full = &input[..hdr + len];
    Ok((
        Tlv {
            tag,
            content: &input[hdr..hdr + len],
            full,
        },
        &input[hdr + len..],
    ))
}

pub fn parse_one(input: &[u8]) -> Result<Tlv<'_>, String> {
    let (tlv, rest) = parse_tlv(input)?;
    if !rest.is_empty() {
        return Err("DER: trailing data".into());
    }
    Ok(tlv)
}

pub fn children(content: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (t, r) = parse_tlv(rest)?;
        out.push(t);
        rest = r;
    }
    Ok(out)
}

/// Parse a BER TLV: definite lengths as in DER, plus indefinite length
/// (`0x80` + contents + EOC `00 00`) for constructed tags. CryptoPro encodes
/// GOST_KEY_TRANSPORT structures with indefinite lengths.
pub fn parse_ber_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    if input.len() < 2 {
        return Err("BER: truncated header".into());
    }
    if input[1] != 0x80 {
        return parse_tlv(input);
    }
    let tag = input[0];
    if tag & 0x20 == 0 {
        return Err("BER: indefinite length on primitive tag".into());
    }
    let mut pos = 2usize;
    loop {
        if input.len() < pos + 2 {
            return Err("BER: missing end-of-contents".into());
        }
        if input[pos] == 0 && input[pos + 1] == 0 {
            let content = &input[2..pos];
            let full = &input[..pos + 2];
            return Ok((
                Tlv {
                    tag,
                    content,
                    full,
                },
                &input[pos + 2..],
            ));
        }
        let (_, rest) = parse_ber_tlv(&input[pos..])?;
        let consumed = input[pos..].len() - rest.len();
        pos += consumed;
    }
}

pub fn ber_children(content: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (t, r) = parse_ber_tlv(rest)?;
        out.push(t);
        rest = r;
    }
    Ok(out)
}

pub fn expect<'a>(tlv: Tlv<'a>, tag: u8, what: &str) -> Result<Tlv<'a>, String> {
    if tlv.tag != tag {
        return Err(format!(
            "DER: expected {} (tag {:#04x}), got tag {:#04x}",
            what, tag, tlv.tag
        ));
    }
    Ok(tlv)
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let n = bytes.len() - first;
        out.push(0x80 | n as u8);
        out.extend_from_slice(&bytes[first..]);
    }
    out.extend_from_slice(content);
    out
}

pub fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &concat(parts))
}

/// SET OF: sorts elements in DER order (X.690 11.6).
pub fn set_of(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<Vec<u8>> = parts.to_vec();
    sorted.sort();
    tlv(0x31, &concat(&sorted))
}

/// SET (order preserved, used for already-encoded sets).
pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &concat(parts))
}

pub fn ctx(n: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    tlv(if constructed { 0xa0 | n } else { 0x80 | n }, content)
}

pub fn boolean(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn integer_u64(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap_or(7);
    let mut c = b[first..].to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

/// Positive INTEGER from unsigned big-endian bytes.
pub fn integer_pos(bytes_be: &[u8]) -> Vec<u8> {
    let first = bytes_be.iter().position(|&x| x != 0).unwrap_or(bytes_be.len());
    let trimmed = if first == bytes_be.len() { &[0u8][..] } else { &bytes_be[first..] };
    let mut c = trimmed.to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

pub fn octet_string(data: &[u8]) -> Vec<u8> {
    tlv(0x04, data)
}

pub fn bit_string(data: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(data.len() + 1);
    c.push(0u8);
    c.extend_from_slice(data);
    tlv(0x03, &c)
}

pub fn bit_string_bits(data: &[u8], unused: u8) -> Vec<u8> {
    let mut c = Vec::with_capacity(data.len() + 1);
    c.push(unused);
    c.extend_from_slice(data);
    tlv(0x03, &c)
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

pub fn printable_string(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

pub fn utc_time(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

pub fn generalized_time(s: &str) -> Vec<u8> {
    tlv(0x18, s.as_bytes())
}

pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|a| a.parse::<u64>().expect("bad OID component"))
        .collect();
    assert!(arcs.len() >= 2, "OID needs at least two arcs");
    let mut content = Vec::new();
    push_base128(&mut content, arcs[0] * 40 + arcs[1]);
    for &a in &arcs[2..] {
        push_base128(&mut content, a);
    }
    tlv(0x06, &content)
}

fn push_base128(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0u8; 10];
    let mut i = buf.len() - 1;
    buf[i] = (v & 0x7f) as u8;
    v >>= 7;
    while v > 0 {
        i -= 1;
        buf[i] = ((v & 0x7f) as u8) | 0x80;
        v >>= 7;
    }
    out.extend_from_slice(&buf[i..]);
}

pub fn oid_to_string(content: &[u8]) -> Result<String, String> {
    if content.is_empty() {
        return Err("OID: empty".into());
    }
    let mut out = Vec::new();
    let mut val: u64 = 0;
    let mut first = true;
    for &b in content {
        val = val
            .checked_shl(7)
            .ok_or_else(|| "OID: component overflow".to_string())?
            | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if first {
                let (a, b2) = if val < 40 {
                    (0, val)
                } else if val < 80 {
                    (1, val - 40)
                } else {
                    (2, val - 80)
                };
                out.push(a.to_string());
                out.push(b2.to_string());
                first = false;
            } else {
                out.push(val.to_string());
            }
            val = 0;
        }
    }
    Ok(out.join("."))
}

/// Parse OID from a TLV with tag 0x06.
pub fn tlv_oid(t: Tlv<'_>) -> Result<String, String> {
    expect(t, 0x06, "OID")?;
    oid_to_string(t.content)
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------

pub fn tlv_to_u64(t: Tlv<'_>) -> Result<u64, String> {
    expect(t, 0x02, "INTEGER")?;
    if t.content.is_empty() || t.content.len() > 8 {
        return Err("INTEGER: bad length".into());
    }
    let mut v = 0u64;
    for &b in t.content {
        v = (v << 8) | b as u64;
    }
    Ok(v)
}

pub fn tlv_to_bytes(t: Tlv<'_>) -> Result<Vec<u8>, String> {
    expect(t, 0x02, "INTEGER")?;
    if t.content.is_empty() {
        return Err("INTEGER: empty".into());
    }
    let mut c = t.content;
    while c.len() > 1 && c[0] == 0 {
        c = &c[1..];
    }
    Ok(c.to_vec())
}

/// Strip leading zero of a positive big-endian integer.
pub fn trim_leading_zero(bytes: &[u8]) -> &[u8] {
    let mut c = bytes;
    while c.len() > 1 && c[0] == 0 {
        c = &c[1..];
    }
    c
}

pub fn parse_time_str(t: Tlv<'_>) -> Result<String, String> {
    let s = std::str::from_utf8(t.content).map_err(|_| "time: bad utf8".to_string())?;
    match t.tag {
        0x17 => {
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(format!("UTCTime: unexpected format '{}'", s));
            }
            let yy: u32 = s[0..2].parse().map_err(|_| "bad year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            Ok(format!(
                "{:04}-{}-{} {}:{}:{}Z",
                year,
                &s[2..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12]
            ))
        }
        0x18 => {
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(format!("GeneralizedTime: unexpected format '{}'", s));
            }
            Ok(format!(
                "{}-{}-{} {}:{}:{}Z",
                &s[0..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12],
                &s[12..14]
            ))
        }
        _ => Err("not a time tag".into()),
    }
}

pub fn parse_string_value(t: Tlv<'_>) -> Result<String, String> {
    match t.tag {
        0x0c | 0x12 | 0x13 | 0x16 | 0x14 | 0x1a => {
            Ok(String::from_utf8_lossy(t.content).into_owned())
        }
        0x1e => {
            // BMPString (UTF-16BE)
            if t.content.len() % 2 != 0 {
                return Err("BMPString: odd length".into());
            }
            let units: Vec<u16> = t
                .content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            Ok(String::from_utf16_lossy(&units))
        }
        0x1c => {
            // UniversalString (UTF-32BE)
            let units: Vec<u32> = t
                .content
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            Ok(units
                .into_iter()
                .map(|u| char::from_u32(u).unwrap_or('\u{fffd}'))
                .collect())
        }
        _ => Err(format!("unsupported string tag {:#04x}", t.tag)),
    }
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

pub fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Convert unix seconds to (year, month, day, hour, min, sec) UTC.
pub fn unix_to_ymdhms(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;
    let ss = (rem % 60) as u32;
    (y, m, d, hh, mm, ss)
}

/// Encode unix seconds as X.509 Time (UTCTime before 2050, GeneralizedTime otherwise).
pub fn x509_time(secs: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = unix_to_ymdhms(secs);
    if (1950..2050).contains(&y) {
        utc_time(&format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            y % 100,
            mo,
            d,
            h,
            mi,
            s
        ))
    } else {
        generalized_time(&format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            y, mo, d, h, mi, s
        ))
    }
}

/// Parse an X.509 Time TLV to unix seconds (UTC).
pub fn x509_time_to_unix(t: Tlv<'_>) -> Result<i64, String> {
    let s = std::str::from_utf8(t.content).map_err(|_| "time: bad utf8".to_string())?;
    let (y, rest) = match t.tag {
        0x17 => {
            let yy: i64 = s.get(0..2).ok_or("bad UTCTime")?.parse().map_err(|_| "bad year")?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 => (
            s.get(0..4).ok_or("bad GeneralizedTime")?.parse().map_err(|_| "bad year")?,
            &s[4..],
        ),
        _ => return Err("not a time".into()),
    };
    let rest = rest.strip_suffix('Z').unwrap_or(rest);
    if rest.len() < 10 {
        return Err("time: too short".into());
    }
    let mo: u32 = rest[0..2].parse().map_err(|_| "bad month")?;
    let d: u32 = rest[2..4].parse().map_err(|_| "bad day")?;
    let h: u32 = rest[4..6].parse().map_err(|_| "bad hour")?;
    let mi: u32 = rest[6..8].parse().map_err(|_| "bad minute")?;
    let se: u32 = rest[8..10].parse().map_err(|_| "bad second")?;
    Ok(ymdhms_to_unix(y, mo, d, h, mi, se))
}

pub fn ymdhms_to_unix(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = (y2 - era * 400) as u64;
    let doy = (153 * ((if mo > 2 { mo - 3 } else { mo + 9 }) as u64) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe as i64 - 719468;
    days * 86400 + h as i64 * 3600 + mi as i64 * 60 + s as i64
}
