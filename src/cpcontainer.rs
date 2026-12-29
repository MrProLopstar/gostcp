//! CryptoPro CSP classic key containers (6-file layout).
//!
//! Implemented from scratch: header parsing (certificate, primaryFP), CPKDF
//! (Streebog-256), GOST 28147-89 decryption and mask removal. The same raw
//! container representation is used for disk folders, registry entries and
//! Rutoken Lite smart-card files.

use std::path::Path;

use num_bigint::BigUint;
use num_traits::Zero;

use crate::der::{self, expect};
use crate::gost::curve::{Curve, Params};
use crate::gost::gost89::{Gost89, SBOX_CRYPTOPRO_A, SBOX_TC26_Z};
#[cfg(test)]
use crate::gost::sign::int_to_le_padded;
use crate::gost::{streebog256, PrivateKey};
use crate::x509::Certificate;

pub const CONTAINER_FILES: [&str; 6] = [
    "header.key",
    "masks.key",
    "primary.key",
    "masks2.key",
    "primary2.key",
    "name.key",
];

/// Raw six files of a CryptoPro container. Backups (`masks2`/`primary2`) and
/// `name.key` may be absent in damaged/partial containers.
#[derive(Clone, Debug, Default)]
pub struct RawContainer {
    pub header: Vec<u8>,
    pub masks: Vec<u8>,
    pub primary: Vec<u8>,
    pub masks2: Option<Vec<u8>>,
    pub primary2: Option<Vec<u8>>,
    pub name: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Signature,
    Exchange,
    Unknown,
}

impl KeyKind {
    pub fn label(self) -> &'static str {
        match self {
            KeyKind::Signature => "ключ подписи",
            KeyKind::Exchange => "ключ обмена",
            KeyKind::Unknown => "тип не указан",
        }
    }
}

fn key_kind_from_oid(oid: &str) -> Option<KeyKind> {
    match oid {
        "1.2.643.7.1.1.1.1" | "1.2.643.7.1.1.1.2" | "1.2.643.2.2.19" | "1.2.643.2.2.20" => {
            Some(KeyKind::Signature)
        }
        "1.2.643.7.1.1.6.1" | "1.2.643.7.1.1.6.2" => Some(KeyKind::Exchange),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct ContainerInfo {
    pub name: String,
    pub cert_der: Option<Vec<u8>>,
    pub certificate: Option<Certificate>,
    pub curve: Option<Curve>,
    pub key_kind: KeyKind,
    pub primary_fp: Option<[u8; 8]>,
}

impl RawContainer {
    pub fn from_disk_dir(dir: &Path) -> Result<Self, String> {
        if !dir.is_dir() {
            return Err(format!("контейнер не найден: {}", dir.display()));
        }
        let read_req = |name: &str| -> Result<Vec<u8>, String> {
            let p = dir.join(name);
            std::fs::read(&p).map_err(|e| format!("не удалось прочитать {}: {}", p.display(), e))
        };
        let read_opt = |name: &str| -> Option<Vec<u8>> { std::fs::read(dir.join(name)).ok() };
        Ok(RawContainer {
            header: read_req("header.key")?,
            masks: read_req("masks.key")?,
            primary: read_req("primary.key")?,
            masks2: read_opt("masks2.key"),
            primary2: read_opt("primary2.key"),
            name: read_opt("name.key"),
        })
    }

    /// True if `dir` looks like a CryptoPro container folder.
    pub fn is_container_dir(dir: &Path) -> bool {
        dir.join("header.key").is_file()
            && dir.join("masks.key").is_file()
            && dir.join("primary.key").is_file()
    }

    pub fn info(&self) -> Result<ContainerInfo, String> {
        let hdr = parse_header(&self.header)?;
        let name = self
            .name
            .as_deref()
            .and_then(parse_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "CryptoPro container".to_string());
        let curve = hdr
            .certificate
            .as_ref()
            .map(|c| c.public_key.curve)
            .or(hdr.param_curve);
        Ok(ContainerInfo {
            name,
            cert_der: hdr.cert_der,
            certificate: hdr.certificate,
            curve,
            key_kind: hdr.key_kind,
            primary_fp: hdr.primary_fp,
        })
    }

    /// Decrypt the private key. Empty password is used for unprotected
    /// containers (the normal case for CryptoPro disk/registry/token storage).
    pub fn decrypt_private_key(&self, password: &str) -> Result<PrivateKey, String> {
        let info = self.info()?;
        let curve = info
            .curve
            .ok_or_else(|| "CryptoPro container: cannot determine key curve (no certificate/params)".to_string())?;
        let cert = info.certificate.as_ref();

        let mut errors = Vec::new();
        if let Some(key) = decrypt_pair(
            &self.masks,
            &self.primary,
            password,
            curve,
            info.primary_fp.as_ref(),
            cert,
        ) {
            return Ok(key);
        } else {
            errors.push("primary/masks");
        }
        if let (Some(m2), Some(p2)) = (&self.masks2, &self.primary2) {
            if let Some(key) = decrypt_pair(m2, p2, password, curve, info.primary_fp.as_ref(), cert) {
                return Ok(key);
            }
            errors.push("primary2/masks2");
        }
        Err(format!(
            "CryptoPro container: не удалось расшифровать ключ ({}); неверный пароль или повреждённый контейнер",
            errors.join(", ")
        ))
    }
}

struct HeaderInfo {
    cert_der: Option<Vec<u8>>,
    certificate: Option<Certificate>,
    primary_fp: Option<[u8; 8]>,
    param_curve: Option<Curve>,
    key_kind: KeyKind,
}

fn collect_oids(data: &[u8], out: &mut Vec<String>, depth: usize) {
    if depth > 8 {
        return;
    }
    let mut pos = 0usize;
    while pos + 2 <= data.len() {
        let tag = data[pos];
        let b = data[pos + 1];
        let (len, hdr) = if b & 0x80 == 0 {
            (b as usize, 2usize)
        } else {
            let n = (b & 0x7f) as usize;
            if n == 0 || n > 4 || pos + 2 + n > data.len() {
                break;
            }
            let mut l = 0usize;
            for &x in &data[pos + 2..pos + 2 + n] {
                l = (l << 8) | x as usize;
            }
            (l, 2 + n)
        };
        let start = pos + hdr;
        let end = match start.checked_add(len) {
            Some(e) if e <= data.len() => e,
            _ => break,
        };
        let value = &data[start..end];
        if tag == 0x06 {
            if let Ok(s) = der::oid_to_string(value) {
                out.push(s);
            }
        } else if tag & 0x20 != 0 {
            collect_oids(value, out, depth + 1);
        }
        pos = end;
    }
}

/// CryptoPro pads container files to a fixed size with 0xFF (sometimes 0x00).
fn parse_padded_tlv<'a>(data: &'a [u8], what: &str) -> Result<der::Tlv<'a>, String> {
    let (tlv, rest) = der::parse_tlv(data).map_err(|e| format!("CryptoPro {}: {}", what, e))?;
    if rest.iter().any(|&b| b != 0xff && b != 0x00) {
        return Err(format!("CryptoPro {}: trailing data", what));
    }
    Ok(tlv)
}

fn parse_header(header: &[u8]) -> Result<HeaderInfo, String> {
    let outer = parse_padded_tlv(header, "header.key")?;
    expect(outer, 0x30, "container header")?;
    let fields = der::children(outer.content).map_err(|e| format!("CryptoPro header.key: {}", e))?;
    let inner = *fields
        .first()
        .ok_or_else(|| "CryptoPro header.key: empty container header".to_string())?;
    expect(inner, 0x30, "container header body")?;
    let inner_fields = der::children(inner.content)
        .map_err(|e| format!("CryptoPro header.key: {}", e))?;

    let mut cert_der = None;
    let mut primary_fp = None;
    let mut curve = None;
    let mut key_kind = KeyKind::Unknown;
    for f in &inner_fields {
        match f.tag {
            0x85 if f.content.len() > 64 => {
                cert_der = Some(f.content.to_vec());
            }
            0x8a if f.content.len() == 8 => {
                let mut fp = [0u8; 8];
                fp.copy_from_slice(f.content);
                primary_fp = Some(fp);
            }
            0x30 => {
                // Parameter block: look for known curve OIDs.
                let mut oids = Vec::new();
                collect_oids(f.content, &mut oids, 0);
                for oid in &oids {
                    if curve.is_none() {
                        if let Some(c) = Curve::from_param_oid(oid) {
                            curve = Some(c);
                        }
                    }
                    if key_kind == KeyKind::Unknown {
                        if let Some(k) = key_kind_from_oid(oid) {
                            key_kind = k;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let certificate = match &cert_der {
        Some(der) => Certificate::from_der(der)
            .map(Some)
            .map_err(|e| format!("CryptoPro header.key: bad certificate: {}", e))?,
        None => None,
    };
    if cert_der.is_some() && certificate.is_none() {
        return Err("CryptoPro header.key: certificate missing".into());
    }

    Ok(HeaderInfo {
        cert_der,
        certificate,
        primary_fp,
        param_curve: curve,
        key_kind,
    })
}

fn cp1251_char(b: u8) -> char {
    match b {
        0x00..=0x7f => b as char,
        0x80..=0xbf => match b {
            0x80 => 'Ђ', 0x81 => 'Ѓ', 0x82 => '‚', 0x83 => 'ѓ', 0x84 => '„',
            0x85 => '…', 0x86 => '†', 0x87 => '‡', 0x88 => '€', 0x89 => '‰',
            0x8a => 'Љ', 0x8b => '‹', 0x8c => 'Њ', 0x8d => 'Ќ', 0x8e => 'Ћ',
            0x8f => 'Џ', 0x90 => 'ђ', 0x91 => '‘', 0x92 => '’', 0x93 => '“',
            0x94 => '”', 0x95 => '•', 0x96 => '–', 0x97 => '—', 0x99 => '™',
            0x9a => 'љ', 0x9b => '›', 0x9c => 'њ', 0x9d => 'ќ', 0x9e => 'ћ',
            0x9f => 'џ', 0xa0 => ' ', 0xa1 => 'Ў', 0xa2 => 'ў', 0xa3 => 'Ј',
            0xa4 => '¤', 0xa5 => 'Ґ', 0xa6 => '¦', 0xa7 => '§', 0xa8 => 'Ё',
            0xa9 => '©', 0xaa => 'Є', 0xab => '«', 0xac => '¬', 0xad => '-',
            0xae => '®', 0xaf => 'Ї', 0xb0 => '°', 0xb1 => '±', 0xb2 => 'І',
            0xb3 => 'і', 0xb4 => 'ґ', 0xb5 => 'µ', 0xb6 => '¶', 0xb7 => '·',
            0xb8 => 'ё', 0xb9 => '№', 0xba => 'є', 0xbb => '»', 0xbc => 'ј',
            0xbd => 'Ѕ', 0xbe => 'ѕ', 0xbf => 'ї',
            _ => '?',
        },
        0xc0..=0xff => char::from_u32(0x0410 + (b as u32 - 0xc0)).unwrap_or('?'),
    }
}

fn decode_name_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| cp1251_char(b)).collect(),
    }
}

fn parse_name(name: &[u8]) -> Option<String> {
    let tlv = parse_padded_tlv(name, "name.key").ok()?;
    if tlv.tag != 0x30 {
        return None;
    }
    let fields = der::children(tlv.content).ok()?;
    for f in fields {
        if matches!(f.tag, 0x16 | 0x13 | 0x0c) {
            let end = f
                .content
                .iter()
                .rposition(|&b| b != 0xff && b != 0)
                .map(|i| i + 1)
                .unwrap_or(0);
            return Some(decode_name_bytes(&f.content[..end]).trim().to_string());
        }
    }
    None
}

fn parse_masks(blob: &[u8]) -> Result<(Vec<u8>, [u8; 12]), String> {
    let t = parse_padded_tlv(blob, "masks.key")?;
    expect(t, 0x30, "masks")?;
    let f = der::children(t.content).map_err(|e| format!("CryptoPro masks.key: {}", e))?;
    if f.len() < 2 {
        return Err("CryptoPro masks.key: too few fields".into());
    }
    let mask = expect(f[0], 0x04, "mask")?.content.to_vec();
    let salt_raw = expect(f[1], 0x04, "salt")?.content;
    if salt_raw.len() != 12 {
        return Err(format!(
            "CryptoPro masks.key: salt has length {} (expected 12)",
            salt_raw.len()
        ));
    }
    let mut salt = [0u8; 12];
    salt.copy_from_slice(salt_raw);
    if mask.is_empty() || mask.len() > 128 {
        return Err("CryptoPro masks.key: unreasonable mask length".into());
    }
    Ok((mask, salt))
}

fn parse_primary(blob: &[u8]) -> Result<Vec<u8>, String> {
    let t = parse_padded_tlv(blob, "primary.key")?;
    expect(t, 0x30, "primary")?;
    let f = der::children(t.content).map_err(|e| format!("CryptoPro primary.key: {}", e))?;
    let enc = f
        .first()
        .ok_or_else(|| "CryptoPro primary.key: empty".to_string())?;
    let enc = expect(*enc, 0x04, "encrypted key")?.content;
    if enc.is_empty() || enc.len() % 8 != 0 || enc.len() > 128 {
        return Err("CryptoPro primary.key: bad encrypted key length".into());
    }
    Ok(enc.to_vec())
}

/// CryptoPro Key Derivation Function for 2012 container keys (Streebog-256).
pub fn cpkdf_2012(password: &str, salt: &[u8]) -> [u8; 32] {
    const MAGIC: &[u8; 32] = b"DENEFH028.760246785.IUEFHWUIO.EF";
    let mut pin4 = Vec::with_capacity(password.len() * 4);
    for &b in password.as_bytes() {
        pin4.extend_from_slice(&[b, 0, 0, 0]);
    }
    let h = if pin4.is_empty() {
        streebog256(salt)
    } else {
        let mut data = Vec::with_capacity(salt.len() + pin4.len());
        data.extend_from_slice(salt);
        data.extend_from_slice(&pin4);
        streebog256(&data)
    };
    // CryptoPro keeps the chaining value in a 64-byte buffer: the 32-byte
    // hash occupies the first half, the second half stays zero. The XOR pads
    // in the iteration loop are 64 bytes wide (hash block size * 2).
    let mut cur = [0u8; 64];
    cur[..32].copy_from_slice(MAGIC);
    let rounds = if pin4.is_empty() { 2 } else { 2000 };
    for _ in 0..rounds {
        let mut buf = Vec::with_capacity(192);
        buf.extend(cur.iter().map(|b| b ^ 0x36));
        buf.extend_from_slice(&h);
        buf.extend(cur.iter().map(|b| b ^ 0x5c));
        buf.extend_from_slice(&h);
        let next = streebog256(&buf);
        cur.fill(0);
        cur[..32].copy_from_slice(&next);
    }
    let mut buf = Vec::with_capacity(64 + salt.len() + pin4.len());
    buf.extend(cur[..32].iter().map(|b| b ^ 0x36));
    buf.extend_from_slice(salt);
    buf.extend(cur[..32].iter().map(|b| b ^ 0x5c));
    if !pin4.is_empty() {
        buf.extend_from_slice(&pin4);
    }
    let inner = streebog256(&buf);
    streebog256(&inner)
}

fn decrypt_pair(
    masks_blob: &[u8],
    primary_blob: &[u8],
    password: &str,
    curve: Curve,
    primary_fp: Option<&[u8; 8]>,
    cert: Option<&Certificate>,
) -> Option<PrivateKey> {
    let (mask, salt) = parse_masks(masks_blob).ok()?;
    let enc = parse_primary(primary_blob).ok()?;
    let prm: Params = curve.params();
    let size = prm.size;
    if mask.len() != size || enc.len() != size {
        return None;
    }
    let derive = cpkdf_2012(password, &salt);
    for sbox in [&SBOX_TC26_Z, &SBOX_CRYPTOPRO_A] {
        let cipher = Gost89::new(sbox, &derive);
        let plain = cipher.decrypt_ecb(&enc);
        if plain.len() != size {
            continue;
        }
        let key_with_mask = BigUint::from_bytes_le(&plain);
        let mask_int = BigUint::from_bytes_le(&mask);
        let mask_inv = prm.q_inv(&mask_int)?;
        let d = prm.q_mul(&key_with_mask, &mask_inv);
        if d.is_zero() || d >= prm.q {
            continue;
        }
        let key = PrivateKey { curve, d };
        let pubk = key.public_key();
        if let Some(c) = cert {
            if c.public_key != pubk {
                continue;
            }
        }
        if let Some(fp) = primary_fp {
            let pub_bytes = pubk.to_bytes_le();
            if pub_bytes.len() < 8 || &pub_bytes[..8] != fp {
                continue;
            }
        }
        return Some(key);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::x509;

    fn build_synthetic(key: &PrivateKey, password: &str) -> RawContainer {
        let cert_der =
            x509::create_self_signed(key, "CN=Test CryptoPro Container, O=Test, C=RU", 30, false)
                .unwrap();
        let pub_bytes = key.public_key().to_bytes_le();
        let mut fp = [0u8; 8];
        fp.copy_from_slice(&pub_bytes[..8]);
        let inner = der::seq(&[
            der::tlv(0x85, &cert_der),
            der::tlv(0x8a, &fp),
        ]);
        let header = der::seq(&[inner, der::octet_string(&[0u8; 4])]);

        let prm = key.curve.params();
        let size = prm.size;
        let mask = BigUint::from(0x123456789abcdefu64) % &prm.q;
        let mask_bytes = int_to_le_padded(&mask, size);
        let masked = prm.q_mul(&key.d, &mask);
        let masked_bytes = int_to_le_padded(&masked, size);
        let salt = [0x42u8; 12];
        let kdf = cpkdf_2012(password, &salt);
        let enc = Gost89::new(&SBOX_TC26_Z, &kdf).encrypt_ecb(&masked_bytes);
        let masks = der::seq(&[
            der::octet_string(&mask_bytes),
            der::octet_string(&salt),
            der::octet_string(&[1, 2, 3, 4]),
        ]);
        let primary = der::seq(&[der::octet_string(&enc)]);
        let name = der::seq(&[der::tlv(0x16, b"test-container")]);
        RawContainer {
            header,
            masks,
            primary,
            masks2: None,
            primary2: None,
            name: Some(name),
        }
    }

    #[test]
    fn synthetic_container_decrypts_with_empty_password() {
        for curve in [Curve::P256A, Curve::P512A] {
            let key = PrivateKey::generate(curve).unwrap();
            let raw = build_synthetic(&key, "");
            let info = raw.info().unwrap();
            assert_eq!(info.name, "test-container");
            assert!(info.certificate.is_some());
            assert_eq!(info.curve, Some(curve));
            let dec = raw.decrypt_private_key("").unwrap();
            assert_eq!(dec.curve, curve);
            assert_eq!(dec.public_key(), key.public_key());
        }
    }

    #[test]
    fn synthetic_container_with_password_and_backup() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let mut raw = build_synthetic(&key, "secret");
        assert!(raw.decrypt_private_key("").is_err());
        assert_eq!(
            raw.decrypt_private_key("secret").unwrap().public_key(),
            key.public_key()
        );
        // Break primary pair, keep valid backup pair (same encrypted blob works).
        let m2 = raw.masks.clone();
        let p2 = raw.primary.clone();
        raw.masks = der::seq(&[der::octet_string(&[0u8; 32])]);
        raw.primary = der::seq(&[der::octet_string(&[0u8; 32])]);
        raw.masks2 = Some(m2);
        raw.primary2 = Some(p2);
        assert_eq!(
            raw.decrypt_private_key("secret").unwrap().public_key(),
            key.public_key()
        );
    }

    #[test]
    fn detects_key_purpose_from_header_params() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert_der = x509::create_self_signed(&key, "CN=Key Kind Test", 10, false).unwrap();
        let pub_bytes = key.public_key().to_bytes_le();
        for (oid, expected) in [
            ("1.2.643.7.1.1.6.1", KeyKind::Exchange),
            ("1.2.643.7.1.1.1.1", KeyKind::Signature),
        ] {
            let params = der::seq(&[
                der::oid(oid),
                der::seq(&[
                    der::oid("1.2.643.7.1.2.1.1.1"),
                    der::oid("1.2.643.7.1.1.2.2"),
                ]),
            ]);
            let inner = der::seq(&[
                params,
                der::tlv(0x85, &cert_der),
                der::tlv(0x8a, &pub_bytes[..8]),
            ]);
            let header = der::seq(&[inner, der::octet_string(&[0u8; 4])]);
            let raw = RawContainer {
                header,
                ..Default::default()
            };
            let info = raw.info().unwrap();
            assert_eq!(info.key_kind, expected);
            assert_eq!(info.curve, Some(Curve::P256A));
        }
    }

    #[test]
    fn rejects_garbage_header() {
        assert!(parse_header(&[0x30, 0x00]).is_err());
        assert!(parse_header(&[0x04, 0x00]).is_err());
    }
}
