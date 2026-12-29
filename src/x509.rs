//! X.509 certificates with GOST R 34.10-2012 keys.

use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::gost::curve::Curve;
use crate::gost::hash::HashAlg;
use crate::gost::sign::PublicKey;
use crate::gost::{streebog256, PrivateKey};

pub const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
pub const OID_KEY_USAGE: &str = "2.5.29.15";
pub const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
pub const OID_SKI: &str = "2.5.29.14";
pub const OID_AKI: &str = "2.5.29.35";

pub const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
pub const KU_NON_REPUDIATION: u16 = 1 << 1;
pub const KU_KEY_ENCIPHERMENT: u16 = 1 << 2;
pub const KU_DATA_ENCIPHERMENT: u16 = 1 << 3;
pub const KU_KEY_AGREEMENT: u16 = 1 << 4;
pub const KU_KEY_CERT_SIGN: u16 = 1 << 5;
pub const KU_CRL_SIGN: u16 = 1 << 6;

// ---------------------------------------------------------------------------
// Distinguished names
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    /// DER encoding of the Name (SEQUENCE).
    pub raw: Vec<u8>,
    /// (OID, value) pairs for display.
    pub attrs: Vec<(String, String)>,
}

fn attr_oid(key: &str) -> Result<String, String> {
    let k = key.trim();
    if k.contains('.') && k.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Ok(k.to_string());
    }
    Ok(match k.to_ascii_uppercase().as_str() {
        "CN" => "2.5.4.3",
        "SN" | "SURNAME" => "2.5.4.4",
        "GIVENNAME" | "GN" => "2.5.4.42",
        "C" => "2.5.4.6",
        "L" => "2.5.4.7",
        "ST" | "S" => "2.5.4.8",
        "O" => "2.5.4.10",
        "OU" => "2.5.4.11",
        "T" | "TITLE" => "2.5.4.12",
        "E" | "EMAIL" | "EMAILADDRESS" => "1.2.840.113549.1.9.1",
        "INN" => "1.2.643.3.131.1.1",
        "OGRN" => "1.2.643.1.1.1.1",
        "SNILS" => "1.2.643.100.3",
        "OGRNIP" => "1.2.643.100.5",
        _ => return Err(format!("unknown name attribute '{}'", key)),
    }
    .to_string())
}

fn oid_short_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.42" => "GN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "T",
        "1.2.840.113549.1.9.1" => "E",
        "1.2.643.3.131.1.1" => "INN",
        "1.2.643.1.1.1.1" => "OGRN",
        "1.2.643.100.3" => "SNILS",
        _ => oid,
    }
}

impl Name {
    /// Parse from an LDAP-like string: `CN=Ivan, O=Romashka, C=RU`.
    pub fn from_string(s: &str) -> Result<Self, String> {
        let mut rdns = Vec::new();
        let mut attrs = Vec::new();
        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| format!("bad name attribute '{}' (expected KEY=VALUE)", part))?;
            let key = key.trim();
            let value = value.trim();
            let oid = attr_oid(key)?;
            let value_der = if key.eq_ignore_ascii_case("C")
                && value.len() == 2
                && value.chars().all(|c| c.is_ascii_uppercase())
            {
                der::printable_string(value)
            } else {
                der::utf8_string(value)
            };
            rdns.push(der::set(&[seq(&[der::oid(&oid), value_der])]));
            attrs.push((oid, value.to_string()));
        }
        if rdns.is_empty() {
            return Err("name is empty".into());
        }
        Ok(Name {
            raw: seq(&rdns),
            attrs,
        })
    }

    pub fn from_der(raw: &[u8]) -> Result<Self, String> {
        let tlv = parse_one(raw)?;
        let tlv = expect(tlv, 0x30, "Name")?;
        let mut attrs = Vec::new();
        for rdn in der::children(tlv.content)? {
            expect(rdn, 0x31, "RDN")?;
            for atv in der::children(rdn.content)? {
                expect(atv, 0x30, "AttributeTypeAndValue")?;
                let parts = der::children(atv.content)?;
                if parts.len() < 2 {
                    continue;
                }
                let oid = der::tlv_oid(parts[0])?;
                let value = der::parse_string_value(parts[1])
                    .unwrap_or_else(|_| format!("<{}>", hex::encode(parts[1].full)));
                attrs.push((oid, value));
            }
        }
        Ok(Name {
            raw: tlv.full.to_vec(),
            attrs,
        })
    }

    pub fn to_string_ldap(&self) -> String {
        self.attrs
            .iter()
            .map(|(o, v)| format!("{}={}", oid_short_name(o), v))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

// ---------------------------------------------------------------------------
// SubjectPublicKeyInfo
// ---------------------------------------------------------------------------

/// AlgorithmIdentifier for a GOST public key (also used as CMS
/// keyEncryptionAlgorithm for CryptoPro key transport).
pub fn key_algorithm_identifier(pubkey: &PublicKey) -> Vec<u8> {
    let curve = pubkey.curve;
    let hash_oid = if curve.is_256() {
        "1.2.643.7.1.1.2.2"
    } else {
        "1.2.643.7.1.1.2.3"
    };
    let params = seq(&[der::oid(curve.param_oid()), der::oid(hash_oid)]);
    seq(&[der::oid(curve.key_oid()), params])
}

pub fn encode_spki(pubkey: &PublicKey) -> Vec<u8> {
    let alg = key_algorithm_identifier(pubkey);
    // CryptoPro/gost-engine wrap the raw little-endian point into an OCTET STRING
    // which is then placed into the subjectPublicKey BIT STRING.
    seq(&[alg, der::bit_string(&der::octet_string(&pubkey.to_bytes_le()))])
}

/// Decode a SubjectPublicKeyInfo whose outer SEQUENCE tag was replaced by an
/// implicit context tag (used in GOST_KEY_AGREEMENT_INFO.ephem_key).
pub fn decode_spki_implicit(content: &[u8]) -> Result<PublicKey, String> {
    let tlv = Tlv {
        tag: 0x30,
        content,
        full: content,
    };
    decode_spki(tlv)
}

fn decode_spki(tlv: Tlv<'_>) -> Result<PublicKey, String> {
    expect(tlv, 0x30, "SubjectPublicKeyInfo")?;
    let parts = der::children(tlv.content)?;
    if parts.len() < 2 {
        return Err("SPKI: too few fields".into());
    }
    let alg = expect(parts[0], 0x30, "AlgorithmIdentifier")?;
    let alg_parts = der::children(alg.content)?;
    let key_oid = der::tlv_oid(*alg_parts.first().ok_or("SPKI: empty algorithm")?)?;
    let mut param_oid = None;
    if let Some(params) = alg_parts.get(1) {
        if params.tag == 0x30 {
            if let Some(first) = der::children(params.content)?.first() {
                if first.tag == 0x06 {
                    param_oid = Some(der::oid_to_string(first.content)?);
                }
            }
        }
    }
    let curve = Curve::from_key_and_params(&key_oid, param_oid.as_deref()).ok_or_else(|| {
        format!(
            "unsupported public key algorithm {} (params {:?})",
            key_oid, param_oid
        )
    })?;
    let bits = expect(parts[1], 0x03, "subjectPublicKey")?;
    if bits.content.is_empty() || bits.content[0] != 0 {
        return Err("SPKI: bad BIT STRING".into());
    }
    let raw = &bits.content[1..];
    // Standard CryptoPro layout: BIT STRING contains a DER OCTET STRING with the key.
    // Also accept a bare key for robustness.
    let key_bytes: &[u8] = if raw.first() == Some(&0x04) {
        if let Ok((inner, rest)) = der::parse_tlv(raw) {
            if inner.tag == 0x04 && rest.is_empty() {
                inner.content
            } else {
                raw
            }
        } else {
            raw
        }
    } else {
        raw
    };
    PublicKey::from_bytes_le(curve, key_bytes)
}

// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Extension {
    pub oid: String,
    pub critical: bool,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Certificate {
    pub raw: Vec<u8>,
    pub tbs: Vec<u8>,
    /// 1, 2 or 3
    pub version: u64,
    pub serial: Vec<u8>,
    pub signature_alg: String,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: i64,
    pub not_after: i64,
    pub not_before_str: String,
    pub not_after_str: String,
    pub public_key: PublicKey,
    pub extensions: Vec<Extension>,
    pub ski: Option<Vec<u8>>,
    pub aki: Option<Vec<u8>>,
    pub is_ca: bool,
    pub key_usage: Option<u16>,
    pub signature: Vec<u8>,
}

impl Certificate {
    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("cert: {}", e))?;
        expect(outer, 0x30, "Certificate")?;
        let parts = der::children(outer.content)?;
        if parts.len() < 3 {
            return Err("cert: too few fields".into());
        }
        let tbs = expect(parts[0], 0x30, "TBSCertificate")?;
        let tbs_fields = der::children(tbs.content)?;
        let mut i = 0usize;

        let version = if tbs_fields.get(i).map(|t| t.tag) == Some(0xa0) {
            let inner = der::children(tbs_fields[i].content)?;
            i += 1;
            der::tlv_to_u64(*inner.first().ok_or("cert: empty version")?)? + 1
        } else {
            1
        };
        let serial = der::tlv_to_bytes(*tbs_fields.get(i).ok_or("cert: no serial")?)?;
        i += 1;

        let sig_alg_tlv = expect(
            *tbs_fields.get(i).ok_or("cert: no sig alg")?,
            0x30,
            "signature AlgorithmIdentifier",
        )?;
        i += 1;
        let sig_alg_parts = der::children(sig_alg_tlv.content)?;
        let tbs_sig_alg = der::tlv_oid(*sig_alg_parts.first().ok_or("cert: empty sig alg")?)?;

        let issuer = Name::from_der(tbs_fields.get(i).ok_or("cert: no issuer")?.full)?;
        i += 1;

        let validity = expect(
            *tbs_fields.get(i).ok_or("cert: no validity")?,
            0x30,
            "Validity",
        )?;
        i += 1;
        let vparts = der::children(validity.content)?;
        if vparts.len() < 2 {
            return Err("cert: bad validity".into());
        }
        let not_before = der::x509_time_to_unix(vparts[0])?;
        let not_after = der::x509_time_to_unix(vparts[1])?;
        let not_before_str = der::parse_time_str(vparts[0])?;
        let not_after_str = der::parse_time_str(vparts[1])?;

        let subject = Name::from_der(tbs_fields.get(i).ok_or("cert: no subject")?.full)?;
        i += 1;

        let public_key = decode_spki(*tbs_fields.get(i).ok_or("cert: no SPKI")?)?;
        i += 1;

        // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
        let mut extensions = Vec::new();
        while i < tbs_fields.len() {
            match tbs_fields[i].tag {
                0x81 | 0x82 | 0xa1 | 0xa2 => {}
                0xa3 => {
                    let inner = der::children(tbs_fields[i].content)?;
                    let ext_seq = expect(
                        *inner.first().ok_or("cert: empty extensions wrapper")?,
                        0x30,
                        "Extensions",
                    )?;
                    for ext in der::children(ext_seq.content)? {
                        expect(ext, 0x30, "Extension")?;
                        let ep = der::children(ext.content)?;
                        let oid = der::tlv_oid(*ep.first().ok_or("ext: no oid")?)?;
                        let mut idx = 1;
                        let mut critical = false;
                        if ep.get(idx).map(|t| t.tag) == Some(0x01) {
                            critical = ep[idx].content.first().copied().unwrap_or(0) != 0;
                            idx += 1;
                        }
                        let value = expect(*ep.get(idx).ok_or("ext: no value")?, 0x04, "extnValue")?
                            .content
                            .to_vec();
                        extensions.push(Extension {
                            oid,
                            critical,
                            value,
                        });
                    }
                }
                t => {
                    // Unknown optional field: skip, but don't fail on it.
                    let _ = t;
                }
            }
            i += 1;
        }

        if tbs_sig_alg != {
            let p = der::children(parts[1].content)?;
            der::tlv_oid(*p.first().ok_or("cert: empty outer sig alg")?)?
        } {
            return Err("cert: signature algorithm mismatch between TBS and outer".into());
        }
        let signature_alg = tbs_sig_alg;

        let sig_bits = expect(parts[2], 0x03, "signatureValue")?;
        if sig_bits.content.is_empty() || sig_bits.content[0] != 0 {
            return Err("cert: bad signature BIT STRING".into());
        }
        let signature = sig_bits.content[1..].to_vec();

        let mut ski = None;
        let mut aki = None;
        let mut is_ca = false;
        let mut key_usage = None;
        for e in &extensions {
            match e.oid.as_str() {
                OID_SKI => {
                    if let Ok(t) = parse_one(&e.value) {
                        if t.tag == 0x04 {
                            ski = Some(t.content.to_vec());
                        }
                    }
                }
                OID_AKI => {
                    if let Ok(t) = parse_one(&e.value) {
                        if t.tag == 0x30 {
                            if let Ok(parts) = der::children(t.content) {
                                for p in parts {
                                    if p.tag == 0x80 {
                                        aki = Some(p.content.to_vec());
                                    }
                                }
                            }
                        }
                    }
                }
                OID_BASIC_CONSTRAINTS => {
                    if let Ok(t) = parse_one(&e.value) {
                        if t.tag == 0x30 {
                            if let Ok(parts) = der::children(t.content) {
                                if let Some(b) = parts.first() {
                                    if b.tag == 0x01 {
                                        is_ca = b.content.first().copied().unwrap_or(0) != 0;
                                    }
                                }
                            }
                        }
                    }
                }
                OID_KEY_USAGE => {
                    if let Ok(t) = parse_one(&e.value) {
                        if t.tag == 0x03 && t.content.len() >= 2 {
                            key_usage = Some(decode_key_usage(&t.content[1..]));
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(Certificate {
            raw: outer.full.to_vec(),
            tbs: tbs.full.to_vec(),
            version,
            serial,
            signature_alg,
            issuer,
            subject,
            not_before,
            not_after,
            not_before_str,
            not_after_str,
            public_key,
            extensions,
            ski,
            aki,
            is_ca,
            key_usage,
            signature,
        })
    }

    /// Verify that this certificate's signature was made by `issuer`'s key.
    pub fn verify_issued_by(&self, issuer: &Certificate) -> Result<(), String> {
        if self.issuer.raw != issuer.subject.raw {
            return Err("issuer name does not match issuer certificate subject".into());
        }
        let curve = issuer.public_key.curve;
        if !curve.accepts_sig_oid(&self.signature_alg) {
            return Err(format!(
                "signature algorithm {} is not valid for issuer key curve {:?}",
                self.signature_alg, curve
            ));
        }
        let hash = if curve.is_256() {
            HashAlg::Streebog256
        } else {
            HashAlg::Streebog512
        };
        let digest = hash.digest(&self.tbs);
        if issuer.public_key.verify_digest(&digest, &self.signature)? {
            Ok(())
        } else {
            Err("certificate signature is invalid".into())
        }
    }

    pub fn is_valid_at(&self, unix: i64) -> bool {
        unix >= self.not_before && unix <= self.not_after
    }

    pub fn serial_hex(&self) -> String {
        hex::encode_upper(&self.serial)
    }
}

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

pub fn ski_of(pubkey: &PublicKey) -> [u8; 32] {
    streebog256(&pubkey.to_bytes_le())
}

fn encode_key_usage(mask: u16) -> Vec<u8> {
    if mask == 0 {
        return der::bit_string_bits(&[0], 7);
    }
    let highest = (0..16).rev().find(|i| mask & (1 << i) != 0).unwrap();
    let nbytes = highest / 8 + 1;
    let mut bytes = vec![0u8; nbytes];
    for bit in 0..=highest {
        if mask & (1 << bit) != 0 {
            bytes[bit / 8] |= 0x80 >> (bit % 8);
        }
    }
    let unused = (nbytes * 8 - (highest + 1)) as u8;
    der::bit_string_bits(&bytes, unused)
}

fn decode_key_usage(bytes: &[u8]) -> u16 {
    let mut mask = 0u16;
    for (i, &b) in bytes.iter().enumerate() {
        for j in 0..8 {
            if b & (0x80 >> j) != 0 {
                let bit = i * 8 + j;
                if bit < 16 {
                    mask |= 1 << bit;
                }
            }
        }
    }
    mask
}

pub fn key_usage_string(mask: u16) -> String {
    let names: &[(u16, &str)] = &[
        (KU_DIGITAL_SIGNATURE, "digitalSignature"),
        (KU_NON_REPUDIATION, "nonRepudiation"),
        (KU_KEY_ENCIPHERMENT, "keyEncipherment"),
        (KU_DATA_ENCIPHERMENT, "dataEncipherment"),
        (KU_KEY_AGREEMENT, "keyAgreement"),
        (KU_KEY_CERT_SIGN, "keyCertSign"),
        (KU_CRL_SIGN, "cRLSign"),
    ];
    names
        .iter()
        .filter(|(b, _)| mask & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

fn extension(oid: &str, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der::oid(oid)];
    if critical {
        parts.push(der::boolean(true));
    }
    parts.push(der::octet_string(value_der));
    seq(&parts)
}

pub struct CertSpec<'a> {
    pub subject: &'a Name,
    pub subject_key: &'a PublicKey,
    pub issuer: &'a Name,
    pub issuer_key: &'a PrivateKey,
    /// SubjectKeyIdentifier of the issuer (for AuthorityKeyIdentifier).
    pub issuer_ski: Option<&'a [u8]>,
    pub serial: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub key_usage: u16,
}

pub fn build_certificate(spec: &CertSpec) -> Result<Vec<u8>, String> {
    let subject_ski = ski_of(spec.subject_key);
    let issuer_ski = spec.issuer_ski.map(|s| s.to_vec()).unwrap_or_else(|| subject_ski.to_vec());

    let mut exts = Vec::new();

    // Basic constraints
    let bc_value = if spec.is_ca {
        seq(&[der::boolean(true)])
    } else {
        seq(&[])
    };
    exts.push(extension(OID_BASIC_CONSTRAINTS, spec.is_ca, &bc_value));

    // Key usage
    if spec.key_usage != 0 {
        exts.push(extension(
            OID_KEY_USAGE,
            true,
            &encode_key_usage(spec.key_usage),
        ));
    }

    // Subject key identifier
    exts.push(extension(OID_SKI, false, &der::octet_string(&subject_ski)));

    // Authority key identifier
    let aki_value = seq(&[der::ctx(0, false, &issuer_ski)]);
    exts.push(extension(OID_AKI, false, &aki_value));

    let extensions_seq = seq(&exts);
    let validity = seq(&[der::x509_time(spec.not_before), der::x509_time(spec.not_after)]);
    // CryptoPro encodes signature AlgorithmIdentifier without parameters.
    let sig_alg = seq(&[der::oid(spec.issuer_key.curve.sig_oid())]);

    let tbs = seq(&[
        der::ctx(0, true, &der::integer_u64(2)), // v3
        der::integer_pos(&spec.serial),
        sig_alg.clone(),
        spec.issuer.raw.clone(),
        validity,
        spec.subject.raw.clone(),
        encode_spki(spec.subject_key),
        der::ctx(3, true, &extensions_seq),
    ]);

    let hash = if spec.issuer_key.curve.is_256() {
        HashAlg::Streebog256
    } else {
        HashAlg::Streebog512
    };
    let digest = hash.digest(&tbs);
    let sig = spec.issuer_key.sign_digest(&digest)?;

    Ok(seq(&[tbs, sig_alg, der::bit_string(&sig)]))
}

/// Self-signed certificate (serial is random, validity starts 10 minutes ago).
pub fn create_self_signed(
    key: &PrivateKey,
    dn: &str,
    days: u64,
    is_ca: bool,
) -> Result<Vec<u8>, String> {
    let name = Name::from_string(dn)?;
    let pubkey = key.public_key();
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
    serial[0] &= 0x7f;
    if serial.iter().all(|&b| b == 0) {
        serial[15] = 1;
    }
    let now = der::now_unix();
    let spec = CertSpec {
        subject: &name,
        subject_key: &pubkey,
        issuer: &name,
        issuer_key: key,
        issuer_ski: None,
        serial: serial.to_vec(),
        not_before: now - 600,
        not_after: now + days as i64 * 86400,
        is_ca,
        key_usage: if is_ca {
            KU_KEY_CERT_SIGN | KU_CRL_SIGN
        } else {
            KU_DIGITAL_SIGNATURE | KU_KEY_ENCIPHERMENT | KU_KEY_AGREEMENT
        },
    };
    build_certificate(&spec)
}

/// Verify that `cert` chains to a trusted CA. Intermediates may be supplied
/// via `intermediates` (e.g. from CMS `--cert` or a PFX bundle). A trusted
/// certificate is accepted either as the direct issuer of the current
/// certificate or when it is the self-signed root at the end of the chain.
pub fn verify_chain(
    cert: &Certificate,
    trusted: &[Certificate],
    intermediates: &[Certificate],
) -> Result<(), String> {
    let mut current = cert.clone();
    for _ in 0..8 {
        // Directly issued by a trusted CA?
        for ca in trusted {
            if current.issuer.raw == ca.subject.raw && current.verify_issued_by(ca).is_ok() {
                return Ok(());
            }
        }
        // Is current itself a trusted (self-signed) root?
        if trusted.iter().any(|ca| ca.raw == current.raw) {
            current
                .verify_issued_by(&current)
                .map_err(|_| "trusted certificate has an invalid self-signature".to_string())?;
            return Ok(());
        }
        // Walk up through an intermediate provided by the caller.
        if let Some(next) = intermediates.iter().find(|c| {
            c.raw != current.raw
                && c.subject.raw == current.issuer.raw
                && current.verify_issued_by(c).is_ok()
        }) {
            current = next.clone();
            continue;
        }
        if current.issuer.raw == current.subject.raw {
            return Err(format!(
                "certificate is not trusted: root '{}' is not in --ca",
                current.subject.to_string_ldap()
            ));
        }
        return Err(format!(
            "certificate is not issued by any --ca certificate, directly or via an intermediate passed with --cert (issuer: '{}')",
            current.issuer.to_string_ldap()
        ));
    }
    Err("certificate chain is too long".into())
}

/// Create a PKCS#10 certification request (CSR) signed by the key.
pub fn create_csr(key: &PrivateKey, dn: &str) -> Result<Vec<u8>, String> {
    let name = Name::from_string(dn)?;
    let pubkey = key.public_key();
    let cri = seq(&[
        der::integer_u64(0),
        name.raw.clone(),
        encode_spki(&pubkey),
        der::ctx(0, true, &[]), // attributes [0] IMPLICIT SET OF Attribute (empty)
    ]);
    let hash = if key.curve.is_256() {
        HashAlg::Streebog256
    } else {
        HashAlg::Streebog512
    };
    let sig = key.sign_digest(&hash.digest(&cri))?;
    let sig_alg = seq(&[der::oid(key.curve.sig_oid())]);
    Ok(seq(&[cri, sig_alg, der::bit_string(&sig)]))
}

/// Load a certificate from DER or PEM bytes.
pub fn load_cert(data: &[u8]) -> Result<Certificate, String> {
    let der = crate::pem::der_or_pem(data)?;
    Certificate::from_der(&der)
}



#[cfg(test)]
mod chain_tests {
    use super::*;

    fn make_ca(key: &PrivateKey, dn: &str) -> Vec<u8> {
        create_self_signed(key, dn, 30, true).unwrap()
    }

    fn make_issued(ca: &Certificate, ca_key: &PrivateKey, subject_key: &PrivateKey, dn: &str) -> Vec<u8> {
        let name = Name::from_string(dn).unwrap();
        let now = der::now_unix();
        let spec = CertSpec {
            subject: &name,
            subject_key: &subject_key.public_key(),
            issuer: &ca.subject,
            issuer_key: ca_key,
            issuer_ski: ca.ski.as_deref(),
            serial: vec![1, 2, 3],
            not_before: now - 60,
            not_after: now + 3600,
            is_ca: true,
            key_usage: KU_KEY_CERT_SIGN,
        };
        build_certificate(&spec).unwrap()
    }

    #[test]
    fn three_level_chain_with_intermediate() {
        let root_key = PrivateKey::generate(Curve::P256A).unwrap();
        let root = Certificate::from_der(&make_ca(&root_key, "CN=Root, O=Test, C=RU")).unwrap();
        let inter_key = PrivateKey::generate(Curve::P256A).unwrap();
        let inter = Certificate::from_der(&make_issued(&root, &root_key, &inter_key, "CN=Intermediate, O=Test, C=RU")).unwrap();
        let leaf_key = PrivateKey::generate(Curve::P256A).unwrap();
        let leaf = Certificate::from_der(&make_issued(&inter, &inter_key, &leaf_key, "CN=Leaf, O=Test, C=RU")).unwrap();

        // Direct verification leaf -> root fails without the intermediate.
        assert!(verify_chain(&leaf, std::slice::from_ref(&root), &[]).is_err());
        // With the intermediate passed via the "extra certs" list it succeeds.
        verify_chain(&leaf, std::slice::from_ref(&root), std::slice::from_ref(&inter)).unwrap();
        // Wrong root fails.
        let other_key = PrivateKey::generate(Curve::P512A).unwrap();
        let other_root = Certificate::from_der(&make_ca(&other_key, "CN=Other Root, O=Test, C=RU")).unwrap();
        assert!(verify_chain(&leaf, &[other_root], std::slice::from_ref(&inter)).is_err());
    }
}
