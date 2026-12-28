//! CMS (PKCS#7) SignedData with GOST R 34.10-2012 / Streebog, CAdES-BES style,
//! wire-compatible with CryptoPro CSP.

use crate::der::{self, expect, parse_one, tlv, Tlv};
use crate::gost::curve::Curve;
use crate::gost::hash::HashAlg;
use crate::gost::sign::PrivateKey;
use crate::x509::Certificate;

pub const OID_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";

pub const OID_ATTR_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_ATTR_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_ATTR_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
pub const OID_ATTR_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";

#[derive(Clone, Debug)]
pub struct SignOptions {
    /// Do not embed the content into the CMS (detached signature).
    pub detached: bool,
    /// Include the signer certificate into the CMS.
    pub include_cert: bool,
    /// Omit signedAttrs entirely (plain PKCS#7 signature, not CAdES).
    pub no_attrs: bool,
    /// Include the signing-time attribute.
    pub include_signing_time: bool,
    /// Include signingCertificateV2 attribute.
    pub include_signing_cert_v2: bool,
    /// Include issuerSerial inside ESSCertIDv2.
    pub cades_strict: bool,
    /// Explicit signing time (unix seconds); defaults to now.
    pub signing_time: Option<i64>,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions {
            detached: false,
            include_cert: true,
            no_attrs: false,
            include_signing_time: true,
            include_signing_cert_v2: true,
            cades_strict: false,
            signing_time: None,
        }
    }
}

fn alg_id(oid: &str) -> Vec<u8> {
    der::seq(&[der::oid(oid), der::null()])
}

/// Build one Attribute ::= SEQUENCE { attrType OID, attrValues SET OF AttributeValue }.
fn attribute(oid: &str, values: Vec<Vec<u8>>) -> Vec<u8> {
    der::seq(&[der::oid(oid), der::set_of(&values)])
}

fn curve_hash(curve: Curve) -> HashAlg {
    match curve {
        Curve::P256A => HashAlg::Streebog256,
        Curve::P512A => HashAlg::Streebog512,
    }
}

fn signing_cert_v2_value(cert: &Certificate, hash: HashAlg, with_issuer_serial: bool) -> Vec<u8> {
    let cert_hash = hash.digest(&cert.raw);
    let mut ess_parts = vec![
        der::seq(&[der::oid(hash.oid()), der::null()]),
        der::octet_string(&cert_hash),
    ];
    if with_issuer_serial {
        let general_names = der::seq(&[der::ctx(4, true, &cert.issuer.raw)]);
        let issuer_serial = der::seq(&[general_names, der::integer_pos(&cert.serial)]);
        ess_parts.push(issuer_serial);
    }
    let ess_cert_id = der::seq(&ess_parts);
    let signing_certificate_v2 = der::seq(&[der::seq(&[ess_cert_id])]);
    signing_certificate_v2
}

/// Create a CMS SignedData message.
pub fn sign(
    key: &PrivateKey,
    cert: &Certificate,
    data: &[u8],
    opts: &SignOptions,
) -> Result<Vec<u8>, String> {
    if cert.public_key.curve != key.curve || cert.public_key != key.public_key() {
        return Err("certificate public key does not match private key".into());
    }
    let curve = key.curve;
    let hash = curve_hash(curve);
    let content_digest = hash.digest(data);

    let signer_info = if opts.no_attrs {
        let sig = key.sign_digest(&content_digest)?;
        der::seq(&[
            der::integer_u64(1),
            der::seq(&[cert.issuer.raw.clone(), der::integer_pos(&cert.serial)]),
            alg_id(hash.oid()),
            alg_id(curve.sig_oid()),
            der::octet_string(&sig),
        ])
    } else {
        let mut attrs: Vec<Vec<u8>> = Vec::new();
        // content-type
        attrs.push(attribute(OID_ATTR_CONTENT_TYPE, vec![der::oid(OID_DATA)]));
        // signing-time
        if opts.include_signing_time {
            let t = opts.signing_time.unwrap_or_else(der::now_unix);
            attrs.push(attribute(OID_ATTR_SIGNING_TIME, vec![der::x509_time(t)]));
        }
        // message-digest
        attrs.push(attribute(
            OID_ATTR_MESSAGE_DIGEST,
            vec![der::octet_string(&content_digest)],
        ));
        // signingCertificateV2
        if opts.include_signing_cert_v2 {
            let v = signing_cert_v2_value(cert, hash, opts.cades_strict);
            attrs.push(attribute(OID_ATTR_SIGNING_CERT_V2, vec![v]));
        }
        let mut sorted = attrs.clone();
        sorted.sort();
        let attrs_content = der::concat(&sorted);
        let signed_attrs_for_hash = tlv(0x31, &attrs_content);
        let attrs_digest = hash.digest(&signed_attrs_for_hash);
        let sig = key.sign_digest(&attrs_digest)?;

        der::seq(&[
            der::integer_u64(1),
            der::seq(&[cert.issuer.raw.clone(), der::integer_pos(&cert.serial)]),
            alg_id(hash.oid()),
            tlv(0xa0, &attrs_content), // [0] IMPLICIT signedAttrs
            alg_id(curve.sig_oid()),
            der::octet_string(&sig),
        ])
    };

    let encap = if opts.detached {
        der::seq(&[der::oid(OID_DATA)])
    } else {
        der::seq(&[
            der::oid(OID_DATA),
            der::ctx(0, true, &der::octet_string(data)),
        ])
    };

    let mut sd_parts = vec![
        der::integer_u64(1), // version
        der::set(&[alg_id(hash.oid())]), // digestAlgorithms
        encap,
    ];
    if opts.include_cert {
        // certificates [0] IMPLICIT SET OF Certificate
        sd_parts.push(tlv(0xa0, &cert.raw));
    }
    sd_parts.push(der::set(&[signer_info])); // signerInfos

    let signed_data = der::seq(&sd_parts);
    Ok(der::seq(&[
        der::oid(OID_SIGNED_DATA),
        der::ctx(0, true, &signed_data),
    ]))
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VerifyResult {
    pub signer_subject: String,
    pub signer_serial: String,
    pub signer_cert: Option<Certificate>,
    pub digest_algorithm: String,
    pub has_signed_attrs: bool,
    pub signing_time: Option<String>,
    pub inside_content: bool,
}

fn parse_attribute_values(attr: Tlv<'_>) -> Result<(String, Vec<Tlv<'_>>), String> {
    expect(attr, 0x30, "Attribute")?;
    let parts = der::children(attr.content)?;
    if parts.len() < 2 {
        return Err("Attribute: too few fields".into());
    }
    let oid = der::tlv_oid(parts[0])?;
    expect(parts[1], 0x31, "attrValues")?;
    let values = der::children(parts[1].content)?;
    Ok((oid, values))
}

/// Verify a CMS SignedData message. Returns one result per SignerInfo.
/// `extra_certs` are used to find the signer certificate when the CMS has no
/// embedded certificates.
pub fn verify(
    cms_der: &[u8],
    detached_data: Option<&[u8]>,
    extra_certs: &[Certificate],
) -> Result<Vec<VerifyResult>, String> {
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    let content_type = der::tlv_oid(ci[0])?;
    if content_type != OID_SIGNED_DATA {
        return Err(format!("CMS: not SignedData (found {})", content_type));
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT SignedData")?;
    let sd_tlv = parse_one(inner.content)?;
    expect(sd_tlv, 0x30, "SignedData")?;
    let sd = der::children(sd_tlv.content)?;
    if sd.len() < 4 {
        return Err("CMS: SignedData too short".into());
    }
    // version, digestAlgorithms, encapContentInfo, [certificates], [crls], signerInfos
    let encap = expect(sd[2], 0x30, "EncapsulatedContentInfo")?;
    let encap_parts = der::children(encap.content)?;
    let econtent_type = der::tlv_oid(*encap_parts.first().ok_or("CMS: empty eContentInfo")?)?;
    if econtent_type != OID_DATA {
        return Err(format!("CMS: unsupported content type {}", econtent_type));
    }
    let embedded = if let Some(t) = encap_parts.get(1) {
        if t.tag == 0xa0 {
            let oct = parse_one(t.content)?;
            expect(oct, 0x04, "eContent OCTET STRING")?;
            Some(oct.content.to_vec())
        } else {
            None
        }
    } else {
        None
    };

    let mut certs: Vec<Certificate> = Vec::new();
    let mut signer_infos_tlv: Option<Tlv<'_>> = None;
    for t in &sd[3..] {
        match t.tag {
            0xa0 => {
                // certificates [0] IMPLICIT SET OF Certificate
                for c in der::children(t.content)? {
                    match Certificate::from_der(c.full) {
                        Ok(cert) => certs.push(cert),
                        Err(_) => {
                            // Skip certificates we cannot parse (e.g. non-GOST ones).
                        }
                    }
                }
            }
            0xa1 => { /* crls - ignored */ }
            0x31 => signer_infos_tlv = Some(*t),
            _ => {}
        }
    }
    let signer_infos_tlv = signer_infos_tlv.ok_or("CMS: no signerInfos")?;
    let signer_infos = der::children(signer_infos_tlv.content)?;

    let content: Vec<u8> = match (&embedded, detached_data) {
        (Some(emb), Some(det)) => {
            if emb != det {
                return Err("CMS: embedded content differs from detached data".into());
            }
            emb.clone()
        }
        (Some(emb), None) => emb.clone(),
        (None, Some(det)) => det.to_vec(),
        (None, None) => {
            return Err("CMS: detached signature, data must be supplied with --detached".into())
        }
    };
    let inside_content = embedded.is_some();

    if signer_infos.is_empty() {
        return Err("CMS: no SignerInfo".into());
    }

    let mut results = Vec::new();
    for si in signer_infos {
        expect(si, 0x30, "SignerInfo")?;
        let f = der::children(si.content)?;
        if f.len() < 5 {
            return Err("CMS: SignerInfo too short".into());
        }
        let mut idx = 1;
        // sid
        let (issuer_raw, serial, ski): (Vec<u8>, Vec<u8>, Option<Vec<u8>>) = match f[idx].tag {
            0x30 => {
                let p = der::children(f[idx].content)?;
                if p.len() < 2 {
                    return Err("CMS: bad IssuerAndSerialNumber".into());
                }
                expect(p[0], 0x30, "issuer Name")?;
                let serial = der::tlv_to_bytes(p[1])?;
                (p[0].full.to_vec(), serial, None)
            }
            0x80 => (Vec::new(), Vec::new(), Some(f[idx].content.to_vec())),
            t => return Err(format!("CMS: unsupported sid tag {:#04x}", t)),
        };
        idx += 1;

        // digestAlgorithm
        let digest_alg_tlv = expect(f[idx], 0x30, "digestAlgorithm")?;
        idx += 1;
        let da_parts = der::children(digest_alg_tlv.content)?;
        let digest_oid = der::tlv_oid(*da_parts.first().ok_or("CMS: empty digest alg")?)?;
        let hash = HashAlg::from_oid(&digest_oid)
            .ok_or_else(|| format!("CMS: unsupported digest algorithm {}", digest_oid))?;

        // signedAttrs [0] IMPLICIT optional
        let mut signed_attrs_content: Option<Vec<u8>> = None;
        if f.get(idx).map(|t| t.tag) == Some(0xa0) {
            signed_attrs_content = Some(f[idx].content.to_vec());
            idx += 1;
        }

        // signatureAlgorithm
        let sig_alg_tlv = expect(
            *f.get(idx).ok_or("CMS: no signatureAlgorithm")?,
            0x30,
            "signatureAlgorithm",
        )?;
        idx += 1;
        let sa_parts = der::children(sig_alg_tlv.content)?;
        let sig_oid = der::tlv_oid(*sa_parts.first().ok_or("CMS: empty sig alg")?)?;
        let curve = Curve::from_sig_oid(&sig_oid)
            .ok_or_else(|| format!("CMS: unsupported signature algorithm {}", sig_oid))?;

        // signature
        let sig_oct = expect(
            *f.get(idx).ok_or("CMS: no signature value")?,
            0x04,
            "signature OCTET STRING",
        )?;
        let signature = sig_oct.content.to_vec();

        if !issuer_raw.is_empty() {
            if !certs.iter().any(|c| c.issuer.raw == issuer_raw && c.serial == serial) {
                // not embedded: try the serial-only match regardless of issuer
            }
        }

        // find signer certificate
        let all_certs: Vec<&Certificate> = certs.iter().chain(extra_certs.iter()).collect();
        let signer_cert = if ski.is_some() {
            all_certs
                .iter()
                .find(|c| c.ski.as_deref() == ski.as_deref())
                .copied()
        } else {
            all_certs
                .iter()
                .find(|c| c.issuer.raw == issuer_raw && c.serial == serial)
                .copied()
        };
        if signer_cert.is_none() {
            return Err(
                "CMS: signer certificate not found (not embedded; pass --cert or --ca)".into(),
            );
        }
        let cert = signer_cert.unwrap();
        if cert.public_key.curve != curve {
            return Err("CMS: signature algorithm does not match signer certificate key".into());
        }
        let expected_hash = curve_hash(curve);
        if hash != expected_hash {
            return Err(format!(
                "CMS: digest algorithm {} does not match signature algorithm",
                hash.name()
            ));
        }
        let hash_check = |digest: &[u8], data: &[u8]| digest == hash.digest(data).as_slice();

        let mut signing_time: Option<String> = None;
        let mut has_signed_attrs = false;

        if let Some(sa_content) = signed_attrs_content {
            has_signed_attrs = true;
            // The signed bytes are the SET OF DER encoding (tag 0x31) of the received attrs.
            let signed_attrs_der = tlv(0x31, &sa_content);
            let attrs = der::children(&sa_content)?;
            let mut content_digest_checked = false;
            for a in attrs {
                let (oid, values) = parse_attribute_values(a)?;
                let first = values.first().copied();
                match oid.as_str() {
                    OID_ATTR_CONTENT_TYPE => {
                        if let Some(v) = first {
                            let ct = der::tlv_oid(v)?;
                            if ct != OID_DATA {
                                return Err(format!("CMS: signed content-type {} is not data", ct));
                            }
                        }
                    }
                    OID_ATTR_MESSAGE_DIGEST => {
                        let v = first.ok_or("CMS: empty message-digest attribute")?;
                        expect(v, 0x04, "message-digest")?;
                        if !hash_check(v.content, &content) {
                            return Err("CMS: message digest does not match content".into());
                        }
                        content_digest_checked = true;
                    }
                    OID_ATTR_SIGNING_TIME => {
                        if let Some(v) = first {
                            if let Ok(s) = der::parse_time_str(v) {
                                signing_time = Some(s);
                            }
                        }
                    }
                    OID_ATTR_SIGNING_CERT_V2 => {
                        let v = first.ok_or("CMS: empty signingCertificateV2")?;
                        verify_signing_cert_v2(v, cert, hash)?;
                    }
                    _ => {}
                }
            }
            if !content_digest_checked {
                return Err("CMS: signedAttrs has no message-digest attribute".into());
            }
            let attrs_digest = hash.digest(&signed_attrs_der);
            if !cert.public_key.verify_digest(&attrs_digest, &signature)? {
                return Err("CMS: signature over signedAttrs is invalid".into());
            }
        } else {
            let content_digest = hash.digest(&content);
            if !cert.public_key.verify_digest(&content_digest, &signature)? {
                return Err("CMS: signature is invalid".into());
            }
        }

        results.push(VerifyResult {
            signer_subject: cert.subject.to_string_ldap(),
            signer_serial: cert.serial_hex(),
            signer_cert: Some(cert.clone()),
            digest_algorithm: hash.name().to_string(),
            has_signed_attrs,
            signing_time,
            inside_content,
        });
    }
    Ok(results)
}

fn verify_signing_cert_v2(
    value: Tlv<'_>,
    cert: &Certificate,
    default_hash: HashAlg,
) -> Result<(), String> {
    // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, ... }
    expect(value, 0x30, "SigningCertificateV2")?;
    let parts = der::children(value.content)?;
    let certs = parts.first().ok_or("SigningCertificateV2: no certs")?;
    expect(*certs, 0x30, "certs")?;
    let ids = der::children(certs.content)?;
    let first = ids.first().ok_or("SigningCertificateV2: empty certs")?;
    expect(*first, 0x30, "ESSCertIDv2")?;
    let f = der::children(first.content)?;
    let mut idx = 0;
    let mut hash = default_hash;
    if f.get(idx).map(|t| t.tag) == Some(0x30) {
        let alg = der::children(f[idx].content)?;
        let oid = der::tlv_oid(*alg.first().ok_or("ESSCertIDv2: empty hash alg")?)?;
        hash = HashAlg::from_oid(&oid)
            .ok_or_else(|| format!("ESSCertIDv2: unsupported hash {}", oid))?;
        idx += 1;
    }
    let cert_hash = expect(
        *f.get(idx).ok_or("ESSCertIDv2: no certHash")?,
        0x04,
        "certHash",
    )?;
    let expected = hash.digest(&cert.raw);
    if cert_hash.content != expected.as_slice() {
        return Err("CMS: signingCertificateV2 cert hash mismatch".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::gost::PrivateKey;
    use crate::x509;

    fn setup(curve: Curve) -> (PrivateKey, Certificate) {
        let key = PrivateKey::generate(curve).unwrap();
        let cert_der = x509::create_self_signed(&key, "CN=Test Signer, O=Example, C=RU", 30, false).unwrap();
        let cert = Certificate::from_der(&cert_der).unwrap();
        (key, cert)
    }

    #[test]
    fn attached_roundtrip_both_curves() {
        for curve in [Curve::P256A, Curve::P512A] {
            let (key, cert) = setup(curve);
            let data = b"document to sign";
            let cms = sign(&key, &cert, data, &SignOptions::default()).unwrap();
            let res = verify(&cms, None, &[]).unwrap();
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].signer_serial, cert.serial_hex());
            assert!(res[0].has_signed_attrs);
            assert!(res[0].inside_content);
            assert_eq!(res[0].digest_algorithm, match curve {
                Curve::P256A => "Streebog-256",
                Curve::P512A => "Streebog-512",
            });
        }
    }

    #[test]
    fn detached_roundtrip() {
        let (key, cert) = setup(Curve::P256A);
        let data = b"detached document";
        let opts = SignOptions { detached: true, ..Default::default() };
        let cms = sign(&key, &cert, data, &opts).unwrap();
        let res = verify(&cms, Some(data), &[]).unwrap();
        assert!(!res[0].inside_content);
        assert!(verify(&cms, None, &[]).is_err());
        assert!(verify(&cms, Some(b"other data"), &[]).is_err());
    }

    #[test]
    fn no_attrs_and_no_cert_roundtrip() {
        let (key, cert) = setup(Curve::P256A);
        let data = b"plain pkcs7";
        let opts = SignOptions {
            no_attrs: true,
            include_cert: false,
            ..Default::default()
        };
        let cms = sign(&key, &cert, data, &opts).unwrap();
        assert!(verify(&cms, None, &[]).is_err(), "no embedded cert, no extra cert");
        let res = verify(&cms, None, std::slice::from_ref(&cert)).unwrap();
        assert!(!res[0].has_signed_attrs);
    }

    #[test]
    fn cades_strict_roundtrip() {
        let (key, cert) = setup(Curve::P512A);
        let opts = SignOptions { cades_strict: true, ..Default::default() };
        let cms = sign(&key, &cert, b"strict", &opts).unwrap();
        let res = verify(&cms, None, &[]).unwrap();
        assert_eq!(res.len(), 1);
    }

    #[test]
    fn tampered_content_and_signature_fail() {
        let (key, cert) = setup(Curve::P256A);
        let data = b"important";
        let mut cms = sign(&key, &cert, data, &SignOptions::default()).unwrap();
        // flip a byte inside the embedded content ("important" appears in DER)
        let pos = cms.windows(data.len()).position(|w| w == data).unwrap();
        cms[pos] ^= 1;
        assert!(verify(&cms, None, &[]).is_err());

        let mut cms2 = sign(&key, &cert, data, &SignOptions::default()).unwrap();
        let last = cms2.len() - 1;
        cms2[last] ^= 1; // corrupt signature
        assert!(verify(&cms2, None, &[]).is_err());
    }

    #[test]
    fn cert_chain_signature() {
        let ca_key = PrivateKey::generate(Curve::P256A).unwrap();
        let ca_der = x509::create_self_signed(&ca_key, "CN=Test CA, O=Example, C=RU", 30, true).unwrap();
        let ca = Certificate::from_der(&ca_der).unwrap();
        let leaf_key = PrivateKey::generate(Curve::P256A).unwrap();
        let leaf_name = x509::Name::from_string("CN=Leaf, O=Example, C=RU").unwrap();
        let now = der::now_unix();
        let spec = x509::CertSpec {
            subject: &leaf_name,
            subject_key: &leaf_key.public_key(),
            issuer: &ca.subject,
            issuer_key: &ca_key,
            issuer_ski: ca.ski.as_deref(),
            serial: vec![1, 2, 3, 4],
            not_before: now - 60,
            not_after: now + 3600,
            is_ca: false,
            key_usage: x509::KU_DIGITAL_SIGNATURE,
        };
        let leaf_der = x509::build_certificate(&spec).unwrap();
        let leaf = Certificate::from_der(&leaf_der).unwrap();
        leaf.verify_issued_by(&ca).unwrap();
        // leaf issued by a different CA must fail
        let other_key = PrivateKey::generate(Curve::P512A).unwrap();
        let other_der = x509::create_self_signed(&other_key, "CN=Other CA, O=Example, C=RU", 30, true).unwrap();
        let other = Certificate::from_der(&other_der).unwrap();
        assert!(leaf.verify_issued_by(&other).is_err());
    }
}
