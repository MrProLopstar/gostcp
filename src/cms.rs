//! CMS (PKCS#7) SignedData with GOST R 34.10-2012 / Streebog, CAdES-BES style,
//! wire-compatible with CryptoPro CSP.

use crate::der::{self, expect, parse_one, tlv, Tlv};
use crate::gost::curve::Curve;
use crate::gost::hash::HashAlg;
use crate::gost::sign::{PrivateKey, PublicKey};
use crate::x509::Certificate;

pub const OID_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";

pub const OID_ATTR_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_ATTR_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_ATTR_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
pub const OID_ATTR_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
pub const OID_ATTR_SIGNATURE_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.14";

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
    curve.hash_alg()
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
    sign_with_content_type(key, cert, data, OID_DATA, opts)
}

/// Create a CMS SignedData message with an explicit eContentType (used by
/// RFC 3161 timestamp tokens, where the content type is id-ct-TSTInfo).
pub fn sign_with_content_type(
    key: &PrivateKey,
    cert: &Certificate,
    data: &[u8],
    content_type: &str,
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
        attrs.push(attribute(
            OID_ATTR_CONTENT_TYPE,
            vec![der::oid(content_type)],
        ));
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
        der::seq(&[der::oid(content_type)])
    } else {
        der::seq(&[
            der::oid(content_type),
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

/// Add a CAdES-T signature timestamp (id-aa-signatureTimeStampToken) to the
/// SignerInfo(s) of an existing CMS SignedData. The timestamp token is issued
/// by the given TSA key/certificate over the SignerInfo signature value.
pub fn add_signature_timestamp(
    cms_der: &[u8],
    tsa_key: &PrivateKey,
    tsa_cert: &Certificate,
) -> Result<Vec<u8>, String> {
    if tsa_cert.public_key != tsa_key.public_key() {
        return Err("CMS: TSA certificate does not match TSA private key".into());
    }
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    let content_type_oid = ci[0].full.to_vec();
    if der::tlv_oid(ci[0])? != OID_SIGNED_DATA {
        return Err("CMS: not SignedData".into());
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT SignedData")?;
    let sd_tlv = parse_one(inner.content)?;
    expect(sd_tlv, 0x30, "SignedData")?;
    let sd_children = der::children(sd_tlv.content)?;
    if sd_children.is_empty() {
        return Err("CMS: empty SignedData".into());
    }
    let last_idx = sd_children.len() - 1;
    let si_set = expect(sd_children[last_idx], 0x31, "signerInfos")?;
    let mut new_sis = Vec::new();
    for si in der::children(si_set.content)? {
        expect(si, 0x30, "SignerInfo")?;
        let fields = der::children(si.content)?;
        if fields.len() < 5 {
            return Err("CMS: SignerInfo too short".into());
        }
        let digest_oid = {
            let da = der::children(expect(fields[2], 0x30, "digestAlgorithm")?.content)?;
            der::tlv_oid(*da.first().ok_or("CMS: empty digestAlgorithm")?)?
        };
        let alg = HashAlg::from_oid(&digest_oid)
            .ok_or_else(|| format!("CMS: unsupported digest algorithm {}", digest_oid))?;
        let mut sig_idx = None;
        for (i, t) in fields.iter().enumerate() {
            if t.tag == 0x04 && i > 0 && fields[i - 1].tag == 0x30 {
                sig_idx = Some(i);
            }
        }
        let sig_idx = sig_idx.ok_or("CMS: cannot locate SignerInfo signature")?;
        let signature = fields[sig_idx].content.to_vec();
        let digest = alg.digest(&signature);
        let nonce = crate::tsp::random_nonce()?;
        let req_der = crate::tsp::build_request(alg, &digest, None, Some(&nonce), false)?;
        let req = crate::tsp::TspRequest::from_der(&req_der)?;
        let mut serial = [0u8; 8];
        getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
        serial[0] &= 0x7f;
        if serial.iter().all(|&b| b == 0) {
            serial[7] = 1;
        }
        let resp_der = crate::tsp::create_response(
            tsa_key,
            tsa_cert,
            &req,
            None,
            &serial,
            der::now_unix(),
            true,
        )?;
        let resp = crate::tsp::TspResponse::from_der(&resp_der)?;
        let token = resp.token.ok_or("TSP: response has no token")?;
        let attr = der::seq(&[
            der::oid(OID_ATTR_SIGNATURE_TIMESTAMP),
            der::set(&[token]),
        ]);
        let mut attrs = Vec::new();
        if let Some(next) = fields.get(sig_idx + 1) {
            if next.tag == 0xa1 {
                for a in der::children(next.content)? {
                    attrs.push(a.full.to_vec());
                }
            }
        }
        attrs.push(attr);
        attrs.sort();
        let mut new_fields: Vec<Vec<u8>> = fields[..=sig_idx]
            .iter()
            .map(|t| t.full.to_vec())
            .collect();
        new_fields.push(tlv(0xa1, &der::concat(&attrs)));
        new_sis.push(der::seq(&new_fields));
    }
    let mut new_sd_parts: Vec<Vec<u8>> = sd_children[..last_idx]
        .iter()
        .map(|t| t.full.to_vec())
        .collect();
    new_sd_parts.push(der::set(&new_sis));
    let new_sd = der::seq(&new_sd_parts);
    Ok(der::seq(&[
        content_type_oid,
        der::ctx(0, true, &new_sd),
    ]))
}

/// Append the given DER-encoded Attribute values to the unsignedAttrs of
/// every SignerInfo in a CMS SignedData message.
pub fn append_unsigned_attrs(
    cms_der: &[u8],
    new_attrs: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if new_attrs.is_empty() {
        return Ok(cms_der.to_vec());
    }
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    let content_type_oid = ci[0].full.to_vec();
    if der::tlv_oid(ci[0])? != OID_SIGNED_DATA {
        return Err("CMS: not SignedData".into());
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT SignedData")?;
    let sd_tlv = parse_one(inner.content)?;
    expect(sd_tlv, 0x30, "SignedData")?;
    let sd_children = der::children(sd_tlv.content)?;
    if sd_children.is_empty() {
        return Err("CMS: empty SignedData".into());
    }
    let last_idx = sd_children.len() - 1;
    let si_set = expect(sd_children[last_idx], 0x31, "signerInfos")?;
    let mut new_sis = Vec::new();
    for si in der::children(si_set.content)? {
        expect(si, 0x30, "SignerInfo")?;
        let fields = der::children(si.content)?;
        if fields.len() < 5 {
            return Err("CMS: SignerInfo too short".into());
        }
        let mut sig_idx = None;
        for (i, t) in fields.iter().enumerate() {
            if t.tag == 0x04 && i > 0 && fields[i - 1].tag == 0x30 {
                sig_idx = Some(i);
            }
        }
        let sig_idx = sig_idx.ok_or("CMS: cannot locate SignerInfo signature")?;
        let mut attrs: Vec<Vec<u8>> = Vec::new();
        if let Some(next) = fields.get(sig_idx + 1) {
            if next.tag == 0xa1 {
                for a in der::children(next.content)? {
                    attrs.push(a.full.to_vec());
                }
            }
        }
        for a in new_attrs {
            attrs.push(a.clone());
        }
        attrs.sort();
        let mut new_fields: Vec<Vec<u8>> = fields[..=sig_idx]
            .iter()
            .map(|t| t.full.to_vec())
            .collect();
        new_fields.push(tlv(0xa1, &der::concat(&attrs)));
        new_sis.push(der::seq(&new_fields));
    }
    let mut new_sd_parts: Vec<Vec<u8>> = sd_children[..last_idx]
        .iter()
        .map(|t| t.full.to_vec())
        .collect();
    new_sd_parts.push(der::set(&new_sis));
    let new_sd = der::seq(&new_sd_parts);
    Ok(der::seq(&[
        content_type_oid,
        der::ctx(0, true, &new_sd),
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
    /// CAdES-T signature timestamp (unsigned attribute), if present and valid.
    pub timestamp: Option<SignatureTimestamp>,
}

#[derive(Clone, Debug)]
pub struct SignatureTimestamp {
    pub gen_time: i64,
    pub gen_time_str: String,
    pub policy: String,
    pub serial: String,
    pub tsa_subject: String,
}

/// Extract the signed content from a CMS SignedData message (or return the
/// supplied detached data). Does not verify the signature.
pub fn extract_content(cms_der: &[u8], detached_data: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    if der::tlv_oid(ci[0])? != OID_SIGNED_DATA {
        return Err("CMS: not SignedData".into());
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT SignedData")?;
    let sd_tlv = parse_one(inner.content)?;
    expect(sd_tlv, 0x30, "SignedData")?;
    let sd = der::children(sd_tlv.content)?;
    if sd.len() < 3 {
        return Err("CMS: SignedData too short".into());
    }
    let encap = expect(sd[2], 0x30, "EncapsulatedContentInfo")?;
    let ep = der::children(encap.content)?;
    if ep.len() >= 2 && ep[1].tag == 0xa0 {
        let oct = parse_one(ep[1].content)?;
        expect(oct, 0x04, "eContent OCTET STRING")?;
        Ok(oct.content.to_vec())
    } else if let Some(d) = detached_data {
        Ok(d.to_vec())
    } else {
        Err("CMS: detached signature, data must be supplied with --detached".into())
    }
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
    verify_with_content_type(cms_der, detached_data, extra_certs, Some(OID_DATA))
}

/// Like `verify`, but optionally requires a specific eContentType
/// (`None` accepts any content type).
pub fn verify_with_content_type(
    cms_der: &[u8],
    detached_data: Option<&[u8]>,
    extra_certs: &[Certificate],
    expected_content_type: Option<&str>,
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
    if let Some(expected) = expected_content_type {
        if econtent_type != expected {
            return Err(format!(
                "CMS: unsupported content type {} (expected {})",
                econtent_type, expected
            ));
        }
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

        // signature
        let sig_oct = expect(
            *f.get(idx).ok_or("CMS: no signature value")?,
            0x04,
            "signature OCTET STRING",
        )?;
        let signature = sig_oct.content.to_vec();
        idx += 1;
        // unsignedAttrs [1] IMPLICIT SET OF Attribute (optional)
        let unsigned_attrs_content = f.get(idx).filter(|t| t.tag == 0xa1).map(|t| t.content.to_vec());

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
        let curve = cert.public_key.curve;
        if !curve.accepts_sig_oid(&sig_oid) {
            return Err(format!(
                "CMS: signature algorithm {} is not valid for the signer certificate key",
                sig_oid
            ));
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
                            if ct != econtent_type {
                                return Err(format!(
                                    "CMS: signed content-type {} does not match eContentType {}",
                                    ct, econtent_type
                                ));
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

        // CAdES-T: signature-time-stamp unsigned attribute (timestamp token over
        // the signature value). If present, it must be valid.
        let mut timestamp = None;
        if let Some(ua_content) = unsigned_attrs_content {
            for attr in der::children(&ua_content)? {
                let (oid, values) = parse_attribute_values(attr)?;
                if oid != OID_ATTR_SIGNATURE_TIMESTAMP {
                    continue;
                }
                let token = values
                    .first()
                    .ok_or("CMS: empty signature-time-stamp attribute")?;
                let certs_owned: Vec<Certificate> =
                    all_certs.iter().map(|c| (*c).clone()).collect();
                let sig_digest = hash.digest(&signature);
                let (info, tsa) = crate::tsp::verify_token_bytes(
                    token.full,
                    &certs_owned,
                    Some((hash, sig_digest.as_slice())),
                )
                .map_err(|e| format!("CMS: invalid signature timestamp: {}", e))?;
                timestamp = Some(SignatureTimestamp {
                    gen_time: info.gen_time,
                    gen_time_str: crate::tsp::format_time(info.gen_time),
                    policy: info.policy.clone(),
                    serial: info.serial_hex(),
                    tsa_subject: tsa.subject.to_string_ldap(),
                });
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
            timestamp,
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

// ---------------------------------------------------------------------------
// CMS EnvelopedData (CryptoPro key transport + GOST 28147-89 CFB)
// ---------------------------------------------------------------------------

/// id-Gost28147-89 (content encryption cipher OID, "gost89")
pub const OID_GOST28147_89: &str = "1.2.643.2.2.21";
/// id-Gost28147-89-CryptoPro-A-ParamSet
pub const OID_GOST28147_CRYPTOPRO_A: &str = "1.2.643.2.2.31.1";
/// id-tc26-gost-28147-param-Z (the S-box also used by GOST R 34.12-2015 Magma)
pub const OID_GOST28147_PARAM_Z: &str = "1.2.643.7.1.2.5.1.1";
/// TC26 CMS cipher/agreement OIDs (R 1323565.1.023-2019).
pub const OID_MAGMA_CTR_ACPKM: &str = "1.2.643.7.1.1.5.1.1";
pub const OID_MAGMA_CTR_ACPKM_OMAC: &str = "1.2.643.7.1.1.5.1.2";
pub const OID_KUZNYECHIK_CTR_ACPKM: &str = "1.2.643.7.1.1.5.2.1";
pub const OID_KUZNYECHIK_CTR_ACPKM_OMAC: &str = "1.2.643.7.1.1.5.2.2";
pub const OID_MAGMA_KEXP15: &str = "1.2.643.7.1.1.7.1.1";
pub const OID_KUZNYECHIK_KEXP15: &str = "1.2.643.7.1.1.7.2.1";

use crate::gost::gost89::{
    key_unwrap, key_wrap, Gost89Cfb, SubstBlock, SBOX_CRYPTOPRO_A, SBOX_CRYPTOPRO_B,
    SBOX_CRYPTOPRO_C, SBOX_TC26_Z,
};
use crate::gost::vko::{vko_key_for_curve, vko_raw};

fn sbox_for_param_oid(oid: &str) -> Option<SubstBlock> {
    match oid {
        OID_GOST28147_PARAM_Z => Some(SBOX_TC26_Z),
        OID_GOST28147_CRYPTOPRO_A => Some(SBOX_CRYPTOPRO_A),
        _ => None,
    }
}

/// Build GOST_KEY_TRANSPORT (CryptoPro key transport / KEG, 2012 keys).
///
/// ```text
/// GOST_KEY_TRANSPORT ::= SEQUENCE {
///   key_info            SEQUENCE { encrypted_key OCTET STRING(32), imit OCTET STRING(4) },
///   key_agreement_info [0] SEQUENCE {
///     cipher    OBJECT IDENTIFIER,             -- id-tc26-gost-28147-param-Z
///     ephem_key [0] IMPLICIT SubjectPublicKeyInfo,
///     eph_iv    OCTET STRING (8)               -- UKM
///   }
/// }
/// ```
fn build_gkt(recipient: &Certificate, key: &[u8; 32], ukm: &[u8; 8]) -> Result<Vec<u8>, String> {
    let eph = PrivateKey::generate(recipient.public_key.curve)?;
    // Legacy GOST R 34.10-2001 keys use GOST R 34.11-94 for VKO and CryptoPro
    // key wrap with the S-box matching the curve (A/B/C); the GKT cipher OID
    // stays CryptoPro-A, as CryptoPro CSP itself does. 2012 keys use TC26
    // param Z and Streebog-256.
    let (sbox, cipher_oid): (&SubstBlock, &str) = match recipient.public_key.curve {
        Curve::P256A2001 => (&SBOX_CRYPTOPRO_A, OID_GOST28147_CRYPTOPRO_A),
        Curve::P256B2001 => (&SBOX_CRYPTOPRO_B, OID_GOST28147_CRYPTOPRO_A),
        Curve::P256C2001 => (&SBOX_CRYPTOPRO_C, OID_GOST28147_CRYPTOPRO_A),
        _ => (&SBOX_TC26_Z, OID_GOST28147_PARAM_Z),
    };
    let shared = vko_key_for_curve(&eph, &recipient.public_key, ukm)?;
    let wrapped = key_wrap(sbox, &shared, ukm, key);
    let key_info = der::seq(&[
        der::octet_string(&wrapped[8..40]),
        der::octet_string(&wrapped[40..44]),
    ]);
    let spki = crate::x509::encode_spki(&eph.public_key());
    let spki_tlv = parse_one(&spki)?;
    let agreement = der::ctx(
        0,
        true,
        &der::concat(&[
            der::oid(cipher_oid),
            tlv(0xa0, spki_tlv.content), // [0] IMPLICIT SubjectPublicKeyInfo
            der::octet_string(ukm),
        ]),
    );
    Ok(der::seq(&[key_info, agreement]))
}

/// CryptoPro CSP encrypts CMS content with GOST 28147-89 CFB and the
/// CryptoPro-A parameter set regardless of the recipient key curve, so we do
/// the same. (Our decryptor also accepts param Z.)
const CONTENT_PARAM_OID: &str = OID_GOST28147_CRYPTOPRO_A;

/// Encrypt data for one or more recipient certificates. The content is
/// encrypted once (GOST 28147-89 CFB, CryptoPro key meshing); every recipient
/// gets its own ephemeral key, UKM and GOST_KEY_TRANSPORT wrapping the shared
/// content key.
pub fn encrypt_for_recipients(recipients: &[Certificate], data: &[u8]) -> Result<Vec<u8>, String> {
    if recipients.is_empty() {
        return Err("CMS: at least one recipient is required".into());
    }
    let mut content_key = [0u8; 32];
    let mut iv = [0u8; 8];
    getrandom::fill(&mut content_key).map_err(|e| e.to_string())?;
    getrandom::fill(&mut iv).map_err(|e| e.to_string())?;

    // Content is encrypted with GOST 28147-89 CFB and CryptoPro key meshing.
    let param_oid = CONTENT_PARAM_OID;
    let sbox = sbox_for_param_oid(param_oid).unwrap();
    let mut cfb = Gost89Cfb::new(sbox, &content_key, iv);
    let ciphertext = cfb.process(data, true);

    let mut ktris = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let mut ukm = [0u8; 8];
        getrandom::fill(&mut ukm).map_err(|e| e.to_string())?;
        let gkt = build_gkt(recipient, &content_key, &ukm)?;
        // KeyTransRecipientInfo (RecipientInfo CHOICE: ktri is untagged)
        ktris.push(der::seq(&[
            der::integer_u64(0),
            der::seq(&[
                recipient.issuer.raw.clone(),
                der::integer_pos(&recipient.serial),
            ]),
            crate::x509::key_algorithm_identifier(&recipient.public_key),
            der::octet_string(&gkt),
        ]));
    }

    // AlgorithmIdentifier { gost89, GOST_CIPHER_PARAMS { iv, paramSet } }
    let cipher_params = der::seq(&[der::octet_string(&iv), der::oid(param_oid)]);
    let content_alg = der::seq(&[der::oid(OID_GOST28147_89), cipher_params]);
    let enc_content_info = der::seq(&[
        der::oid(OID_DATA),
        content_alg,
        tlv(0x80, &ciphertext), // encryptedContent [0] IMPLICIT OCTET STRING
    ]);

    let enveloped = der::seq(&[
        der::integer_u64(0),
        der::set_of(&ktris), // SET OF RecipientInfo, DER-sorted
        enc_content_info,
    ]);
    Ok(der::seq(&[
        der::oid(OID_ENVELOPED_DATA),
        der::ctx(0, true, &enveloped),
    ]))
}

/// Encrypt data for a single recipient certificate.
pub fn encrypt(recipient: &Certificate, data: &[u8]) -> Result<Vec<u8>, String> {
    encrypt_for_recipients(std::slice::from_ref(recipient), data)
}

/// TC26 CMS content/key-wrap cipher family (R 1323565.1.023 / 1.025).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tc26Cipher {
    Kuznyechik,
    Magma,
}

/// Encrypt data in the TC26 CMS profile: KeyTransRecipientInfo with
/// kexp15 key wrap, CTR-ACPKM-OMAC content encryption and the encrypted OMAC
/// tag in EnvelopedData unprotectedAttrs (1.2.643.7.1.0.6.1.1).
pub fn encrypt_tc26(
    recipients: &[Certificate],
    data: &[u8],
    variant: Tc26Cipher,
) -> Result<Vec<u8>, String> {
    encrypt_tc26_mode(recipients, data, variant, false)
}

/// Like `encrypt_tc26`, but with `KeyAgreeRecipientInfo` (kari = true) or
/// `KeyTransRecipientInfo` (kari = false).
pub fn encrypt_tc26_mode(
    recipients: &[Certificate],
    data: &[u8],
    variant: Tc26Cipher,
    kari: bool,
) -> Result<Vec<u8>, String> {
    use crate::gost::keyexpimp::{kexp15, KexpCipher};
    if recipients.is_empty() {
        return Err("CMS: at least one recipient is required".into());
    }
    for r in recipients {
        if r.public_key.curve.is_2001() {
            return Err("CMS: TC26 profile supports only GOST R 34.10-2012 keys".into());
        }
    }
    let (is_kuz, content_oid, kexp_oid, kexp_cipher) = match variant {
        Tc26Cipher::Kuznyechik => (
            true,
            OID_KUZNYECHIK_CTR_ACPKM_OMAC,
            OID_KUZNYECHIK_KEXP15,
            KexpCipher::Kuznyechik,
        ),
        Tc26Cipher::Magma => (
            false,
            OID_MAGMA_CTR_ACPKM_OMAC,
            OID_MAGMA_KEXP15,
            KexpCipher::Magma,
        ),
    };
    let iv_len = kexp_cipher.iv_len();
    let tag_len = kexp_cipher.mac_len();
    let ukm_len = iv_len + 8;

    let mut content_key = [0u8; 32];
    getrandom::fill(&mut content_key).map_err(|e| e.to_string())?;
    let mut ukm = vec![0u8; ukm_len];
    getrandom::fill(&mut ukm).map_err(|e| e.to_string())?;

    let keys = crate::gost::hmac::kdf_tree_256(
        &content_key,
        b"kdf tree",
        &ukm[iv_len..],
        1,
        512,
    );
    if keys.len() < 64 {
        return Err("CMS: KDF_TREE returned too few bytes".into());
    }
    let k1: [u8; 32] = keys[..32].try_into().unwrap();
    let k2: [u8; 32] = keys[32..64].try_into().unwrap();
    let tag: Vec<u8> = if is_kuz {
        crate::gost::kuznyechik::omac(&k2, data).to_vec()
    } else {
        crate::gost::magma::omac(&k2, data).to_vec()
    };
    let mut combined = Vec::with_capacity(data.len() + tag_len);
    combined.extend_from_slice(data);
    combined.extend_from_slice(&tag);
    let stream = if is_kuz {
        let iv8: [u8; 8] = ukm[..8].try_into().unwrap();
        crate::gost::kuznyechik::ctr_acpkm(&k1, &iv8, &combined)
    } else {
        let iv4: [u8; 4] = ukm[..4].try_into().unwrap();
        crate::gost::magma::ctr_acpkm(&k1, &iv4, &combined)
    };
    let ciphertext = &stream[..data.len()];
    let encrypted_tag = &stream[data.len()..];

    let mut ktris = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let eph = PrivateKey::generate(recipient.public_key.curve)?;
        let mut ukm32 = [0u8; 32];
        getrandom::fill(&mut ukm32).map_err(|e| e.to_string())?;
        let shared = keg_key(&eph, &recipient.public_key, &ukm32)?;
        let mac_key: [u8; 32] = shared[..32].try_into().unwrap();
        let cipher_key: [u8; 32] = shared[32..].try_into().unwrap();
        let wrapped = kexp15(
            kexp_cipher,
            &mac_key,
            &cipher_key,
            &ukm32[24..24 + iv_len],
            &content_key,
        );
        let ephem_spki = crate::x509::encode_spki(&eph.public_key());
        let agreement_oid = if recipient.public_key.curve.size() == 64 {
            "1.2.643.7.1.1.6.2"
        } else {
            "1.2.643.7.1.1.6.1"
        };
        let key_alg = der::seq(&[
            der::oid(kexp_oid),
            der::seq(&[der::oid(agreement_oid)]),
        ]);
        let rid = der::seq(&[
            recipient.issuer.raw.clone(),
            der::integer_pos(&recipient.serial),
        ]);
        if kari {
            // KeyAgreeRecipientInfo [1] IMPLICIT:
            // version(3), originator [0] EXPLICIT ([1] IMPLICIT OriginatorPublicKey),
            // ukm [1] EXPLICIT OCTET STRING(32), keyEncryptionAlgorithm,
            // recipientEncryptedKeys SEQUENCE OF RecipientEncryptedKey.
            let spki_tlv = parse_one(&ephem_spki)?;
            let originator_key = tlv(0xa1, &spki_tlv.content);
            let originator = der::ctx(0, true, &originator_key);
            let ukm_tlv = der::ctx(1, true, &der::octet_string(&ukm32));
            let rek = der::seq(&[rid, der::octet_string(&wrapped)]);
            let recipient_encrypted_keys = der::seq(&[rek]);
            let kari_content = der::concat(&[
                der::integer_u64(3),
                originator,
                ukm_tlv,
                key_alg,
                recipient_encrypted_keys,
            ]);
            ktris.push(tlv(0xa1, &kari_content));
        } else {
            let key_transport = der::seq(&[
                der::octet_string(&wrapped),
                ephem_spki,
                der::octet_string(&ukm32),
            ]);
            ktris.push(der::seq(&[
                der::integer_u64(0),
                rid,
                key_alg,
                der::octet_string(&key_transport),
            ]));
        }
    }

    let content_alg = der::seq(&[
        der::oid(content_oid),
        der::seq(&[der::octet_string(&ukm)]),
    ]);
    let enc_content_info = der::seq(&[
        der::oid(OID_DATA),
        content_alg,
        tlv(0x80, ciphertext),
    ]);
    let mac_attr = der::seq(&[
        der::oid("1.2.643.7.1.0.6.1.1"),
        der::set(&[der::octet_string(encrypted_tag)]),
    ]);
    let unprotected_attrs = tlv(0xa1, &mac_attr);
    let enveloped = der::seq(&[
        der::integer_u64(0),
        der::set_of(&ktris),
        enc_content_info,
        unprotected_attrs,
    ]);
    Ok(der::seq(&[
        der::oid(OID_ENVELOPED_DATA),
        der::ctx(0, true, &enveloped),
    ]))
}

fn decrypt_gkt(private_key: &PrivateKey, gkt: &[u8]) -> Result<[u8; 32], String> {
    let (outer, _) = der::parse_ber_tlv(gkt)?;
    expect(outer, 0x30, "GOST_KEY_TRANSPORT")?;
    let parts = der::ber_children(outer.content)?;
    if parts.len() < 2 {
        return Err("GKT: too few fields".into());
    }
    let ki = der::ber_children(expect(parts[0], 0x30, "key_info")?.content)?;
    if ki.len() < 2 {
        return Err("GKT: bad key_info".into());
    }
    let encrypted_key = der::expect(ki[0], 0x04, "encrypted_key")?.content;
    let imit = der::expect(ki[1], 0x04, "imit")?.content;

    let agreement = parts[1];
    if agreement.tag != 0xa0 {
        return Err("GKT: key_agreement_info [0] is missing".into());
    }
    let ag = der::ber_children(agreement.content)?;
    let mut cipher_oid: Option<String> = None;
    let mut ephem_content: Option<&[u8]> = None;
    let mut eph_iv: Option<&[u8]> = None;
    for t in ag {
        match t.tag {
            0x06 => cipher_oid = Some(der::oid_to_string(t.content)?),
            0xa0 => ephem_content = Some(t.content),
            0x30 if ephem_content.is_none() => ephem_content = Some(t.content),
            0x04 => eph_iv = Some(t.content),
            _ => {}
        }
    }
    let cipher_oid = cipher_oid.ok_or("GKT: no cipher OID")?;
    let sbox = sbox_for_param_oid(&cipher_oid)
        .ok_or_else(|| format!("GKT: unsupported key wrap cipher {}", cipher_oid))?;
    let ephem = crate::x509::decode_spki_implicit(ephem_content.ok_or("GKT: no ephemeral key")?)?;
    let eph_iv = eph_iv.ok_or("GKT: no eph_iv")?;
    if eph_iv.len() != 8 || encrypted_key.len() != 32 || imit.len() != 4 {
        return Err("GKT: unexpected field length".into());
    }
    let mut wrapped = [0u8; 44];
    wrapped[0..8].copy_from_slice(eph_iv);
    wrapped[8..40].copy_from_slice(encrypted_key);
    wrapped[40..44].copy_from_slice(imit);
    let shared = vko_key_for_curve(private_key, &ephem, eph_iv)?;
    if let Some(key) = key_unwrap(&sbox, &shared, &wrapped) {
        return Ok(key);
    }
    // Some legacy CryptoPro installations wrap 2001 B/C keys with the matching
    // CryptoPro-B/C S-box while naming CryptoPro-A in the GKT cipher OID.
    if private_key.curve.is_2001() {
        for alt in [&SBOX_CRYPTOPRO_B, &SBOX_CRYPTOPRO_C] {
            if let Some(key) = key_unwrap(alt, &shared, &wrapped) {
                return Ok(key);
            }
        }
    }
    Err("GKT: key unwrap failed (MAC mismatch or wrong key)".to_string())
}

fn decrypt_ktri(private_key: &PrivateKey, ktri_content: &[u8]) -> Result<[u8; 32], String> {
    use crate::gost::keyexpimp::{kimp15, KexpCipher};
    let fields = der::ber_children(ktri_content)?;
    if fields.len() < 4 {
        return Err("KTRI: too few fields".into());
    }
    let ka = expect(
        fields[2],
        0x30,
        "keyEncryptionAlgorithm",
    )?;
    let ka_parts = der::ber_children(ka.content)?;
    let alg_oid = der::tlv_oid(*ka_parts.first().ok_or("KTRI: empty keyEncryptionAlgorithm")?)?;
    let enc_key = der::expect(fields[3], 0x04, "encryptedKey")?;
    if alg_oid == OID_KUZNYECHIK_KEXP15 || alg_oid == OID_MAGMA_KEXP15 {
        // TC26 KTRI with kexp15: encryptedKey = SEQUENCE {
        //   wrappedKey OCTET STRING, ephemeral SPKI, ukm OCTET STRING(32) }.
        let cipher = if alg_oid == OID_KUZNYECHIK_KEXP15 {
            KexpCipher::Kuznyechik
        } else {
            KexpCipher::Magma
        };
        let seq_tlv = parse_one(enc_key.content)?;
        expect(seq_tlv, 0x30, "TC26 key transport")?;
        let gf = der::children(seq_tlv.content)?;
        if gf.len() < 3 {
            return Err("TC26 KTRI: too few fields in key transport".into());
        }
        let wrapped = expect(gf[0], 0x04, "wrapped key")?.content;
        let spki = expect(gf[1], 0x30, "ephemeral SPKI")?;
        let ephem = crate::x509::decode_spki_implicit(spki.content)?;
        let ukm = expect(gf[2], 0x04, "ukm")?.content;
        if ukm.len() != 32 {
            return Err(format!("TC26 KTRI: UKM must be 32 bytes (got {})", ukm.len()));
        }
        let shared = keg_key(private_key, &ephem, ukm)?;
        let mac_key: [u8; 32] = shared[..32].try_into().unwrap();
        let cipher_key: [u8; 32] = shared[32..].try_into().unwrap();
        let iv = &ukm[24..24 + cipher.iv_len()];
        return kimp15(cipher, &mac_key, &cipher_key, iv, wrapped);
    }
    decrypt_gkt(private_key, enc_key.content)
}

/// KEG shared key (R 1323565.1.020-2018) used by TC26 CMS (kexp15):
/// VKO over the first 16 bytes of the 32-byte UKM (interpreted big-endian),
/// then Streebog-512 for 512-bit keys or Streebog-256 + KDF_TREE to 64 bytes
/// (seed = UKM[16..24]) for 256-bit keys.
fn keg_key(
    private_key: &PrivateKey,
    peer: &PublicKey,
    ukm: &[u8],
) -> Result<[u8; 64], String> {
    if ukm.len() < 32 {
        return Err("KARI: UKM must be 32 bytes".into());
    }
    let mut real_ukm = [0u8; 16];
    if ukm[..16].iter().all(|&b| b == 0) {
        real_ukm[15] = 1;
    } else {
        real_ukm.copy_from_slice(&ukm[..16]);
        real_ukm.reverse();
    }
    let raw = vko_raw(private_key, peer, &real_ukm)?;
    let mut out = [0u8; 64];
    if private_key.curve.size() == 64 {
        out.copy_from_slice(&crate::gost::streebog512(&raw));
    } else {
        let tmp = crate::gost::streebog256(&raw);
        let keys = crate::gost::hmac::kdf_tree_256(&tmp, b"kdf tree", &ukm[16..24], 1, 512);
        if keys.len() < 64 {
            return Err("KEG: KDF_TREE returned too few bytes".into());
        }
        out.copy_from_slice(&keys[..64]);
    }
    Ok(out)
}

/// Decrypt a CMS KeyAgreeRecipientInfo (TC26 profile with kexp15 key wrap).
fn decrypt_kari(
    private_key: &PrivateKey,
    content: &[u8],
    originator_cert: Option<&Certificate>,
) -> Result<[u8; 32], String> {
    use crate::gost::keyexpimp::{kimp15, KexpCipher};
    let f = der::ber_children(content)?;
    if f.len() < 4 {
        return Err("KARI: too few fields".into());
    }
    let mut i = 1usize;
    let mut originator: Option<PublicKey> = None;
    if f.get(i).map(|t| t.tag) == Some(0xa0) {
        let outer = der::ber_children(f[i].content)?;
        if let Some(inner) = outer.first() {
            match inner.tag {
                0xa1 => {
                    // originatorKey [1] IMPLICIT OriginatorPublicKey
                    originator = Some(crate::x509::decode_spki_implicit(inner.content)?);
                }
                0x30 => {
                    // issuerAndSerialNumber: resolve via --originator certificate
                    if let Some(cert) = originator_cert {
                        let p = der::children(inner.content)?;
                        if p.len() >= 2 {
                            let serial = der::tlv_to_bytes(p[1])?;
                            if p[0].full == cert.issuer.raw.as_slice()
                                && der::trim_leading_zero(&serial)
                                    == der::trim_leading_zero(&cert.serial)
                            {
                                originator = Some(cert.public_key.clone());
                            }
                        }
                    }
                }
                0x80 => {
                    if let Some(cert) = originator_cert {
                        if cert.ski.as_deref() == Some(inner.content) {
                            originator = Some(cert.public_key.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    let mut ukm: Option<Vec<u8>> = None;
    if f.get(i).map(|t| t.tag) == Some(0xa1) {
        let inner = der::ber_children(f[i].content)?;
        let oct = expect(
            *inner.first().ok_or("KARI: empty ukm")?,
            0x04,
            "ukm OCTET STRING",
        )?;
        ukm = Some(oct.content.to_vec());
        i += 1;
    }
    let key_alg = expect(
        *f.get(i).ok_or("KARI: no keyEncryptionAlgorithm")?,
        0x30,
        "keyEncryptionAlgorithm",
    )?;
    let ka = der::ber_children(key_alg.content)?;
    let kexp_oid = der::tlv_oid(*ka.first().ok_or("KARI: empty key algorithm")?)?;
    let cipher = match kexp_oid.as_str() {
        OID_KUZNYECHIK_KEXP15 => KexpCipher::Kuznyechik,
        OID_MAGMA_KEXP15 => KexpCipher::Magma,
        other => {
            return Err(format!(
                "KARI: unsupported key encryption algorithm {}",
                other
            ))
        }
    };
    i += 1;
    let recips = expect(
        *f.get(i).ok_or("KARI: no recipientEncryptedKeys")?,
        0x30,
        "recipientEncryptedKeys",
    )?;
    let ukm = ukm.ok_or("KARI: no ukm")?;
    if ukm.len() != 32 {
        return Err(format!("KARI: UKM must be 32 bytes (got {})", ukm.len()));
    }
    let originator = originator.ok_or(
        "KARI: cannot resolve originator public key (pass --originator with the originator certificate when issuerAndSerialNumber is used)",
    )?;
    let shared = keg_key(private_key, &originator, &ukm)?;
    let mac_key: [u8; 32] = shared[..32].try_into().unwrap();
    let cipher_key: [u8; 32] = shared[32..].try_into().unwrap();
    let iv = &ukm[24..24 + cipher.iv_len()];
    let mut last_err = String::from("KARI: no RecipientEncryptedKey");
    for rek in der::children(recips.content)? {
        expect(rek, 0x30, "RecipientEncryptedKey")?;
        let parts = der::children(rek.content)?;
        if parts.len() < 2 {
            continue;
        }
        let enc = expect(parts[1], 0x04, "encryptedKey")?;
        match kimp15(cipher, &mac_key, &cipher_key, iv, enc.content) {
            Ok(k) => return Ok(k),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Decrypt a CMS EnvelopedData message. Tries every recipient info until one
/// unwraps with the given private key. Supports CryptoPro KeyTransRecipientInfo
/// (GOST 28147-89 / key transport) and TC26 KeyAgreeRecipientInfo with kexp15.
/// `originator_cert` is needed when a KARI identifies the originator by
/// issuerAndSerialNumber instead of embedding the originator public key.
pub fn decrypt(private_key: &PrivateKey, cms_der: &[u8]) -> Result<Vec<u8>, String> {
    decrypt_with_originator(private_key, cms_der, None)
}

pub fn decrypt_with_originator(
    private_key: &PrivateKey,
    cms_der: &[u8],
    originator_cert: Option<&Certificate>,
) -> Result<Vec<u8>, String> {
    let (outer, _) = der::parse_ber_tlv(cms_der)?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::ber_children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    let content_type = der::tlv_oid(ci[0])?;
    if content_type != OID_ENVELOPED_DATA {
        return Err(format!(
            "CMS: not EnvelopedData (content type {})",
            content_type
        ));
    }
    let inner_wrap = ci[1];
    if inner_wrap.tag != 0xa0 {
        return Err("CMS: bad EnvelopedData wrapper".into());
    }
    let (env_tlv, _) = der::parse_ber_tlv(inner_wrap.content)?;
    expect(env_tlv, 0x30, "EnvelopedData")?;
    let env = der::ber_children(env_tlv.content)?;
    if env.len() < 3 {
        return Err("CMS: EnvelopedData too short".into());
    }
    let recipient_infos = expect(env[1], 0x31, "recipientInfos")?;
    let enc_content_info = expect(env[2], 0x30, "EncryptedContentInfo")?;

    let mut session_key: Option<[u8; 32]> = None;
    let mut last_err = String::from("no KeyTransRecipientInfo found");
    for ri in der::ber_children(recipient_infos.content)? {
        // RecipientInfo CHOICE: ktri is an untagged SEQUENCE, kari is [1].
        let result = match ri.tag {
            0x30 => decrypt_ktri(private_key, ri.content),
            0xa1 => decrypt_kari(private_key, ri.content, originator_cert),
            _ => continue,
        };
        match result {
            Ok(k) => {
                session_key = Some(k);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let session_key = session_key
        .ok_or_else(|| format!("CMS: cannot decrypt for this key: {}", last_err))?;

    decrypt_content(enc_content_info, &env[3..], &session_key)
}

/// Decrypt EncryptedContentInfo content (shared by EnvelopedData and
/// EncryptedData). `unprotected` are the unprotectedAttrs (TC26 CMS stores
/// the encrypted OMAC tag there).
fn decrypt_content(
    enc_content_info: Tlv<'_>,
    unprotected: &[Tlv<'_>],
    session_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let parts = der::ber_children(enc_content_info.content)?;
    if parts.len() < 3 {
        return Err("CMS: bad EncryptedContentInfo".into());
    }
    let ct_oid = der::tlv_oid(parts[0])?;
    if ct_oid != OID_DATA {
        return Err(format!("CMS: unsupported encrypted content type {}", ct_oid));
    }
    let alg = expect(parts[1], 0x30, "contentEncryptionAlgorithm")?;
    let alg_parts = der::children(alg.content)?;
    let cipher_oid = der::tlv_oid(*alg_parts.first().ok_or("CMS: empty cipher alg")?)?;
    let ct = parts[2];
    let ciphertext = if ct.tag == 0x80 {
        ct.content.to_vec()
    } else if ct.tag == 0xa0 {
        let mut buf = Vec::new();
        for o in der::ber_children(ct.content)? {
            buf.extend_from_slice(der::expect(o, 0x04, "OCTET STRING")?.content);
        }
        buf
    } else {
        return Err(format!("CMS: unexpected encryptedContent tag {:#04x}", ct.tag));
    };

    if cipher_oid == OID_GOST28147_89 {
        let params = expect(
            *alg_parts.get(1).ok_or("CMS: cipher parameters missing")?,
            0x30,
            "GOST_CIPHER_PARAMS",
        )?;
        let pp = der::ber_children(params.content)?;
        if pp.len() < 2 {
            return Err("CMS: bad GOST_CIPHER_PARAMS".into());
        }
        let iv_tlv = der::expect(pp[0], 0x04, "iv")?;
        if iv_tlv.content.len() != 8 {
            return Err("CMS: IV must be 8 bytes".into());
        }
        let mut iv = [0u8; 8];
        iv.copy_from_slice(iv_tlv.content);
        let param_oid = der::tlv_oid(pp[1])?;
        let sbox = sbox_for_param_oid(&param_oid)
            .ok_or_else(|| format!("CMS: unsupported cipher parameter set {}", param_oid))?;
        let mut cfb = Gost89Cfb::new(sbox, session_key, iv);
        return Ok(cfb.process(&ciphertext, false));
    }

    // TC26 CTR-ACPKM(-OMAC) content ciphers: params = SEQUENCE { OCTET STRING ukm }.
    let is_kuz_omac = cipher_oid == OID_KUZNYECHIK_CTR_ACPKM_OMAC;
    let is_kuz_plain = cipher_oid == OID_KUZNYECHIK_CTR_ACPKM;
    let is_magma_omac = cipher_oid == OID_MAGMA_CTR_ACPKM_OMAC;
    let is_magma_plain = cipher_oid == OID_MAGMA_CTR_ACPKM;
    if is_kuz_omac || is_kuz_plain || is_magma_omac || is_magma_plain {
        let params = expect(
            *alg_parts.get(1).ok_or("CMS: cipher parameters missing")?,
            0x30,
            "GOST2015_CIPHER_PARAMS",
        )?;
        let pp = der::ber_children(params.content)?;
        let ukm_tlv = expect(
            *pp.first().ok_or("CMS: empty GOST2015_CIPHER_PARAMS")?,
            0x04,
            "ukm",
        )?;
        let ukm = ukm_tlv.content;

        // TC26 CMS stores the OMAC tag (encrypted with the continuing CTR
        // keystream) in unprotectedAttrs: 1.2.643.7.1.0.6.1.1 = id-tc26-cms-mac.
        let mut mac_attr: Option<Vec<u8>> = None;
        for t in unprotected {
            if t.tag == 0xa1 || t.tag == 0x31 {
                for attr in der::ber_children(t.content)? {
                    if attr.tag != 0x30 {
                        continue;
                    }
                    let ap = der::ber_children(attr.content)?;
                    if ap.len() < 2 {
                        continue;
                    }
                    let aoid = der::tlv_oid(ap[0])?;
                    if aoid == "1.2.643.7.1.0.6.1.1" {
                        let vals = der::ber_children(ap[1].content)?;
                        if let Some(v) = vals.first() {
                            mac_attr = Some(expect(*v, 0x04, "cms-mac")?.content.to_vec());
                        }
                    }
                }
            }
        }

        if is_kuz_omac || is_magma_omac {
            let mac = mac_attr.ok_or("CMS: missing 1.2.643.7.1.0.6.1.1 (MAC) unprotected attribute")?;
            let (tag_len, is_kuz, iv, seed) = if is_kuz_omac {
                if ukm.len() != 16 {
                    return Err(format!(
                        "CMS: Kuznyechik UKM must be 16 bytes (got {})",
                        ukm.len()
                    ));
                }
                (16usize, true, &ukm[..8], &ukm[8..16])
            } else {
                if ukm.len() != 12 {
                    return Err(format!("CMS: Magma UKM must be 12 bytes (got {})", ukm.len()));
                }
                (8usize, false, &ukm[..4], &ukm[4..12])
            };
            if mac.len() != tag_len {
                return Err(format!("CMS: MAC attribute length {} != {}", mac.len(), tag_len));
            }
            let keys = crate::gost::hmac::kdf_tree_256(session_key, b"kdf tree", seed, 1, 512);
            if keys.len() < 64 {
                return Err("CMS: KDF_TREE returned too few bytes".into());
            }
            let k1: [u8; 32] = keys[..32].try_into().unwrap();
            let k2: [u8; 32] = keys[32..64].try_into().unwrap();
            let mut combined = ciphertext.clone();
            combined.extend_from_slice(&mac);
            let dec: Vec<u8> = if is_kuz {
                let iv8: [u8; 8] = iv.try_into().unwrap();
                crate::gost::kuznyechik::ctr_acpkm(&k1, &iv8, &combined)
            } else {
                let iv4: [u8; 4] = iv.try_into().unwrap();
                crate::gost::magma::ctr_acpkm(&k1, &iv4, &combined)
            };
            let split = dec.len() - tag_len;
            let (plain, tag) = dec.split_at(split);
            let expected: Vec<u8> = if is_kuz {
                crate::gost::kuznyechik::omac(&k2, plain).to_vec()
            } else {
                crate::gost::magma::omac(&k2, plain).to_vec()
            };
            let mut diff = 0u8;
            for i in 0..tag_len {
                diff |= expected[i] ^ tag[i];
            }
            if diff != 0 {
                return Err("CMS: TC26 CTR-ACPKM-OMAC MAC verification failed".into());
            }
            return Ok(plain.to_vec());
        }

        if is_kuz_plain {
            if ukm.len() != 16 {
                return Err(format!(
                    "CMS: Kuznyechik UKM must be 16 bytes (got {})",
                    ukm.len()
                ));
            }
            let mut ukm16 = [0u8; 16];
            ukm16.copy_from_slice(ukm);
            return crate::gost::kuznyechik::decrypt(session_key, &ukm16, &ciphertext, false);
        } else {
            if ukm.len() != 12 {
                return Err(format!("CMS: Magma UKM must be 12 bytes (got {})", ukm.len()));
            }
            let mut ukm12 = [0u8; 12];
            ukm12.copy_from_slice(ukm);
            return crate::gost::magma::decrypt(session_key, &ukm12, &ciphertext, false);
        }
    }
    Err(format!("CMS: unsupported content cipher {}", cipher_oid))
}

/// Decrypt a CMS EncryptedData (ContentInfo type 1.2.840.113549.1.7.6) with
/// an explicitly known content encryption key.
pub fn decrypt_encrypted_data(cms_der: &[u8], content_key: &[u8; 32]) -> Result<Vec<u8>, String> {
    const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    let content_type = der::tlv_oid(ci[0])?;
    if content_type != OID_ENCRYPTED_DATA {
        return Err(format!(
            "CMS: not EncryptedData (content type {})",
            content_type
        ));
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT EncryptedData")?;
    let ed_tlv = parse_one(inner.content)?;
    expect(ed_tlv, 0x30, "EncryptedData")?;
    let fields = der::children(ed_tlv.content)?;
    if fields.len() < 2 {
        return Err("CMS: EncryptedData too short".into());
    }
    let enc_content_info = expect(fields[1], 0x30, "EncryptedContentInfo")?;
    decrypt_content(enc_content_info, &fields[2..], content_key)
}

/// Create a CMS DigestedData (ContentInfo type 1.2.840.113549.1.7.5).
pub fn create_digested_data(
    data: &[u8],
    alg: HashAlg,
    detached: bool,
) -> Result<Vec<u8>, String> {
    const OID_DIGESTED_DATA: &str = "1.2.840.113549.1.7.5";
    let digest = alg.digest(data);
    let encap = if detached {
        der::seq(&[der::oid(OID_DATA)])
    } else {
        der::seq(&[
            der::oid(OID_DATA),
            der::ctx(0, true, &der::octet_string(data)),
        ])
    };
    let dd = der::seq(&[
        der::integer_u64(0),
        der::seq(&[der::oid(alg.oid())]),
        encap,
        der::octet_string(&digest),
    ]);
    Ok(der::seq(&[
        der::oid(OID_DIGESTED_DATA),
        der::ctx(0, true, &dd),
    ]))
}

/// Verify a CMS DigestedData (ContentInfo type 1.2.840.113549.1.7.5).
/// Returns the content bytes when the digest matches.
pub fn verify_digested_data(cms_der: &[u8], detached: Option<&[u8]>) -> Result<Vec<u8>, String> {
    const OID_DIGESTED_DATA: &str = "1.2.840.113549.1.7.5";
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    let content_type = der::tlv_oid(ci[0])?;
    if content_type != OID_DIGESTED_DATA {
        return Err(format!(
            "CMS: not DigestedData (content type {})",
            content_type
        ));
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT DigestedData")?;
    let dd_tlv = parse_one(inner.content)?;
    expect(dd_tlv, 0x30, "DigestedData")?;
    let fields = der::children(dd_tlv.content)?;
    if fields.len() < 4 {
        return Err("CMS: DigestedData too short".into());
    }
    let version = der::tlv_to_u64(fields[0])?;
    if version != 0 {
        return Err(format!("CMS: unsupported DigestedData version {}", version));
    }
    let alg_parts = der::children(expect(fields[1], 0x30, "digestAlgorithm")?.content)?;
    let digest_oid = der::tlv_oid(*alg_parts.first().ok_or("CMS: empty digestAlgorithm")?)?;
    let hash = HashAlg::from_oid(&digest_oid)
        .ok_or_else(|| format!("CMS: unsupported digest algorithm {}", digest_oid))?;
    let encap = expect(fields[2], 0x30, "EncapsulatedContentInfo")?;
    let ep = der::children(encap.content)?;
    let econtent_type = der::tlv_oid(*ep.first().ok_or("CMS: empty eContentInfo")?)?;
    if econtent_type != OID_DATA {
        return Err(format!(
            "CMS: unsupported DigestedData content type {}",
            econtent_type
        ));
    }
    let embedded = if let Some(t) = ep.get(1) {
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
    let content = match (&embedded, detached) {
        (Some(emb), Some(det)) => {
            if emb != det {
                return Err("CMS: embedded content differs from detached data".into());
            }
            emb.clone()
        }
        (Some(emb), None) => emb.clone(),
        (None, Some(det)) => det.to_vec(),
        (None, None) => return Err("CMS: detached DigestedData, data must be supplied".into()),
    };
    let expected = expect(fields[3], 0x04, "digest")?.content;
    if expected.len() != hash.size() {
        return Err(format!(
            "CMS: digest length {} does not match {}",
            expected.len(),
            hash.name()
        ));
    }
    let actual = hash.digest(&content);
    let mut diff = 0u8;
    for i in 0..actual.len() {
        diff |= actual[i] ^ expected[i];
    }
    if diff != 0 {
        return Err("CMS: DigestedData digest does not match the content".into());
    }
    Ok(content)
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
    fn attached_roundtrip_all_curves() {
        for curve in Curve::ALL {
            let (key, cert) = setup(curve);
            let data = b"document to sign";
            let cms = sign(&key, &cert, data, &SignOptions::default()).unwrap();
            let res = verify(&cms, None, &[]).unwrap();
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].signer_serial, cert.serial_hex());
            assert!(res[0].has_signed_attrs);
            assert!(res[0].inside_content);
            assert_eq!(
                res[0].digest_algorithm,
                curve.hash_alg().name(),
                "digest for {:?}",
                curve
            );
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
    fn enveloped_data_roundtrip_all_curves() {
        for curve in Curve::ALL {
            let (key, cert) = setup(curve);
            for len in [0usize, 1, 7, 8, 31, 1023, 1024, 1025, 5000] {
                let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
                let cms = encrypt(&cert, &data).unwrap();
                let pt = decrypt(&key, &cms).unwrap();
                assert_eq!(pt, data, "curve {:?} len {}", curve, len);
            }
        }
    }

    #[test]
    fn enveloped_data_multiple_recipients() {
        let (k1, c1) = setup(Curve::P256A);
        let (k2, c2) = setup(Curve::P512A);
        let data = b"message for two recipients";
        let cms = encrypt_for_recipients(&[c1.clone(), c2.clone()], data).unwrap();
        assert_eq!(decrypt(&k1, &cms).unwrap(), data);
        assert_eq!(decrypt(&k2, &cms).unwrap(), data);
        let other = PrivateKey::generate(Curve::P256A).unwrap();
        assert!(decrypt(&other, &cms).is_err());
    }

    #[test]
    fn enveloped_data_wrong_key_and_tamper_fail() {
        let (_key, cert) = setup(Curve::P256A);
        let other = PrivateKey::generate(Curve::P256A).unwrap();
        let data = b"secret message that must stay secret";
        let cms = encrypt(&cert, data).unwrap();
        assert!(decrypt(&other, &cms).is_err(), "wrong key must fail");
        // Corrupt the wrapped content key inside GOST_KEY_TRANSPORT: the
        // key unwrap MAC must catch it.
        let pos = cms
            .windows(2)
            .position(|w| w == [0x04, 0x20])
            .expect("encrypted_key OCTET STRING");
        let mut tampered = cms.clone();
        tampered[pos + 2 + 31] ^= 1;
        assert!(
            decrypt(&_key, &tampered).is_err(),
            "tampered wrapped key must fail the MAC"
        );
        // EnvelopedData does not authenticate the content itself (as in CMS):
        // changing the ciphertext changes the decrypted plaintext.
        let mut ct_tampered = cms.clone();
        let last = ct_tampered.len() - 1;
        ct_tampered[last] ^= 1;
        let pt = decrypt(&_key, &ct_tampered).unwrap();
        assert_ne!(pt, data);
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
            ext_key_usage: None,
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

    #[test]
    fn tc26_enveloped_roundtrip() {
        for kari in [false, true] {
            for variant in [Tc26Cipher::Kuznyechik, Tc26Cipher::Magma] {
                for curve in [Curve::P256A, Curve::P256Ed, Curve::P512A, Curve::P512C] {
                    let (key, cert) = setup(curve);
                    let data = b"TC26 CMS content with KExp15 key transport and CTR-ACPKM-OMAC";
                    let cms = encrypt_tc26_mode(&[cert], data, variant, kari).unwrap();
                    let pt = decrypt(&key, &cms).unwrap();
                    assert_eq!(
                        pt, data,
                        "kari={} variant {:?} curve {:?}",
                        kari, variant, curve
                    );
                    // Wrong key must fail.
                    let other = PrivateKey::generate(curve).unwrap();
                    assert!(decrypt(&other, &cms).is_err());
                    // Tampered content must fail the OMAC check.
                    let mut bad = cms.clone();
                    let last = bad.len() - 1;
                    bad[last] ^= 1;
                    assert!(decrypt(&key, &bad).is_err());
                }
            }
        }
        // Multi-recipient KARI (each recipient gets its own KARI): both keys decrypt.
        let (k1, c1) = setup(Curve::P256A);
        let (k2, c2) = setup(Curve::P512A);
        let data = b"multi-recipient KARI";
        let cms = encrypt_tc26_mode(&[c1, c2], data, Tc26Cipher::Kuznyechik, true).unwrap();
        assert_eq!(decrypt(&k1, &cms).unwrap(), data);
        assert_eq!(decrypt(&k2, &cms).unwrap(), data);
        // 2001 curves are rejected in the TC26 profile.
        let (_, cert2001) = setup(Curve::P256A2001);
        assert!(encrypt_tc26(&[cert2001], b"x", Tc26Cipher::Kuznyechik).is_err());
    }

    #[test]
    fn digested_data_verify() {
        for alg in [HashAlg::Streebog256, HashAlg::Streebog512] {
            let data: &[u8] = b"digest me";
            let digest = alg.digest(data);
            let encap = der::seq(&[
                der::oid(OID_DATA),
                der::ctx(0, true, &der::octet_string(data)),
            ]);
            let dd = der::seq(&[
                der::integer_u64(0),
                der::seq(&[der::oid(alg.oid())]),
                encap,
                der::octet_string(&digest),
            ]);
            let cms = der::seq(&[
                der::oid("1.2.840.113549.1.7.5"),
                der::ctx(0, true, &dd),
            ]);
            assert_eq!(verify_digested_data(&cms, None).unwrap(), data);
            assert!(verify_digested_data(&cms, Some(b"other")).is_err());
            let mut bad = cms.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(verify_digested_data(&bad, None).is_err());

            // Detached version.
            let encap_det = der::seq(&[der::oid(OID_DATA)]);
            let dd_det = der::seq(&[
                der::integer_u64(0),
                der::seq(&[der::oid(alg.oid())]),
                encap_det,
                der::octet_string(&digest),
            ]);
            let cms_det = der::seq(&[
                der::oid("1.2.840.113549.1.7.5"),
                der::ctx(0, true, &dd_det),
            ]);
            assert_eq!(verify_digested_data(&cms_det, Some(data)).unwrap(), data);
            assert!(verify_digested_data(&cms_det, None).is_err());
        }
    }

    #[test]
    fn encrypted_data_with_explicit_key() {
        let key = [0x33u8; 32];
        let data: &[u8] = b"content only EncryptedData";
        let ukm = [0x11u8; 16];
        let iv: [u8; 8] = ukm[..8].try_into().unwrap();
        let keys = crate::gost::hmac::kdf_tree_256(&key, b"kdf tree", &ukm[8..16], 1, 512);
        let k1: [u8; 32] = keys[..32].try_into().unwrap();
        let k2: [u8; 32] = keys[32..64].try_into().unwrap();
        let tag = crate::gost::kuznyechik::omac(&k2, data);
        let mut buf = data.to_vec();
        buf.extend_from_slice(&tag);
        let enc = crate::gost::kuznyechik::ctr_acpkm(&k1, &iv, &buf);
        let (ct, etag) = enc.split_at(data.len());
        let alg = der::seq(&[
            der::oid(OID_KUZNYECHIK_CTR_ACPKM_OMAC),
            der::seq(&[der::octet_string(&ukm)]),
        ]);
        let eci = der::seq(&[der::oid(OID_DATA), alg, tlv(0x80, ct)]);
        let attr = der::seq(&[
            der::oid("1.2.643.7.1.0.6.1.1"),
            der::set(&[der::octet_string(etag)]),
        ]);
        let ed = der::seq(&[der::integer_u64(0), eci, tlv(0xa1, &attr)]);
        let cms = der::seq(&[
            der::oid("1.2.840.113549.1.7.6"),
            der::ctx(0, true, &ed),
        ]);
        assert_eq!(decrypt_encrypted_data(&cms, &key).unwrap(), data);
        let wrong = [0x44u8; 32];
        assert!(decrypt_encrypted_data(&cms, &wrong).is_err());
        let mut bad = cms.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(decrypt_encrypted_data(&bad, &key).is_err());
    }

    #[test]
    fn cades_t_signature_timestamp() {
        let (key, cert) = setup(Curve::P256A);
        let tsa_key = PrivateKey::generate(Curve::P256A).unwrap();
        let tsa_der =
            x509::create_self_signed(&tsa_key, "CN=Test TSA, O=gostcp, C=RU", 30, false).unwrap();
        let tsa_cert = Certificate::from_der(&tsa_der).unwrap();
        let data = b"detached document with CAdES-T timestamp";
        let opts = SignOptions {
            detached: true,
            ..SignOptions::default()
        };
        let cms_bes = sign(&key, &cert, data, &opts).unwrap();
        let results = verify(&cms_bes, Some(data), &[]).unwrap();
        assert!(results[0].timestamp.is_none());

        let cms_t = add_signature_timestamp(&cms_bes, &tsa_key, &tsa_cert).unwrap();
        let results = verify(&cms_t, Some(data), &[]).unwrap();
        let ts = results[0].timestamp.as_ref().expect("timestamp present");
        assert_eq!(ts.tsa_subject, tsa_cert.subject.to_string_ldap());
        assert_eq!(ts.policy, crate::tsp::DEFAULT_POLICY);
        assert!(ts.gen_time > 0);

        // The outer CMS signature is still valid and the content is unchanged.
        let content = extract_content(&cms_t, Some(data)).unwrap();
        assert_eq!(content, data);

        // A different TSA key must be rejected by add_signature_timestamp.
        let other_key = PrivateKey::generate(Curve::P256A).unwrap();
        assert!(add_signature_timestamp(&cms_bes, &other_key, &tsa_cert).is_err());
    }
}
