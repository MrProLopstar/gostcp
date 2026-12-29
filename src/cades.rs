//! CAdES extended validation data: CAdES-X Long / LT validation values and
//! references (RFC 5126 sections 6.2, 6.3.3, 6.3.4), CAdES-X Type 1/2
//! reference timestamps (6.3.5, 6.3.6) and CAdES-A archive timestamps (6.4.1).

use crate::cms;
use crate::crl::Crl;
use crate::der::{self, expect, parse_one, seq, tlv, Tlv};
use crate::gost::hash::HashAlg;
use crate::gost::PrivateKey;
use crate::ocsp::{OcspResponse, ResponderId};
use crate::x509::Certificate;

pub const OID_ATTR_CERT_REFS: &str = "1.2.840.113549.1.9.16.2.21";
pub const OID_ATTR_REVOCATION_REFS: &str = "1.2.840.113549.1.9.16.2.22";
pub const OID_ATTR_CERT_VALUES: &str = "1.2.840.113549.1.9.16.2.23";
pub const OID_ATTR_REVOCATION_VALUES: &str = "1.2.840.113549.1.9.16.2.24";
pub const OID_ATTR_ESC_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.25";
pub const OID_ATTR_CERT_CRL_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.26";
pub const OID_ATTR_ARCHIVE_TIMESTAMP_V1: &str = "1.2.840.113549.1.9.16.2.27";
pub const OID_ATTR_ARCHIVE_TIMESTAMP_V2: &str = "1.2.840.113549.1.9.16.2.48";

#[derive(Clone, Debug, Default)]
pub struct ValidationValues {
    pub certificates: Vec<Certificate>,
    pub crls: Vec<Crl>,
    pub ocsps: Vec<OcspResponse>,
    pub has_cert_refs: bool,
    pub has_revocation_refs: bool,
    pub cert_refs_count: usize,
    pub revocation_refs_count: usize,
    pub has_esc_timestamp: bool,
    pub has_cert_crl_timestamp: bool,
    pub archive_timestamp_count: usize,
}

impl ValidationValues {
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
            && self.crls.is_empty()
            && self.ocsps.is_empty()
            && !self.has_cert_refs
            && !self.has_revocation_refs
            && !self.has_esc_timestamp
            && !self.has_cert_crl_timestamp
            && self.archive_timestamp_count == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XTimestampKind {
    /// CAdES-X Type 1 (`id-aa-ets-escTimeStamp`).
    Type1,
    /// CAdES-X Type 2 (`id-aa-ets-certCRLTimestamp`).
    Type2,
}

fn other_hash(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    // OtherHash CHOICE { sha1Hash OCTET STRING, otherHash OtherHashAlgAndValue }
    seq(&[
        seq(&[der::oid(alg.oid()), der::null()]),
        der::octet_string(&alg.digest(data)),
    ])
}

fn issuer_serial(issuer_raw: &[u8], serial: &[u8]) -> Vec<u8> {
    let general_names = seq(&[der::ctx(4, true, issuer_raw)]);
    seq(&[
        general_names,
        der::integer_pos(der::trim_leading_zero(serial)),
    ])
}

fn other_cert_id(cert: &Certificate, alg: HashAlg) -> Vec<u8> {
    seq(&[
        other_hash(alg, &cert.raw),
        issuer_serial(&cert.issuer.raw, &cert.serial),
    ])
}

fn responder_id_tlv(resp: &OcspResponse) -> Result<Vec<u8>, String> {
    let basic = resp.basic.as_ref().ok_or("CAdES: OCSP without basic response")?;
    match &basic.responder_id {
        ResponderId::ByName(name) => Ok(der::ctx(1, true, &name.raw)),
        ResponderId::ByKey(key) => Ok(tlv(0x82, key)),
    }
}

fn gt(secs: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = der::unix_to_ymdhms(secs);
    der::generalized_time(&format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y, mo, d, h, mi, s
    ))
}

/// Find the signer certificate referenced by the first SignerInfo (using
/// certificates embedded in SignedData or in `certs`).
fn find_signer_cert(cms_der: &[u8], certs: &[Certificate]) -> Option<Certificate> {
    let outer = parse_one(cms_der).ok()?;
    expect(outer, 0x30, "ContentInfo").ok()?;
    let ci = der::children(outer.content).ok()?;
    if ci.len() < 2 {
        return None;
    }
    let inner = expect(ci[1], 0xa0, "[0] SignedData").ok()?;
    let sd = parse_one(inner.content).ok()?;
    let sd_children = der::children(sd.content).ok()?;
    let mut embedded = Vec::new();
    let mut signer_infos = None;
    for t in &sd_children {
        if t.tag == 0xa0 {
            for c in der::children(t.content).unwrap_or_default() {
                if let Ok(cert) = Certificate::from_der(c.full) {
                    embedded.push(cert);
                }
            }
        } else if t.tag == 0x31 {
            signer_infos = Some(*t);
        }
    }
    let si_set = signer_infos?;
    let first_si = der::children(si_set.content).ok()?.into_iter().next()?;
    let fields = der::children(first_si.content).ok()?;
    let sid = *fields.get(1)?;
    if sid.tag != 0x30 {
        return None;
    }
    let parts = der::children(sid.content).ok()?;
    if parts.len() < 2 {
        return None;
    }
    let issuer_raw = parts[0].full;
    let serial = der::tlv_to_bytes(parts[1]).ok()?;
    embedded
        .iter()
        .chain(certs.iter())
        .find(|c| {
            c.issuer.raw == issuer_raw
                && der::trim_leading_zero(&c.serial) == der::trim_leading_zero(&serial)
        })
        .cloned()
}

/// Build CrlOcspRef entries for the signer certificate followed by each CA
/// certificate from certificate-values, referencing matching embedded CRLs
/// and OCSP responses.
fn build_revocation_refs(
    signer: Option<&Certificate>,
    certs: &[Certificate],
    crls: &[Crl],
    ocsps: &[OcspResponse],
    alg: HashAlg,
) -> Result<Vec<u8>, String> {
    let mut all_targets: Vec<&Certificate> = Vec::new();
    if let Some(s) = signer {
        all_targets.push(s);
    }
    all_targets.extend(certs.iter());
    let mut refs = Vec::new();
    for target in all_targets {
        let issuer_cert = certs
            .iter()
            .chain(std::iter::once(target))
            .find(|c| c.raw != target.raw && c.subject.raw == target.issuer.raw)
            .cloned();
        let mut crl_ids = Vec::new();
        for crl in crls {
            if crl.issuer.raw != target.issuer.raw {
                continue;
            }
            let mut ci_fields = vec![
                crl.issuer.raw.clone(),
                der::x509_time(crl.this_update),
            ];
            if let Some(num) = &crl.crl_number {
                ci_fields.push(der::integer_pos(der::trim_leading_zero(num)));
            }
            let crl_id = seq(&[other_hash(alg, &crl.raw), seq(&ci_fields)]);
            crl_ids.push(crl_id);
        }
        let mut ocsp_ids = Vec::new();
        for resp in ocsps {
            let Some(issuer) = &issuer_cert else {
                continue;
            };
            let Some(basic) = &resp.basic else {
                continue;
            };
            if basic.find_status(issuer, &target.serial).is_none() {
                continue;
            }
            let ocsp_identifier = seq(&[
                responder_id_tlv(resp)?,
                gt(basic.produced_at),
            ]);
            let basic_der = resp
                .basic_der
                .as_deref()
                .ok_or("CAdES: OCSP without basic DER")?;
            let ocsp_id = seq(&[
                ocsp_identifier,
                other_hash(alg, basic_der),
            ]);
            ocsp_ids.push(ocsp_id);
        }
        let mut fields = Vec::new();
        if !crl_ids.is_empty() {
            let crl_list = seq(&crl_ids);
            fields.push(der::ctx(0, true, &crl_list));
        }
        if !ocsp_ids.is_empty() {
            let ocsp_list = seq(&ocsp_ids);
            fields.push(der::ctx(1, true, &ocsp_list));
        }
        refs.push(seq(&fields));
    }
    Ok(seq(&refs))
}

fn attribute(oid: &str, value: &[u8]) -> Vec<u8> {
    seq(&[der::oid(oid), der::set(&[value.to_vec()])])
}

/// Add CAdES-X Long / LT validation values to a CMS SignedData message:
/// `certificate-values` (SEQUENCE OF Certificate) and `revocation-values`
/// (SEQUENCE { crlVals [0] EXPLICIT SEQUENCE OF CertificateList,
/// ocspVals [1] EXPLICIT SEQUENCE OF BasicOCSPResponse }).
pub fn add_validation_values(
    cms_der: &[u8],
    certs: &[Certificate],
    crl_ders: &[Vec<u8>],
    ocsp_basic_ders: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if certs.is_empty() && crl_ders.is_empty() && ocsp_basic_ders.is_empty() {
        return Err("CAdES: nothing to add (no certificates, CRLs or OCSP responses)".into());
    }
    let mut attrs = Vec::new();
    let signer = find_signer_cert(cms_der, certs);
    let alg = signer
        .as_ref()
        .map(|c| c.public_key.curve.hash_alg())
        .or_else(|| certs.first().map(|c| c.public_key.curve.hash_alg()))
        .unwrap_or(HashAlg::Streebog256);
    // CAdES-X Long / CAdES-C references.
    let cert_refs_value = seq(
        &certs
            .iter()
            .map(|c| other_cert_id(c, alg))
            .collect::<Vec<_>>(),
    );
    attrs.push(attribute(OID_ATTR_CERT_REFS, &cert_refs_value));
    let crls_parsed: Vec<Crl> = crl_ders
        .iter()
        .filter_map(|d| Crl::from_der(d).ok())
        .collect();
    let ocsps_parsed: Vec<OcspResponse> = ocsp_basic_ders
        .iter()
        .filter_map(|d| OcspResponse::from_basic_der(d).ok())
        .collect();
    let rev_refs_value = build_revocation_refs(
        signer.as_ref(),
        certs,
        &crls_parsed,
        &ocsps_parsed,
        alg,
    )?;
    attrs.push(attribute(OID_ATTR_REVOCATION_REFS, &rev_refs_value));

    if !certs.is_empty() {
        let cert_seq = seq(
            &certs
                .iter()
                .map(|c| c.raw.clone())
                .collect::<Vec<_>>(),
        );
        attrs.push(attribute(OID_ATTR_CERT_VALUES, &cert_seq));
    }
    if !crl_ders.is_empty() || !ocsp_basic_ders.is_empty() {
        let mut fields = Vec::new();
        if !crl_ders.is_empty() {
            let crls = seq(crl_ders);
            fields.push(der::ctx(0, true, &crls));
        }
        if !ocsp_basic_ders.is_empty() {
            let ocsps = seq(ocsp_basic_ders);
            fields.push(der::ctx(1, true, &ocsps));
        }
        let rev_values = seq(&fields);
        attrs.push(attribute(OID_ATTR_REVOCATION_VALUES, &rev_values));
    }
    cms::append_unsigned_attrs(cms_der, &attrs)
}

fn parse_signed_data<'a>(cms_der: &'a [u8]) -> Result<(Vec<Tlv<'a>>, usize), String> {
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    if der::tlv_oid(ci[0])? != cms::OID_SIGNED_DATA {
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
    Ok((sd_children, last_idx))
}

struct SignedDataParts<'a> {
    encap: Tlv<'a>,
    has_econtent: bool,
    certificates: Option<Tlv<'a>>,
    crls: Option<Tlv<'a>>,
    signer_infos: Vec<Tlv<'a>>,
}

fn parse_sd_parts<'a>(cms_der: &'a [u8]) -> Result<SignedDataParts<'a>, String> {
    let (sd, last_idx) = parse_signed_data(cms_der)?;
    if last_idx < 3 {
        return Err("CMS: SignedData too short".into());
    }
    let encap = sd[2];
    expect(encap, 0x30, "encapContentInfo")?;
    let encap_children = der::children(encap.content)?;
    if encap_children.is_empty() {
        return Err("CMS: empty encapContentInfo".into());
    }
    let has_econtent = encap_children.len() >= 2;
    let mut certificates = None;
    let mut crls = None;
    for t in &sd[3..last_idx] {
        match t.tag {
            0xa0 => certificates = Some(*t),
            0xa1 => crls = Some(*t),
            _ => {}
        }
    }
    let si_set = expect(sd[last_idx], 0x31, "signerInfos")?;
    let signer_infos = der::children(si_set.content)?;
    Ok(SignedDataParts {
        encap,
        has_econtent,
        certificates,
        crls,
        signer_infos,
    })
}

fn signer_hash_alg(fields: &[Tlv<'_>]) -> Result<HashAlg, String> {
    let digest_alg = fields.get(2).ok_or("CMS: SignerInfo too short")?;
    let parts = der::children(expect(*digest_alg, 0x30, "digestAlgorithm")?.content)?;
    let oid = der::tlv_oid(*parts.first().ok_or("CMS: empty digestAlgorithm")?)?;
    HashAlg::from_oid(&oid).ok_or_else(|| format!("CMS: unsupported digest algorithm {}", oid))
}

fn split_signer<'a>(fields: &[Tlv<'a>]) -> Result<(usize, Vec<Tlv<'a>>), String> {
    let mut sig_idx = None;
    for (i, t) in fields.iter().enumerate() {
        if t.tag == 0x04 && i > 0 && fields[i - 1].tag == 0x30 {
            sig_idx = Some(i);
        }
    }
    let sig_idx = sig_idx.ok_or("CMS: cannot locate SignerInfo signature")?;
    let mut attrs = Vec::new();
    if let Some(next) = fields.get(sig_idx + 1) {
        if next.tag == 0xa1 {
            for a in der::children(next.content)? {
                attrs.push(a);
            }
        }
    }
    Ok((sig_idx, attrs))
}

fn append_attrs_per_signer(
    cms_der: &[u8],
    per_signer: &[Vec<Vec<u8>>],
) -> Result<Vec<u8>, String> {
    let (sd_children, last_idx) = parse_signed_data(cms_der)?;
    let content_type_oid = {
        let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
        let ci = der::children(outer.content)?;
        ci[0].full.to_vec()
    };
    let si_set = expect(sd_children[last_idx], 0x31, "signerInfos")?;
    let sis = der::children(si_set.content)?;
    if sis.len() != per_signer.len() {
        return Err(format!(
            "CMS: expected {} SignerInfo entries, found {}",
            per_signer.len(),
            sis.len()
        ));
    }
    let mut new_sis = Vec::new();
    for (si, extra) in sis.iter().zip(per_signer) {
        expect(*si, 0x30, "SignerInfo")?;
        let fields = der::children(si.content)?;
        let (sig_idx, existing) = split_signer(&fields)?;
        let mut attrs: Vec<Vec<u8>> = existing.iter().map(|a| a.full.to_vec()).collect();
        for a in extra {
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

fn x_timestamp_input(
    fields: &[Tlv<'_>],
    sig_idx: usize,
    unsigned_attrs: &[Tlv<'_>],
    kind: XTimestampKind,
) -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    if kind == XTimestampKind::Type1 {
        input.extend_from_slice(fields[sig_idx].content);
    }
    let mut cert_refs: Option<Vec<u8>> = None;
    let mut rev_refs: Option<Vec<u8>> = None;
    for attr in unsigned_attrs {
        let (oid, _) = parse_attr(*attr)?;
        match oid.as_str() {
            cms::OID_ATTR_SIGNATURE_TIMESTAMP if kind == XTimestampKind::Type1 => {
                input.extend_from_slice(attr.content);
            }
            OID_ATTR_CERT_REFS => cert_refs = Some(attr.content.to_vec()),
            OID_ATTR_REVOCATION_REFS => rev_refs = Some(attr.content.to_vec()),
            _ => {}
        }
    }
    let cert_refs = cert_refs
        .ok_or("CAdES: complete-certificate-references attribute is required")?;
    let rev_refs =
        rev_refs.ok_or("CAdES: complete-revocation-references attribute is required")?;
    input.extend_from_slice(&cert_refs);
    input.extend_from_slice(&rev_refs);
    Ok(input)
}

fn issue_tsp_token(
    tsa_key: &PrivateKey,
    tsa_cert: &Certificate,
    alg: HashAlg,
    data: &[u8],
    gen_time: i64,
) -> Result<Vec<u8>, String> {
    let digest = alg.digest(data);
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
        tsa_key, tsa_cert, &req, None, &serial, gen_time, true,
    )?;
    let resp = crate::tsp::TspResponse::from_der(&resp_der)?;
    resp.token.ok_or_else(|| "TSP: response has no token".to_string())
}

fn token_tst_info(token: Tlv<'_>) -> Result<crate::tsp::TstInfo, String> {
    let content = cms::extract_content(token.full, None)?;
    crate::tsp::TstInfo::from_der(&content)
}

fn archive_attr_gen_time(attr: Tlv<'_>) -> Option<i64> {
    let parts = der::children(attr.content).ok()?;
    if parts.len() < 2 {
        return None;
    }
    let oid = der::tlv_oid(parts[0]).ok()?;
    if oid != OID_ATTR_ARCHIVE_TIMESTAMP_V2 && oid != OID_ATTR_ARCHIVE_TIMESTAMP_V1 {
        return None;
    }
    let values = der::children(parts[1].content).ok()?;
    token_tst_info(*values.first()?).ok().map(|info| info.gen_time)
}

/// Keep non-archive attributes and archive-time-stamp attributes whose genTime
/// is strictly earlier than `before` (later/equal ones are excluded per RFC 5126
/// section 6.4.1).
fn filter_archive_attrs(unsigned_attrs: &[Tlv<'_>], before: i64) -> Vec<Vec<u8>> {
    let mut kept = Vec::new();
    for attr in unsigned_attrs {
        let (oid, _) = match parse_attr(*attr) {
            Ok(v) => v,
            Err(_) => {
                kept.push(attr.full.to_vec());
                continue;
            }
        };
        if oid == OID_ATTR_ARCHIVE_TIMESTAMP_V2 || oid == OID_ATTR_ARCHIVE_TIMESTAMP_V1 {
            if let Some(t) = archive_attr_gen_time(*attr) {
                if t < before {
                    kept.push(attr.full.to_vec());
                }
            }
        } else {
            kept.push(attr.full.to_vec());
        }
    }
    kept
}

#[allow(clippy::too_many_arguments)]
fn archive_input(
    parts: &SignedDataParts<'_>,
    detached: Option<&[u8]>,
    signer_fields: &[Tlv<'_>],
    sig_idx: usize,
    unsigned_attrs: Option<&[Vec<u8>]>,
    include_unsigned_set_tag: bool,
) -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    input.extend_from_slice(parts.encap.full);
    if !parts.has_econtent {
        let ext = detached
            .ok_or("CAdES: detached content is required for an archive timestamp")?;
        input.extend_from_slice(ext);
    }
    if let Some(c) = &parts.certificates {
        input.extend_from_slice(c.full);
    }
    if let Some(c) = &parts.crls {
        input.extend_from_slice(c.full);
    }
    for t in &signer_fields[..=sig_idx] {
        input.extend_from_slice(t.full);
    }
    match unsigned_attrs {
        Some(attrs) if !attrs.is_empty() => {
            let mut sorted = attrs.to_vec();
            sorted.sort();
            if include_unsigned_set_tag {
                input.extend_from_slice(&tlv(0xa1, &der::concat(&sorted)));
            } else {
                input.extend_from_slice(&der::concat(&sorted));
            }
        }
        Some(_) => {}
        None => {
            if let Some(next) = signer_fields.get(sig_idx + 1) {
                if next.tag == 0xa1 {
                    input.extend_from_slice(next.full);
                }
            }
        }
    }
    Ok(input)
}

/// Add a CAdES-X Type 1 (`id-aa-ets-escTimeStamp`) or Type 2
/// (`id-aa-ets-certCRLTimestamp`) timestamp to every SignerInfo. Type 1 covers
/// the signature value, the signature-time-stamp attribute (if present) and
/// both complete reference attributes; Type 2 covers the two reference
/// attributes.
pub fn add_x_timestamp(
    cms_der: &[u8],
    tsa_key: &PrivateKey,
    tsa_cert: &Certificate,
    kind: XTimestampKind,
) -> Result<Vec<u8>, String> {
    if tsa_cert.public_key != tsa_key.public_key() {
        return Err("CAdES: TSA certificate does not match TSA private key".into());
    }
    let (sd, last_idx) = parse_signed_data(cms_der)?;
    let si_set = expect(sd[last_idx], 0x31, "signerInfos")?;
    let sis = der::children(si_set.content)?;
    let target = match kind {
        XTimestampKind::Type1 => OID_ATTR_ESC_TIMESTAMP,
        XTimestampKind::Type2 => OID_ATTR_CERT_CRL_TIMESTAMP,
    };
    let now = der::now_unix();
    let mut per_signer = Vec::new();
    for si in sis {
        expect(si, 0x30, "SignerInfo")?;
        let fields = der::children(si.content)?;
        let (sig_idx, unsigned_attrs) = split_signer(&fields)?;
        for attr in &unsigned_attrs {
            let (oid, _) = parse_attr(*attr)?;
            if oid == target {
                return Err("CAdES: requested timestamp attribute is already present".into());
            }
        }
        let alg = signer_hash_alg(&fields)?;
        let input = x_timestamp_input(&fields, sig_idx, &unsigned_attrs, kind)?;
        let token = issue_tsp_token(tsa_key, tsa_cert, alg, &input, now)?;
        per_signer.push(vec![attribute(target, &token)]);
    }
    append_attrs_per_signer(cms_der, &per_signer)
}

/// Add a CAdES-A archive timestamp (`id-aa-ets-archiveTimestampV2`, RFC 5126
/// section 6.4.1) to every SignerInfo. The archive input is the DER
/// encapContentInfo, the external content when eContent is omitted, the
/// certificates and crls elements, and all SignerInfo elements with archive
/// timestamp attributes that are not earlier than the new token excluded.
pub fn add_archive_timestamp(
    cms_der: &[u8],
    tsa_key: &PrivateKey,
    tsa_cert: &Certificate,
    detached: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if tsa_cert.public_key != tsa_key.public_key() {
        return Err("CAdES: TSA certificate does not match TSA private key".into());
    }
    let parts = parse_sd_parts(cms_der)?;
    if !parts.has_econtent && detached.is_none() {
        return Err("CAdES: detached content is required for an archive timestamp".into());
    }
    let now = der::now_unix();
    let mut per_signer = Vec::new();
    for si in &parts.signer_infos {
        expect(*si, 0x30, "SignerInfo")?;
        let fields = der::children(si.content)?;
        let (sig_idx, unsigned_attrs) = split_signer(&fields)?;
        let alg = signer_hash_alg(&fields)?;
        let kept = filter_archive_attrs(&unsigned_attrs, now);
        let input = archive_input(&parts, detached, &fields, sig_idx, Some(&kept), true)?;
        let token = issue_tsp_token(tsa_key, tsa_cert, alg, &input, now)?;
        per_signer.push(vec![attribute(OID_ATTR_ARCHIVE_TIMESTAMP_V2, &token)]);
    }
    append_attrs_per_signer(cms_der, &per_signer)
}

/// Verify all CAdES-X Type 1/2 and archive timestamp tokens present in the
/// message: token signature, TSA certificate, message imprint over the
/// recomputed input and TSA validity at genTime.
pub fn verify_timestamps(cms_der: &[u8], detached: Option<&[u8]>) -> Result<(), String> {
    let parts = parse_sd_parts(cms_der)?;
    let mut extra_certs = Vec::new();
    if let Some(certs) = &parts.certificates {
        for t in der::children(certs.content)? {
            if let Ok(cert) = Certificate::from_der(t.full) {
                extra_certs.push(cert);
            }
        }
    }
    for si in &parts.signer_infos {
        expect(*si, 0x30, "SignerInfo")?;
        let fields = der::children(si.content)?;
        let (sig_idx, unsigned_attrs) = split_signer(&fields)?;
        for attr in &unsigned_attrs {
            let (oid, values) = parse_attr(*attr)?;
            let kind_label = match oid.as_str() {
                OID_ATTR_ESC_TIMESTAMP => Some((XTimestampKind::Type1, "CAdES-X Type 1")),
                OID_ATTR_CERT_CRL_TIMESTAMP => Some((XTimestampKind::Type2, "CAdES-X Type 2")),
                _ => None,
            };
            if let Some((kind, label)) = kind_label {
                let input = x_timestamp_input(&fields, sig_idx, &unsigned_attrs, kind)?;
                for token in values {
                    let info = token_tst_info(token)?;
                    let alg = info.hash_alg().ok_or_else(|| {
                        format!("CAdES: unsupported timestamp hash algorithm {}", info.hash_oid)
                    })?;
                    let digest = alg.digest(&input);
                    crate::tsp::verify_token_bytes(
                        token.full,
                        &extra_certs,
                        Some((alg, digest.as_slice())),
                    )
                    .map_err(|e| format!("CAdES: invalid {} timestamp: {}", label, e))?;
                }
            } else if oid == OID_ATTR_ARCHIVE_TIMESTAMP_V2 || oid == OID_ATTR_ARCHIVE_TIMESTAMP_V1 {
                for token in values {
                    let info = token_tst_info(token)?;
                    let alg = info.hash_alg().ok_or_else(|| {
                        format!("CAdES: unsupported timestamp hash algorithm {}", info.hash_oid)
                    })?;
                    let kept = filter_archive_attrs(&unsigned_attrs, info.gen_time);
                    let input =
                        archive_input(&parts, detached, &fields, sig_idx, Some(&kept), true)?;
                    let digest = alg.digest(&input);
                    let ok = crate::tsp::verify_token_bytes(
                        token.full,
                        &extra_certs,
                        Some((alg, digest.as_slice())),
                    )
                    .is_ok();
                    if !ok {
                        // Legacy (ETSI TS 101 733 1.8.3) omitted the [1] SET tag
                        // and length of unsignedAttrs from the archive input.
                        let input_legacy = archive_input(
                            &parts,
                            detached,
                            &fields,
                            sig_idx,
                            Some(&kept),
                            false,
                        )?;
                        let digest_legacy = alg.digest(&input_legacy);
                        crate::tsp::verify_token_bytes(
                            token.full,
                            &extra_certs,
                            Some((alg, digest_legacy.as_slice())),
                        )
                        .map_err(|e| format!("CAdES: invalid archive timestamp: {}", e))?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_unsigned_attrs(si: Tlv<'_>) -> Result<Vec<Tlv<'_>>, String> {
    expect(si, 0x30, "SignerInfo")?;
    let fields = der::children(si.content)?;
    let mut sig_idx = None;
    for (i, t) in fields.iter().enumerate() {
        if t.tag == 0x04 && i > 0 && fields[i - 1].tag == 0x30 {
            sig_idx = Some(i);
        }
    }
    let Some(sig_idx) = sig_idx else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    if let Some(next) = fields.get(sig_idx + 1) {
        if next.tag == 0xa1 {
            for a in der::children(next.content)? {
                if a.tag == 0x30 {
                    out.push(a);
                }
            }
        }
    }
    Ok(out)
}

fn parse_attr(attr: Tlv<'_>) -> Result<(String, Vec<Tlv<'_>>), String> {
    expect(attr, 0x30, "Attribute")?;
    let parts = der::children(attr.content)?;
    if parts.len() < 2 {
        return Err("CAdES: bad Attribute".into());
    }
    let oid = der::tlv_oid(parts[0])?;
    expect(parts[1], 0x31, "attrValues")?;
    let values = der::children(parts[1].content)?;
    Ok((oid, values))
}

fn parse_cert_values(value: Tlv<'_>, out: &mut ValidationValues) -> Result<(), String> {
    expect(value, 0x30, "CertificateValues")?;
    for cert_tlv in der::children(value.content)? {
        let cert = Certificate::from_der(cert_tlv.full)?;
        if !out.certificates.iter().any(|c| c.raw == cert.raw) {
            out.certificates.push(cert);
        }
    }
    Ok(())
}

fn parse_rev_values(value: Tlv<'_>, out: &mut ValidationValues) -> Result<(), String> {
    expect(value, 0x30, "RevocationValues")?;
    for field in der::children(value.content)? {
        match field.tag {
            0xa0 => {
                let inner = der::children(field.content)?;
                let list = inner
                    .first()
                    .ok_or("CAdES: empty crlVals")?;
                expect(*list, 0x30, "crlVals SEQUENCE")?;
                for crl_tlv in der::children(list.content)? {
                    if let Ok(crl) = Crl::from_der(crl_tlv.full) {
                        if !out.crls.iter().any(|c| c.raw == crl.raw) {
                            out.crls.push(crl);
                        }
                    }
                }
            }
            0xa1 => {
                let inner = der::children(field.content)?;
                let list = inner
                    .first()
                    .ok_or("CAdES: empty ocspVals")?;
                expect(*list, 0x30, "ocspVals SEQUENCE")?;
                for ocsp_tlv in der::children(list.content)? {
                    if let Ok(resp) = OcspResponse::from_basic_der(ocsp_tlv.full) {
                        let same = out
                            .ocsps
                            .iter()
                            .any(|o| o.raw == resp.raw);
                        if !same {
                            out.ocsps.push(resp);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Extract certificate-values and revocation-values unsigned attributes from a
/// CMS SignedData message.
pub fn extract_validation_values(cms_der: &[u8]) -> Result<ValidationValues, String> {
    let mut out = ValidationValues::default();
    let outer = parse_one(cms_der).map_err(|e| format!("CMS: {}", e))?;
    expect(outer, 0x30, "ContentInfo")?;
    let ci = der::children(outer.content)?;
    if ci.len() < 2 {
        return Err("CMS: bad ContentInfo".into());
    }
    if der::tlv_oid(ci[0])? != cms::OID_SIGNED_DATA {
        return Err("CMS: not SignedData".into());
    }
    let inner = expect(ci[1], 0xa0, "[0] EXPLICIT SignedData")?;
    let sd_tlv = parse_one(inner.content)?;
    expect(sd_tlv, 0x30, "SignedData")?;
    let sd = der::children(sd_tlv.content)?;
    let si_set = sd
        .iter()
        .rev()
        .find(|t| t.tag == 0x31)
        .ok_or("CMS: no signerInfos")?;
    for si in der::children(si_set.content)? {
        for attr in parse_unsigned_attrs(si)? {
            let (oid, values) = parse_attr(attr)?;
            let Some(value) = values.first().copied() else {
                continue;
            };
            match oid.as_str() {
                OID_ATTR_CERT_REFS => {
                    expect(value, 0x30, "CompleteCertificateRefs")?;
                    out.has_cert_refs = true;
                    out.cert_refs_count = der::children(value.content)?.len();
                }
                OID_ATTR_REVOCATION_REFS => {
                    expect(value, 0x30, "CompleteRevocationRefs")?;
                    out.has_revocation_refs = true;
                    out.revocation_refs_count = der::children(value.content)?.len();
                }
                OID_ATTR_CERT_VALUES => parse_cert_values(value, &mut out)?,
                OID_ATTR_REVOCATION_VALUES => parse_rev_values(value, &mut out)?,
                OID_ATTR_ESC_TIMESTAMP => {
                    expect(value, 0x30, "TimeStampToken")?;
                    out.has_esc_timestamp = true;
                }
                OID_ATTR_CERT_CRL_TIMESTAMP => {
                    expect(value, 0x30, "TimeStampToken")?;
                    out.has_cert_crl_timestamp = true;
                }
                OID_ATTR_ARCHIVE_TIMESTAMP_V2 | OID_ATTR_ARCHIVE_TIMESTAMP_V1 => {
                    for v in &values {
                        expect(*v, 0x30, "ArchiveTimeStampToken")?;
                    }
                    out.archive_timestamp_count += values.len();
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cms::SignOptions;
    use crate::gost::curve::Curve;
    use crate::gost::PrivateKey;
    use crate::x509::{self, CertSpec, Name, KU_DIGITAL_SIGNATURE};

    #[test]
    fn add_and_extract_validation_values() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert_der =
            x509::create_self_signed(&key, "CN=LT Signer, O=gostcp, C=RU", 30, false).unwrap();
        let cert = Certificate::from_der(&cert_der).unwrap();
        let data = b"long-term signature content";
        let sig = cms::sign(&key, &cert, data, &SignOptions::default()).unwrap();
        assert!(extract_validation_values(&sig).unwrap().is_empty());

        // Extra CA certificate (self-signed) embedded as certificate-values.
        let ca_key = PrivateKey::generate(Curve::P256A).unwrap();
        let ca_der =
            x509::create_self_signed(&ca_key, "CN=LT CA, O=gostcp, C=RU", 30, true).unwrap();
        let ca = Certificate::from_der(&ca_der).unwrap();

        // CRL issued by the signer's CA (here the CA key/cert itself).
        let now = der::now_unix();
        let crl_der = crate::crl::create_crl(
            &ca_key,
            &ca,
            now - 60,
            now + 3600,
            &[crate::crl::CrlRevoked {
                serial: cert.serial.clone(),
                revocation_time: now - 10,
                reason: Some(1),
            }],
            Some(1),
        )
        .unwrap();

        // OCSP response (good) from the same CA.
        let resp_der = crate::ocsp::create_response(
            &ca,
            &ca_key,
            &ca,
            &[crate::ocsp::OcspItem {
                serial: cert.serial.clone(),
                status: crate::ocsp::CertStatus::Good,
                revocation_time: None,
                revocation_reason: None,
                this_update: None,
                next_update: None,
            }],
            now,
            Some(now + 3600),
            true,
        )
        .unwrap();
        let oresp = OcspResponse::from_der(&resp_der).unwrap();
        let ocsp_basic = oresp.basic_der.clone().unwrap();

        let lt = add_validation_values(
            &sig,
            &[ca.clone()],
            &[crl_der.clone()],
            &[ocsp_basic.clone()],
        )
        .unwrap();
        // Outer signature is still valid.
        let res = cms::verify(&lt, None, &[]).unwrap();
        assert_eq!(res.len(), 1);

        let vals = extract_validation_values(&lt).unwrap();
        assert_eq!(vals.certificates.len(), 1);
        assert_eq!(vals.certificates[0].raw, ca.raw);
        assert_eq!(vals.crls.len(), 1);
        assert_eq!(vals.crls[0].raw, crl_der);
        assert_eq!(vals.ocsps.len(), 1);
        assert_eq!(vals.ocsps[0].basic.as_ref().unwrap().responses.len(), 1);
        assert!(vals.has_cert_refs);
        assert_eq!(vals.cert_refs_count, 1);
        assert!(vals.has_revocation_refs);
        // signer + the embedded CA certificate
        assert_eq!(vals.revocation_refs_count, 2);

        // Adding revocation values only (no cert values).
        let lt2 = add_validation_values(&sig, &[], &[], &[ocsp_basic]).unwrap();
        let vals2 = extract_validation_values(&lt2).unwrap();
        assert!(vals2.certificates.is_empty());
        assert_eq!(vals2.ocsps.len(), 1);
        assert!(vals2.has_cert_refs);
        assert_eq!(vals2.cert_refs_count, 0);
        assert_eq!(vals2.revocation_refs_count, 1);
    }

    #[test]
    fn cades_x_type1_type2_and_archive_timestamps() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert_der =
            x509::create_self_signed(&key, "CN=X Signer, O=gostcp, C=RU", 30, false).unwrap();
        let cert = Certificate::from_der(&cert_der).unwrap();
        let data = b"timestamps for cades-x and cades-a";
        let sig = cms::sign(&key, &cert, data, &SignOptions::default()).unwrap();

        let ca_key = PrivateKey::generate(Curve::P256A).unwrap();
        let ca_der =
            x509::create_self_signed(&ca_key, "CN=X CA, O=gostcp, C=RU", 30, true).unwrap();
        let ca = Certificate::from_der(&ca_der).unwrap();
        let now = der::now_unix();
        let crl_der = crate::crl::create_crl(
            &ca_key,
            &ca,
            now - 60,
            now + 3600,
            &[],
            Some(1),
        )
        .unwrap();
        let resp_der = crate::ocsp::create_response(
            &ca,
            &ca_key,
            &ca,
            &[crate::ocsp::OcspItem {
                serial: cert.serial.clone(),
                status: crate::ocsp::CertStatus::Good,
                revocation_time: None,
                revocation_reason: None,
                this_update: None,
                next_update: None,
            }],
            now,
            Some(now + 3600),
            true,
        )
        .unwrap();
        let oresp = OcspResponse::from_der(&resp_der).unwrap();
        let ocsp_basic = oresp.basic_der.clone().unwrap();
        let lt = add_validation_values(
            &sig,
            &[ca.clone()],
            &[crl_der.clone()],
            &[ocsp_basic],
        )
        .unwrap();

        let tsa_key = PrivateKey::generate(Curve::P256A).unwrap();
        let tsa_der = x509::create_self_signed(&tsa_key, "CN=X TSA, O=gostcp, C=RU", 30, false)
            .unwrap();
        let tsa_cert = Certificate::from_der(&tsa_der).unwrap();

        // CAdES-X Type 1 over signature + signature-time-stamp (absent) + refs.
        let x1 = add_x_timestamp(&lt, &tsa_key, &tsa_cert, XTimestampKind::Type1).unwrap();
        assert_eq!(cms::verify(&x1, None, &[]).unwrap().len(), 1);
        let vals = extract_validation_values(&x1).unwrap();
        assert!(vals.has_esc_timestamp);
        assert!(!vals.has_cert_crl_timestamp);
        assert_eq!(vals.archive_timestamp_count, 0);
        verify_timestamps(&x1, None).unwrap();
        // Duplicate Type 1 is rejected.
        assert!(add_x_timestamp(&x1, &tsa_key, &tsa_cert, XTimestampKind::Type1).is_err());

        // CAdES-X Type 2 over the references.
        let x2 = add_x_timestamp(&x1, &tsa_key, &tsa_cert, XTimestampKind::Type2).unwrap();
        assert_eq!(cms::verify(&x2, None, &[]).unwrap().len(), 1);
        let vals = extract_validation_values(&x2).unwrap();
        assert!(vals.has_esc_timestamp);
        assert!(vals.has_cert_crl_timestamp);
        verify_timestamps(&x2, None).unwrap();

        // CAdES-A archive timestamps.
        let a1 = add_archive_timestamp(&x2, &tsa_key, &tsa_cert, None).unwrap();
        assert_eq!(cms::verify(&a1, None, &[]).unwrap().len(), 1);
        assert_eq!(extract_validation_values(&a1).unwrap().archive_timestamp_count, 1);
        verify_timestamps(&a1, None).unwrap();

        // Second archive timestamp (same-second genTime is handled consistently).
        let a2 = add_archive_timestamp(&a1, &tsa_key, &tsa_cert, None).unwrap();
        assert_eq!(cms::verify(&a2, None, &[]).unwrap().len(), 1);
        assert_eq!(extract_validation_values(&a2).unwrap().archive_timestamp_count, 2);
        verify_timestamps(&a2, None).unwrap();

        // Archive timestamp on a bare CAdES-BES signature (no unsigned attrs yet).
        let bare_a = add_archive_timestamp(&sig, &tsa_key, &tsa_cert, None).unwrap();
        assert_eq!(cms::verify(&bare_a, None, &[]).unwrap().len(), 1);
        assert_eq!(
            extract_validation_values(&bare_a).unwrap().archive_timestamp_count,
            1
        );
        verify_timestamps(&bare_a, None).unwrap();

        // Detached signature: external content is required and covered.
        let det_sig = cms::sign(
            &key,
            &cert,
            data,
            &SignOptions {
                detached: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(add_archive_timestamp(&det_sig, &tsa_key, &tsa_cert, None).is_err());
        let det_a = add_archive_timestamp(&det_sig, &tsa_key, &tsa_cert, Some(data)).unwrap();
        assert_eq!(cms::verify(&det_a, Some(data), &[]).unwrap().len(), 1);
        verify_timestamps(&det_a, Some(data)).unwrap();
        assert!(verify_timestamps(&det_a, None).is_err());

        // Wrong TSA key / mismatched certificate is rejected.
        let other_key = PrivateKey::generate(Curve::P256A).unwrap();
        assert!(add_x_timestamp(&lt, &other_key, &tsa_cert, XTimestampKind::Type1).is_err());
        assert!(add_archive_timestamp(&lt, &other_key, &tsa_cert, None).is_err());
    }

    #[test]
    fn validation_values_with_certificate_chain() {
        let ca_key = PrivateKey::generate(Curve::P256A).unwrap();
        let ca_der =
            x509::create_self_signed(&ca_key, "CN=LT Root, O=gostcp, C=RU", 30, true).unwrap();
        let ca = Certificate::from_der(&ca_der).unwrap();
        let leaf_key = PrivateKey::generate(Curve::P256A).unwrap();
        let leaf_name = Name::from_string("CN=LT Leaf, O=gostcp, C=RU").unwrap();
        let now = der::now_unix();
        let spec = CertSpec {
            subject: &leaf_name,
            subject_key: &leaf_key.public_key(),
            issuer: &ca.subject,
            issuer_key: &ca_key,
            issuer_ski: ca.ski.as_deref(),
            serial: vec![0x10, 0x20],
            not_before: now - 60,
            not_after: now + 3600,
            is_ca: false,
            key_usage: KU_DIGITAL_SIGNATURE,
            ext_key_usage: None,
        };
        let leaf_der = x509::build_certificate(&spec).unwrap();
        let leaf = Certificate::from_der(&leaf_der).unwrap();
        // Sign with leaf but do not embed the CA cert; embed it via cert values.
        let sig = cms::sign(&leaf_key, &leaf, b"chain", &SignOptions::default()).unwrap();
        let lt = add_validation_values(&sig, &[ca.clone()], &[], &[]).unwrap();
        let vals = extract_validation_values(&lt).unwrap();
        assert_eq!(vals.certificates[0].raw, ca.raw);
    }
}
