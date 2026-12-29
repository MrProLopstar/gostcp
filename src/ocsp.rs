//! OCSP (RFC 6960) requests and BasicOCSPResponse with GOST signatures.

use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::gost::hash::HashAlg;
use crate::gost::PrivateKey;
use crate::x509::{Certificate, Name, OID_EKU_OCSP_SIGNING};

pub const OID_OCSP_BASIC_RESPONSE: &str = "1.3.6.1.5.5.7.48.1.1";
pub const OID_OCSP_REQUEST: &str = "1.3.6.1.5.5.7.48.1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertStatus {
    Good,
    Revoked,
    Unknown,
}

impl CertStatus {
    pub fn name(&self) -> &'static str {
        match self {
            CertStatus::Good => "good",
            CertStatus::Revoked => "revoked",
            CertStatus::Unknown => "unknown",
        }
    }
}

fn gt(secs: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = der::unix_to_ymdhms(secs);
    der::generalized_time(&format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y, mo, d, h, mi, s
    ))
}

fn format_gt(secs: i64) -> String {
    let (y, mo, d, h, mi, s) = der::unix_to_ymdhms(secs);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
        y, mo, d, h, mi, s
    )
}

fn parse_small_int(t: Tlv<'_>) -> Result<u64, String> {
    if t.content.is_empty() || t.content.len() > 8 {
        return Err("OCSP: bad integer".into());
    }
    Ok(t.content.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
}

/// Contents of the subjectPublicKey BIT STRING (without the unused-bits byte).
/// This is what OCSP issuerKeyHash hashes.
pub fn subject_public_key_bits(cert: &Certificate) -> Result<Vec<u8>, String> {
    let outer = parse_one(&cert.raw)?;
    expect(outer, 0x30, "Certificate")?;
    let parts = der::children(outer.content)?;
    let tbs = expect(*parts.first().ok_or("cert: empty")?, 0x30, "TBSCertificate")?;
    let fields = der::children(tbs.content)?;
    let mut i = 0usize;
    if fields.first().map(|t| t.tag) == Some(0xa0) {
        i += 1;
    }
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    let spki = fields
        .get(i + 5)
        .ok_or("cert: no SubjectPublicKeyInfo")?;
    expect(*spki, 0x30, "SubjectPublicKeyInfo")?;
    let spki_parts = der::children(spki.content)?;
    let bits = expect(
        *spki_parts.get(1).ok_or("SPKI: no subjectPublicKey")?,
        0x03,
        "subjectPublicKey",
    )?;
    if bits.content.is_empty() || bits.content[0] != 0 {
        return Err("SPKI: bad BIT STRING".into());
    }
    Ok(bits.content[1..].to_vec())
}

/// Hash algorithm identifiers accepted in CertID for GOST keys.
fn hash_alg_for_oid(oid: &str) -> Option<HashAlg> {
    HashAlg::from_oid(oid)
}

pub fn issuer_name_hash(issuer: &Certificate, alg: HashAlg) -> Vec<u8> {
    alg.digest(&issuer.subject.raw)
}

pub fn issuer_key_hash(issuer: &Certificate, alg: HashAlg) -> Result<Vec<u8>, String> {
    Ok(alg.digest(&subject_public_key_bits(issuer)?))
}

// ---------------------------------------------------------------------------
// OCSP request
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct OcspRequest {
    pub raw: Vec<u8>,
    pub hash_oid: String,
    pub issuer_name_hash: Vec<u8>,
    pub issuer_key_hash: Vec<u8>,
    pub serial: Vec<u8>,
}

/// Build a DER OCSPRequest for one certificate (CertID hash = issuer key hash algorithm).
pub fn build_request(issuer: &Certificate, serial: &[u8]) -> Result<Vec<u8>, String> {
    let alg = issuer.public_key.curve.hash_alg();
    let cert_id = seq(&[
        seq(&[der::oid(alg.oid())]),
        der::octet_string(&issuer_name_hash(issuer, alg)),
        der::octet_string(&issuer_key_hash(issuer, alg)?),
        der::integer_pos(der::trim_leading_zero(serial)),
    ]);
    let request = seq(&[cert_id]);
    let tbs = seq(&[seq(&[request])]);
    Ok(seq(&[tbs]))
}

impl OcspRequest {
    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("OCSP request: {}", e))?;
        expect(outer, 0x30, "OCSPRequest")?;
        let fields = der::children(outer.content)?;
        let tbs = expect(
            *fields.first().ok_or("OCSP request: no TBSRequest")?,
            0x30,
            "TBSRequest",
        )?;
        let mut request_list: Option<Tlv<'_>> = None;
        for f in der::children(tbs.content)? {
            if f.tag == 0x30 {
                request_list = Some(f);
                break;
            }
        }
        let list = request_list.ok_or("OCSP request: no requestList")?;
        let first_req = der::children(list.content)?
            .into_iter()
            .next()
            .ok_or("OCSP request: requestList is empty")?;
        expect(first_req, 0x30, "Request")?;
        let req_fields = der::children(first_req.content)?;
        let cert_id = expect(
            *req_fields.first().ok_or("OCSP request: no reqCert")?,
            0x30,
            "CertID",
        )?;
        let cid = der::children(cert_id.content)?;
        if cid.len() < 4 {
            return Err("OCSP request: bad CertID".into());
        }
        let alg_parts = der::children(expect(cid[0], 0x30, "hashAlgorithm")?.content)?;
        let hash_oid = der::tlv_oid(
            *alg_parts
                .first()
                .ok_or("OCSP request: empty hashAlgorithm")?,
        )?;
        let issuer_name_hash = expect(cid[1], 0x04, "issuerNameHash")?.content.to_vec();
        let issuer_key_hash = expect(cid[2], 0x04, "issuerKeyHash")?.content.to_vec();
        let serial = der::tlv_to_bytes(cid[3])?;
        Ok(OcspRequest {
            raw: outer.full.to_vec(),
            hash_oid,
            issuer_name_hash,
            issuer_key_hash,
            serial,
        })
    }
}

// ---------------------------------------------------------------------------
// OCSP response
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum ResponderId {
    ByName(Name),
    ByKey(Vec<u8>),
}

impl ResponderId {
    pub fn display(&self) -> String {
        match self {
            ResponderId::ByName(n) => format!("byName:{}", n.to_string_ldap()),
            ResponderId::ByKey(k) => format!("byKey:{}", hex::encode_upper(k)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SingleResponse {
    pub hash_oid: String,
    pub issuer_name_hash: Vec<u8>,
    pub issuer_key_hash: Vec<u8>,
    pub serial: Vec<u8>,
    pub status: CertStatus,
    pub revocation_time: Option<i64>,
    pub revocation_reason: Option<u8>,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

impl SingleResponse {
    pub fn serial_hex(&self) -> String {
        hex::encode_upper(&self.serial)
    }

    pub fn is_valid_at(&self, unix: i64) -> bool {
        if unix < self.this_update {
            return false;
        }
        match self.next_update {
            Some(nu) => unix <= nu,
            None => true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BasicOcspResponse {
    pub tbs: Vec<u8>,
    pub responder_id: ResponderId,
    pub produced_at: i64,
    pub responses: Vec<SingleResponse>,
    pub signature_alg: String,
    pub signature: Vec<u8>,
    pub certs: Vec<Certificate>,
}

#[derive(Clone, Debug)]
pub struct OcspResponse {
    pub raw: Vec<u8>,
    pub status: u64,
    pub response_type: Option<String>,
    pub basic: Option<BasicOcspResponse>,
    /// Raw DER of the BasicOCSPResponse (embedded in responseBytes), used by
    /// CAdES revocation-values.
    pub basic_der: Option<Vec<u8>>,
}

impl OcspResponse {
    pub fn status_name(&self) -> &'static str {
        match self.status {
            0 => "successful",
            1 => "malformedRequest",
            2 => "internalError",
            3 => "tryLater",
            5 => "sigRequired",
            6 => "unauthorized",
            _ => "unknown",
        }
    }

    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("OCSP response: {}", e))?;
        expect(outer, 0x30, "OCSPResponse")?;
        let fields = der::children(outer.content)?;
        if fields.is_empty() {
            return Err("OCSP response: empty".into());
        }
        let status = parse_small_int(expect(fields[0], 0x0a, "responseStatus")?)?;
        let mut response_type = None;
        let mut basic = None;
        let mut basic_der = None;
        if let Some(rb) = fields.get(1) {
            if rb.tag != 0xa0 {
                return Err("OCSP response: bad responseBytes wrapper".into());
            }
            let inner = der::children(rb.content)?;
            let bytes_seq = expect(
                *inner.first().ok_or("OCSP response: empty responseBytes")?,
                0x30,
                "ResponseBytes",
            )?;
            let rbp = der::children(bytes_seq.content)?;
            if rbp.len() < 2 {
                return Err("OCSP response: bad ResponseBytes".into());
            }
            let oid = der::tlv_oid(rbp[0])?;
            let body = expect(rbp[1], 0x04, "response")?.content.to_vec();
            response_type = Some(oid.clone());
            if oid == OID_OCSP_BASIC_RESPONSE {
                basic = Some(parse_basic_response(&body)?);
                basic_der = Some(body);
            }
        }
        Ok(OcspResponse {
            raw: outer.full.to_vec(),
            status,
            response_type,
            basic,
            basic_der,
        })
    }

    /// Wrap a raw BasicOCSPResponse (as stored in CAdES revocation-values)
    /// into a successful OCSP response view.
    pub fn from_basic_der(bytes: &[u8]) -> Result<Self, String> {
        let basic = parse_basic_response(bytes)?;
        Ok(OcspResponse {
            raw: bytes.to_vec(),
            status: 0,
            response_type: Some(OID_OCSP_BASIC_RESPONSE.to_string()),
            basic: Some(basic),
            basic_der: Some(bytes.to_vec()),
        })
    }

    /// Verify response status, responder authorization and signature. Returns
    /// the parsed BasicOCSPResponse on success.
    pub fn verify(
        &self,
        issuer: &Certificate,
        responder_cert: Option<&Certificate>,
    ) -> Result<&BasicOcspResponse, String> {
        if self.status != 0 {
            return Err(format!(
                "OCSP response status is {} ({})",
                self.status,
                self.status_name()
            ));
        }
        let basic = self
            .basic
            .as_ref()
            .ok_or("OCSP response: no BasicOCSPResponse")?;
        if let Some(t) = &self.response_type {
            if t != OID_OCSP_BASIC_RESPONSE {
                return Err(format!("OCSP response: unsupported response type {}", t));
            }
        }

        let mut candidates: Vec<&Certificate> = Vec::new();
        if let Some(r) = responder_cert {
            candidates.push(r);
        }
        candidates.push(issuer);
        for c in &basic.certs {
            candidates.push(c);
        }
        let mut signer_found = false;
        for cand in candidates {
            if !basic.responder_matches(cand)? {
                continue;
            }
            if responder_cert.is_none() && cand.raw != issuer.raw {
                if !is_delegated_responder(cand, issuer) {
                    continue;
                }
            }
            if responder_cert.is_some() && cand.raw != issuer.raw {
                if !is_delegated_responder(cand, issuer) {
                    return Err(
                        "OCSP responder certificate is not authorized by the issuer (missing OCSPSigning EKU or bad signature)"
                            .into(),
                    );
                }
            }
            let curve = cand.public_key.curve;
            if !curve.accepts_sig_oid(&basic.signature_alg) {
                continue;
            }
            let digest = curve.hash_alg().digest(&basic.tbs);
            if cand.public_key.verify_digest(&digest, &basic.signature)? {
                signer_found = true;
                break;
            }
        }
        if !signer_found {
            return Err("OCSP response signature verification failed".into());
        }
        Ok(basic)
    }
}

impl BasicOcspResponse {
    pub fn responder_matches(&self, cert: &Certificate) -> Result<bool, String> {
        match &self.responder_id {
            ResponderId::ByName(n) => Ok(cert.subject.raw == n.raw),
            ResponderId::ByKey(key) => {
                use sha1::{Digest, Sha1};
                let mut h = Sha1::new();
                h.update(subject_public_key_bits(cert)?);
                Ok(h.finalize().as_slice() == key.as_slice())
            }
        }
    }

    /// Find the SingleResponse matching this issuer and serial (if any).
    pub fn find_status(&self, issuer: &Certificate, serial: &[u8]) -> Option<&SingleResponse> {
        let serial = der::trim_leading_zero(serial);
        for r in &self.responses {
            if der::trim_leading_zero(&r.serial) != serial {
                continue;
            }
            let Some(alg) = hash_alg_for_oid(&r.hash_oid) else {
                continue;
            };
            let name_hash = issuer_name_hash(issuer, alg);
            let Ok(key_hash) = issuer_key_hash(issuer, alg) else {
                continue;
            };
            if r.issuer_name_hash == name_hash && r.issuer_key_hash == key_hash {
                return Some(r);
            }
        }
        None
    }
}

fn has_eku_ocspsigning(cert: &Certificate) -> bool {
    for ext in &cert.extensions {
        if ext.oid != crate::x509::OID_EXT_KEY_USAGE {
            continue;
        }
        if let Ok(t) = parse_one(&ext.value) {
            if t.tag == 0x30 {
                if let Ok(oids) = der::children(t.content) {
                    for o in oids {
                        if o.tag == 0x06 {
                            if let Ok(s) = der::oid_to_string(o.content) {
                                if s == OID_EKU_OCSP_SIGNING {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn is_delegated_responder(cert: &Certificate, issuer: &Certificate) -> bool {
    cert.issuer.raw == issuer.subject.raw
        && cert.verify_issued_by(issuer).is_ok()
        && has_eku_ocspsigning(cert)
}

fn parse_cert_id(t: Tlv<'_>) -> Result<(String, Vec<u8>, Vec<u8>, Vec<u8>), String> {
    expect(t, 0x30, "CertID")?;
    let cid = der::children(t.content)?;
    if cid.len() < 4 {
        return Err("OCSP: bad CertID".into());
    }
    let alg_parts = der::children(expect(cid[0], 0x30, "hashAlgorithm")?.content)?;
    let hash_oid = der::tlv_oid(*alg_parts.first().ok_or("OCSP: empty hashAlgorithm")?)?;
    let name_hash = expect(cid[1], 0x04, "issuerNameHash")?.content.to_vec();
    let key_hash = expect(cid[2], 0x04, "issuerKeyHash")?.content.to_vec();
    let serial = der::tlv_to_bytes(cid[3])?;
    Ok((hash_oid, name_hash, key_hash, serial))
}

fn parse_basic_response(body: &[u8]) -> Result<BasicOcspResponse, String> {
    let outer = parse_one(body).map_err(|e| format!("BasicOCSPResponse: {}", e))?;
    expect(outer, 0x30, "BasicOCSPResponse")?;
    let parts = der::children(outer.content)?;
    if parts.len() < 3 {
        return Err("BasicOCSPResponse: too few fields".into());
    }
    let tbs = expect(parts[0], 0x30, "ResponseData")?;
    let rd = der::children(tbs.content)?;
    let mut i = 0usize;
    if rd.first().map(|t| t.tag) == Some(0xa0) {
        i += 1;
    }
    let responder_id = match rd.get(i).ok_or("ResponseData: no responderID")?.tag {
        0xa1 => {
            let inner = der::children(rd[i].content)?;
            let name_tlv = *inner.first().ok_or("ResponseData: empty byName")?;
            ResponderId::ByName(Name::from_der(name_tlv.full)?)
        }
        0x82 | 0xa2 => ResponderId::ByKey(rd[i].content.to_vec()),
        _ => return Err("ResponseData: bad responderID".into()),
    };
    i += 1;
    let produced_tlv = *rd.get(i).ok_or("ResponseData: no producedAt")?;
    if produced_tlv.tag != 0x18 {
        return Err("ResponseData: producedAt is not GeneralizedTime".into());
    }
    let produced_at = der::x509_time_to_unix(produced_tlv)?;
    i += 1;
    let responses_tlv = expect(
        *rd.get(i).ok_or("ResponseData: no responses")?,
        0x30,
        "responses",
    )?;
    i += 1;
    let _ = i;
    let mut responses = Vec::new();
    for sr in der::children(responses_tlv.content)? {
        expect(sr, 0x30, "SingleResponse")?;
        let f = der::children(sr.content)?;
        if f.len() < 3 {
            return Err("SingleResponse: too few fields".into());
        }
        let (hash_oid, name_hash, key_hash, serial) = parse_cert_id(f[0])?;
        let status = match f[1].tag {
            0x80 => CertStatus::Good,
            0x82 => CertStatus::Unknown,
            0xa1 => CertStatus::Revoked,
            _ => return Err("SingleResponse: bad certStatus".into()),
        };
        let mut revocation_time = None;
        let mut revocation_reason = None;
        if status == CertStatus::Revoked {
            let ri = der::children(f[1].content)?;
            let rt = *ri.first().ok_or("RevokedInfo: no revocationTime")?;
            if rt.tag != 0x18 {
                return Err("RevokedInfo: revocationTime is not GeneralizedTime".into());
            }
            revocation_time = Some(der::x509_time_to_unix(rt)?);
            if let Some(reason_wrap) = ri.get(1) {
                if reason_wrap.tag == 0xa0 {
                    if let Ok(inner) = der::children(reason_wrap.content) {
                        if let Some(e) = inner.first() {
                            if e.tag == 0x0a && !e.content.is_empty() {
                                revocation_reason = Some(e.content[0]);
                            }
                        }
                    }
                }
            }
        }
        let this_tlv = *f.get(2).ok_or("SingleResponse: no thisUpdate")?;
        if this_tlv.tag != 0x18 {
            return Err("SingleResponse: thisUpdate is not GeneralizedTime".into());
        }
        let this_update = der::x509_time_to_unix(this_tlv)?;
        let mut next_update = None;
        if let Some(nu) = f.get(3) {
            if nu.tag == 0x18 {
                next_update = Some(der::x509_time_to_unix(*nu)?);
            }
        }
        responses.push(SingleResponse {
            hash_oid,
            issuer_name_hash: name_hash,
            issuer_key_hash: key_hash,
            serial,
            status,
            revocation_time,
            revocation_reason,
            this_update,
            next_update,
        });
    }

    // signatureAlgorithm, signature, optional certs
    let sig_alg_parts = der::children(expect(parts[1], 0x30, "signatureAlgorithm")?.content)?;
    let signature_alg = der::tlv_oid(*sig_alg_parts.first().ok_or("empty sig alg")?)?;
    let sig_bits = expect(parts[2], 0x03, "signature")?;
    if sig_bits.content.is_empty() || sig_bits.content[0] != 0 {
        return Err("BasicOCSPResponse: bad signature BIT STRING".into());
    }
    let signature = sig_bits.content[1..].to_vec();
    let mut certs = Vec::new();
    if let Some(c) = parts.get(3) {
        if c.tag == 0xa0 {
            let inner = der::children(c.content)?;
            if let Some(seq_certs) = inner.first() {
                if seq_certs.tag == 0x30 {
                    for cert_tlv in der::children(seq_certs.content)? {
                        if let Ok(cert) = Certificate::from_der(cert_tlv.full) {
                            certs.push(cert);
                        }
                    }
                }
            }
        }
    }

    Ok(BasicOcspResponse {
        tbs: tbs.full.to_vec(),
        responder_id,
        produced_at,
        responses,
        signature_alg,
        signature,
        certs,
    })
}

// ---------------------------------------------------------------------------
// OCSP response generation
// ---------------------------------------------------------------------------

pub struct OcspItem {
    pub serial: Vec<u8>,
    pub status: CertStatus,
    pub revocation_time: Option<i64>,
    pub revocation_reason: Option<u8>,
    pub this_update: Option<i64>,
    pub next_update: Option<i64>,
}

/// Build a signed BasicOCSPResponse wrapped in an OCSPResponse.
pub fn create_response(
    issuer: &Certificate,
    signer_key: &PrivateKey,
    signer_cert: &Certificate,
    items: &[OcspItem],
    produced_at: i64,
    next_update_default: Option<i64>,
    include_signer_cert: bool,
) -> Result<Vec<u8>, String> {
    if items.is_empty() {
        return Err("OCSP: at least one certificate entry is required".into());
    }
    if signer_cert.public_key != signer_key.public_key() {
        return Err("OCSP: signer certificate does not match signer private key".into());
    }
    if signer_cert.raw != issuer.raw && !is_delegated_responder(signer_cert, issuer) {
        return Err(
            "OCSP: signer certificate is neither the issuer nor an authorized delegated responder (needs OCSPSigning EKU)"
                .into(),
        );
    }
    let alg = issuer.public_key.curve.hash_alg();
    let name_hash = issuer_name_hash(issuer, alg);
    let key_hash = issuer_key_hash(issuer, alg)?;
    let mut singles = Vec::with_capacity(items.len());
    for item in items {
        let this_update = item.this_update.unwrap_or(produced_at - 60);
        let next_update = item.next_update.or(next_update_default);
        let cert_id = seq(&[
            seq(&[der::oid(alg.oid())]),
            der::octet_string(&name_hash),
            der::octet_string(&key_hash),
            der::integer_pos(der::trim_leading_zero(&item.serial)),
        ]);
        let status_tlv = match item.status {
            CertStatus::Good => der::tlv(0x80, &[]),
            CertStatus::Unknown => der::tlv(0x82, &[]),
            CertStatus::Revoked => {
                let mut ri = vec![gt(item.revocation_time.unwrap_or(produced_at))];
                if let Some(reason) = item.revocation_reason {
                    ri.push(der::ctx(0, true, &der::tlv(0x0a, &[reason])));
                }
                der::tlv(0xa1, &der::concat(&ri))
            }
        };
        let mut fields = vec![cert_id, status_tlv, gt(this_update)];
        if let Some(nu) = next_update {
            fields.push(gt(nu));
        }
        singles.push(seq(&fields));
    }
    let responder_id = der::ctx(1, true, &signer_cert.subject.raw);
    let tbs = seq(&[
        responder_id,
        gt(produced_at),
        seq(&singles),
    ]);
    let curve = signer_key.curve;
    let sig_alg = seq(&[der::oid(curve.sig_oid())]);
    let digest = curve.hash_alg().digest(&tbs);
    let sig = signer_key.sign_digest(&digest)?;
    let mut basic_fields = vec![tbs, sig_alg, der::bit_string(&sig)];
    if include_signer_cert {
        basic_fields.push(der::ctx(
            0,
            true,
            &seq(&[signer_cert.raw.clone()]),
        ));
    }
    let basic = seq(&basic_fields);
    let response_bytes = seq(&[
        der::oid(OID_OCSP_BASIC_RESPONSE),
        der::octet_string(&basic),
    ]);
    Ok(seq(&[
        der::tlv(0x0a, &[0]),
        der::ctx(0, true, &response_bytes),
    ]))
}

pub fn format_time(secs: i64) -> String {
    format_gt(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::x509::{self, CertSpec, KU_DIGITAL_SIGNATURE, Name};

    fn make_ca(curve: Curve, dn: &str) -> (PrivateKey, Certificate) {
        let key = PrivateKey::generate(curve).unwrap();
        let der = x509::create_self_signed(&key, dn, 30, true).unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        (key, cert)
    }

    fn make_delegated(
        issuer: &Certificate,
        issuer_key: &PrivateKey,
        curve: Curve,
        dn: &str,
        eku: &[&str],
    ) -> (PrivateKey, Certificate) {
        let key = PrivateKey::generate(curve).unwrap();
        let name = Name::from_string(dn).unwrap();
        let now = der::now_unix();
        let spec = CertSpec {
            subject: &name,
            subject_key: &key.public_key(),
            issuer: &issuer.subject,
            issuer_key,
            issuer_ski: issuer.ski.as_deref(),
            serial: vec![0x11, 0x22, 0x33],
            not_before: now - 60,
            not_after: now + 3600,
            is_ca: false,
            key_usage: KU_DIGITAL_SIGNATURE,
            ext_key_usage: Some(eku),
        };
        let der = x509::build_certificate(&spec).unwrap();
        (key, Certificate::from_der(&der).unwrap())
    }

    #[test]
    fn request_roundtrip_and_hashes() {
        let (_, ca) = make_ca(Curve::P256A, "CN=OCSP CA, O=gostcp, C=RU");
        let serial = vec![0x01, 0xAB, 0xCD];
        let req_der = build_request(&ca, &serial).unwrap();
        let req = OcspRequest::from_der(&req_der).unwrap();
        let alg = ca.public_key.curve.hash_alg();
        assert_eq!(req.hash_oid, alg.oid());
        assert_eq!(req.issuer_name_hash, alg.digest(&ca.subject.raw));
        assert_eq!(req.issuer_key_hash, issuer_key_hash(&ca, alg).unwrap());
        assert_eq!(req.serial, serial);
    }

    #[test]
    fn response_issue_verify_good_and_revoked() {
        let (ca_key, ca) = make_ca(Curve::P256A, "CN=OCSP CA, O=gostcp, C=RU");
        let now = der::now_unix();
        let items = vec![
            OcspItem {
                serial: vec![1],
                status: CertStatus::Good,
                revocation_time: None,
                revocation_reason: None,
                this_update: None,
                next_update: None,
            },
            OcspItem {
                serial: vec![2, 3],
                status: CertStatus::Revoked,
                revocation_time: Some(now - 100),
                revocation_reason: Some(1),
                this_update: None,
                next_update: None,
            },
            OcspItem {
                serial: vec![9],
                status: CertStatus::Unknown,
                revocation_time: None,
                revocation_reason: None,
                this_update: None,
                next_update: None,
            },
        ];
        let der = create_response(
            &ca,
            &ca_key,
            &ca,
            &items,
            now,
            Some(now + 3600),
            false,
        )
        .unwrap();
        let resp = OcspResponse::from_der(&der).unwrap();
        assert_eq!(resp.status, 0);
        assert_eq!(resp.status_name(), "successful");
        let basic = resp.verify(&ca, None).unwrap();
        assert!(matches!(basic.responder_id, ResponderId::ByName(_)));
        assert_eq!(basic.responses.len(), 3);
        let good = basic.find_status(&ca, &[1]).unwrap();
        assert_eq!(good.status, CertStatus::Good);
        assert!(good.is_valid_at(now));
        assert!(!good.is_valid_at(now + 4000));
        let revoked = basic.find_status(&ca, &[0, 2, 3]).unwrap();
        assert_eq!(revoked.status, CertStatus::Revoked);
        assert_eq!(revoked.revocation_reason, Some(1));
        assert_eq!(revoked.revocation_time, Some(now - 100));
        assert_eq!(
            basic.find_status(&ca, &[9]).unwrap().status,
            CertStatus::Unknown
        );
        assert!(basic.find_status(&ca, &[0x77]).is_none());

        // Tampered signature must fail.
        let mut bad = der.clone();
        let pos = bad.len() - 10;
        bad[pos] ^= 0x01;
        let bad_resp = OcspResponse::from_der(&bad);
        if let Ok(r) = bad_resp {
            assert!(r.verify(&ca, None).is_err());
        }

        // A different issuer must reject.
        let (_, other_ca) = make_ca(Curve::P512A, "CN=Other CA, O=gostcp, C=RU");
        assert!(resp.verify(&other_ca, None).is_err());
    }

    #[test]
    fn delegated_responder_requires_eku() {
        let (ca_key, ca) = make_ca(Curve::P256A, "CN=OCSP CA, O=gostcp, C=RU");
        let now = der::now_unix();
        let items = vec![OcspItem {
            serial: vec![0x42],
            status: CertStatus::Good,
            revocation_time: None,
            revocation_reason: None,
            this_update: None,
            next_update: None,
        }];

        // Delegated responder with id-kp-OCSPSigning.
        let (resp_key, resp_cert) = make_delegated(
            &ca,
            &ca_key,
            Curve::P256A,
            "CN=OCSP Responder, O=gostcp, C=RU",
            &[OID_EKU_OCSP_SIGNING],
        );
        let der = create_response(
            &ca,
            &resp_key,
            &resp_cert,
            &items,
            now,
            Some(now + 3600),
            true,
        )
        .unwrap();
        let resp = OcspResponse::from_der(&der).unwrap();
        let basic = resp.verify(&ca, None).unwrap();
        assert_eq!(
            basic.find_status(&ca, &[0x42]).unwrap().status,
            CertStatus::Good
        );
        // Passing the responder explicitly also works.
        resp.verify(&ca, Some(&resp_cert)).unwrap();

        // Delegated responder without OCSPSigning EKU must be refused.
        let (bad_key, bad_cert) = make_delegated(
            &ca,
            &ca_key,
            Curve::P256A,
            "CN=Not An OCSP Responder, O=gostcp, C=RU",
            &["1.3.6.1.5.5.7.3.1"],
        );
        assert!(create_response(&ca, &bad_key, &bad_cert, &items, now, None, true).is_err());

        // A self-signed unrelated responder is refused.
        let (rogue_key, rogue_cert) = make_ca(Curve::P256A, "CN=Rogue, O=gostcp, C=RU");
        assert!(create_response(&ca, &rogue_key, &rogue_cert, &items, now, None, false).is_err());
    }

    #[test]
    fn response_legacy_2001_signature() {
        let (ca_key, ca) = make_ca(Curve::P256A2001, "CN=Legacy OCSP CA, O=gostcp, C=RU");
        let now = der::now_unix();
        let items = vec![OcspItem {
            serial: vec![7],
            status: CertStatus::Revoked,
            revocation_time: Some(now - 10),
            revocation_reason: Some(4),
            this_update: None,
            next_update: None,
        }];
        let der = create_response(&ca, &ca_key, &ca, &items, now, Some(now + 600), false).unwrap();
        let resp = OcspResponse::from_der(&der).unwrap();
        let basic = resp.verify(&ca, None).unwrap();
        assert_eq!(basic.signature_alg, "1.2.643.2.2.3");
        let sr = basic.find_status(&ca, &[7]).unwrap();
        assert_eq!(sr.status, CertStatus::Revoked);
        assert_eq!(sr.revocation_reason, Some(4));
    }
}
