//! CAdES extended validation data (CAdES-X Long / LT): certificate-values
//! and revocation-values unsigned attributes (RFC 5126 sections 6.3.3, 6.3.4).

use crate::cms;
use crate::crl::Crl;
use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::ocsp::OcspResponse;
use crate::x509::Certificate;

pub const OID_ATTR_CERT_VALUES: &str = "1.2.840.113549.1.9.16.2.23";
pub const OID_ATTR_REVOCATION_VALUES: &str = "1.2.840.113549.1.9.16.2.24";

#[derive(Clone, Debug, Default)]
pub struct ValidationValues {
    pub certificates: Vec<Certificate>,
    pub crls: Vec<Crl>,
    pub ocsps: Vec<OcspResponse>,
}

impl ValidationValues {
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty() && self.crls.is_empty() && self.ocsps.is_empty()
    }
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
    let mut attrs = Vec::new();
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
    if attrs.is_empty() {
        return Err("CAdES: nothing to add (no certificates, CRLs or OCSP responses)".into());
    }
    cms::append_unsigned_attrs(cms_der, &attrs)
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
                OID_ATTR_CERT_VALUES => parse_cert_values(value, &mut out)?,
                OID_ATTR_REVOCATION_VALUES => parse_rev_values(value, &mut out)?,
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

        // Adding revocation values only (no cert values).
        let lt2 = add_validation_values(&sig, &[], &[], &[ocsp_basic]).unwrap();
        let vals2 = extract_validation_values(&lt2).unwrap();
        assert!(vals2.certificates.is_empty());
        assert_eq!(vals2.ocsps.len(), 1);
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
