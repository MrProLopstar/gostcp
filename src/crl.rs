//! X.509 Certificate Revocation Lists (CRL v2) with GOST signatures.

use crate::der::{self, expect, parse_one, Tlv};
use crate::x509::{Certificate, Extension, Name};
use crate::pem;

pub const OID_CRL_NUMBER: &str = "2.5.29.20";
pub const OID_CRL_REASON: &str = "2.5.29.21";
pub const OID_DELTA_CRL_INDICATOR: &str = "2.5.29.27";

fn parse_extension_list(ext_seq: Tlv<'_>) -> Result<Vec<Extension>, String> {
    expect(ext_seq, 0x30, "Extensions")?;
    let mut out = Vec::new();
    for ext in der::children(ext_seq.content)? {
        expect(ext, 0x30, "Extension")?;
        let ep = der::children(ext.content)?;
        let oid = der::tlv_oid(*ep.first().ok_or("CRL ext: no oid")?)?;
        let mut idx = 1;
        let mut critical = false;
        if ep.get(idx).map(|t| t.tag) == Some(0x01) {
            critical = ep[idx].content.first().copied().unwrap_or(0) != 0;
            idx += 1;
        }
        let value = expect(*ep.get(idx).ok_or("CRL ext: no value")?, 0x04, "extnValue")?
            .content
            .to_vec();
        out.push(Extension {
            oid,
            critical,
            value,
        });
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct CrlEntry {
    pub serial: Vec<u8>,
    pub revocation_time: i64,
    pub revocation_time_str: String,
    pub reason: Option<u8>,
}

#[derive(Clone, Debug)]
pub struct Crl {
    pub raw: Vec<u8>,
    pub tbs: Vec<u8>,
    pub version: u64,
    pub signature_alg: String,
    pub issuer: Name,
    pub this_update: i64,
    pub next_update: Option<i64>,
    pub this_update_str: String,
    pub next_update_str: Option<String>,
    pub entries: Vec<CrlEntry>,
    pub crl_number: Option<Vec<u8>>,
    pub aki: Option<Vec<u8>>,
    pub is_delta: bool,
    pub signature: Vec<u8>,
}

impl Crl {
    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("CRL: {}", e))?;
        expect(outer, 0x30, "CertificateList")?;
        let parts = der::children(outer.content)?;
        if parts.len() < 3 {
            return Err("CRL: too few fields".into());
        }
        let tbs = expect(parts[0], 0x30, "TBSCertList")?;
        let fields = der::children(tbs.content)?;
        let mut i = 0usize;

        let version = if fields.get(i).map(|t| t.tag) == Some(0x02) {
            let v = der::tlv_to_u64(fields[i])?;
            i += 1;
            v + 1
        } else {
            1
        };
        if i >= fields.len() || fields[i].tag != 0x30 {
            return Err("CRL: missing signature AlgorithmIdentifier".into());
        }
        let tbs_alg_parts = der::children(fields[i].content)?;
        let tbs_sig_alg = der::tlv_oid(*tbs_alg_parts.first().ok_or("CRL: empty sig alg")?)?;
        i += 1;
        if i >= fields.len() {
            return Err("CRL: missing issuer".into());
        }
        let issuer = Name::from_der(fields[i].full)?;
        i += 1;

        let this_tlv = *fields.get(i).ok_or("CRL: missing thisUpdate")?;
        if this_tlv.tag != 0x17 && this_tlv.tag != 0x18 {
            return Err("CRL: thisUpdate is not a Time".into());
        }
        let this_update = der::x509_time_to_unix(this_tlv)?;
        let this_update_str = der::parse_time_str(this_tlv)?;
        i += 1;

        let mut next_update = None;
        let mut next_update_str = None;
        if let Some(t) = fields.get(i) {
            if t.tag == 0x17 || t.tag == 0x18 {
                next_update = Some(der::x509_time_to_unix(*t)?);
                next_update_str = Some(der::parse_time_str(*t)?);
                i += 1;
            }
        }

        let mut entries = Vec::new();
        if let Some(t) = fields.get(i) {
            if t.tag == 0x30 {
                // revokedCertificates SEQUENCE OF SEQUENCE { serial, revocationDate, crlEntryExtensions OPTIONAL }
                for entry in der::children(t.content)? {
                    expect(entry, 0x30, "revokedCertificate entry")?;
                    let ef = der::children(entry.content)?;
                    if ef.len() < 2 {
                        return Err("CRL: bad revoked entry".into());
                    }
                    let serial = der::tlv_to_bytes(ef[0])?;
                    let date_tlv = ef[1];
                    if date_tlv.tag != 0x17 && date_tlv.tag != 0x18 {
                        return Err("CRL: revocationDate is not a Time".into());
                    }
                    let revocation_time = der::x509_time_to_unix(date_tlv)?;
                    let revocation_time_str = der::parse_time_str(date_tlv)?;
                    let mut reason = None;
                    if let Some(exts) = ef.get(2) {
                        if exts.tag == 0x30 {
                            for ext in parse_extension_list(*exts)? {
                                if ext.oid == OID_CRL_REASON {
                                    if let Ok(et) = parse_one(&ext.value) {
                                        if et.tag == 0x0a {
                                            reason = et.content.first().copied();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    entries.push(CrlEntry {
                        serial,
                        revocation_time,
                        revocation_time_str,
                        reason,
                    });
                }
                i += 1;
            }
        }

        let mut crl_number = None;
        let mut aki = None;
        let mut is_delta = false;
        if let Some(t) = fields.get(i) {
            if t.tag == 0xa0 {
                let inner = der::children(t.content)?;
                if let Some(seq_tlv) = inner.first() {
                    for ext in parse_extension_list(*seq_tlv)? {
                        match ext.oid.as_str() {
                            OID_CRL_NUMBER => {
                                if let Ok(t) = parse_one(&ext.value) {
                                    if t.tag == 0x02 {
                                        crl_number = Some(der::trim_leading_zero(t.content).to_vec());
                                    }
                                }
                            }
                            "2.5.29.35" => {
                                if let Ok(t) = parse_one(&ext.value) {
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
                            OID_DELTA_CRL_INDICATOR => is_delta = true,
                            _ => {}
                        }
                    }
                }
            }
        }

        // Outer signatureAlgorithm
        let outer_alg = expect(parts[1], 0x30, "signatureAlgorithm")?;
        let oa = der::children(outer_alg.content)?;
        let signature_alg = der::tlv_oid(*oa.first().ok_or("CRL: empty outer sig alg")?)?;
        if signature_alg != tbs_sig_alg {
            return Err("CRL: signature algorithm mismatch between TBS and outer".into());
        }
        let sig_bits = expect(parts[2], 0x03, "signatureValue")?;
        if sig_bits.content.is_empty() || sig_bits.content[0] != 0 {
            return Err("CRL: bad signature BIT STRING".into());
        }
        let signature = sig_bits.content[1..].to_vec();

        Ok(Crl {
            raw: outer.full.to_vec(),
            tbs: tbs.full.to_vec(),
            version,
            signature_alg,
            issuer,
            this_update,
            next_update,
            this_update_str,
            next_update_str,
            entries,
            crl_number,
            aki,
            is_delta,
            signature,
        })
    }

    /// Verify that the CRL was signed by the issuer certificate's key.
    pub fn verify_signature(&self, issuer_cert: &Certificate) -> Result<(), String> {
        if self.issuer.raw != issuer_cert.subject.raw {
            return Err("CRL issuer name does not match the issuer certificate subject".into());
        }
        let curve = issuer_cert.public_key.curve;
        if !curve.accepts_sig_oid(&self.signature_alg) {
            return Err(format!(
                "CRL signature algorithm {} is not valid for the issuer key",
                self.signature_alg
            ));
        }
        let digest = curve.hash_alg().digest(&self.tbs);
        if issuer_cert.public_key.verify_digest(&digest, &self.signature)? {
            Ok(())
        } else {
            Err("CRL signature is invalid".into())
        }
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

    pub fn is_revoked(&self, serial: &[u8]) -> Option<&CrlEntry> {
        let serial = der::trim_leading_zero(serial);
        self.entries
            .iter()
            .find(|e| der::trim_leading_zero(&e.serial) == serial)
    }

    pub fn crl_number_hex(&self) -> Option<String> {
        self.crl_number.as_ref().map(hex::encode_upper)
    }
}

pub fn load_crl(data: &[u8]) -> Result<Crl, String> {
    let der = pem::der_or_pem(data)?;
    Crl::from_der(&der)
}

/// One revoked certificate entry for CRL generation.
pub struct CrlRevoked {
    pub serial: Vec<u8>,
    pub revocation_time: i64,
    pub reason: Option<u8>,
}

/// Build and sign a v2 CRL (mini-CA helper).
pub fn create_crl(
    issuer_key: &crate::gost::PrivateKey,
    issuer_cert: &Certificate,
    this_update: i64,
    next_update: i64,
    revoked: &[CrlRevoked],
    crl_number: Option<u64>,
) -> Result<Vec<u8>, String> {
    use crate::der::seq;
    if issuer_key.public_key() != issuer_cert.public_key {
        return Err("CRL issuer certificate does not match the private key".into());
    }
    let curve = issuer_key.curve;
    let sig_alg = seq(&[der::oid(curve.sig_oid())]);
    let mut fields = vec![
        der::integer_u64(1), // v2
        sig_alg.clone(),
        issuer_cert.subject.raw.clone(),
        der::x509_time(this_update),
        der::x509_time(next_update),
    ];
    if !revoked.is_empty() {
        let mut entries = Vec::new();
        for r in revoked {
            let mut parts = vec![
                der::integer_pos(der::trim_leading_zero(&r.serial)),
                der::x509_time(r.revocation_time),
            ];
            if let Some(reason) = r.reason {
                let reason_ext = seq(&[
                    der::oid(OID_CRL_REASON),
                    der::octet_string(&der::tlv(0x0a, &[reason])),
                ]);
                parts.push(seq(&[reason_ext]));
            }
            entries.push(seq(&parts));
        }
        fields.push(seq(&entries));
    }
    let mut exts = Vec::new();
    if let Some(n) = crl_number {
        exts.push(seq(&[
            der::oid(OID_CRL_NUMBER),
            der::octet_string(&der::integer_u64(n)),
        ]));
    }
    if let Some(ski) = issuer_cert.ski.as_deref() {
        exts.push(seq(&[
            der::oid("2.5.29.35"),
            der::octet_string(&seq(&[der::ctx(0, false, ski)])),
        ]));
    }
    if !exts.is_empty() {
        fields.push(der::ctx(0, true, &seq(&exts)));
    }
    let tbs = seq(&fields);
    let digest = curve.hash_alg().digest(&tbs);
    let sig = issuer_key.sign_digest(&digest)?;
    Ok(seq(&[tbs, sig_alg, der::bit_string(&sig)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::seq;
    use crate::gost::curve::Curve;
    use crate::gost::PrivateKey;

    fn build_crl(
        issuer_key: &PrivateKey,
        issuer_cert: &Certificate,
        this_update: i64,
        next_update: i64,
        revoked: &[(u32, i64, Option<u8>)],
    ) -> Vec<u8> {
        let entries: Vec<CrlRevoked> = revoked
            .iter()
            .map(|(serial, date, reason)| CrlRevoked {
                serial: serial.to_be_bytes().to_vec(),
                revocation_time: *date,
                reason: *reason,
            })
            .collect();
        create_crl(
            issuer_key,
            issuer_cert,
            this_update,
            next_update,
            &entries,
            Some(42),
        )
        .unwrap()
    }

    #[test]
    fn crl_parse_verify_and_revocation() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert_der = crate::x509::create_self_signed(&key, "CN=Test CA, O=gostcp, C=RU", 30, true).unwrap();
        let ca = Certificate::from_der(&cert_der).unwrap();
        let now = 1_800_000_000i64; // fixed to avoid clock issues
        let crl_der = build_crl(&key, &ca, now - 100, now + 3600, &[(10, now - 50, Some(1)), (20, now - 10, None)]);
        let crl = Crl::from_der(&crl_der).unwrap();
        assert_eq!(crl.version, 2);
        assert_eq!(crl.entries.len(), 2);
        assert_eq!(crl.crl_number_hex().as_deref(), Some("2A"));
        assert_eq!(crl.aki.as_deref(), ca.ski.as_deref());
        crl.verify_signature(&ca).unwrap();
        assert!(crl.is_valid_at(now));
        assert!(!crl.is_valid_at(now + 4000));
        let e = crl.is_revoked(&[10]).unwrap();
        assert_eq!(e.reason, Some(1));
        assert!(crl.is_revoked(&[20]).is_some());
        assert!(crl.is_revoked(&[30]).is_none());
        // leading zero in serial must not break matching
        assert!(crl.is_revoked(&[0, 10]).is_some());

        // tamper the CRL: signature must fail
        let mut bad = crl_der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let bad_crl = Crl::from_der(&bad).unwrap();
        assert!(bad_crl.verify_signature(&ca).is_err());

        // CRL signed by a different CA must fail
        let other_key = PrivateKey::generate(Curve::P512A).unwrap();
        let other_der = crate::x509::create_self_signed(&other_key, "CN=Other CA, O=gostcp, C=RU", 30, true).unwrap();
        let other = Certificate::from_der(&other_der).unwrap();
        assert!(crl.verify_signature(&other).is_err());
    }

    #[test]
    fn crl_2001_signature() {
        let key = PrivateKey::generate(Curve::P256A2001).unwrap();
        let cert_der = crate::x509::create_self_signed(&key, "CN=Legacy CA, O=gostcp, C=RU", 30, true).unwrap();
        let ca = Certificate::from_der(&cert_der).unwrap();
        let now = 1_800_000_000i64;
        let crl_der = build_crl(&key, &ca, now - 100, now + 3600, &[(7, now - 5, None)]);
        let crl = Crl::from_der(&crl_der).unwrap();
        assert_eq!(crl.signature_alg, "1.2.643.2.2.3");
        crl.verify_signature(&ca).unwrap();
        assert!(crl.is_revoked(&[7]).is_some());
    }
}
