//! RFC 3161 Time-Stamp Protocol (TSP): requests, responses and timestamp
//! tokens (CMS SignedData with eContentType id-ct-TSTInfo).

use crate::cms::{self, SignOptions};
use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::gost::hash::HashAlg;
use crate::gost::PrivateKey;
use crate::x509::Certificate;

pub const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
pub const DEFAULT_POLICY: &str = "1.3.6.1.4.1.55555.1.1";

fn alg_id(oid: &str) -> Vec<u8> {
    seq(&[der::oid(oid), der::null()])
}

fn gt(secs: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = der::unix_to_ymdhms(secs);
    der::generalized_time(&format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y, mo, d, h, mi, s
    ))
}

pub fn format_time(secs: i64) -> String {
    let (y, mo, d, h, mi, s) = der::unix_to_ymdhms(secs);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z", y, mo, d, h, mi, s)
}

fn parse_uint(t: Tlv<'_>) -> Result<Vec<u8>, String> {
    if t.tag != 0x02 {
        return Err("TSP: expected INTEGER".into());
    }
    Ok(der::trim_leading_zero(t.content).to_vec())
}

fn parse_small_int(t: Tlv<'_>) -> Result<u64, String> {
    if t.tag != 0x02 || t.content.is_empty() || t.content.len() > 8 {
        return Err("TSP: bad INTEGER".into());
    }
    Ok(t.content.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
}

fn parse_message_imprint(t: Tlv<'_>) -> Result<(String, Vec<u8>), String> {
    expect(t, 0x30, "MessageImprint")?;
    let parts = der::children(t.content)?;
    if parts.len() < 2 {
        return Err("TSP: bad MessageImprint".into());
    }
    let alg_parts = der::children(expect(parts[0], 0x30, "hashAlgorithm")?.content)?;
    let hash_oid = der::tlv_oid(*alg_parts.first().ok_or("TSP: empty hashAlgorithm")?)?;
    let hashed_message = expect(parts[1], 0x04, "hashedMessage")?.content.to_vec();
    Ok((hash_oid, hashed_message))
}

// ---------------------------------------------------------------------------
// TimeStampReq
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TspRequest {
    pub raw: Vec<u8>,
    pub version: u64,
    pub hash_oid: String,
    pub hashed_message: Vec<u8>,
    pub policy: Option<String>,
    pub nonce: Option<Vec<u8>>,
    pub cert_req: bool,
}

impl TspRequest {
    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("TSP request: {}", e))?;
        expect(outer, 0x30, "TimeStampReq")?;
        let f = der::children(outer.content)?;
        if f.len() < 2 {
            return Err("TSP request: too few fields".into());
        }
        let version = parse_small_int(f[0])?;
        let (hash_oid, hashed_message) = parse_message_imprint(f[1])?;
        let mut policy = None;
        let mut nonce = None;
        let mut cert_req = false;
        for t in &f[2..] {
            match t.tag {
                0x06 => policy = Some(der::tlv_oid(*t)?),
                0x02 => nonce = Some(der::trim_leading_zero(t.content).to_vec()),
                0x01 => cert_req = t.content.first().copied().unwrap_or(0) != 0,
                _ => {}
            }
        }
        Ok(TspRequest {
            raw: outer.full.to_vec(),
            version,
            hash_oid,
            hashed_message,
            policy,
            nonce,
            cert_req,
        })
    }

    pub fn hash_alg(&self) -> Option<HashAlg> {
        HashAlg::from_oid(&self.hash_oid)
    }
}

/// Build a DER TimeStampReq for a message imprint.
pub fn build_request(
    hash_alg: HashAlg,
    hashed_message: &[u8],
    policy: Option<&str>,
    nonce: Option<&[u8]>,
    cert_req: bool,
) -> Result<Vec<u8>, String> {
    if hashed_message.len() != hash_alg.size() {
        return Err(format!(
            "TSP: digest length {} does not match {}",
            hashed_message.len(),
            hash_alg.name()
        ));
    }
    let imprint = seq(&[
        alg_id(hash_alg.oid()),
        der::octet_string(hashed_message),
    ]);
    let mut fields = vec![der::integer_u64(1), imprint];
    if let Some(p) = policy {
        fields.push(der::oid(p));
    }
    if let Some(n) = nonce {
        fields.push(der::integer_pos(der::trim_leading_zero(n)));
    }
    if cert_req {
        fields.push(der::boolean(true));
    }
    Ok(seq(&fields))
}

pub fn random_nonce() -> Result<Vec<u8>, String> {
    let mut n = [0u8; 8];
    getrandom::fill(&mut n).map_err(|e| e.to_string())?;
    n[0] &= 0x7f;
    if n.iter().all(|&b| b == 0) {
        n[7] = 1;
    }
    Ok(n.to_vec())
}

// ---------------------------------------------------------------------------
// TSTInfo
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TstInfo {
    pub raw: Vec<u8>,
    pub version: u64,
    pub policy: String,
    pub hash_oid: String,
    pub hashed_message: Vec<u8>,
    pub serial: Vec<u8>,
    pub gen_time: i64,
    pub nonce: Option<Vec<u8>>,
    pub ordering: bool,
}

impl TstInfo {
    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("TSTInfo: {}", e))?;
        expect(outer, 0x30, "TSTInfo")?;
        let f = der::children(outer.content)?;
        if f.len() < 5 {
            return Err("TSTInfo: too few fields".into());
        }
        let version = parse_small_int(f[0])?;
        let policy = der::tlv_oid(f[1])?;
        let (hash_oid, hashed_message) = parse_message_imprint(f[2])?;
        let serial = parse_uint(f[3])?;
        if f[4].tag != 0x18 {
            return Err("TSTInfo: genTime is not GeneralizedTime".into());
        }
        let gen_time = der::x509_time_to_unix(f[4])?;
        let mut nonce = None;
        let mut ordering = false;
        for t in &f[5..] {
            match t.tag {
                0x02 => nonce = Some(der::trim_leading_zero(t.content).to_vec()),
                0x01 => ordering = t.content.first().copied().unwrap_or(0) != 0,
                _ => {}
            }
        }
        Ok(TstInfo {
            raw: outer.full.to_vec(),
            version,
            policy,
            hash_oid,
            hashed_message,
            serial,
            gen_time,
            nonce,
            ordering,
        })
    }

    pub fn hash_alg(&self) -> Option<HashAlg> {
        HashAlg::from_oid(&self.hash_oid)
    }

    pub fn serial_hex(&self) -> String {
        hex::encode_upper(&self.serial)
    }
}

// ---------------------------------------------------------------------------
// TimeStampResp
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TspResponse {
    pub raw: Vec<u8>,
    pub status: u64,
    pub status_strings: Vec<String>,
    pub fail_info: Option<Vec<u8>>,
    pub token: Option<Vec<u8>>,
    pub token_info: Option<TstInfo>,
}

impl TspResponse {
    pub fn status_name(&self) -> &'static str {
        match self.status {
            0 => "granted",
            1 => "grantedWithMods",
            2 => "rejection",
            3 => "waiting",
            4 => "revocationWarning",
            5 => "revocationNotification",
            _ => "unknown",
        }
    }

    pub fn from_der(bytes: &[u8]) -> Result<Self, String> {
        let outer = parse_one(bytes).map_err(|e| format!("TSP response: {}", e))?;
        expect(outer, 0x30, "TimeStampResp")?;
        let f = der::children(outer.content)?;
        if f.is_empty() {
            return Err("TSP response: empty".into());
        }
        let pki = expect(f[0], 0x30, "PKIStatusInfo")?;
        let pf = der::children(pki.content)?;
        if pf.is_empty() {
            return Err("TSP response: empty PKIStatusInfo".into());
        }
        let status = parse_small_int(pf[0])?;
        let mut status_strings = Vec::new();
        let mut fail_info = None;
        for t in &pf[1..] {
            match t.tag {
                0x30 => {
                    for s in der::children(t.content)? {
                        if let Ok(text) = std::str::from_utf8(s.content) {
                            status_strings.push(text.to_string());
                        }
                    }
                }
                0x03 => {
                    if !t.content.is_empty() {
                        fail_info = Some(t.content[1..].to_vec());
                    }
                }
                _ => {}
            }
        }
        let token = f.get(1).map(|t| t.full.to_vec());
        let token_info = match &token {
            Some(t) => {
                let content = cms::extract_content(t, None)?;
                Some(TstInfo::from_der(&content)?)
            }
            None => None,
        };
        Ok(TspResponse {
            raw: outer.full.to_vec(),
            status,
            status_strings,
            fail_info,
            token,
            token_info,
        })
    }
}

/// Create a signed timestamp response (success status) for a request.
pub fn create_response(
    tsa_key: &PrivateKey,
    tsa_cert: &Certificate,
    request: &TspRequest,
    policy: Option<&str>,
    serial: &[u8],
    gen_time: i64,
    include_cert: bool,
) -> Result<Vec<u8>, String> {
    if tsa_cert.public_key != tsa_key.public_key() {
        return Err("TSP: TSA certificate does not match TSA private key".into());
    }
    if request.hash_alg().is_none() {
        return Err(format!(
            "TSP: unsupported hash algorithm in request {}",
            request.hash_oid
        ));
    }
    if request.hashed_message.len() != request.hash_alg().unwrap().size() {
        return Err("TSP: message imprint length does not match hash algorithm".into());
    }
    let policy = policy
        .map(|s| s.to_string())
        .or_else(|| request.policy.clone())
        .unwrap_or_else(|| DEFAULT_POLICY.to_string());
    let imprint = seq(&[
        alg_id(&request.hash_oid),
        der::octet_string(&request.hashed_message),
    ]);
    let mut fields = vec![
        der::integer_u64(1),
        der::oid(&policy),
        imprint,
        der::integer_pos(der::trim_leading_zero(serial)),
        gt(gen_time),
    ];
    if let Some(n) = &request.nonce {
        fields.push(der::integer_pos(der::trim_leading_zero(n)));
    }
    let tst_info = seq(&fields);

    let opts = SignOptions {
        detached: false,
        include_cert,
        no_attrs: false,
        include_signing_time: false,
        include_signing_cert_v2: true,
        cades_strict: false,
        signing_time: None,
    };
    let token = cms::sign_with_content_type(
        tsa_key,
        tsa_cert,
        &tst_info,
        OID_TST_INFO,
        &opts,
    )?;
    let pki_status = seq(&[der::integer_u64(0)]);
    Ok(seq(&[pki_status, token]))
}

/// Create a rejection TimeStampResp (no token).
pub fn create_rejection(status: u64, status_text: &str) -> Vec<u8> {
    let pki = seq(&[
        der::integer_u64(status),
        seq(&[der::utf8_string(status_text)]),
    ]);
    seq(&[pki])
}

/// Verify a standalone timestamp token (CMS ContentInfo) whose message imprint
/// must cover `expected_digest`.
pub fn verify_token_bytes(
    token_der: &[u8],
    extra_certs: &[Certificate],
    expected_digest: Option<(HashAlg, &[u8])>,
) -> Result<(TstInfo, Certificate), String> {
    let content = cms::extract_content(token_der, None)?;
    let info = TstInfo::from_der(&content)?;
    let resp = TspResponse {
        raw: Vec::new(),
        status: 0,
        status_strings: Vec::new(),
        fail_info: None,
        token: Some(token_der.to_vec()),
        token_info: Some(info.clone()),
    };
    let verified = verify_token(&resp, extra_certs, expected_digest, None)?;
    Ok((info, verified.signer.clone()))
}

pub struct VerifiedTsp<'a> {
    pub token_info: &'a TstInfo,
    pub signer: Certificate,
}

/// Verify the CMS signature of a timestamp token and check that it matches the
/// expected message imprint / nonce (if supplied). `extra_certs` are used to
/// locate the TSA certificate when it is not embedded.
pub fn verify_token<'a>(
    resp: &'a TspResponse,
    extra_certs: &[Certificate],
    expected_digest: Option<(HashAlg, &[u8])>,
    expected_nonce: Option<&[u8]>,
) -> Result<VerifiedTsp<'a>, String> {
    if resp.status != 0 && resp.status != 1 {
        return Err(format!(
            "TSP response status is {} ({}){}",
            resp.status,
            resp.status_name(),
            if resp.status_strings.is_empty() {
                String::new()
            } else {
                format!(": {}", resp.status_strings.join("; "))
            }
        ));
    }
    let token = resp
        .token
        .as_ref()
        .ok_or("TSP response: no timeStampToken")?;
    let results = cms::verify_with_content_type(
        token,
        None,
        extra_certs,
        Some(OID_TST_INFO),
    )?;
    let result = results
        .first()
        .ok_or("TSP: timestamp token has no signer")?;
    let signer = result
        .signer_cert
        .clone()
        .ok_or("TSP: TSA certificate not found (not embedded in token)")?;
    let info = resp
        .token_info
        .as_ref()
        .ok_or("TSP: token has no TSTInfo")?;
    let alg = info
        .hash_alg()
        .ok_or_else(|| format!("TSP: unsupported hash algorithm {}", info.hash_oid))?;
    if info.hashed_message.len() != alg.size() {
        return Err("TSP: TSTInfo message imprint length does not match hash algorithm".into());
    }
    if let Some((exp_alg, exp_digest)) = expected_digest {
        if alg != exp_alg {
            return Err(format!(
                "TSP: message imprint hash algorithm {} does not match expected {}",
                alg.name(),
                exp_alg.name()
            ));
        }
        if info.hashed_message != exp_digest {
            return Err(format!(
                "TSP: message imprint {} does not match the expected digest {}",
                hex::encode_upper(&info.hashed_message),
                hex::encode_upper(exp_digest)
            ));
        }
    }
    if let Some(exp_nonce) = expected_nonce {
        let got = info
            .nonce
            .as_deref()
            .ok_or("TSP: response has no nonce, but request nonce was supplied")?;
        if der::trim_leading_zero(got) != der::trim_leading_zero(exp_nonce) {
            return Err("TSP: nonce does not match the request".into());
        }
    }
    if !signer.is_valid_at(info.gen_time) {
        return Err(format!(
            "TSP: genTime {} is outside the TSA certificate validity period ({} .. {})",
            format_time(info.gen_time),
            signer.not_before_str,
            signer.not_after_str
        ));
    }
    Ok(VerifiedTsp {
        token_info: info,
        signer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::x509;

    fn make_tsa(curve: Curve) -> (PrivateKey, Certificate) {
        let key = PrivateKey::generate(curve).unwrap();
        let der = x509::create_self_signed(&key, "CN=Test TSA, O=gostcp, C=RU", 30, false).unwrap();
        (key, Certificate::from_der(&der).unwrap())
    }

    #[test]
    fn request_roundtrip() {
        let data = b"timestamp me";
        let alg = HashAlg::Streebog256;
        let digest = alg.digest(data);
        let nonce = vec![0x01, 0x02, 0x03, 0x04];
        let der = build_request(alg, &digest, None, Some(&nonce), true).unwrap();
        let req = TspRequest::from_der(&der).unwrap();
        assert_eq!(req.version, 1);
        assert_eq!(req.hash_alg(), Some(alg));
        assert_eq!(req.hashed_message, digest);
        assert_eq!(req.nonce.as_deref(), Some(nonce.as_slice()));
        assert!(req.cert_req);
        assert_eq!(req.policy, None);
        // wrong digest length rejected
        assert!(build_request(alg, &digest[..10], None, None, false).is_err());
    }

    #[test]
    fn issue_and_verify_timestamp() {
        let (tsa_key, tsa_cert) = make_tsa(Curve::P256A);
        let data = b"document to timestamp";
        let alg = HashAlg::Streebog256;
        let digest = alg.digest(data);
        let nonce = random_nonce().unwrap();
        let req_der = build_request(alg, &digest, None, Some(&nonce), true).unwrap();
        let req = TspRequest::from_der(&req_der).unwrap();
        let now = der::now_unix();
        let resp_der = create_response(
            &tsa_key,
            &tsa_cert,
            &req,
            Some("1.2.3.4.5"),
            &[0x12, 0x34],
            now,
            true,
        )
        .unwrap();
        let resp = TspResponse::from_der(&resp_der).unwrap();
        assert_eq!(resp.status, 0);
        assert_eq!(resp.status_name(), "granted");
        let info = resp.token_info.as_ref().unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.policy, "1.2.3.4.5");
        assert_eq!(info.hashed_message, digest);
        assert_eq!(info.serial, vec![0x12, 0x34]);
        assert_eq!(info.gen_time, now);
        assert_eq!(info.nonce.as_deref(), Some(nonce.as_slice()));

        let verified = verify_token(&resp, &[], Some((alg, &digest)), Some(&nonce)).unwrap();
        assert_eq!(verified.token_info.gen_time, now);
        assert_eq!(verified.signer.subject.raw, tsa_cert.subject.raw);

        // Wrong digest / nonce rejected.
        let other_digest = alg.digest(b"other data");
        assert!(verify_token(&resp, &[], Some((alg, &other_digest)), Some(&nonce)).is_err());
        assert!(verify_token(&resp, &[], Some((alg, &digest)), Some(&[9, 9])).is_err());

        // Token without embedded certs needs the TSA cert passed separately.
        let req_der2 = build_request(alg, &digest, None, None, false).unwrap();
        let req2 = TspRequest::from_der(&req_der2).unwrap();
        let resp_der2 =
            create_response(&tsa_key, &tsa_cert, &req2, None, &[1], now, false).unwrap();
        let resp2 = TspResponse::from_der(&resp_der2).unwrap();
        assert!(verify_token(&resp2, &[], Some((alg, &digest)), None).is_err());
        verify_token(&resp2, &[tsa_cert.clone()], Some((alg, &digest)), None).unwrap();

        // Tampered token must fail.
        let mut bad = resp_der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        if let Ok(r) = TspResponse::from_der(&bad) {
            assert!(verify_token(&r, &[], Some((alg, &digest)), Some(&nonce)).is_err());
        }
    }

    #[test]
    fn rejection_response() {
        let der = create_rejection(2, "unsupported hash algorithm");
        let resp = TspResponse::from_der(&der).unwrap();
        assert_eq!(resp.status, 2);
        assert_eq!(resp.status_name(), "rejection");
        assert_eq!(resp.status_strings, vec!["unsupported hash algorithm"]);
        assert!(resp.token.is_none());
        assert!(verify_token(&resp, &[], None, None).is_err());
    }

    #[test]
    fn timestamp_512_and_legacy_2001_tsa() {
        for (curve, alg) in [
            (Curve::P512A, HashAlg::Streebog512),
            (Curve::P256A2001, HashAlg::Gost94),
        ] {
            let (tsa_key, tsa_cert) = make_tsa(curve);
            let digest = alg.digest(b"tsa test");
            let req_der = build_request(alg, &digest, None, None, true).unwrap();
            let req = TspRequest::from_der(&req_der).unwrap();
            let resp_der = create_response(
                &tsa_key,
                &tsa_cert,
                &req,
                None,
                &[1, 2, 3],
                der::now_unix(),
                true,
            )
            .unwrap();
            let resp = TspResponse::from_der(&resp_der).unwrap();
            let v = verify_token(&resp, &[], Some((alg, &digest)), None).unwrap();
            assert_eq!(
                v.token_info.policy,
                DEFAULT_POLICY
            );
        }
    }
}
