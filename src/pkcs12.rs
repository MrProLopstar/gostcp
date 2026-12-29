//! PKCS#12 (PFX) containers with GOST keys.
//!
//! * Reading: RFC 9548 (PBES2 + Kuznyechik CTR-ACPKM(-OMAC) + PBKDF2-HMAC-Streebog
//!   + HMAC-Streebog-512 MAC) and CryptoPro CSP exports (legacy GOST PBE for the
//!   key bag, OID 1.2.840.113549.1.12.1.80, RC2-40-CBC / PBES2 for cert bags).
//! * Writing: RFC 9548-style PFX with a password-protected key
//!   (pkcs8ShroudedKeyBag) and unencrypted certificate bags, HMAC-Streebog-512 MAC.

use crate::cryptopro_keybag::{self, OID_PBE_CRYPTOPRO_KEYBAG};
use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::gost::hmac::{hmac_streebog512, pbkdf2_hmac_streebog512};
use crate::gost::PrivateKey;
use crate::pbes2::{self, OID_PBE_SHA1_RC2_40, OID_PBES2};
use crate::pkcs8;

pub const OID_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
pub const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
pub const OID_PKCS8_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
pub const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
pub const OID_X509_CERT: &str = "1.2.840.113549.1.9.22.1";
pub const OID_STREEBOG_512: &str = "1.2.643.7.1.1.2.3";

#[derive(Debug, Default)]
pub struct PfxContents {
    /// X.509 certificates (DER)
    pub certs: Vec<Vec<u8>>,
    /// GOST private keys recovered from the key bags
    pub keys: Vec<PrivateKey>,
}

fn collect_encrypted_content(t: Tlv<'_>) -> Result<Vec<u8>, String> {
    // encryptedContent [0] IMPLICIT OCTET STRING: primitive 0x80, or constructed
    // (BER) 0xA0 with OCTET STRING chunks.
    if t.tag == 0x80 {
        Ok(t.content.to_vec())
    } else if t.tag == 0xa0 {
        let mut buf = Vec::new();
        for o in der::children(t.content)? {
            buf.extend_from_slice(expect(o, 0x04, "OCTET STRING")?.content);
        }
        Ok(buf)
    } else {
        Err(format!(
            "PFX: unexpected encryptedContent tag {:#04x}",
            t.tag
        ))
    }
}

fn parse_safe_contents(
    data: &[u8],
    password: &str,
    out: &mut PfxContents,
) -> Result<(), String> {
    let sc = parse_one(data).map_err(|e| format!("PFX SafeContents: {}", e))?;
    expect(sc, 0x30, "SafeContents")?;
    for bag in der::children(sc.content)? {
        expect(bag, 0x30, "SafeBag")?;
        let bf = der::children(bag.content)?;
        if bf.len() < 2 {
            return Err("PFX: bad SafeBag".into());
        }
        let bag_id = der::tlv_oid(bf[0])?;
        let value_wrap = expect(bf[1], 0xa0, "bagValue [0] EXPLICIT")?;
        let (bv, _) = der::parse_tlv(value_wrap.content)?;
        match bag_id.as_str() {
            OID_CERT_BAG => {
                expect(bv, 0x30, "CertBag")?;
                let cf = der::children(bv.content)?;
                if cf.len() < 2 {
                    return Err("PFX: bad CertBag".into());
                }
                let cert_id = der::tlv_oid(cf[0])?;
                if cert_id != OID_X509_CERT {
                    return Err(format!("PFX: unsupported certificate type {}", cert_id));
                }
                let cert_wrap = expect(cf[1], 0xa0, "certValue [0] EXPLICIT")?;
                let (oct, _) = der::parse_tlv(cert_wrap.content)?;
                let oct = expect(oct, 0x04, "certValue OCTET STRING")?;
                out.certs.push(oct.content.to_vec());
            }
            OID_PKCS8_SHROUDED_KEY_BAG => {
                // EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
                expect(bv, 0x30, "EncryptedPrivateKeyInfo")?;
                let ef = der::children(bv.content)?;
                if ef.len() < 2 {
                    return Err("PFX: bad EncryptedPrivateKeyInfo".into());
                }
                let alg = expect(ef[0], 0x30, "encryptionAlgorithm")?;
                let enc_data = expect(ef[1], 0x04, "encryptedData")?;
                let algf = der::children(alg.content)?;
                let alg_oid = der::tlv_oid(*algf.first().ok_or("PFX: empty key algorithm")?)?;
                if alg_oid == OID_PBE_CRYPTOPRO_KEYBAG {
                    let params = *algf
                        .get(1)
                        .ok_or("PFX: CryptoPro keybag parameters missing")?;
                    let key = cryptopro_keybag::decrypt_keybag(enc_data.content, params, password)?;
                    out.keys.push(key);
                } else if alg_oid == OID_PBES2 {
                    let der_bytes = pbes2::decrypt_pbes2(alg, enc_data.content, password)
                        .map_err(|e| format!("PFX: key bag: {}", e))?;
                    let key = pkcs8::decode_private_key_pkcs8(&der_bytes)
                        .map_err(|e| format!("PFX: key bag PKCS#8: {}", e))?;
                    out.keys.push(key);
                } else {
                    return Err(format!(
                        "PFX: unsupported key bag encryption algorithm {}",
                        alg_oid
                    ));
                }
            }
            OID_KEY_BAG => {
                let key = pkcs8::decode_private_key_pkcs8(bv.full)
                    .map_err(|e| format!("PFX: key bag PKCS#8: {}", e))?;
                out.keys.push(key);
            }
            other => {
                // Unknown/unsupported bag types are skipped (e.g. secret bags).
                let _ = other;
            }
        }
    }
    Ok(())
}

fn verify_mac_if_supported(
    mac_data: Tlv<'_>,
    authsafe_content: &[u8],
    password: &str,
) -> Result<(), String> {
    expect(mac_data, 0x30, "MacData")?;
    let mf = der::children(mac_data.content)?;
    if mf.len() < 2 {
        return Err("PFX: bad MacData".into());
    }
    let digest_info = expect(mf[0], 0x30, "DigestInfo")?;
    let dif = der::children(digest_info.content)?;
    if dif.len() < 2 {
        return Err("PFX: bad DigestInfo".into());
    }
    let alg = expect(dif[0], 0x30, "mac digestAlgorithm")?;
    let algf = der::children(alg.content)?;
    let mac_oid = der::tlv_oid(*algf.first().ok_or("PFX: empty MAC algorithm")?)?;
    let mac_digest = expect(dif[1], 0x04, "mac digest")?.content;
    let salt = expect(mf[1], 0x04, "mac salt")?.content;
    let iterations = if mf.len() >= 3 {
        der::tlv_to_u64(mf[2])?
    } else {
        1
    };
    match mac_oid.as_str() {
        OID_STREEBOG_512 => {
            // RFC 9548 section 7: key = last 32 bytes of PBKDF2(..., dkLen=96)
            let dk = pbkdf2_hmac_streebog512(password.as_bytes(), salt, iterations as u32, 96);
            let key = &dk[64..96];
            let expected = hmac_streebog512(key, authsafe_content);
            let mut diff = 0u8;
            if mac_digest.len() != expected.len() {
                return Err("PFX: MAC verification failed (wrong password or corrupted file)".into());
            }
            for i in 0..expected.len() {
                diff |= expected[i] ^ mac_digest[i];
            }
            if diff != 0 {
                return Err("PFX: MAC verification failed (wrong password or corrupted file)".into());
            }
        }
        // Legacy MAC algorithms (SHA-1, GOST R 34.11-94, etc.) are not verified;
        // decryption of the bags will still fail on a wrong password in practice.
        _ => {}
    }
    Ok(())
}

/// Parse a PFX archive, decrypting all supported key and certificate bags.
pub fn parse_pfx(data: &[u8], password: &str) -> Result<PfxContents, String> {
    let pfx = parse_one(data).map_err(|e| format!("PFX: {}", e))?;
    expect(pfx, 0x30, "PFX")?;
    let fields = der::children(pfx.content)?;
    if fields.len() < 2 {
        return Err("PFX: too few fields".into());
    }
    let version = der::tlv_to_u64(fields[0])?;
    if version != 3 {
        return Err(format!("PFX: unsupported version {}", version));
    }
    // authSafe ContentInfo
    expect(fields[1], 0x30, "authSafe ContentInfo")?;
    let asf = der::children(fields[1].content)?;
    if asf.len() < 2 {
        return Err("PFX: bad authSafe".into());
    }
    if der::tlv_oid(asf[0])? != OID_DATA {
        return Err("PFX: authSafe contentType must be data".into());
    }
    let wrap = expect(asf[1], 0xa0, "authSafe [0] EXPLICIT")?;
    let (oct, _) = der::parse_tlv(wrap.content)?;
    let oct = expect(oct, 0x04, "authSafe OCTET STRING")?;
    let authsafe_content = oct.content;

    if let Some(mac) = fields.get(2) {
        verify_mac_if_supported(*mac, authsafe_content, password)?;
    }

    let mut out = PfxContents::default();
    let as_seq = parse_one(authsafe_content).map_err(|e| format!("PFX AuthenticatedSafe: {}", e))?;
    expect(as_seq, 0x30, "AuthenticatedSafe")?;
    for ci in der::children(as_seq.content)? {
        expect(ci, 0x30, "ContentInfo")?;
        let cip = der::children(ci.content)?;
        if cip.len() < 2 {
            return Err("PFX: bad ContentInfo".into());
        }
        let oid = der::tlv_oid(cip[0])?;
        let inner_wrap = expect(cip[1], 0xa0, "ContentInfo [0] EXPLICIT")?;
        let (inner, _) = der::parse_tlv(inner_wrap.content)?;
        match oid.as_str() {
            OID_DATA => {
                let oct = expect(inner, 0x04, "SafeContents OCTET STRING")?;
                parse_safe_contents(oct.content, password, &mut out)?;
            }
            OID_ENCRYPTED_DATA => {
                expect(inner, 0x30, "EncryptedData")?;
                let ed = der::children(inner.content)?;
                if ed.len() < 2 {
                    return Err("PFX: bad EncryptedData".into());
                }
                let eci = expect(ed[1], 0x30, "EncryptedContentInfo")?;
                let ecif = der::children(eci.content)?;
                if ecif.len() < 3 {
                    return Err("PFX: bad EncryptedContentInfo".into());
                }
                if der::tlv_oid(ecif[0])? != OID_DATA {
                    return Err("PFX: encrypted content type must be data".into());
                }
                let alg = expect(ecif[1], 0x30, "contentEncryptionAlgorithm")?;
                let ct = collect_encrypted_content(ecif[2])?;
                let algf = der::children(alg.content)?;
                let alg_oid = der::tlv_oid(*algf.first().ok_or("PFX: empty content cipher")?)?;
                let plaintext = match alg_oid.as_str() {
                    OID_PBES2 => pbes2::decrypt_pbes2(alg, &ct, password)
                        .map_err(|e| format!("PFX: encrypted SafeContents: {}", e))?,
                    OID_PBE_SHA1_RC2_40 => pbes2::decrypt_algid_rc2_40(alg, &ct, password)
                        .map_err(|e| format!("PFX: encrypted SafeContents: {}", e))?,
                    other => {
                        return Err(format!(
                            "PFX: unsupported encryption algorithm for SafeContents: {}",
                            other
                        ))
                    }
                };
                parse_safe_contents(&plaintext, password, &mut out)?;
            }
            other => {
                return Err(format!(
                    "PFX: unsupported AuthenticatedSafe contentType {}",
                    other
                ))
            }
        }
    }
    Ok(out)
}

fn cert_bag(cert_der: &[u8]) -> Vec<u8> {
    let cert_bag = seq(&[
        der::oid(OID_X509_CERT),
        der::ctx(0, true, &der::octet_string(cert_der)),
    ]);
    seq(&[der::oid(OID_CERT_BAG), der::ctx(0, true, &cert_bag)])
}

fn data_content_info(octets: &[u8]) -> Vec<u8> {
    seq(&[
        der::oid(OID_DATA),
        der::ctx(0, true, &der::octet_string(octets)),
    ])
}

/// Create a PFX (RFC 9548-style) with an optional password-protected key and
/// unencrypted certificate bags. MAC: HMAC-Streebog-512.
pub fn create_pfx(
    key: Option<&PrivateKey>,
    certs: &[Vec<u8>],
    password: &str,
    iterations: u32,
) -> Result<Vec<u8>, String> {
    create_pfx_opts(key, certs, password, iterations, false)
}

/// Like `create_pfx`, but optionally stores the certificate bag(s) inside
/// password-encrypted `EncryptedData` (PBES2), as in RFC 9548 Appendix A.3.
pub fn create_pfx_opts(
    key: Option<&PrivateKey>,
    certs: &[Vec<u8>],
    password: &str,
    iterations: u32,
    encrypt_certs: bool,
) -> Result<Vec<u8>, String> {
    if iterations == 0 {
        return Err("PFX: iteration count must be positive".into());
    }
    let mut safe_infos: Vec<Vec<u8>> = Vec::new();
    if !certs.is_empty() {
        let bags: Vec<Vec<u8>> = certs.iter().map(|c| cert_bag(c)).collect();
        let safe_contents = seq(&bags);
        if encrypt_certs {
            let (algid, ct) = pbes2::encrypt_pbes2(&safe_contents, password, iterations)?;
            let eci = seq(&[
                der::oid(OID_DATA),
                algid,
                der::tlv(0x80, &ct), // encryptedContent [0] IMPLICIT OCTET STRING
            ]);
            let enc_data = seq(&[der::integer_u64(0), eci]);
            safe_infos.push(seq(&[
                der::oid(OID_ENCRYPTED_DATA),
                der::ctx(0, true, &enc_data),
            ]));
        } else {
            safe_infos.push(data_content_info(&safe_contents));
        }
    }
    if let Some(key) = key {
        let pkcs8_plain = pkcs8::encode_private_key_pkcs8(key);
        let (algid, ct) = pbes2::encrypt_pbes2(&pkcs8_plain, password, iterations)?;
        let epki = seq(&[algid, der::octet_string(&ct)]);
        let bag = seq(&[
            der::oid(OID_PKCS8_SHROUDED_KEY_BAG),
            der::ctx(0, true, &epki),
        ]);
        let safe_contents = seq(&[bag]);
        safe_infos.push(data_content_info(&safe_contents));
    }
    if safe_infos.is_empty() {
        return Err("PFX: nothing to store (no key and no certificates)".into());
    }
    let authenticated_safe = seq(&safe_infos);
    let auth_safe = data_content_info(&authenticated_safe);

    // MacData
    let mut salt = [0u8; 8];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let dk = pbkdf2_hmac_streebog512(password.as_bytes(), &salt, iterations, 96);
    let mac_key = &dk[64..96];
    let mac = hmac_streebog512(mac_key, &authenticated_safe);
    let digest_info = seq(&[
        seq(&[der::oid(OID_STREEBOG_512)]),
        der::octet_string(&mac),
    ]);
    let mac_data = seq(&[
        digest_info,
        der::octet_string(&salt),
        der::integer_u64(iterations as u64),
    ]);

    Ok(seq(&[der::integer_u64(3), auth_safe, mac_data]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::x509::{create_self_signed, Certificate};

    #[test]
    fn pfx_roundtrip_and_mac_checks() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert = create_self_signed(&key, "CN=PFX Test, O=gostcp, C=RU", 30, false).unwrap();
        let pfx = create_pfx(Some(&key), &[cert.clone()], "secret", 5).unwrap();
        let parsed = parse_pfx(&pfx, "secret").unwrap();
        assert_eq!(parsed.certs, vec![cert.clone()]);
        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.keys[0].public_key(), key.public_key());
        assert!(Certificate::from_der(&parsed.certs[0]).is_ok());
        // wrong password: MAC check fails
        assert!(parse_pfx(&pfx, "wrong").is_err());
        // tampered authSafe: MAC check fails
        let mut bad = pfx.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(parse_pfx(&bad, "secret").is_err());
    }

    #[test]
    fn pfx_encrypted_cert_safecontents_pbes2() {
        // EncryptedData ContentInfo holding PBES2-encrypted cert bag + Data with key bag.
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert = create_self_signed(&key, "CN=EncCertBag, O=gostcp, C=RU", 30, false).unwrap();
        let cert_sc = seq(&[cert_bag(&cert)]);
        let (algid, ct) = pbes2::encrypt_pbes2(&cert_sc, "pw", 5).unwrap();
        let eci = seq(&[
            der::oid(OID_DATA),
            algid,
            der::tlv(0x80, &ct), // encryptedContent [0] IMPLICIT OCTET STRING
        ]);
        let enc_data = seq(&[der::integer_u64(0), eci]);
        let ci_cert = seq(&[
            der::oid(OID_ENCRYPTED_DATA),
            der::ctx(0, true, &enc_data),
        ]);

        let pkcs8_plain = pkcs8::encode_private_key_pkcs8(&key);
        let (kalg, kct) = pbes2::encrypt_pbes2(&pkcs8_plain, "pw", 5).unwrap();
        let epki = seq(&[kalg, der::octet_string(&kct)]);
        let bag = seq(&[
            der::oid(OID_PKCS8_SHROUDED_KEY_BAG),
            der::ctx(0, true, &epki),
        ]);
        let ci_key = data_content_info(&seq(&[bag]));
        let authenticated_safe = seq(&[ci_cert, ci_key]);
        let auth_safe = data_content_info(&authenticated_safe);
        let pfx = seq(&[der::integer_u64(3), auth_safe]);

        let parsed = parse_pfx(&pfx, "pw").unwrap();
        assert_eq!(parsed.certs, vec![cert]);
        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.keys[0].public_key(), key.public_key());
        assert!(parse_pfx(&pfx, "bad").is_err());
    }

    #[test]
    fn pfx_encrypted_certs_option_roundtrip() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let cert = create_self_signed(&key, "CN=EncCertOpt, O=gostcp, C=RU", 30, false).unwrap();
        let pfx = create_pfx_opts(Some(&key), &[cert.clone()], "pw", 5, true).unwrap();
        let parsed = parse_pfx(&pfx, "pw").unwrap();
        assert_eq!(parsed.certs, vec![cert]);
        assert_eq!(parsed.keys[0].public_key(), key.public_key());
        assert!(parse_pfx(&pfx, "bad").is_err());
    }

    #[test]
    fn pfx_512_roundtrip() {
        let key = PrivateKey::generate(Curve::P512A).unwrap();
        let pfx = create_pfx(Some(&key), &[], "пароль", 5).unwrap();
        let parsed = parse_pfx(&pfx, "пароль").unwrap();
        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.keys[0].public_key(), key.public_key());
    }

    // RFC 9548 Appendix A.2: PFX with a password-protected key (Kuznyechik
    // CTR-ACPKM-OMAC, PBKDF2-HMAC-Streebog-512) and unencrypted certificate.
    const RFC9548_A2_PFX_B64: &str = "\
MIIFKwIBAzCCBMQGCSqGSIb3DQEHAaCCBLUEggSxMIIErTCCAswGCSqGSIb3DQEH\
AaCCAr0EggK5MIICtTCCArEGCyqGSIb3DQEMCgEDoIICSjCCAkYGCiqGSIb3DQEJ\
FgGgggI2BIICMjCCAi4wggHboAMCAQICBAGMuoQwCgYIKoUDBwEBAwIwODENMAsG\
A1UEChMEVEsyNjEnMCUGA1UEAxMeQ0EgVEsyNjogR09TVCAzNC4xMC0xMiAyNTYt\
Yml0MB4XDTAxMDEwMTAwMDAwMFoXDTQ5MTIzMTAwMDAwMFowOzENMAsGA1UEChME\
VEsyNjEqMCgGA1UEAxMhT1JJR0lOQVRPUjogR09TVCAzNC4xMC0xMiA1MTItYml0\
MIGgMBcGCCqFAwcBAQECMAsGCSqFAwcBAgECAQOBhAAEgYC0i7davCkOGGVcYqFP\
tS1fUIROzB0fYARIe0tclTRpare/qzRuVRapqzzO+K21LDpYVfDPs2Sqa13ZN+Ts\
/JUlv59qCFB2cYpFyB/0kh4+K79yvz7r8+4WE0EmZf8T3ae/J1Jo6xGunecH1/G4\
hMts9HYLnxbwJDMNVGuIHV6gzqOBhzCBhDBjBgNVHSMEXDBagBSsbA5MRGaiQpbi\
nwk7JWbzy6RTKqE8pDowODENMAsGA1UEChMEVEsyNjEnMCUGA1UEAxMeQ0EgVEsy\
NjogR09TVCAzNC4xMC0xMiAyNTYtYml0ggQBjLqBMB0GA1UdDgQWBBR+BlcJmAyt\
awioV+55AFg6ydegpDAKBggqhQMHAQEDAgNBAApeqfHQG6YvR5Pt5oDMiNFiIdey\
K5a0qf5gdBe2czLfF1A9Q8M9ya658Xl53zLzgOQXVCfYQsg4DFQBrPyHBBAxVDAj\
BgkqhkiG9w0BCRUxFgQUeVV0+dS25MICJChpmGc/8AoUwE0wLQYJKoZIhvcNAQkU\
MSAeHgBwADEAMgBGAHIAaQBlAG4AZABsAHkATgBhAG0AZTCCAdkGCSqGSIb3DQEH\
AaCCAcoEggHGMIIBwjCCAb4GCyqGSIb3DQEMCgECoIIBVzCCAVMwWQYJKoZIhvcN\
AQUNMEwwKQYJKoZIhvcNAQUMMBwECKf4N7NMwugqAgIIADAMBggqhQMHAQEEAgUA\
MB8GCSqFAwcBAQUCAjASBBAlmt2WDfaPJlsAs0mLKglzBIH1DMvEacbbWRNDVSnX\
JLWygYrKoipdOjDA/2HEnBZ34uFOLNheUqiKpCPoFpbR2GBiVYVTVK9ibiczgaca\
EQYzDXtcS0QCZOxpKWfteAlbdJLC/SqPurPYyKi0MVRUPROhbisFASDT38HDH1Dh\
0dL5f6ga4aPWLrWbbgWERFOoOPyh4DotlPF37AQOwiEjsbyyRHq3HgbWiaxQRuAh\
eqHOn4QVGY92/HFvJ7u3TcnQdLWhTe/lh1RHLNF3RnXtN9if9zC23laDZOiWZplU\
yLrUiTCbHrtn1RppPDmLFNMt9dJ7KKgCkOi7Zm5nhqPChbywX13wcfYxVDAjBgkq\
hkiG9w0BCRUxFgQUeVV0+dS25MICJChpmGc/8AoUwE0wLQYJKoZIhvcNAQkUMSAe\
HgBwADEAMgBGAHIAaQBlAG4AZABsAHkATgBhAG0AZTBeME4wCgYIKoUDBwEBAgME\
QAkBKw4ihn7pSIYTEhu0bcvTPZjI3WgVxCkUVlOsc80G69EKFEOTnObGJGSKJ51U\
KkOsXF0a7+VBZf3BcVVQh9UECIVEtO+VpuskAgIIAA==";

    // RFC 9548 Appendix A.3: password-protected key (Magma CTR-ACPKM, no OMAC)
    // and password-protected certificate (Magma CTR-ACPKM-OMAC), both under PBES2.
    const RFC9548_A3_PFX_B64: &str = "\
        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";

    #[test]
    #[cfg_attr(debug_assertions, ignore = "2048 PBKDF2 iterations are slow in debug; run cargo test --release")]
    fn rfc9548_a3_example_magma_pfx() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let pfx = STANDARD.decode(RFC9548_A3_PFX_B64).unwrap();
        let parsed = parse_pfx(&pfx, "Пароль для PFX").unwrap();
        assert_eq!(parsed.certs.len(), 1);
        assert_eq!(parsed.keys.len(), 1);
        let cert = Certificate::from_der(&parsed.certs[0]).unwrap();
        assert!(cert
            .subject
            .to_string_ldap()
            .contains("ORIGINATOR: GOST 34.10-12 512-bit"));
        let key = &parsed.keys[0];
        assert_eq!(key.curve, Curve::P512A);
        let be = hex::decode(
            "F95A5D44C5245F63F2E7DF8E782C1924EADCB8D06C52D91023179786154CBDB1\
             561B4DF759D69F67EE1FBD5B68800E134BAA12818DA4F3AC75B0E5E6F9256911",
        )
        .unwrap();
        let mut le = key.to_bytes_le();
        le.reverse();
        assert_eq!(le, be, "recovered key must match RFC 9548 test key");
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "2048 PBKDF2 iterations are slow in debug; run cargo test --release")]
    fn rfc9548_a2_example() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let pfx = STANDARD.decode(RFC9548_A2_PFX_B64).unwrap();
        let password = "Пароль для PFX";
        let parsed = parse_pfx(&pfx, password).unwrap();
        assert_eq!(parsed.certs.len(), 1);
        assert_eq!(parsed.keys.len(), 1);
        let cert = Certificate::from_der(&parsed.certs[0]).unwrap();
        assert!(cert.subject.to_string_ldap().contains("ORIGINATOR: GOST 34.10-12 512-bit"));
        // Test key from RFC 9548 A.1.2 (big-endian hex; PKCS#8 stores it little-endian)
        let be = hex::decode(
            "F95A5D44C5245F63F2E7DF8E782C1924EADCB8D06C52D91023179786154CBDB1\
             561B4DF759D69F67EE1FBD5B68800E134BAA12818DA4F3AC75B0E5E6F9256911",
        )
        .unwrap();
        let key = &parsed.keys[0];
        let mut le = key.to_bytes_le();
        le.reverse();
        assert_eq!(le, be, "recovered key must match RFC 9548 test key");
        assert_eq!(key.curve, Curve::P512A);
        assert!(parse_pfx(&pfx, "wrong password").is_err());
    }
}
