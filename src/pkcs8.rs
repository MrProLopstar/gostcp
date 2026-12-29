//! PKCS#8 private keys in the CryptoPro / gost-engine format, including
//! password-protected keys (EncryptedPrivateKeyInfo with PBES2 +
//! Kuznyechik CTR-ACPKM-OMAC + PBKDF2-HMAC-Streebog-512, RFC 9337).
//!
//! ```text
//! PrivateKeyInfo ::= SEQUENCE {
//!   version             INTEGER (0),
//!   privateKeyAlgorithm SEQUENCE { OID gostKeyAlg, GOSTKeyParams },
//!   privateKey          OCTET STRING  -- little-endian scalar, 32/64 bytes
//! }
//!
//! EncryptedPrivateKeyInfo ::= SEQUENCE {
//!   encryptionAlgorithm SEQUENCE { OID id-PBES2, PBES2-params },
//!   encryptedData       OCTET STRING  -- encrypted PrivateKeyInfo DER
//! }
//! ```

use crate::der::{self, expect, parse_one, seq};
use crate::gost::{Curve, PrivateKey};
use crate::{pbes2, pem};

pub fn encode_private_key_pkcs8(key: &PrivateKey) -> Vec<u8> {
    let curve = key.curve;
    let alg = seq(&[
        der::oid(curve.key_oid()),
        seq(&[der::oid(curve.param_oid()), der::oid(curve_hash_oid(curve))]),
    ]);
    seq(&[
        der::integer_u64(0),
        alg,
        der::octet_string(&key.to_bytes_le()),
    ])
}

fn curve_hash_oid(curve: Curve) -> &'static str {
    if curve.is_256() {
        "1.2.643.7.1.1.2.2"
    } else {
        "1.2.643.7.1.1.2.3"
    }
}

/// Encrypt a private key into PKCS#8 EncryptedPrivateKeyInfo DER.
pub fn encode_encrypted_private_key_pkcs8(
    key: &PrivateKey,
    password: &str,
    iterations: u32,
) -> Result<Vec<u8>, String> {
    let plain = encode_private_key_pkcs8(key);
    let (algid, ciphertext) = pbes2::encrypt_pbes2(&plain, password, iterations)?;
    Ok(seq(&[algid, der::octet_string(&ciphertext)]))
}

pub fn decode_private_key_pkcs8(der_bytes: &[u8]) -> Result<PrivateKey, String> {
    let outer = parse_one(der_bytes).map_err(|e| format!("PKCS#8: {}", e))?;
    expect(outer, 0x30, "PrivateKeyInfo")?;
    let parts = der::children(outer.content)?;
    if parts.len() < 3 {
        return Err("PKCS#8: too few fields".into());
    }
    let alg = expect(parts[1], 0x30, "privateKeyAlgorithm")?;
    let alg_parts = der::children(alg.content)?;
    let key_oid = der::tlv_oid(*alg_parts.first().ok_or("PKCS#8: empty algorithm")?)?;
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
            "PKCS#8: unsupported key algorithm {} (params {:?})",
            key_oid, param_oid
        )
    })?;
    let priv_oct = expect(parts[2], 0x04, "privateKey")?;
    let mut raw: &[u8] = priv_oct.content;
    // Handle both raw little-endian and the LEGACY_PK_WRAP inner OCTET STRING.
    if raw.len() == curve.size() + 2 && raw[0] == 0x04 && raw[1] as usize == curve.size() {
        raw = &raw[2..];
    }
    PrivateKey::from_bytes_le(curve, raw)
}

/// Decode either a plain PrivateKeyInfo or an EncryptedPrivateKeyInfo DER.
pub fn decode_private_key_der(bytes: &[u8], password: Option<&str>) -> Result<PrivateKey, String> {
    let outer = parse_one(bytes).map_err(|e| format!("PKCS#8: {}", e))?;
    if outer.tag == 0x30 {
        if let Ok(parts) = der::children(outer.content) {
            if parts.len() >= 2 && parts[0].tag == 0x30 && parts[1].tag == 0x04 {
                // EncryptedPrivateKeyInfo
                let pw = password.ok_or(
                    "private key is encrypted: provide --password or GOSTCP_PASSWORD",
                )?;
                let alg = parts[0];
                let ct = parts[1].content;
                let algf = der::children(alg.content)?;
                let oid = der::tlv_oid(*algf.first().ok_or("PKCS#8: empty algorithm")?)?;
                if oid != pbes2::OID_PBES2 {
                    return Err(format!(
                        "PKCS#8: unsupported key encryption algorithm {}",
                        oid
                    ));
                }
                let plain = pbes2::decrypt_pbes2(alg, ct, pw)
                    .map_err(|e| format!("PKCS#8: {}", e))?;
                return decode_private_key_pkcs8(&plain);
            }
        }
    }
    decode_private_key_pkcs8(bytes)
}

pub fn key_to_pem(key: &PrivateKey) -> String {
    pem::encode("PRIVATE KEY", &encode_private_key_pkcs8(key))
}

pub fn key_to_pem_protected(
    key: &PrivateKey,
    password: Option<&str>,
    iterations: u32,
) -> Result<String, String> {
    match password {
        Some(pw) => Ok(pem::encode(
            "ENCRYPTED PRIVATE KEY",
            &encode_encrypted_private_key_pkcs8(key, pw, iterations)?,
        )),
        None => Ok(key_to_pem(key)),
    }
}

pub fn key_from_pem(text: &str) -> Result<PrivateKey, String> {
    key_from_pem_any(text, None)
}

pub fn key_from_pem_any(text: &str, password: Option<&str>) -> Result<PrivateKey, String> {
    let blocks = pem::decode_all(text)?;
    for (label, data) in blocks {
        match label.as_str() {
            "PRIVATE KEY" => return decode_private_key_pkcs8(&data),
            "ENCRYPTED PRIVATE KEY" => return decode_private_key_der(&data, password),
            _ => {}
        }
    }
    Err("PEM: no PRIVATE KEY block".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs8_roundtrip() {
        for curve in [Curve::P256A, Curve::P512A] {
            let key = PrivateKey::generate(curve).unwrap();
            let der = encode_private_key_pkcs8(&key);
            let key2 = decode_private_key_pkcs8(&der).unwrap();
            assert_eq!(key.curve, key2.curve);
            assert_eq!(key.public_key(), key2.public_key());
            let pem_text = key_to_pem(&key);
            let key3 = key_from_pem(&pem_text).unwrap();
            assert_eq!(key.public_key(), key3.public_key());
        }
    }

    #[test]
    fn encrypted_pkcs8_roundtrip() {
        for curve in Curve::ALL {
            let key = PrivateKey::generate(curve).unwrap();
            let encrypted = encode_encrypted_private_key_pkcs8(&key, "pass-тест", 5).unwrap();
            let pem_text = pem::encode("ENCRYPTED PRIVATE KEY", &encrypted);
            assert!(key_from_pem_any(&pem_text, None).is_err());
            assert!(key_from_pem_any(&pem_text, Some("wrong")).is_err());
            let decoded = key_from_pem_any(&pem_text, Some("pass-тест")).unwrap();
            assert_eq!(decoded.curve, key.curve);
            assert_eq!(decoded.public_key(), key.public_key());
        }
    }
}
