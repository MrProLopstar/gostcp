//! PKCS#8 private keys in the CryptoPro / gost-engine format.
//!
//! ```text
//! PrivateKeyInfo ::= SEQUENCE {
//!   version             INTEGER (0),
//!   privateKeyAlgorithm SEQUENCE { OID gostKeyAlg, GOSTKeyParams },
//!   privateKey          OCTET STRING  -- little-endian scalar, 32/64 bytes
//! }
//! ```

use crate::der::{self, expect, parse_one, seq};
use crate::gost::{Curve, PrivateKey};
use crate::pem;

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

pub fn key_to_pem(key: &PrivateKey) -> String {
    pem::encode("PRIVATE KEY", &encode_private_key_pkcs8(key))
}

pub fn key_from_pem(text: &str) -> Result<PrivateKey, String> {
    let blocks = pem::decode_all(text)?;
    for (label, data) in blocks {
        if label == "PRIVATE KEY" {
            return decode_private_key_pkcs8(&data);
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
}
