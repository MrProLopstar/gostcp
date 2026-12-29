//! Password-based encryption: PBES2 with Kuznyechik CTR-ACPKM(-OMAC) and
//! PBKDF2-HMAC-Streebog-512 (RFC 9337), plus legacy PKCS#12 PBE helpers
//! (RFC 7292 Appendix B.2 KDF + RC2-40-CBC) used by CryptoPro PFX cert bags.

use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::gost::hmac::{pbkdf2_hmac_streebog256, pbkdf2_hmac_streebog512};
use crate::gost::kuznyechik;

pub const OID_PBES2: &str = "1.2.840.113549.1.5.13";
pub const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
pub const OID_HMAC_STREEBOG_256: &str = "1.2.643.7.1.1.4.1";
pub const OID_HMAC_STREEBOG_512: &str = "1.2.643.7.1.1.4.2";
pub const OID_KUZNYECHIK_CTR_ACPKM: &str = "1.2.643.7.1.1.5.2.1";
pub const OID_KUZNYECHIK_CTR_ACPKM_OMAC: &str = "1.2.643.7.1.1.5.2.2";
pub const OID_MAGMA_CTR_ACPKM: &str = "1.2.643.7.1.1.5.1.1";
pub const OID_MAGMA_CTR_ACPKM_OMAC: &str = "1.2.643.7.1.1.5.1.2";
pub const OID_PBE_SHA1_RC2_40: &str = "1.2.840.113549.1.12.1.6";

/// Derive a 32-byte key from a UTF-8 password with PBKDF2-HMAC-Streebog-512.
pub fn derive_key(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let k = pbkdf2_hmac_streebog512(password.as_bytes(), salt, iterations, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&k);
    out
}

/// Encrypt with PBES2 (Kuznyechik CTR-ACPKM-OMAC + PBKDF2-HMAC-Streebog-512).
/// Returns (AlgorithmIdentifier DER, ciphertext).
pub fn encrypt_pbes2(
    plaintext: &[u8],
    password: &str,
    iterations: u32,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if iterations == 0 {
        return Err("PBES2: iteration count must be positive".into());
    }
    let mut salt = [0u8; 8];
    let mut ukm = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    getrandom::fill(&mut ukm).map_err(|e| e.to_string())?;

    let dk = derive_key(password, &salt, iterations);
    let ciphertext = kuznyechik::encrypt(&dk, &ukm, plaintext, true);

    let pbkdf2 = seq(&[
        der::oid(OID_PBKDF2),
        seq(&[
            der::octet_string(&salt),
            der::integer_u64(iterations as u64),
            seq(&[der::oid(OID_HMAC_STREEBOG_512), der::null()]),
        ]),
    ]);
    let enc_scheme = seq(&[
        der::oid(OID_KUZNYECHIK_CTR_ACPKM_OMAC),
        seq(&[der::octet_string(&ukm)]),
    ]);
    let algid = seq(&[der::oid(OID_PBES2), seq(&[pbkdf2, enc_scheme])]);
    Ok((algid, ciphertext))
}

/// Decrypt data encrypted with PBES2 (supports Kuznyechik CTR-ACPKM and
/// CTR-ACPKM-OMAC, PRF HMAC-Streebog-256/512).
pub fn decrypt_pbes2(algid: Tlv<'_>, ciphertext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    expect(algid, 0x30, "PBES2 AlgorithmIdentifier")?;
    let parts = der::children(algid.content)?;
    if parts.len() < 2 {
        return Err("PBES2: bad AlgorithmIdentifier".into());
    }
    let oid = der::tlv_oid(parts[0])?;
    if oid != OID_PBES2 {
        return Err(format!("PBES2: unexpected algorithm OID {}", oid));
    }
    let params = expect(parts[1], 0x30, "PBES2-params")?;
    let pp = der::children(params.content)?;
    if pp.len() < 2 {
        return Err("PBES2: params too short".into());
    }
    // keyDerivationFunc
    let kdf = expect(pp[0], 0x30, "keyDerivationFunc")?;
    let kdf_parts = der::children(kdf.content)?;
    if kdf_parts.len() < 2 {
        return Err("PBES2: bad keyDerivationFunc".into());
    }
    let kdf_oid = der::tlv_oid(kdf_parts[0])?;
    if kdf_oid != OID_PBKDF2 {
        return Err(format!("PBES2: unsupported KDF {}", kdf_oid));
    }
    let kp = expect(kdf_parts[1], 0x30, "PBKDF2-params")?;
    let kpf = der::children(kp.content)?;
    if kpf.len() < 2 {
        return Err("PBKDF2: params too short".into());
    }
    let salt = expect(kpf[0], 0x04, "salt")?.content;
    let iterations = der::tlv_to_u64(kpf[1])?;
    if iterations == 0 || iterations > 10_000_000 {
        return Err("PBKDF2: unreasonable iteration count".into());
    }
    let mut prf_oid: Option<String> = None;
    for f in &kpf[2..] {
        if f.tag == 0x30 {
            let fp = der::children(f.content)?;
            if let Some(o) = fp.first() {
                if o.tag == 0x06 {
                    prf_oid = Some(der::oid_to_string(o.content)?);
                }
            }
        }
    }
    let prf = prf_oid.ok_or("PBKDF2: PRF is missing (only HMAC-Streebog-256/512 are supported)")?;
    let dk = match prf.as_str() {
        OID_HMAC_STREEBOG_512 => pbkdf2_hmac_streebog512(password.as_bytes(), salt, iterations as u32, 32),
        OID_HMAC_STREEBOG_256 => pbkdf2_hmac_streebog256(password.as_bytes(), salt, iterations as u32, 32),
        _ => return Err(format!("PBKDF2: unsupported PRF {}", prf)),
    };
    let mut dk32 = [0u8; 32];
    dk32.copy_from_slice(&dk);

    // encryptionScheme
    let enc = expect(pp[1], 0x30, "encryptionScheme")?;
    let ep = der::children(enc.content)?;
    if ep.len() < 2 {
        return Err("PBES2: bad encryptionScheme".into());
    }
    let enc_oid = der::tlv_oid(ep[0])?;
    let ep_params = expect(ep[1], 0x30, "Gost3412-15-Encryption-Parameters")?;
    let epf = der::children(ep_params.content)?;
    let ukm_oct = expect(
        *epf.first().ok_or("PBES2: encryption parameters are empty")?,
        0x04,
        "ukm",
    )?;
    match enc_oid.as_str() {
        OID_KUZNYECHIK_CTR_ACPKM_OMAC | OID_KUZNYECHIK_CTR_ACPKM => {
            if ukm_oct.content.len() != 16 {
                return Err("PBES2: Kuznyechik ukm must be 16 bytes".into());
            }
            let ukm: [u8; 16] = ukm_oct.content.try_into().unwrap();
            let with_omac = enc_oid == OID_KUZNYECHIK_CTR_ACPKM_OMAC;
            kuznyechik::decrypt(&dk32, &ukm, ciphertext, with_omac)
        }
        OID_MAGMA_CTR_ACPKM_OMAC | OID_MAGMA_CTR_ACPKM => {
            if ukm_oct.content.len() != 12 {
                return Err("PBES2: Magma ukm must be 12 bytes".into());
            }
            let ukm: [u8; 12] = ukm_oct.content.try_into().unwrap();
            let with_omac = enc_oid == OID_MAGMA_CTR_ACPKM_OMAC;
            crate::gost::magma::decrypt(&dk32, &ukm, ciphertext, with_omac)
        }
        _ => Err(format!("PBES2: unsupported cipher {}", enc_oid)),
    }
}

// ---------------------------------------------------------------------------
// Legacy PKCS#12 PBE (RFC 7292 Appendix B.2) + RC2-40-CBC
// ---------------------------------------------------------------------------

fn pkcs12_bmp_password(password: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(password.len() * 2 + 2);
    for u in password.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out.extend_from_slice(&[0, 0]); // BMPString terminator
    out
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let out = Sha1::digest(data);
    let mut r = [0u8; 20];
    r.copy_from_slice(&out);
    r
}

/// RFC 7292 Appendix B.2 KDF with SHA-1.
pub fn pkcs12_kdf_sha1(id: u8, password: &str, salt: &[u8], iterations: u32, n: usize) -> Vec<u8> {
    const U: usize = 20;
    const V: usize = 64;
    if n == 0 || iterations == 0 {
        return Vec::new();
    }
    let d = [id; V];
    // S = salt repeated to a multiple of V bytes; P = password (BMPString)
    // repeated to a multiple of V bytes; I = S || P (RFC 7292 Appendix B.2).
    let mut i_buf = Vec::new();
    if !salt.is_empty() {
        let s_len = ((salt.len() + V - 1) / V) * V;
        for i in 0..s_len {
            i_buf.push(salt[i % salt.len()]);
        }
    }
    let p = pkcs12_bmp_password(password);
    if !p.is_empty() {
        let p_len = ((p.len() + V - 1) / V) * V;
        for i in 0..p_len {
            i_buf.push(p[i % p.len()]);
        }
    }
    let c = (n + U - 1) / U;
    let mut out = Vec::with_capacity(c * U);
    for _ in 0..c {
        let mut input = Vec::with_capacity(V + i_buf.len());
        input.extend_from_slice(&d);
        input.extend_from_slice(&i_buf);
        let mut a = sha1_digest(&input);
        for _ in 1..iterations {
            a = sha1_digest(&a);
        }
        out.extend_from_slice(&a);
        if out.len() >= n {
            break;
        }
        // B = A repeated to V bytes
        let mut b = [0u8; V];
        for j in 0..V {
            b[j] = a[j % U];
        }
        // I_j = (I_j + B + 1) mod 2^(8V), big-endian
        for blk in i_buf.chunks_mut(V) {
            let mut carry = 1u16;
            for j in (0..V).rev() {
                let sum = blk[j] as u16 + b[j] as u16 + carry;
                blk[j] = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(n);
    out
}

/// Decrypt RC2-40-CBC (RFC 7292 pbeWithSHAAnd40BitRC2-CBC).
pub fn decrypt_pbe_rc2_40(
    password: &str,
    salt: &[u8],
    iterations: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    use rc2::cipher::BlockCipherDecrypt;
    use rc2::Rc2;
    if ciphertext.is_empty() || ciphertext.len() % 8 != 0 {
        return Err("PBE-RC2-40: ciphertext is not 8-byte aligned".into());
    }
    let key = pkcs12_kdf_sha1(1, password, salt, iterations, 5);
    let iv = pkcs12_kdf_sha1(2, password, salt, iterations, 8);
    let cipher = Rc2::new_with_eff_key_len(&key, 40);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = [0u8; 8];
    prev.copy_from_slice(&iv);
    for block in ciphertext.chunks_exact(8) {
        let mut b: rc2::cipher::Block<rc2::Rc2> = block.try_into().unwrap();
        cipher.decrypt_block(&mut b);
        for j in 0..8 {
            out.push(b[j] ^ prev[j]);
        }
        prev.copy_from_slice(block);
    }
    // PKCS#7 unpadding
    let pad = *out.last().ok_or("PBE-RC2-40: empty plaintext")? as usize;
    if pad == 0 || pad > 8 || pad > out.len() {
        return Err("PBE-RC2-40: bad padding".into());
    }
    if out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err("PBE-RC2-40: bad padding".into());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// Parse `AlgorithmIdentifier { OID pbeWithSHAAnd40BitRC2-CBC, SEQ { salt, iters } }`.
pub fn decrypt_algid_rc2_40(
    algid: Tlv<'_>,
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>, String> {
    expect(algid, 0x30, "PBE AlgorithmIdentifier")?;
    let parts = der::children(algid.content)?;
    if parts.len() < 2 {
        return Err("PBE: bad AlgorithmIdentifier".into());
    }
    let oid = der::tlv_oid(parts[0])?;
    if oid != OID_PBE_SHA1_RC2_40 {
        return Err(format!("PBE: unsupported algorithm {}", oid));
    }
    let params = expect(parts[1], 0x30, "PBEParameter")?;
    let pp = der::children(params.content)?;
    if pp.len() < 2 {
        return Err("PBE: bad PBEParameter".into());
    }
    let salt = expect(pp[0], 0x04, "salt")?.content;
    let iterations = der::tlv_to_u64(pp[1])? as u32;
    decrypt_pbe_rc2_40(password, salt, iterations, ciphertext)
}

/// Convenience: parse a standalone DER AlgorithmIdentifier (already parsed TLV).
pub fn parse_algid(algid_der: &[u8]) -> Result<Tlv<'_>, String> {
    let t = parse_one(algid_der)?;
    expect(t, 0x30, "AlgorithmIdentifier")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs12_kdf_sha1_vectors() {
        // Expected values computed with an independent Python implementation
        // of RFC 7292 Appendix B.2.
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(
            hex::encode(pkcs12_kdf_sha1(1, "testpw", &salt, 3, 5)),
            "52b02330d5"
        );
        assert_eq!(
            hex::encode(pkcs12_kdf_sha1(2, "testpw", &salt, 3, 8)),
            "52aba41ae2bb98fd"
        );
        // n > 20 bytes exercises the second SHA-1 block and I_j update.
        assert_eq!(
            hex::encode(pkcs12_kdf_sha1(1, "testpw", &salt, 2, 25)),
            "05489f9c10180caa1c0e7d7a36dab9f4db7996a28ed1250db2"
        );
    }

    #[test]
    fn pbes2_roundtrip() {
        let data = b"PBES2 test data with a somewhat longer payload 0123456789";
        let (algid, ct) = encrypt_pbes2(data, "password", 5).unwrap();
        let t = parse_one(&algid).unwrap();
        assert_eq!(decrypt_pbes2(t, &ct, "password").unwrap(), data);
        assert!(decrypt_pbes2(t, &ct, "wrong").is_err());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(decrypt_pbes2(t, &bad, "password").is_err());
    }
}
