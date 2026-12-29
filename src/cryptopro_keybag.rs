//! Decode-only support for the CryptoPro proprietary PKCS#12 shrouded-keybag
//! PBE (OID 1.2.840.113549.1.12.1.80), as used by PFX files exported by
//! CryptoPro CSP (`certmgr -export -pfx`).
//!
//! Port of the algorithm implemented in gost-engine's `gost_cryptopro_keybag.c`
//! (itself verified against real CSP exports). Pipeline:
//!   1. K = iterated GOST R 34.11-94 over UTF-16LE(password) || salt || counter;
//!   2. CFB-decrypt the bag value with GOST 28147-89 (CryptoPro-A S-box) under K;
//!   3. parse CPBlob -> payload (magic 46 AA = 256-bit key, 42 AA = 512-bit);
//!   4. parse CPExportBlob -> UKM, wrapped CEK, curve/digest OIDs;
//!   5. Ke = KDF_GOSTR3411_2012_256(K, 0x26bdb878, UKM);
//!   6. CEK = GOST 28147-89 ECB-decrypt (CryptoPro-A S-box) under Ke;
//!   7. synthesize PKCS#8 PrivateKeyInfo.

use crate::der::{self, expect, parse_one, seq, Tlv};
use crate::gost::gost89::{Gost89, SBOX_CRYPTOPRO_A};
use crate::gost::hmac::kdf_gost_256;
use crate::gost::PrivateKey;
use crate::pkcs8;

pub const OID_PBE_CRYPTOPRO_KEYBAG: &str = "1.2.840.113549.1.12.1.80";

fn gost94(data: &[u8]) -> [u8; 32] {
    use gost94::{Digest, Gost94CryptoPro};
    let out = Gost94CryptoPro::digest(data);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// CryptoPro proprietary PBE KDF (GOST R 34.11-94):
/// K_0 = UTF-16LE(password); K_i = GOST94(K_{i-1} || salt || BE16(i)).
pub fn legacy_pbe_kdf(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut cur: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    for c in 1..=iterations {
        let mut data = Vec::with_capacity(cur.len() + salt.len() + 2);
        data.extend_from_slice(&cur);
        data.extend_from_slice(salt);
        data.extend_from_slice(&(c as u16).to_be_bytes());
        cur = gost94(&data).to_vec();
    }
    if cur.len() != 32 {
        // iterations == 0 is rejected by the caller
        let mut k = [0u8; 32];
        let take = cur.len().min(32);
        k[..take].copy_from_slice(&cur[..take]);
        return k;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&cur);
    k
}

/// GOST 28147-89 CFB decryption (CryptoPro-A S-box, no key meshing).
fn cfb_decrypt(key: &[u8; 32], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let cipher = Gost89::new(&SBOX_CRYPTOPRO_A, key);
    let mut fb = *iv;
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let ks = cipher.encrypt_block(&fb);
        for j in 0..8 {
            out.push(data[pos + j] ^ ks[j]);
        }
        fb.copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
    }
    if pos < data.len() {
        let ks = cipher.encrypt_block(&fb);
        for j in 0..data.len() - pos {
            out.push(data[pos + j] ^ ks[j]);
        }
    }
    out
}

/// Decrypt a CryptoPro keybag `encryptedData` with the given `CPParamsValue`
/// parameters (SEQUENCE { salt OCTET STRING, iters INTEGER }).
pub fn decrypt_keybag(
    encrypted_data: &[u8],
    alg_params: Tlv<'_>,
    password: &str,
) -> Result<PrivateKey, String> {
    expect(alg_params, 0x30, "CPParamsValue")?;
    let pp = der::children(alg_params.content)?;
    if pp.len() < 2 {
        return Err("CryptoPro keybag: bad PBE parameters".into());
    }
    let salt = expect(pp[0], 0x04, "salt")?.content;
    let iterations = der::tlv_to_u64(pp[1])?;
    if salt.len() < 8 || iterations < 1 || iterations > 1_000_000 {
        return Err("CryptoPro keybag: unreasonable salt or iteration count".into());
    }
    let k = legacy_pbe_kdf(password, salt, iterations as u32);
    let iv: [u8; 8] = salt[0..8].try_into().unwrap();
    let plain = cfb_decrypt(&k, &iv, encrypted_data);

    // CPBlob ::= SEQUENCE { version INTEGER, notused ANY, value OCTET STRING, notused2 ANY OPTIONAL }
    let cpb = parse_one(&plain).map_err(|e| format!("CryptoPro keybag: CPBlob: {}", e))?;
    expect(cpb, 0x30, "CPBlob")?;
    let cpb_fields = der::children(cpb.content)?;
    if cpb_fields.len() < 3 {
        return Err("CryptoPro keybag: CPBlob too short".into());
    }
    let value = expect(cpb_fields[2], 0x04, "CPBlob.value")?.content;
    if value.len() < 16 {
        return Err("CryptoPro keybag: payload too short".into());
    }
    let (algo_oid, raw_len) = match (value[4], value[5]) {
        (0x46, 0xAA) => ("1.2.643.7.1.1.1.1", 32usize),
        (0x42, 0xAA) => ("1.2.643.7.1.1.1.2", 64usize),
        _ => return Err("CryptoPro keybag: unknown key type magic".into()),
    };

    // CPExportBlob ::= SEQUENCE { value CPExportBlob2, notused OCTET STRING }
    // CPExportBlob2 ::= SEQUENCE { ukm OCTET STRING, cek SEQ { enc, mac },
    //                              oids [0] IMPLICIT CPPrivateKeyInfo }
    let (eb, _rest) = der::parse_tlv(&value[16..])
        .map_err(|e| format!("CryptoPro keybag: CPExportBlob: {}", e))?;
    expect(eb, 0x30, "CPExportBlob")?;
    let eb_fields = der::children(eb.content)?;
    if eb_fields.len() < 2 {
        return Err("CryptoPro keybag: CPExportBlob too short".into());
    }
    let val2 = expect(eb_fields[0], 0x30, "CPExportBlob2")?;
    let f2 = der::children(val2.content)?;
    if f2.len() < 3 {
        return Err("CryptoPro keybag: CPExportBlob2 too short".into());
    }
    let ukm = expect(f2[0], 0x04, "ukm")?.content;
    let cek = expect(f2[1], 0x30, "cek")?;
    let cekf = der::children(cek.content)?;
    if cekf.len() < 2 {
        return Err("CryptoPro keybag: bad cek".into());
    }
    let enc = expect(cekf[0], 0x04, "cek.enc")?.content;
    let oids = f2[2];
    if oids.tag != 0xa0 {
        return Err("CryptoPro keybag: CPPrivateKeyInfo [0] is missing".into());
    }
    let ok = der::children(oids.content)?;
    if ok.len() < 2 {
        return Err("CryptoPro keybag: CPPrivateKeyInfo too short".into());
    }
    // ok[0] = version BIT STRING; ok[1] = [0] IMPLICIT CPPrivateKeyAlgorithm
    let alg = ok[1];
    if alg.tag != 0xa0 {
        return Err("CryptoPro keybag: CPPrivateKeyAlgorithm [0] is missing".into());
    }
    let al = der::children(alg.content)?;
    if al.len() < 2 {
        return Err("CryptoPro keybag: CPPrivateKeyAlgorithm too short".into());
    }
    if al[0].tag != 0x06 {
        return Err("CryptoPro keybag: bad algorithm OID".into());
    }
    let params = expect(al[1], 0x30, "CPPrivateKeyParameters")?;
    let pf = der::children(params.content)?;
    if pf.len() < 2 {
        return Err("CryptoPro keybag: CPPrivateKeyParameters too short".into());
    }
    let curve_oid = der::tlv_oid(pf[0])?;
    let digest_oid = der::tlv_oid(pf[1])?;

    // Ke = KDF_GOSTR3411_2012_256(K, label=0x26bdb878, seed=ukm)
    let ke = kdf_gost_256(&k, &[0x26, 0xbd, 0xb8, 0x78], ukm);
    let cipher = Gost89::new(&SBOX_CRYPTOPRO_A, &ke);
    let raw = cipher.decrypt_ecb(enc);
    if raw.len() != raw_len {
        return Err(format!(
            "CryptoPro keybag: unexpected wrapped key length {} (expected {})",
            raw.len(),
            raw_len
        ));
    }

    let algid = seq(&[
        der::oid(algo_oid),
        seq(&[der::oid(&curve_oid), der::oid(&digest_oid)]),
    ]);
    let pkcs8_der = seq(&[
        der::integer_u64(0),
        algid,
        der::octet_string(&raw),
    ]);
    pkcs8::decode_private_key_pkcs8(&pkcs8_der)
        .map_err(|e| format!("CryptoPro keybag: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::pkcs8::encode_private_key_pkcs8;

    #[test]
    fn gost94_cryptopro_vector() {
        // Cross-checked with CryptoPro CSP: csptest -hash -alg GOST94_256
        // on the bytes "Hello, GOST94!".
        let h = gost94(b"Hello, GOST94!");
        assert_eq!(
            hex::encode(h),
            "095ac28931e920a761a95c10dc5a7cb5f9487727d044abe8f82f55f637d97b03"
        );
    }

    fn cfb_encrypt(key: &[u8; 32], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
        let cipher = Gost89::new(&SBOX_CRYPTOPRO_A, key);
        let mut fb = *iv;
        let mut out = Vec::with_capacity(data.len());
        let mut pos = 0usize;
        while pos < data.len() {
            let ks = cipher.encrypt_block(&fb);
            let chunk = (data.len() - pos).min(8);
            let mut blk = [0u8; 8];
            for j in 0..chunk {
                blk[j] = data[pos + j] ^ ks[j];
            }
            out.extend_from_slice(&blk[..chunk]);
            if chunk == 8 {
                fb = blk;
            }
            pos += chunk;
        }
        out
    }

    /// Build a synthetic CryptoPro keybag blob (reverse of `decrypt_keybag`)
    /// to exercise every parsing step. (The real CSP format is documented in
    /// gost-engine's gost_cryptopro_keybag.c.)
    fn build_keybag(key: &PrivateKey, password: &str) -> (Vec<u8>, Vec<u8>) {
        let pkcs8_plain = encode_private_key_pkcs8(key);
        let p8 = parse_one(&pkcs8_plain).unwrap();
        let p8f = der::children(p8.content).unwrap();
        // privateKeyAlgorithm: SEQ { OID alg, SEQ { curve, digest } }
        let algf = der::children(p8f[1].content).unwrap();
        let curve_oid = der::tlv_oid(der::children(algf[1].content).unwrap()[0]).unwrap();
        let digest_oid = der::tlv_oid(der::children(algf[1].content).unwrap()[1]).unwrap();
        let raw = expect(p8f[2], 0x04, "pkcs8 key").unwrap().content;
        let salt = [7u8; 16];
        let iters = 10u32;
        let k = legacy_pbe_kdf(password, &salt, iters);
        let ukm = [3u8; 8];
        let ke = kdf_gost_256(&k, &[0x26, 0xbd, 0xb8, 0x78], &ukm);
        let enc = Gost89::new(&SBOX_CRYPTOPRO_A, &ke).encrypt_ecb(raw);
        // [0] IMPLICIT CPPrivateKeyAlgorithm replaces the SEQUENCE tag: content is OID + params.
        let cpi_alg_fields = der::concat(&[
            der::oid("1.2.643.7.1.1.1.1"),
            seq(&[der::oid(&curve_oid), der::oid(&digest_oid)]),
        ]);
        let cpki = der::concat(&[
            der::bit_string(&[]),
            der::tlv(0xa0, &cpi_alg_fields),
        ]);
        let eb2 = seq(&[
            der::octet_string(&ukm),
            seq(&[der::octet_string(&enc), der::octet_string(&[0u8; 4])]),
            der::tlv(0xa0, &cpki),
        ]);
        let eb = seq(&[eb2, der::octet_string(&[])]);
        let mut magic = [0u8; 16];
        magic[4] = if key.curve.is_256() { 0x46 } else { 0x42 };
        magic[5] = 0xAA;
        let mut value = magic.to_vec();
        value.extend_from_slice(&eb);
        let cpb = seq(&[
            der::integer_u64(1),
            der::octet_string(&[1, 2, 3]),
            der::octet_string(&value),
        ]);
        let iv: [u8; 8] = salt[0..8].try_into().unwrap();
        let enc_data = cfb_encrypt(&k, &iv, &cpb);
        let params = seq(&[der::octet_string(&salt), der::integer_u64(iters as u64)]);
        (enc_data, params)
    }

    #[test]
    fn synthetic_keybag_roundtrip() {
        for curve in [Curve::P256A, Curve::P256Ed, Curve::P512A] {
            let key = PrivateKey::generate(curve).unwrap();
            let (enc_data, params) = build_keybag(&key, "12345678");
            let pt = parse_one(&params).unwrap();
            let decoded = decrypt_keybag(&enc_data, pt, "12345678").unwrap();
            assert_eq!(decoded.curve, key.curve);
            assert_eq!(decoded.public_key(), key.public_key());
            assert!(decrypt_keybag(&enc_data, pt, "wrong").is_err());
        }
    }
}
