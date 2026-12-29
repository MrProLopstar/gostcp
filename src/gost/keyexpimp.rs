//! KExp15 / KImp15 key export/import (R 1323565.1.017-2018, B.1 and B.2)
//! using Magma or Kuznyechik in CTR mode + OMAC.

use super::kuznyechik;
use super::magma;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KexpCipher {
    Magma,
    Kuznyechik,
}

impl KexpCipher {
    pub fn mac_len(self) -> usize {
        match self {
            KexpCipher::Magma => 8,
            KexpCipher::Kuznyechik => 16,
        }
    }

    pub fn iv_len(self) -> usize {
        match self {
            KexpCipher::Magma => 4,
            KexpCipher::Kuznyechik => 8,
        }
    }

    fn omac(self, key: &[u8; 32], data: &[u8]) -> Vec<u8> {
        match self {
            KexpCipher::Magma => magma::omac(key, data).to_vec(),
            KexpCipher::Kuznyechik => kuznyechik::omac(key, data).to_vec(),
        }
    }

    fn ctr(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            KexpCipher::Magma => {
                let iv: [u8; 4] = iv.try_into().expect("magma kexp15 IV must be 4 bytes");
                magma::ctr(key, &iv, data)
            }
            KexpCipher::Kuznyechik => {
                let iv: [u8; 8] = iv.try_into().expect("kuznyechik kexp15 IV must be 8 bytes");
                kuznyechik::ctr(key, &iv, data)
            }
        }
    }
}

/// Wrap a 32-byte key with KExp15. `mac_key` and `cipher_key` are 32 bytes
/// each; `iv` is 4 bytes (Magma) or 8 bytes (Kuznyechik).
pub fn kexp15(
    cipher: KexpCipher,
    mac_key: &[u8; 32],
    cipher_key: &[u8; 32],
    iv: &[u8],
    key: &[u8; 32],
) -> Vec<u8> {
    let mut mac_input = Vec::with_capacity(iv.len() + 32);
    mac_input.extend_from_slice(iv);
    mac_input.extend_from_slice(key);
    let tag = cipher.omac(mac_key, &mac_input);
    let mut plain = Vec::with_capacity(32 + tag.len());
    plain.extend_from_slice(key);
    plain.extend_from_slice(&tag);
    cipher.ctr(cipher_key, iv, &plain)
}

/// Unwrap a KExp15 key and verify its OMAC.
pub fn kimp15(
    cipher: KexpCipher,
    mac_key: &[u8; 32],
    cipher_key: &[u8; 32],
    iv: &[u8],
    wrapped: &[u8],
) -> Result<[u8; 32], String> {
    let mac_len = cipher.mac_len();
    if wrapped.len() != 32 + mac_len {
        return Err(format!(
            "KImp15: bad wrapped key length {} (expected {})",
            wrapped.len(),
            32 + mac_len
        ));
    }
    let plain = cipher.ctr(cipher_key, iv, wrapped);
    let key: [u8; 32] = plain[..32].try_into().unwrap();
    let tag = &plain[32..];
    let mut mac_input = Vec::with_capacity(iv.len() + 32);
    mac_input.extend_from_slice(iv);
    mac_input.extend_from_slice(&key);
    let expected = cipher.omac(mac_key, &mac_input);
    let mut diff = 0u8;
    for i in 0..mac_len {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return Err("KImp15: MAC mismatch".into());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors from gost-engine test_kexp15.c (R 1323565.1.017-2018).
    const KEYS: [u8; 64] = [
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
        0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
        0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    ];
    const SHARED: [u8; 32] = [
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xAB, 0xCD, 0xEF,
    ];
    const MAGMA_IV: [u8; 4] = [0x67, 0xBE, 0xD6, 0x54];
    const MAGMA_EXPORT: [u8; 40] = [
        0xCF, 0xD5, 0xA1, 0x2D, 0x5B, 0x81, 0xB6, 0xE1, 0xE9, 0x9C, 0x91, 0x6D, 0x07, 0x90,
        0x0C, 0x6A, 0xC1, 0x27, 0x03, 0xFB, 0x3A, 0xBD, 0xED, 0x55, 0x56, 0x7B, 0xF3, 0x74,
        0x2C, 0x89, 0x9C, 0x75, 0x5D, 0xAF, 0xE7, 0xB4, 0x2E, 0x3A, 0x8B, 0xD9,
    ];
    const KUZ_IV: [u8; 8] = [0x09, 0x09, 0x47, 0x2D, 0xD9, 0xF2, 0x6B, 0xE8];
    const KUZ_EXPORT: [u8; 48] = [
        0xE3, 0x61, 0x84, 0xE8, 0x4E, 0x8D, 0x73, 0x6F, 0xF3, 0x6C, 0xC2, 0xE5, 0xAE, 0x06,
        0x5D, 0xC6, 0x56, 0xB2, 0x3C, 0x20, 0xF5, 0x49, 0xB0, 0x2F, 0xDF, 0xF8, 0x8E, 0x1F,
        0x3F, 0x30, 0xD8, 0xC2, 0x9A, 0x53, 0xF3, 0xCA, 0x55, 0x4D, 0xBA, 0xD8, 0x0D, 0xE1,
        0x52, 0xB9, 0xA4, 0x62, 0x5B, 0x32,
    ];

    #[test]
    fn r1323565_kexp15_vectors() {
        let mac_key: [u8; 32] = KEYS[..32].try_into().unwrap();
        let cipher_key: [u8; 32] = KEYS[32..].try_into().unwrap();

        let wrapped = kexp15(KexpCipher::Magma, &mac_key, &cipher_key, &MAGMA_IV, &SHARED);
        assert_eq!(wrapped, MAGMA_EXPORT);
        let unwrapped = kimp15(KexpCipher::Magma, &mac_key, &cipher_key, &MAGMA_IV, &wrapped).unwrap();
        assert_eq!(unwrapped, SHARED);

        let wrapped = kexp15(KexpCipher::Kuznyechik, &mac_key, &cipher_key, &KUZ_IV, &SHARED);
        assert_eq!(wrapped, KUZ_EXPORT);
        let unwrapped = kimp15(KexpCipher::Kuznyechik, &mac_key, &cipher_key, &KUZ_IV, &wrapped).unwrap();
        assert_eq!(unwrapped, SHARED);

        // Corrupted wrapped key must fail the MAC check.
        let mut bad = KUZ_EXPORT;
        bad[0] ^= 1;
        assert!(kimp15(KexpCipher::Kuznyechik, &mac_key, &cipher_key, &KUZ_IV, &bad).is_err());
        let mut bad = MAGMA_EXPORT;
        bad[39] ^= 1;
        assert!(kimp15(KexpCipher::Magma, &mac_key, &cipher_key, &MAGMA_IV, &bad).is_err());
        assert!(kimp15(KexpCipher::Magma, &mac_key, &cipher_key, &MAGMA_IV, &KUZ_EXPORT).is_err());
    }
}
