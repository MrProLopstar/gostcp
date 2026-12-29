//! GOST R 34.12-2015 "Magma" in CTR-ACPKM mode with optional OMAC
//! (RFC 8645 / RFC 9337 / RFC 9548), used by PBES2 and PFX.

use super::hmac::kdf_tree_256;
use magma::cipher::consts::U8;
use magma::cipher::{Array, BlockCipherEncrypt, KeyInit};
use magma::Magma;

const BLOCK: usize = 8;
/// Section size for Magma CTR-ACPKM in PBES2 (gost-engine sets 1024 bytes).
const SECTION_SIZE: usize = 1024;

/// ACPKM key-transformation constant D (RFC 8645): 0x80..0x9f.
const ACPKM_D: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
    0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
    0x9e, 0x9f,
];

fn encrypt_block(key: &[u8; 32], block: &[u8; 8]) -> [u8; 8] {
    let cipher = Magma::new(&(*key).into());
    let mut b: Array<u8, U8> = (*block).into();
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 8];
    out.copy_from_slice(&b);
    out
}

fn acpkm_next(key: &mut [u8; 32]) {
    let mut new_key = [0u8; 32];
    for n in 0..4 {
        let mut d = [0u8; 8];
        d.copy_from_slice(&ACPKM_D[n * 8..n * 8 + 8]);
        let enc = encrypt_block(key, &d);
        new_key[n * 8..n * 8 + 8].copy_from_slice(&enc);
    }
    *key = new_key;
}

fn inc_counter(counter: &mut [u8; 8]) {
    for b in counter.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            return;
        }
    }
}

/// Plain CTR (GOST R 34.13-2015) keystream XOR, without ACPKM re-keying.
pub fn ctr(key: &[u8; 32], iv: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut counter = [0u8; 8];
    counter[..4].copy_from_slice(iv);
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    while pos < data.len() {
        let gamma = encrypt_block(key, &counter);
        let chunk = (data.len() - pos).min(BLOCK);
        for j in 0..chunk {
            out.push(data[pos + j] ^ gamma[j]);
        }
        inc_counter(&mut counter);
        pos += chunk;
    }
    out
}

/// CTR-ACPKM keystream XOR (encrypt == decrypt). IV is 4 bytes; the 64-bit
/// counter block is IV || 0^4 and is incremented as a big-endian integer.
pub fn ctr_acpkm(key: &[u8; 32], iv: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut key = *key;
    let mut counter = [0u8; 8];
    counter[..4].copy_from_slice(iv);
    let mut num = 0usize;
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    while pos < data.len() {
        if num >= SECTION_SIZE {
            acpkm_next(&mut key);
            num &= BLOCK - 1;
        }
        let gamma = encrypt_block(&key, &counter);
        let chunk = (data.len() - pos).min(BLOCK);
        for j in 0..chunk {
            out.push(data[pos + j] ^ gamma[j]);
        }
        inc_counter(&mut counter);
        num += chunk;
        pos += chunk;
    }
    out
}

fn dbl(l: &[u8; 8]) -> [u8; 8] {
    let carry = l[0] >> 7;
    let mut k = [0u8; 8];
    for i in 0..7 {
        k[i] = (l[i] << 1) | (l[i + 1] >> 7);
    }
    k[7] = l[7] << 1;
    if carry != 0 {
        k[7] ^= 0x1B;
    }
    k
}

/// OMAC (CMAC) with Magma, 64-bit tag.
pub fn omac(key: &[u8; 32], data: &[u8]) -> [u8; 8] {
    let l = encrypt_block(key, &[0u8; 8]);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    let mut c = [0u8; 8];
    let mut last = [0u8; 8];
    let mut nlast = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if nlast == BLOCK {
            for j in 0..BLOCK {
                c[j] ^= last[j];
            }
            c = encrypt_block(key, &c);
            nlast = 0;
        }
        let n = (BLOCK - nlast).min(data.len() - i);
        last[nlast..nlast + n].copy_from_slice(&data[i..i + n]);
        nlast += n;
        i += n;
    }
    let mut x = [0u8; 8];
    if nlast == BLOCK {
        for j in 0..BLOCK {
            x[j] = c[j] ^ last[j] ^ k1[j];
        }
    } else {
        for j in 0..BLOCK {
            let lj = if j < nlast {
                last[j]
            } else if j == nlast {
                0x80
            } else {
                0
            };
            x[j] = c[j] ^ k2[j] ^ lj;
        }
    }
    encrypt_block(key, &x)
}

/// `ukm` is 12 bytes: first 4 bytes = CTR IV, last 8 bytes = KDF tree seed.
pub fn encrypt(key: &[u8; 32], ukm: &[u8; 12], plaintext: &[u8], with_omac: bool) -> Vec<u8> {
    let iv: [u8; 4] = ukm[0..4].try_into().unwrap();
    if with_omac {
        let keys = kdf_tree_256(key, b"kdf tree", &ukm[4..12], 1, 512);
        let k1: [u8; 32] = keys[0..32].try_into().unwrap();
        let k2: [u8; 32] = keys[32..64].try_into().unwrap();
        let tag = omac(&k2, plaintext);
        let mut buf = Vec::with_capacity(plaintext.len() + 8);
        buf.extend_from_slice(plaintext);
        buf.extend_from_slice(&tag);
        ctr_acpkm(&k1, &iv, &buf)
    } else {
        ctr_acpkm(key, &iv, plaintext)
    }
}

pub fn decrypt(
    key: &[u8; 32],
    ukm: &[u8; 12],
    ciphertext: &[u8],
    with_omac: bool,
) -> Result<Vec<u8>, String> {
    let iv: [u8; 4] = ukm[0..4].try_into().unwrap();
    if with_omac {
        if ciphertext.len() < 8 {
            return Err("Magma-OMAC: ciphertext is shorter than the MAC".into());
        }
        let keys = kdf_tree_256(key, b"kdf tree", &ukm[4..12], 1, 512);
        let k1: [u8; 32] = keys[0..32].try_into().unwrap();
        let k2: [u8; 32] = keys[32..64].try_into().unwrap();
        let dec = ctr_acpkm(&k1, &iv, ciphertext);
        let split = dec.len() - 8;
        let (plaintext, tag) = dec.split_at(split);
        let expected = omac(&k2, plaintext);
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= expected[i] ^ tag[i];
        }
        if diff != 0 {
            return Err("Magma-OMAC: MAC verification failed".into());
        }
        Ok(plaintext.to_vec())
    } else {
        Ok(ctr_acpkm(key, &iv, ciphertext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magma_ctr_acpkm_omac_roundtrip() {
        let key = [0x24u8; 32];
        let ukm = [0x11u8; 12];
        for len in [0usize, 1, 7, 8, 9, 15, 16, 1023, 1024, 1025, 3000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 17 + 9) as u8).collect();
            let ct = encrypt(&key, &ukm, &data, true);
            assert_eq!(ct.len(), data.len() + 8);
            assert_eq!(decrypt(&key, &ukm, &ct, true).unwrap(), data);
            let ct2 = encrypt(&key, &ukm, &data, false);
            assert_eq!(ct2.len(), data.len());
            assert_eq!(decrypt(&key, &ukm, &ct2, false).unwrap(), data);
            let mut bad = ct.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(decrypt(&key, &ukm, &bad, true).is_err());
        }
    }
}
