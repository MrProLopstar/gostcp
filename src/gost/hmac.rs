//! HMAC, PBKDF2 and KDF functions based on Streebog (GOST R 34.11-2012).
//!
//! Implements RFC 7836 sections 4.1 (HMAC), 4.4/4.5 (KDF_TREE and KDF) and
//! RFC 9337 PBKDF2-HMAC-Streebog-256/512.

use super::hash::{streebog256, streebog512};

fn hmac_with(hash: &dyn Fn(&[u8]) -> Vec<u8>, key: &[u8], msg: &[u8]) -> Vec<u8> {
    // Both Streebog variants have a 64-byte block size.
    const BLOCK: usize = 64;
    let mut k = if key.len() > BLOCK {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(BLOCK, 0);
    let mut inner = Vec::with_capacity(BLOCK + msg.len());
    for &b in &k {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let ih = hash(&inner);
    let mut outer = Vec::with_capacity(BLOCK + ih.len());
    for &b in &k {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&ih);
    hash(&outer)
}

pub fn hmac_streebog256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let out = hmac_with(&|d| streebog256(d).to_vec(), key, msg);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

pub fn hmac_streebog512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let out = hmac_with(&|d| streebog512(d).to_vec(), key, msg);
    let mut r = [0u8; 64];
    r.copy_from_slice(&out);
    r
}

fn pbkdf2_with(
    hash: &dyn Fn(&[u8]) -> Vec<u8>,
    hlen: usize,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Vec<u8> {
    if iterations == 0 || dk_len == 0 {
        return Vec::new();
    }
    let blocks = (dk_len + hlen - 1) / hlen;
    let mut out = Vec::with_capacity(blocks * hlen);
    for i in 1..=blocks as u32 {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&i.to_be_bytes());
        let mut u = hmac_with(hash, password, &msg);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac_with(hash, password, &u);
            for j in 0..hlen {
                t[j] ^= u[j];
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}

/// RFC 9337: PBKDF2 with HMAC-Streebog-256 (PRF OID 1.2.643.7.1.1.4.1).
pub fn pbkdf2_hmac_streebog256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Vec<u8> {
    pbkdf2_with(
        &|d| streebog256(d).to_vec(),
        32,
        password,
        salt,
        iterations,
        dk_len,
    )
}

/// RFC 9337: PBKDF2 with HMAC-Streebog-512 (PRF OID 1.2.643.7.1.1.4.2).
pub fn pbkdf2_hmac_streebog512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Vec<u8> {
    pbkdf2_with(
        &|d| streebog512(d).to_vec(),
        64,
        password,
        salt,
        iterations,
        dk_len,
    )
}

/// RFC 7836 section 4.4: KDF_TREE_GOSTR3411_2012_256.
/// Returns `(out_bits + 7) / 8` bytes.
pub fn kdf_tree_256(k_in: &[u8], label: &[u8], seed: &[u8], r: usize, out_bits: usize) -> Vec<u8> {
    let nbytes = (out_bits + 7) / 8;
    let mut out = Vec::with_capacity(nbytes + 32);
    let lb = (out_bits as u64).to_be_bytes();
    let first = lb.iter().position(|&x| x != 0).unwrap_or(7);
    let l_bytes = &lb[first..];
    let mut i: u64 = 1;
    while out.len() < nbytes {
        let ib = i.to_be_bytes();
        let mut msg = Vec::new();
        msg.extend_from_slice(&ib[8 - r..]);
        msg.extend_from_slice(label);
        msg.push(0x00);
        msg.extend_from_slice(seed);
        msg.extend_from_slice(l_bytes);
        out.extend_from_slice(&hmac_streebog256(k_in, &msg));
        i += 1;
    }
    out.truncate(nbytes);
    out
}

/// RFC 7836 section 4.5: KDF_GOSTR3411_2012_256 (KDF_TREE with R=1, L=256).
pub fn kdf_gost_256(k_in: &[u8], label: &[u8], seed: &[u8]) -> [u8; 32] {
    let v = kdf_tree_256(k_in, label, seed, 1, 256);
    let mut r = [0u8; 32];
    r.copy_from_slice(&v);
    r
}

/// RFC 7836 section 4.2.1.1: PRF_TLS_GOSTR3411_2012_256.
/// P_GOSTR3411_2012_256(secret, label | seed) using HMAC-Streebog-256.
pub fn prf_tls_gost_256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut seed_full = Vec::with_capacity(label.len() + seed.len());
    seed_full.extend_from_slice(label);
    seed_full.extend_from_slice(seed);
    let mut out = Vec::with_capacity(out_len + 32);
    let mut a = hmac_streebog256(secret, &seed_full).to_vec();
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(a.len() + seed_full.len());
        msg.extend_from_slice(&a);
        msg.extend_from_slice(&seed_full);
        out.extend_from_slice(&hmac_streebog256(secret, &msg));
        a = hmac_streebog256(secret, &a).to_vec();
    }
    out.truncate(out_len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn rfc7836_hmac_vectors() {
        let key: Vec<u8> = (0u8..32).collect();
        let t = h("0126bdb87800af214341456563780100");
        assert_eq!(
            hex::encode(hmac_streebog256(&key, &t)),
            "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9"
        );
        assert_eq!(
            hex::encode(hmac_streebog512(&key, &t)),
            "a59bab22ecae19c65fbde6e5f4e9f5d8549d31f037f9df9b905500e171923a77\
             3d5f1530f2ed7e964cb2eedc29e9ad2f3afe93b2814f79f5000ffc0366c251e6"
        );
    }

    #[test]
    fn rfc7836_kdf_vectors() {
        let k: Vec<u8> = (0u8..32).collect();
        let label = h("26bdb878");
        let seed = h("af21434145656378");
        assert_eq!(
            hex::encode(kdf_gost_256(&k, &label, &seed)),
            "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9"
        );
        // KDF_TREE with L=512, R=1 (RFC 7836 B.10)
        let tree = kdf_tree_256(&k, &label, &seed, 1, 512);
        assert_eq!(
            hex::encode(&tree[..32]),
            "22b6837845c6bef65ea71672b265831086d3c76aebe6dae91cad51d83f79d16b"
        );
        assert_eq!(
            hex::encode(&tree[32..]),
            "074c9330599d7f8d712fca54392f4ddde93751206b3584c8f43f9e6dc51531f9"
        );
    }

    #[test]
    fn rfc9337_pbkdf2_vectors() {
        // RFC 9337 Appendix A, HMAC-Streebog-512 (PRF used by PBES2)
        let dk = pbkdf2_hmac_streebog512(b"password", b"salt", 1, 64);
        assert_eq!(
            hex::encode(dk),
            "64770af7f748c3b1c9ac831dbcfd85c26111b30a8a657ddc3056b80ca73e040d\
             2854fd36811f6d825cc4ab66ec0a68a490a9e5cf5156b3a2b7eecddbf9a16b47"
        );
        let dk = pbkdf2_hmac_streebog512(b"password", b"salt", 2, 64);
        assert_eq!(
            hex::encode(dk),
            "5a585bafdfbb6e8830d6d68aa3b43ac00d2e4aebce01c9b31c2caed56f0236d4\
             d34b2b8fbd2c4e89d54d46f50e47d45bbac301571743119e8d3c42ba66d348de"
        );
        // c=4096 vector from RFC 9337 (verified; kept out of the default test
        // run because 4096 iterations are slow in an unoptimized debug build):
        // e52deb9a2d2aaff4e2ac9d47a41f34c20376591c67807f0477e32549dc341bc7
        // 867c09841b6d58e29d0347c996301d55df0d34e47cf68f4e3c2cdaf1d9ab86c3
        // HMAC-Streebog-256 variant shares the PBKDF2 code path.
        let dk256 = pbkdf2_hmac_streebog256(b"password", b"salt", 1, 64);
        assert_eq!(dk256.len(), 64);
        assert_ne!(&dk256[..32], &pbkdf2_hmac_streebog512(b"password", b"salt", 1, 64)[..32]);
    }
}
