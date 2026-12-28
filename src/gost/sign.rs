//! GOST R 34.10-2012 digital signature.
//!
//! Encoding follows CryptoPro / gost-engine conventions:
//! * private key: little-endian scalar, `size` bytes;
//! * public key: `x_le || y_le`, `2*size` bytes;
//! * signature: `s_be || r_be`, `2*size` bytes;
//! * digest is interpreted as a little-endian integer.

use super::curve::{generator_mul, mod_inv, point_mul_two, Curve, Params, Point};
use num_bigint::BigUint;
use num_traits::{One, Zero};

pub fn int_to_be_padded(n: &BigUint, size: usize) -> Vec<u8> {
    let b = n.to_bytes_be();
    let mut out = vec![0u8; size];
    if b.len() <= size {
        out[size - b.len()..].copy_from_slice(&b);
    } else {
        out.copy_from_slice(&b[b.len() - size..]);
    }
    out
}

pub fn int_to_le_padded(n: &BigUint, size: usize) -> Vec<u8> {
    let b = n.to_bytes_le();
    let mut out = vec![0u8; size];
    let take = b.len().min(size);
    out[..take].copy_from_slice(&b[..take]);
    out
}

fn random_scalar(q: &BigUint) -> Result<BigUint, String> {
    let nbytes = ((q.bits() + 7) / 8) as usize + 16;
    let range = q - BigUint::one();
    loop {
        let mut buf = vec![0u8; nbytes];
        getrandom::fill(&mut buf).map_err(|e| format!("RNG error: {}", e))?;
        let x = BigUint::from_bytes_le(&buf) % &range + BigUint::one();
        if x < *q {
            return Ok(x);
        }
    }
}

#[derive(Clone, Debug)]
pub struct PrivateKey {
    pub curve: Curve,
    pub d: BigUint,
}

impl PrivateKey {
    pub fn generate(curve: Curve) -> Result<Self, String> {
        let prm = curve.params();
        let d = random_scalar(&prm.q)?;
        Ok(PrivateKey { curve, d })
    }

    /// Parse little-endian private scalar (`size` bytes, CryptoPro layout).
    pub fn from_bytes_le(curve: Curve, bytes: &[u8]) -> Result<Self, String> {
        let prm = curve.params();
        if bytes.len() != prm.size {
            return Err(format!(
                "private key: expected {} bytes, got {}",
                prm.size,
                bytes.len()
            ));
        }
        let d = BigUint::from_bytes_le(bytes);
        if d.is_zero() || d >= prm.q {
            return Err("private key: scalar out of range".into());
        }
        Ok(PrivateKey { curve, d })
    }

    pub fn to_bytes_le(&self) -> Vec<u8> {
        int_to_le_padded(&self.d, self.curve.size())
    }

    pub fn public_key(&self) -> PublicKey {
        let prm = self.curve.params();
        PublicKey {
            curve: self.curve,
            point: generator_mul(&self.d, &prm),
        }
    }

    /// Sign a digest produced by the matching Streebog variant.
    /// Returns `s_be || r_be`.
    pub fn sign_digest(&self, digest: &[u8]) -> Result<Vec<u8>, String> {
        let prm = self.curve.params();
        if digest.len() != prm.size {
            return Err(format!(
                "digest size {} does not match curve size {}",
                digest.len(),
                prm.size
            ));
        }
        let mut e = BigUint::from_bytes_le(digest) % &prm.q;
        if e.is_zero() {
            e = BigUint::one();
        }
        loop {
            let k = random_scalar(&prm.q)?;
            let c = generator_mul(&k, &prm);
            if c.infinity {
                continue;
            }
            let r = &c.x % &prm.q;
            if r.is_zero() {
                continue;
            }
            let s = (&r * &self.d + &k * &e) % &prm.q;
            if s.is_zero() {
                continue;
            }
            let size = prm.size;
            let mut sig = Vec::with_capacity(size * 2);
            sig.extend_from_slice(&int_to_be_padded(&s, size));
            sig.extend_from_slice(&int_to_be_padded(&r, size));
            return Ok(sig);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub curve: Curve,
    pub point: Point,
}

impl PublicKey {
    /// Parse CryptoPro layout `x_le || y_le`, validating curve membership.
    pub fn from_bytes_le(curve: Curve, bytes: &[u8]) -> Result<Self, String> {
        let prm = curve.params();
        if bytes.len() != prm.size * 2 {
            return Err(format!(
                "public key: expected {} bytes, got {}",
                prm.size * 2,
                bytes.len()
            ));
        }
        let point = Point::from_bytes_le(bytes)?;
        if point.infinity || !point.is_on_curve(&prm) {
            return Err("public key: point is not on curve".into());
        }
        if !point_mul_two(&prm.q, &point, &BigUint::zero(), &point, &prm).infinity {
            return Err("public key: point is not in the prime-order subgroup".into());
        }
        Ok(PublicKey { curve, point })
    }

    pub fn to_bytes_le(&self) -> Vec<u8> {
        self.point.to_bytes_le(self.curve.size())
    }

    /// Verify `s_be || r_be` against a digest.
    pub fn verify_digest(&self, digest: &[u8], sig: &[u8]) -> Result<bool, String> {
        let prm: Params = self.curve.params();
        let size = prm.size;
        if digest.len() != size {
            return Err("digest size does not match curve".into());
        }
        if sig.len() != size * 2 {
            return Err("signature: bad length".into());
        }
        let s = BigUint::from_bytes_be(&sig[..size]);
        let r = BigUint::from_bytes_be(&sig[size..]);
        if s.is_zero() || r.is_zero() || s >= prm.q || r >= prm.q {
            return Ok(false);
        }
        let mut e = BigUint::from_bytes_le(digest) % &prm.q;
        if e.is_zero() {
            e = BigUint::one();
        }
        let v = match mod_inv(&e, &prm.q) {
            Some(v) => v,
            None => return Ok(false),
        };
        let z1 = (&s * &v) % &prm.q;
        let z2 = ((&prm.q - &r) * &v) % &prm.q;
        let g = Point {
            x: prm.gx.clone(),
            y: prm.gy.clone(),
            infinity: false,
        };
        let c = point_mul_two(&z1, &g, &z2, &self.point, &prm);
        if c.infinity {
            return Ok(false);
        }
        let rr = &c.x % &prm.q;
        Ok(rr == r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::hash::HashAlg;

    #[test]
    fn sign_verify_roundtrip() {
        for curve in [Curve::P256A, Curve::P512A] {
            let key = PrivateKey::generate(curve).unwrap();
            let pubk = key.public_key();
            let hash = match curve {
                Curve::P256A => HashAlg::Streebog256,
                Curve::P512A => HashAlg::Streebog512,
            };
            let digest = hash.digest(b"hello gost");
            let sig = key.sign_digest(&digest).unwrap();
            assert_eq!(sig.len(), curve.size() * 2);
            assert!(pubk.verify_digest(&digest, &sig).unwrap());
            let mut bad = digest.clone();
            bad[0] ^= 1;
            assert!(!pubk.verify_digest(&bad, &sig).unwrap());
        }
    }

    #[test]
    fn public_key_roundtrip() {
        let key = PrivateKey::generate(Curve::P256A).unwrap();
        let pubk = key.public_key();
        let bytes = pubk.to_bytes_le();
        let pubk2 = PublicKey::from_bytes_le(Curve::P256A, &bytes).unwrap();
        assert_eq!(pubk, pubk2);
    }
}
