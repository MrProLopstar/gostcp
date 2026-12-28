//! Elliptic curves of GOST R 34.10-2012 (TC26 parameter sets).
//!
//! Both supported curves are short Weierstrass curves `y^2 = x^3 + a*x + b`
//! with `a = p - 3`.
//!
//! NOTE: arithmetic is implemented over `num-bigint` and is not constant-time.
//! This is fine for a first interoperable release but must be replaced with a
//! constant-time backend before high-assurance use.

use num_bigint::{BigInt, BigUint};
use num_traits::{One, Zero};

pub const OID_PARAM_256_A: &str = "1.2.643.7.1.2.1.1.1";
/// The same 256-bit curve in legacy Weierstrass form (CryptoPro-A param set).
pub const OID_PARAM_256_CRYPTOPRO_A: &str = "1.2.643.2.2.35.1";
pub const OID_PARAM_512_A: &str = "1.2.643.7.1.2.1.2.1";

pub const OID_KEY_256: &str = "1.2.643.7.1.1.1.1";
pub const OID_KEY_512: &str = "1.2.643.7.1.1.1.2";
pub const OID_SIG_256: &str = "1.2.643.7.1.1.3.2";
pub const OID_SIG_512: &str = "1.2.643.7.1.1.3.3";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// id-tc26-gost-3410-2012-256-paramSetA, legacy Weierstrass form
    /// (same curve as CryptoPro-A).
    P256A,
    /// id-tc26-gost-3410-2012-512-paramSetA.
    P512A,
}

impl Curve {
    pub fn size(self) -> usize {
        match self {
            Curve::P256A => 32,
            Curve::P512A => 64,
        }
    }

    /// OID written into SPKI / PKCS#8. For the 256-bit curve we use the
    /// legacy CryptoPro-A parameter set OID, which CryptoPro CSP accepts in
    /// X.509/PKCS#8 for 256-bit 2012 keys (it is the Weierstrass form of the
    /// same curve); `id-tc26-...-paramSetA` is also accepted when parsing.
    pub fn param_oid(self) -> &'static str {
        match self {
            Curve::P256A => OID_PARAM_256_CRYPTOPRO_A,
            Curve::P512A => OID_PARAM_512_A,
        }
    }

    /// Canonical TC26 parameter set OID (for display).
    pub fn tc26_param_oid(self) -> &'static str {
        match self {
            Curve::P256A => OID_PARAM_256_A,
            Curve::P512A => OID_PARAM_512_A,
        }
    }

    pub fn from_param_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_PARAM_256_A | OID_PARAM_256_CRYPTOPRO_A => Some(Curve::P256A),
            OID_PARAM_512_A => Some(Curve::P512A),
            _ => None,
        }
    }

    /// OID of the public key algorithm (SubjectPublicKeyInfo.algorithm).
    pub fn key_oid(self) -> &'static str {
        match self {
            Curve::P256A => OID_KEY_256,
            Curve::P512A => OID_KEY_512,
        }
    }

    /// OID of the signature-with-digest algorithm (certificate / CMS).
    pub fn sig_oid(self) -> &'static str {
        match self {
            Curve::P256A => OID_SIG_256,
            Curve::P512A => OID_SIG_512,
        }
    }

    pub fn from_sig_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_SIG_256 => Some(Curve::P256A),
            OID_SIG_512 => Some(Curve::P512A),
            _ => None,
        }
    }

    pub fn from_key_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_KEY_256 => Some(Curve::P256A),
            OID_KEY_512 => Some(Curve::P512A),
            _ => None,
        }
    }

    pub fn params(self) -> Params {
        match self {
            Curve::P256A => Params::p256a(),
            Curve::P512A => Params::p512a(),
        }
    }
}

/// Curve domain parameters.
pub struct Params {
    pub curve: Curve,
    pub p: BigUint,
    pub a: BigUint,
    pub b: BigUint,
    pub q: BigUint,
    pub gx: BigUint,
    pub gy: BigUint,
    /// coordinate size in bytes
    pub size: usize,
}

fn h(s: &str) -> BigUint {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    BigUint::parse_bytes(clean.as_bytes(), 16).expect("bad hex constant")
}

impl Params {
    pub fn p256a() -> Self {
        // RFC 7836 / TC26 paramSetA in legacy Weierstrass form
        let p = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97");
        Params {
            curve: Curve::P256A,
            a: &p - BigUint::from(3u32),
            b: h("A6"),
            p,
            q: h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893"),
            gx: BigUint::one(),
            gy: h("8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14"),
            size: 32,
        }
    }

    pub fn p512a() -> Self {
        let p = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7");
        Params {
            curve: Curve::P512A,
            a: &p - BigUint::from(3u32),
            b: h("E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265\
                   EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760"),
            p,
            q: h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275"),
            gx: BigUint::from(3u32),
            gy: h("7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921\
                   DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4"),
            size: 64,
        }
    }

    pub fn add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) % &self.p
    }

    pub fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.p - (b % &self.p)) % &self.p
    }

    pub fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.p
    }

    pub fn sq(&self, a: &BigUint) -> BigUint {
        (a * a) % &self.p
    }

    pub fn inv(&self, a: &BigUint) -> Option<BigUint> {
        mod_inv(a, &self.p)
    }

    fn generator(&self) -> Point {
        Point {
            x: self.gx.clone(),
            y: self.gy.clone(),
            infinity: false,
        }
    }
}

/// Affine point on a short Weierstrass curve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Point {
    pub x: BigUint,
    pub y: BigUint,
    pub infinity: bool,
}

impl Point {
    pub fn infinity() -> Self {
        Point {
            x: BigUint::zero(),
            y: BigUint::zero(),
            infinity: true,
        }
    }

    pub fn is_on_curve(&self, prm: &Params) -> bool {
        if self.infinity {
            return true;
        }
        if self.x >= prm.p || self.y >= prm.p {
            return false;
        }
        let lhs = prm.sq(&self.y);
        let rhs = (prm.mul(&prm.sq(&self.x), &self.x) + prm.mul(&prm.a, &self.x) + &prm.b)
            % &prm.p;
        lhs == rhs
    }

    /// x || y, each little-endian, zero-padded to `size` bytes (CryptoPro rules).
    pub fn to_bytes_le(&self, size: usize) -> Vec<u8> {
        let mut out = vec![0u8; size * 2];
        if self.infinity {
            return out;
        }
        let xb = self.x.to_bytes_le();
        let yb = self.y.to_bytes_le();
        out[..xb.len()].copy_from_slice(&xb);
        out[size..size + yb.len()].copy_from_slice(&yb);
        out
    }

    pub fn from_bytes_le(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() % 2 != 0 || bytes.is_empty() {
            return Err("public key: bad length".into());
        }
        let half = bytes.len() / 2;
        let x = BigUint::from_bytes_le(&bytes[..half]);
        let y = BigUint::from_bytes_le(&bytes[half..]);
        Ok(Point {
            x,
            y,
            infinity: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Jacobian coordinates
// ---------------------------------------------------------------------------

struct Jac {
    x: BigUint,
    y: BigUint,
    z: BigUint,
    inf: bool,
}

impl Jac {
    fn infinity() -> Self {
        Jac {
            x: BigUint::zero(),
            y: BigUint::zero(),
            z: BigUint::zero(),
            inf: true,
        }
    }

    fn from_affine(p: &Point) -> Self {
        if p.infinity {
            Jac::infinity()
        } else {
            Jac {
                x: p.x.clone(),
                y: p.y.clone(),
                z: BigUint::one(),
                inf: false,
            }
        }
    }

    fn to_affine(self, prm: &Params) -> Point {
        if self.inf || self.z.is_zero() {
            return Point::infinity();
        }
        let zinv = match prm.inv(&self.z) {
            Some(v) => v,
            None => return Point::infinity(),
        };
        let zinv2 = prm.sq(&zinv);
        let zinv3 = prm.mul(&zinv2, &zinv);
        Point {
            x: prm.mul(&self.x, &zinv2),
            y: prm.mul(&self.y, &zinv3),
            infinity: false,
        }
    }
}

fn jac_double(p: &Jac, prm: &Params) -> Jac {
    if p.inf || p.y.is_zero() {
        return Jac::infinity();
    }
    let xx = prm.sq(&p.x);
    let yy = prm.sq(&p.y);
    let yyyy = prm.sq(&yy);
    let zz = prm.sq(&p.z);
    let s = prm.mul(&prm.mul(&p.x, &yy), &BigUint::from(4u32));
    // M = 3*XX + a*ZZ^2
    let three_xx = prm.mul(&xx, &BigUint::from(3u32));
    let zzzz = prm.sq(&zz);
    let m = prm.add(&three_xx, &prm.mul(&prm.a, &zzzz));
    let m2 = prm.sq(&m);
    let two_s = prm.mul(&s, &BigUint::from(2u32));
    let x3 = prm.sub(&m2, &two_s);
    let eight_yyyy = prm.mul(&yyyy, &BigUint::from(8u32));
    let y3 = prm.sub(&prm.mul(&m, &prm.sub(&s, &x3)), &eight_yyyy);
    let z3 = prm.mul(&prm.mul(&p.y, &p.z), &BigUint::from(2u32));
    Jac {
        x: x3,
        y: y3,
        z: z3,
        inf: false,
    }
}

fn jac_add(p: &Jac, q: &Jac, prm: &Params) -> Jac {
    if p.inf {
        return Jac {
            x: q.x.clone(),
            y: q.y.clone(),
            z: q.z.clone(),
            inf: q.inf,
        };
    }
    if q.inf {
        return Jac {
            x: p.x.clone(),
            y: p.y.clone(),
            z: p.z.clone(),
            inf: p.inf,
        };
    }
    let z1z1 = prm.sq(&p.z);
    let z2z2 = prm.sq(&q.z);
    let u1 = prm.mul(&p.x, &z2z2);
    let u2 = prm.mul(&q.x, &z1z1);
    let z1z1z1 = prm.mul(&z1z1, &p.z);
    let z2z2z2 = prm.mul(&z2z2, &q.z);
    let s1 = prm.mul(&p.y, &z2z2z2);
    let s2 = prm.mul(&q.y, &z1z1z1);
    if u1 == u2 {
        if s1 == s2 {
            return jac_double(p, prm);
        }
        return Jac::infinity();
    }
    let hh = prm.sub(&u2, &u1);
    let r = prm.sub(&s2, &s1);
    let h2 = prm.sq(&hh);
    let h3 = prm.mul(&hh, &h2);
    let u1h2 = prm.mul(&u1, &h2);
    let two_u1h2 = prm.mul(&u1h2, &BigUint::from(2u32));
    let x3 = prm.sub(&prm.sub(&prm.sq(&r), &h3), &two_u1h2);
    let y3 = prm.sub(
        &prm.mul(&r, &prm.sub(&u1h2, &x3)),
        &prm.mul(&s1, &h3),
    );
    let z3 = prm.mul(&prm.mul(&p.z, &q.z), &hh);
    Jac {
        x: x3,
        y: y3,
        z: z3,
        inf: false,
    }
}

/// Scalar multiplication `k * P` (double-and-add). Not constant-time.
pub fn point_mul(k: &BigUint, p: &Point, prm: &Params) -> Point {
    if p.infinity || k.is_zero() {
        return Point::infinity();
    }
    let kq = k % &prm.q;
    let mut acc = Jac::infinity();
    let mut base = Jac::from_affine(p);
    let bits = kq.bits();
    for i in 0..bits {
        if kq.bit(i) {
            acc = jac_add(&acc, &base, prm);
        }
        base = jac_double(&base, prm);
    }
    acc.to_affine(prm)
}

/// `k1 * P1 + k2 * P2`.
pub fn point_mul_two(
    k1: &BigUint,
    p1: &Point,
    k2: &BigUint,
    p2: &Point,
    prm: &Params,
) -> Point {
    let a = point_mul(k1, p1, prm);
    let b = point_mul(k2, p2, prm);
    let j = jac_add(&Jac::from_affine(&a), &Jac::from_affine(&b), prm);
    j.to_affine(prm)
}

pub fn generator_mul(k: &BigUint, prm: &Params) -> Point {
    point_mul(k, &prm.generator(), prm)
}

/// Modular inverse via extended Euclid. Returns `None` if not invertible.
pub fn mod_inv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let a = a % m;
    if a.is_zero() {
        return None;
    }
    let mut t = BigInt::zero();
    let mut newt = BigInt::one();
    let mut r = BigInt::from(m.clone());
    let mut newr = BigInt::from(a);

    while !newr.is_zero() {
        let q = &r / &newr;
        let tmp_t = &t - &q * &newt;
        t = newt;
        newt = tmp_t;
        let tmp_r = &r - &q * &newr;
        r = newr;
        newr = tmp_r;
    }
    if r != BigInt::one() {
        return None;
    }
    if t < BigInt::zero() {
        t += BigInt::from(m.clone());
    }
    t.to_biguint()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_on_curve_and_has_right_order() {
        for c in [Curve::P256A, Curve::P512A] {
            let prm = c.params();
            let g = prm.generator();
            assert!(g.is_on_curve(&prm), "generator on curve for {:?}", c);
            assert!(point_mul(&prm.q, &g, &prm).infinity, "order*q = O for {:?}", c);
        }
    }

    #[test]
    fn public_key_bytes_roundtrip() {
        for c in [Curve::P256A, Curve::P512A] {
            let prm = c.params();
            let p = generator_mul(&BigUint::from(12345u32), &prm);
            let bytes = p.to_bytes_le(prm.size);
            let p2 = Point::from_bytes_le(&bytes).unwrap();
            assert_eq!(p, p2);
        }
    }

    #[test]
    fn mul_matches_repeated_add() {
        let prm = Curve::P256A.params();
        let g = prm.generator();
        let mut sum = Point::infinity();
        for i in 1..=20u32 {
            sum = point_mul_two(&BigUint::one(), &g, &BigUint::one(), &sum, &prm);
            let direct = generator_mul(&BigUint::from(i), &prm);
            assert_eq!(sum, direct);
        }
    }
}
