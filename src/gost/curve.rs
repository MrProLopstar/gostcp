//! Elliptic curves of GOST R 34.10-2012 (TC26 parameter sets).
//!
//! Both supported curves are short Weierstrass curves `y^2 = x^3 + a*x + b`
//! with `a = p - 3`.
//!
//! Field scalar multiplication uses a fixed-width constant-time backend:
//! 8x64-bit limbs, Montgomery multiplication/reduction, branchless Jacobian
//! point addition/doubling and a uniform double-and-add-always ladder with a
//! fixed iteration count. `BigUint` is used only at the API boundary and for
//! public (non-secret) parsing/conversion helpers.

use num_bigint::{BigInt, BigUint};
use num_traits::{One, Zero};

pub const OID_PARAM_256_A: &str = "1.2.643.7.1.2.1.1.1";
pub const OID_PARAM_256_B_2012: &str = "1.2.643.7.1.2.1.1.2";
pub const OID_PARAM_256_C_2012: &str = "1.2.643.7.1.2.1.1.3";
pub const OID_PARAM_256_D_2012: &str = "1.2.643.7.1.2.1.1.4";
/// CryptoPro-A parameter set: the legacy Weierstrass form of a 256-bit curve
/// that CryptoPro CSP uses for 256-bit 2012 keys in X.509/PKCS#8.
pub const OID_PARAM_256_CRYPTOPRO_A: &str = "1.2.643.2.2.35.1";
pub const OID_PARAM_256_CRYPTOPRO_B: &str = "1.2.643.2.2.35.2";
pub const OID_PARAM_256_CRYPTOPRO_C: &str = "1.2.643.2.2.35.3";
pub const OID_PARAM_256_CRYPTOPRO_XCH_A: &str = "1.2.643.2.2.36.0";
pub const OID_PARAM_512_A: &str = "1.2.643.7.1.2.1.2.1";
pub const OID_PARAM_512_B: &str = "1.2.643.7.1.2.1.2.2";
pub const OID_PARAM_512_C: &str = "1.2.643.7.1.2.1.2.3";

pub const OID_KEY_256: &str = "1.2.643.7.1.1.1.1";
pub const OID_KEY_512: &str = "1.2.643.7.1.1.1.2";
pub const OID_SIG_256: &str = "1.2.643.7.1.1.3.2";
pub const OID_SIG_512: &str = "1.2.643.7.1.1.3.3";
/// id-GostR3410-2001 (legacy GOST R 34.10-2001 public key algorithm).
pub const OID_KEY_2001: &str = "1.2.643.2.2.19";
/// id-GostR3411-94-with-GostR3410-2001 (legacy signature algorithm).
pub const OID_SIG_2001: &str = "1.2.643.2.2.3";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// CryptoPro-A (RFC 4357) 256-bit Weierstrass curve. CryptoPro CSP uses
    /// this curve (with the CryptoPro-A parameter OID) for 256-bit
    /// GOST R 34.10-2012 keys in X.509/PKCS#8/CMS.
    P256A,
    /// id-tc26-gost-3410-2012-256-paramSetA: a twisted Edwards curve, here
    /// represented by its birationally equivalent short Weierstrass form
    /// (a != p-3, b != 0xA6). Used by TC26 CMS (R 1323565.1.023) and gost-engine.
    P256Ed,
    /// id-tc26-gost-3410-2012-256-paramSetB (CryptoPro-A curve, TC26 OID).
    P256B2012,
    /// id-tc26-gost-3410-2012-256-paramSetC (CryptoPro-B curve, TC26 OID).
    P256C2012,
    /// id-tc26-gost-3410-2012-256-paramSetD (CryptoPro-C curve, TC26 OID).
    P256D2012,
    /// id-tc26-gost-3410-2012-512-paramSetA.
    P512A,
    /// id-tc26-gost-3410-2012-512-paramSetB.
    P512B,
    /// id-tc26-gost-3410-2012-512-paramSetC (twisted Edwards, Weierstrass form).
    P512C,
    /// Legacy GOST R 34.10-2001 key on the CryptoPro-A curve (same curve as
    /// `P256A`, but legacy OIDs and GOST R 34.11-94 digest).
    P256A2001,
    /// Legacy GOST R 34.10-2001 key on the CryptoPro-B curve.
    P256B2001,
    /// Legacy GOST R 34.10-2001 key on the CryptoPro-C curve.
    P256C2001,
}

impl Curve {
    pub const ALL: [Curve; 11] = [
        Curve::P256A,
        Curve::P256Ed,
        Curve::P256B2012,
        Curve::P256C2012,
        Curve::P256D2012,
        Curve::P512A,
        Curve::P512B,
        Curve::P512C,
        Curve::P256A2001,
        Curve::P256B2001,
        Curve::P256C2001,
    ];

    pub fn size(self) -> usize {
        match self {
            Curve::P256A
            | Curve::P256Ed
            | Curve::P256B2012
            | Curve::P256C2012
            | Curve::P256D2012
            | Curve::P256A2001
            | Curve::P256B2001
            | Curve::P256C2001 => 32,
            Curve::P512A | Curve::P512B | Curve::P512C => 64,
        }
    }

    pub fn is_256(self) -> bool {
        self.size() == 32
    }

    pub fn is_2001(self) -> bool {
        matches!(
            self,
            Curve::P256A2001 | Curve::P256B2001 | Curve::P256C2001
        )
    }

    /// CLI name: `256a`, `256ed`, `256b`, `256c`, `256d`, `512a`, `512b`,
    /// `512c`, `256a2001`, `256b2001`, `256c2001`.
    pub fn short_name(self) -> &'static str {
        match self {
            Curve::P256A => "256a",
            Curve::P256Ed => "256ed",
            Curve::P256B2012 => "256b",
            Curve::P256C2012 => "256c",
            Curve::P256D2012 => "256d",
            Curve::P512A => "512a",
            Curve::P512B => "512b",
            Curve::P512C => "512c",
            Curve::P256A2001 => "256a2001",
            Curve::P256B2001 => "256b2001",
            Curve::P256C2001 => "256c2001",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "256a" | "256" | "cryptopro-a" => Some(Curve::P256A),
            "256ed" | "256a-ed" | "tc26-256a" => Some(Curve::P256Ed),
            "256b" | "tc26-256b" => Some(Curve::P256B2012),
            "256c" | "tc26-256c" => Some(Curve::P256C2012),
            "256d" | "tc26-256d" => Some(Curve::P256D2012),
            "512a" | "512" => Some(Curve::P512A),
            "512b" => Some(Curve::P512B),
            "512c" => Some(Curve::P512C),
            "256a2001" | "2001" | "256-2001" | "256-2001a" | "gost2001" => {
                Some(Curve::P256A2001)
            }
            "256b2001" | "2001b" => Some(Curve::P256B2001),
            "256c2001" | "2001c" => Some(Curve::P256C2001),
            _ => None,
        }
    }

    /// OID written into SPKI / PKCS#8.
    pub fn param_oid(self) -> &'static str {
        match self {
            Curve::P256A | Curve::P256A2001 => OID_PARAM_256_CRYPTOPRO_A,
            Curve::P256Ed => OID_PARAM_256_A,
            Curve::P256B2012 => OID_PARAM_256_B_2012,
            Curve::P256C2012 => OID_PARAM_256_C_2012,
            Curve::P256D2012 => OID_PARAM_256_D_2012,
            Curve::P512A => OID_PARAM_512_A,
            Curve::P512B => OID_PARAM_512_B,
            Curve::P512C => OID_PARAM_512_C,
            Curve::P256B2001 => OID_PARAM_256_CRYPTOPRO_B,
            Curve::P256C2001 => OID_PARAM_256_CRYPTOPRO_C,
        }
    }

    /// Canonical TC26 parameter set OID (for display).
    pub fn tc26_param_oid(self) -> &'static str {
        match self {
            Curve::P256A | Curve::P256Ed => OID_PARAM_256_A,
            other => other.param_oid(),
        }
    }

    /// Hash algorithm bound to the key/signature for this curve.
    pub fn hash_alg(self) -> super::hash::HashAlg {
        use super::hash::HashAlg;
        if self.is_2001() {
            HashAlg::Gost94
        } else if self.size() == 64 {
            HashAlg::Streebog512
        } else {
            HashAlg::Streebog256
        }
    }

    /// OID of the hash parameter written into GOSTKeyParams (SPKI / PKCS#8):
    /// Streebog OID for 2012 keys, CryptoPro GOST94 param-set OID for 2001 keys.
    pub fn gost_hash_param_oid(self) -> &'static str {
        if self.is_2001() {
            super::hash::OID_GOST94_CRYPTOPRO_PARAM
        } else {
            self.hash_alg().oid()
        }
    }

    /// Whether GOSTKeyParams includes the optional hash parameter OID.
    /// For TC26 256-bit paramSetB/C/D the hash OID MUST be omitted
    /// (draft-deremin-rfc4491-bis), which CryptoPro CSP enforces.
    pub fn include_hash_param(self) -> bool {
        !matches!(
            self,
            Curve::P256B2012 | Curve::P256C2012 | Curve::P256D2012
        )
    }

    /// DER of GOSTKeyParams ::= SEQUENCE { keyParams, hashParams OPTIONAL }.
    pub fn gost_key_params_der(self) -> Vec<u8> {
        let mut parts = vec![crate::der::oid(self.param_oid())];
        if self.include_hash_param() {
            parts.push(crate::der::oid(self.gost_hash_param_oid()));
        }
        crate::der::seq(&parts)
    }

    pub fn from_param_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_PARAM_256_CRYPTOPRO_A | OID_PARAM_256_CRYPTOPRO_XCH_A => Some(Curve::P256A),
            OID_PARAM_256_A => Some(Curve::P256Ed),
            OID_PARAM_256_B_2012 => Some(Curve::P256B2012),
            OID_PARAM_256_C_2012 | OID_PARAM_256_CRYPTOPRO_B => Some(Curve::P256C2012),
            OID_PARAM_256_D_2012 | OID_PARAM_256_CRYPTOPRO_C => Some(Curve::P256D2012),
            OID_PARAM_512_A => Some(Curve::P512A),
            OID_PARAM_512_B => Some(Curve::P512B),
            OID_PARAM_512_C => Some(Curve::P512C),
            _ => None,
        }
    }

    /// OID of the public key algorithm (SubjectPublicKeyInfo.algorithm).
    pub fn key_oid(self) -> &'static str {
        match self {
            Curve::P512A | Curve::P512B | Curve::P512C => OID_KEY_512,
            c if c.is_2001() => OID_KEY_2001,
            _ => OID_KEY_256,
        }
    }

    /// Resolve curve from key algorithm OID and optional parameter set OID.
    pub fn from_key_and_params(key_oid: &str, param_oid: Option<&str>) -> Option<Curve> {
        match key_oid {
            OID_KEY_256 => match param_oid {
                None | Some(OID_PARAM_256_CRYPTOPRO_A) | Some(OID_PARAM_256_CRYPTOPRO_XCH_A) => {
                    Some(Curve::P256A)
                }
                Some(OID_PARAM_256_A) => Some(Curve::P256Ed),
                Some(OID_PARAM_256_B_2012) => Some(Curve::P256B2012),
                Some(OID_PARAM_256_C_2012) | Some(OID_PARAM_256_CRYPTOPRO_B) => {
                    Some(Curve::P256C2012)
                }
                Some(OID_PARAM_256_D_2012) | Some(OID_PARAM_256_CRYPTOPRO_C) => {
                    Some(Curve::P256D2012)
                }
                _ => None,
            },
            OID_KEY_512 => match param_oid {
                None | Some(OID_PARAM_512_A) => Some(Curve::P512A),
                Some(OID_PARAM_512_B) => Some(Curve::P512B),
                Some(OID_PARAM_512_C) => Some(Curve::P512C),
                _ => None,
            },
            OID_KEY_2001 => match param_oid {
                None | Some(OID_PARAM_256_CRYPTOPRO_A) | Some(OID_PARAM_256_CRYPTOPRO_XCH_A) => {
                    Some(Curve::P256A2001)
                }
                Some(OID_PARAM_256_CRYPTOPRO_B) => Some(Curve::P256B2001),
                Some(OID_PARAM_256_CRYPTOPRO_C) => Some(Curve::P256C2001),
                _ => None,
            },
            _ => None,
        }
    }

    /// OID of the signature-with-digest algorithm (certificate / CMS).
    pub fn sig_oid(self) -> &'static str {
        match self {
            Curve::P512A | Curve::P512B | Curve::P512C => OID_SIG_512,
            c if c.is_2001() => OID_SIG_2001,
            _ => OID_SIG_256,
        }
    }

    /// Whether a CMS signatureAlgorithm OID is acceptable for this curve.
    /// TC26 CMS (R 1323565.1.023) puts the public key algorithm OID there.
    pub fn accepts_sig_oid(self, oid: &str) -> bool {
        oid == self.sig_oid() || oid == self.key_oid()
    }

    pub fn from_sig_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_SIG_256 => Some(Curve::P256A),
            OID_SIG_512 => Some(Curve::P512A),
            OID_SIG_2001 => Some(Curve::P256A2001),
            _ => None,
        }
    }

    pub fn params(self) -> Params {
        match self {
            Curve::P256A | Curve::P256A2001 => Params::p256a(),
            Curve::P256Ed => Params::p256ed(),
            Curve::P256B2012 => Params::p256a(),
            Curve::P256C2012 | Curve::P256B2001 => Params::p256_b(),
            Curve::P256D2012 | Curve::P256C2001 => Params::p256_c(),
            Curve::P512A => Params::p512a(),
            Curve::P512B => Params::p512b(),
            Curve::P512C => Params::p512c(),
        }
    }
}

// ---------------------------------------------------------------------------
// Fixed-width constant-time arithmetic (512-bit capacity, 8 x u64 limbs)
// ---------------------------------------------------------------------------

fn limbs_from_biguint(x: &BigUint) -> [u64; 8] {
    let bytes = x.to_bytes_le();
    assert!(bytes.len() <= 64, "integer exceeds 512 bits");
    let mut out = [0u64; 8];
    for i in 0..8 {
        let mut v = 0u64;
        for j in 0..8 {
            let idx = i * 8 + j;
            if idx < bytes.len() {
                v |= (bytes[idx] as u64) << (j * 8);
            }
        }
        out[i] = v;
    }
    out
}

fn biguint_from_limbs(l: &[u64; 8]) -> BigUint {
    let mut bytes = [0u8; 64];
    for i in 0..8 {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&l[i].to_le_bytes());
    }
    BigUint::from_bytes_le(&bytes)
}

/// Montgomery inverse of an odd u64 modulo 2^64 (Newton iteration).
fn inv64(a: u64) -> u64 {
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    x
}

/// Montgomery context for an odd modulus < 2^512 (R = 2^512).
#[derive(Clone)]
struct MontCtx {
    modulus: BigUint,
    m: [u64; 8],
    n0: u64,
    r2: [u64; 8],
    one: [u64; 8],
    exp: [u64; 8],
}

impl MontCtx {
    fn new(modulus: &BigUint) -> Self {
        let m = limbs_from_biguint(modulus);
        let n0 = inv64(m[0]).wrapping_neg();
        let r = BigUint::one() << 512usize;
        let r_mod = &r % modulus;
        let r2_big = (&r_mod * &r_mod) % modulus;
        let r2 = limbs_from_biguint(&r2_big);
        let one = limbs_from_biguint(&r_mod);
        let exp = limbs_from_biguint(&(modulus - BigUint::from(2u32)));
        MontCtx {
            modulus: modulus.clone(),
            m,
            n0,
            r2,
            one,
            exp,
        }
    }
}

/// Montgomery multiplication: `a * b * R^-1 mod m`. `a` may be any value
/// below R, `b` must be below m; output is fully reduced below m.
/// Fixed loop bounds, no secret-dependent branches.
fn mont_mul(a: &[u64; 8], b: &[u64; 8], ctx: &MontCtx) -> [u64; 8] {
    let mut t = [0u64; 17];
    // Schoolbook product into t[0..16] (17th limb stays zero).
    for i in 0..8 {
        let mut carry: u128 = 0;
        for j in 0..8 {
            let cur = t[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        t[i + 8] = carry as u64;
    }
    // Montgomery reduction (SOS): for each limb, add q*m*2^(64i) so that
    // t[i] becomes zero, propagating carries to the fixed top limb.
    for i in 0..8 {
        let q = t[i].wrapping_mul(ctx.n0);
        let mut carry: u128 = 0;
        for j in 0..8 {
            let cur = t[i + j] as u128 + (q as u128) * (ctx.m[j] as u128) + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut c = carry as u64;
        for k in (i + 8)..17 {
            let cur = t[k] as u128 + c as u128;
            t[k] = cur as u64;
            c = (cur >> 64) as u64;
        }
    }
    let mut r = [0u64; 8];
    r.copy_from_slice(&t[8..16]);
    let top = t[16];
    // Conditional subtraction: choose r - m if top != 0 or r >= m.
    let mut diff = [0u64; 8];
    let mut borrow = 0u64;
    for i in 0..8 {
        let (d1, b1) = r[i].overflowing_sub(ctx.m[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    let top_bit = (top | top.wrapping_neg()) >> 63;
    let cond = top_bit | (borrow ^ 1);
    let mask = 0u64.wrapping_sub(cond);
    let mut out = [0u64; 8];
    for i in 0..8 {
        out[i] = (r[i] & !mask) | (diff[i] & mask);
    }
    out
}

/// Field element in Montgomery form (value * R mod m), fully reduced.
#[derive(Clone, Copy)]
struct Fe([u64; 8]);

impl Fe {
    fn zero() -> Self {
        Fe([0u64; 8])
    }
}

fn fe_from_biguint(x: &BigUint, ctx: &MontCtx) -> Fe {
    let bytes = x.to_bytes_le();
    let l = if bytes.len() <= 64 {
        limbs_from_biguint(x)
    } else {
        limbs_from_biguint(&(x % &ctx.modulus))
    };
    Fe(mont_mul(&l, &ctx.r2, ctx))
}

fn fe_to_biguint(a: Fe, ctx: &MontCtx) -> BigUint {
    let one = [1u64, 0, 0, 0, 0, 0, 0, 0];
    let l = mont_mul(&a.0, &one, ctx);
    biguint_from_limbs(&l)
}

fn fe_add(a: Fe, b: Fe, ctx: &MontCtx) -> Fe {
    let mut s = [0u64; 8];
    let mut carry = 0u128;
    for i in 0..8 {
        let cur = a.0[i] as u128 + b.0[i] as u128 + carry;
        s[i] = cur as u64;
        carry = cur >> 64;
    }
    let top = carry as u64;
    let mut diff = [0u64; 8];
    let mut borrow = 0u64;
    for i in 0..8 {
        let (d1, b1) = s[i].overflowing_sub(ctx.m[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    let top_bit = (top | top.wrapping_neg()) >> 63;
    let cond = top_bit | (borrow ^ 1);
    let mask = 0u64.wrapping_sub(cond);
    let mut out = [0u64; 8];
    for i in 0..8 {
        out[i] = (s[i] & !mask) | (diff[i] & mask);
    }
    Fe(out)
}

fn fe_sub(a: Fe, b: Fe, ctx: &MontCtx) -> Fe {
    let mut diff = [0u64; 8];
    let mut borrow = 0u64;
    for i in 0..8 {
        let (d1, b1) = a.0[i].overflowing_sub(b.0[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    let mask = 0u64.wrapping_sub(borrow);
    let mut carry = 0u128;
    for i in 0..8 {
        let cur = diff[i] as u128 + ((ctx.m[i] & mask) as u128) + carry;
        diff[i] = cur as u64;
        carry = cur >> 64;
    }
    Fe(diff)
}

fn fe_mul(a: Fe, b: Fe, ctx: &MontCtx) -> Fe {
    Fe(mont_mul(&a.0, &b.0, ctx))
}

fn fe_sq(a: Fe, ctx: &MontCtx) -> Fe {
    fe_mul(a, a, ctx)
}

fn fe_double(a: Fe, ctx: &MontCtx) -> Fe {
    fe_add(a, a, ctx)
}

fn fe_select(a: Fe, b: Fe, mask: u64) -> Fe {
    let mut out = [0u64; 8];
    for i in 0..8 {
        out[i] = (a.0[i] & !mask) | (b.0[i] & mask);
    }
    Fe(out)
}

fn fe_is_zero_mask(a: Fe) -> u64 {
    let mut acc = 0u64;
    for i in 0..8 {
        acc |= a.0[i];
    }
    let nz = (acc | acc.wrapping_neg()) >> 63;
    0u64.wrapping_sub(nz ^ 1)
}

/// Inversion via Fermat `a^(m-2)` with the fixed public exponent of `ctx`.
fn fe_inv(a: Fe, ctx: &MontCtx) -> Fe {
    let mut result = Fe(ctx.one);
    let mut base = a;
    for i in 0..512 {
        let bit = (ctx.exp[i >> 6] >> (i & 63)) & 1;
        let prod = fe_mul(result, base, ctx);
        let mask = 0u64.wrapping_sub(bit);
        result = fe_select(result, prod, mask);
        base = fe_sq(base, ctx);
    }
    result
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
    mont_p: MontCtx,
    mont_q: MontCtx,
}

fn h(s: &str) -> BigUint {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    BigUint::parse_bytes(clean.as_bytes(), 16).expect("bad hex constant")
}

impl Params {
    pub fn p256a() -> Self {
        // RFC 7836 / TC26 paramSetA in legacy Weierstrass form
        let p = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97");
        let q = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893");
        Params {
            curve: Curve::P256A,
            a: &p - BigUint::from(3u32),
            b: h("A6"),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            p,
            q,
            gx: BigUint::one(),
            gy: h("8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14"),
            size: 32,
        }
    }

    /// CryptoPro-B curve (RFC 4357 param set B, also used by TC26 256-bit
    /// paramSetC and 2001 paramSetB).
    pub fn p256_b() -> Self {
        let p = h("8000000000000000000000000000000000000000000000000000000000000C99");
        let q = h("800000000000000000000000000000015F700CFFF1A624E5E497161BCC8A198F");
        Params {
            curve: Curve::P256C2012,
            p: p.clone(),
            a: h("8000000000000000000000000000000000000000000000000000000000000C96"),
            b: h("3E1AF419A269A5F866A7D3C25C3DF80AE979259373FF2B182F49D4CE7E1BBC8B"),
            q: q.clone(),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            gx: BigUint::one(),
            gy: h("3FA8124359F96680B83D1C3EB2C070E5C545C9858D03ECFB744BF8D717717EFC"),
            size: 32,
        }
    }

    /// CryptoPro-C curve (RFC 4357 param set C, also used by TC26 256-bit
    /// paramSetD and 2001 paramSetC).
    pub fn p256_c() -> Self {
        let p = h("9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B");
        let q = h("9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9");
        Params {
            curve: Curve::P256D2012,
            a: &p - BigUint::from(3u32),
            b: h("805A"),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            p,
            q,
            gx: BigUint::zero(),
            gy: h("41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67"),
            size: 32,
        }
    }

    pub fn p512a() -> Self {
        let p = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7");
        let q = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275");
        Params {
            curve: Curve::P512A,
            a: &p - BigUint::from(3u32),
            b: h("E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265\
                   EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760"),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            p,
            q,
            gx: BigUint::from(3u32),
            gy: h("7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921\
                   DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4"),
            size: 64,
        }
    }

    /// RFC 7836 id-tc26-gost-3410-2012-256-paramSetA in Weierstrass form.
    pub fn p256ed() -> Self {
        let p = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97");
        let q = h("400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67");
        Params {
            curve: Curve::P256Ed,
            p: p.clone(),
            a: h("C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335"),
            b: h("295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513"),
            q: q.clone(),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            gx: h("91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28"),
            gy: h("32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C"),
            size: 32,
        }
    }

    pub fn p512b() -> Self {
        let p = h("8000000000000000000000000000000000000000000000000000000000000000\
                   000000000000000000000000000000000000000000000000000000000000006F");
        let q = h("8000000000000000000000000000000000000000000000000000000000000001\
                   49A1EC142565A545ACFDB77BD9D40CFA8B996712101BEA0EC6346C54374F25BD");
        Params {
            curve: Curve::P512B,
            p: p.clone(),
            a: h("8000000000000000000000000000000000000000000000000000000000000000\
                   000000000000000000000000000000000000000000000000000000000000006C"),
            b: h("687D1B459DC841457E3E06CF6F5E2517B97C7D614AF138BCBF85DC806C4B289F\
                   3E965D2DB1416D217F8B276FAD1AB69C50F78BEE1FA3106EFB8CCBC7C5140116"),
            q: q.clone(),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            gx: BigUint::from(2u32),
            gy: h("1A8F7EDA389B094C2C071E3647A8940F3C123B697578C213BE6DD9E6C8EC7335\
                   DCB228FD1EDF4A39152CBCAAF8C0398828041055F94CEEEC7E21340780FE41BD"),
            size: 64,
        }
    }

    /// RFC 7836 id-tc26-gost-3410-2012-512-paramSetC in Weierstrass form.
    pub fn p512c() -> Self {
        let p = h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7");
        let q = h("3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   C98CDBA46506AB004C33A9FF5147502CC8EDA9E7A769A12694623CEF47F023ED");
        Params {
            curve: Curve::P512C,
            p: p.clone(),
            a: h("DC9203E514A721875485A529D2C722FB187BC8980EB866644DE41C68E1430645\
                   46E861C0E2C9EDD92ADE71F46FCF50FF2AD97F951FDA9F2A2EB6546F39689BD3"),
            b: h("B4C4EE28CEBC6C2C8AC12952CF37F16AC7EFB6A9F69F4B57FFDA2E4F0DE5ADE0\
                   38CBC2FFF719D2C18DE0284B8BFEF3B52B8CC7A5F5BF0A3C8D2319A5312557E1"),
            q: q.clone(),
            mont_p: MontCtx::new(&p),
            mont_q: MontCtx::new(&q),
            gx: h("E2E31EDFC23DE7BDEBE241CE593EF5DE2295B7A9CBAEF021D385F7074CEA043A\
                   A27272A7AE602BF2A7B9033DB9ED3610C6FB85487EAE97AAC5BC7928C1950148"),
            gy: h("F5CE40D95B5EB899ABBCCFF5911CB8577939804D6527378B8C108C3D2090FF9B\
                   E18E2D33E3021ED2EF32D85822423B6304F726AA854BAE07D0396E9A9ADDC40F"),
            size: 64,
        }
    }

    pub fn add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let fa = fe_from_biguint(a, &self.mont_p);
        let fb = fe_from_biguint(b, &self.mont_p);
        fe_to_biguint(fe_add(fa, fb, &self.mont_p), &self.mont_p)
    }

    pub fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let fa = fe_from_biguint(a, &self.mont_p);
        let fb = fe_from_biguint(b, &self.mont_p);
        fe_to_biguint(fe_sub(fa, fb, &self.mont_p), &self.mont_p)
    }

    pub fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let fa = fe_from_biguint(a, &self.mont_p);
        let fb = fe_from_biguint(b, &self.mont_p);
        fe_to_biguint(fe_mul(fa, fb, &self.mont_p), &self.mont_p)
    }

    pub fn sq(&self, a: &BigUint) -> BigUint {
        let fa = fe_from_biguint(a, &self.mont_p);
        fe_to_biguint(fe_sq(fa, &self.mont_p), &self.mont_p)
    }

    pub fn inv(&self, a: &BigUint) -> Option<BigUint> {
        let fa = fe_from_biguint(a, &self.mont_p);
        if fe_is_zero_mask(fa) == u64::MAX {
            return None;
        }
        Some(fe_to_biguint(fe_inv(fa, &self.mont_p), &self.mont_p))
    }

    /// Scalar multiplication modulo the group order `q` (Montgomery, fixed width).
    pub fn q_mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let fa = fe_from_biguint(a, &self.mont_q);
        let fb = fe_from_biguint(b, &self.mont_q);
        fe_to_biguint(fe_mul(fa, fb, &self.mont_q), &self.mont_q)
    }

    /// Scalar addition modulo the group order `q` (fixed width).
    pub fn q_add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let fa = fe_from_biguint(a, &self.mont_q);
        let fb = fe_from_biguint(b, &self.mont_q);
        fe_to_biguint(fe_add(fa, fb, &self.mont_q), &self.mont_q)
    }

    /// Scalar inversion modulo `q` via Fermat `a^(q-2)` (fixed width).
    pub fn q_inv(&self, a: &BigUint) -> Option<BigUint> {
        let fa = fe_from_biguint(a, &self.mont_q);
        if fe_is_zero_mask(fa) == u64::MAX {
            return None;
        }
        Some(fe_to_biguint(fe_inv(fa, &self.mont_q), &self.mont_q))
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
        let x2 = prm.sq(&self.x);
        let x3 = prm.mul(&x2, &self.x);
        let ax = prm.mul(&prm.a, &self.x);
        let rhs = prm.add(&prm.add(&x3, &ax), &prm.b);
        prm.sq(&self.y) == rhs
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

#[derive(Clone, Copy)]
struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl Jac {
    fn infinity() -> Self {
        Jac {
            x: Fe::zero(),
            y: Fe::zero(),
            z: Fe::zero(),
        }
    }

    fn from_affine(p: &Point, ctx: &MontCtx) -> Self {
        if p.infinity {
            Jac::infinity()
        } else {
            Jac {
                x: fe_from_biguint(&p.x, ctx),
                y: fe_from_biguint(&p.y, ctx),
                z: Fe(ctx.one),
            }
        }
    }

    fn to_affine(self, ctx: &MontCtx) -> Point {
        let zinv = fe_inv(self.z, ctx);
        let zinv2 = fe_sq(zinv, ctx);
        let zinv3 = fe_mul(zinv2, zinv, ctx);
        let x = fe_mul(self.x, zinv2, ctx);
        let y = fe_mul(self.y, zinv3, ctx);
        let inf_mask = fe_is_zero_mask(self.z);
        let zero = Fe::zero();
        let x = fe_select(x, zero, inf_mask);
        let y = fe_select(y, zero, inf_mask);
        Point {
            x: fe_to_biguint(x, ctx),
            y: fe_to_biguint(y, ctx),
            infinity: inf_mask != 0,
        }
    }
}

fn select_jac(a: Jac, b: Jac, mask: u64) -> Jac {
    Jac {
        x: fe_select(a.x, b.x, mask),
        y: fe_select(a.y, b.y, mask),
        z: fe_select(a.z, b.z, mask),
    }
}

/// Branchless Jacobian doubling (z = 0 represents infinity).
fn jac_double(p: &Jac, ctx: &MontCtx, a_fe: Fe) -> Jac {
    let xx = fe_sq(p.x, ctx);
    let yy = fe_sq(p.y, ctx);
    let yyyy = fe_sq(yy, ctx);
    let zz = fe_sq(p.z, ctx);
    let s = fe_double(fe_double(fe_mul(p.x, yy, ctx), ctx), ctx);
    let three_xx = fe_add(fe_double(xx, ctx), xx, ctx);
    let zzzz = fe_sq(zz, ctx);
    let m = fe_add(three_xx, fe_mul(a_fe, zzzz, ctx), ctx);
    let m2 = fe_sq(m, ctx);
    let x3 = fe_sub(m2, fe_double(s, ctx), ctx);
    let eight_yyyy = fe_double(fe_double(fe_double(yyyy, ctx), ctx), ctx);
    let y3 = fe_sub(
        fe_mul(m, fe_sub(s, x3, ctx), ctx),
        eight_yyyy,
        ctx,
    );
    let z3 = fe_double(fe_mul(p.y, p.z, ctx), ctx);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Branchless complete Jacobian addition: handles infinity and P == Q by
/// computing the generic sum and the doubling and selecting with masks.
fn jac_add(p: &Jac, q: &Jac, ctx: &MontCtx, a_fe: Fe) -> Jac {
    let z1z1 = fe_sq(p.z, ctx);
    let z2z2 = fe_sq(q.z, ctx);
    let u1 = fe_mul(p.x, z2z2, ctx);
    let u2 = fe_mul(q.x, z1z1, ctx);
    let z1z1z1 = fe_mul(z1z1, p.z, ctx);
    let z2z2z2 = fe_mul(z2z2, q.z, ctx);
    let s1 = fe_mul(p.y, z2z2z2, ctx);
    let s2 = fe_mul(q.y, z1z1z1, ctx);
    let h = fe_sub(u2, u1, ctx);
    let r = fe_sub(s2, s1, ctx);
    let h2 = fe_sq(h, ctx);
    let h3 = fe_mul(h, h2, ctx);
    let u1h2 = fe_mul(u1, h2, ctx);
    let x3 = fe_sub(
        fe_sub(fe_sq(r, ctx), h3, ctx),
        fe_double(u1h2, ctx),
        ctx,
    );
    let y3 = fe_sub(
        fe_mul(r, fe_sub(u1h2, x3, ctx), ctx),
        fe_mul(s1, h3, ctx),
        ctx,
    );
    let z3 = fe_mul(fe_mul(p.z, q.z, ctx), h, ctx);
    let add = Jac {
        x: x3,
        y: y3,
        z: z3,
    };
    let dbl = jac_double(p, ctx, a_fe);
    let same = fe_is_zero_mask(h) & fe_is_zero_mask(r);
    let res = select_jac(add, dbl, same);
    let pinf = fe_is_zero_mask(p.z);
    let qinf = fe_is_zero_mask(q.z);
    let res = select_jac(res, *q, pinf);
    select_jac(res, *p, qinf)
}

/// Scalar multiplication `k * P` using a uniform double-and-add-always ladder
/// with a fixed number of iterations (256 bits for 256-bit curves, 512 bits
/// for 512-bit curves). Every iteration performs one branchless addition and
/// two branchless doublings over fixed-width Montgomery field arithmetic.
pub fn point_mul(k: &BigUint, p: &Point, prm: &Params) -> Point {
    if p.infinity {
        return Point::infinity();
    }
    let ctx = &prm.mont_p;
    let kb = k.to_bytes_le();
    let scalar = if kb.len() <= prm.size {
        limbs_from_biguint(k)
    } else {
        limbs_from_biguint(&(k % &prm.q))
    };
    let bits = prm.size * 8;
    let a_fe = fe_from_biguint(&prm.a, ctx);
    let mut r0 = Jac::infinity();
    let mut r1 = Jac::from_affine(p, ctx);
    for i in (0..bits).rev() {
        let bit = (scalar[i >> 6] >> (i & 63)) & 1;
        let mask = 0u64.wrapping_sub(bit);
        let sum = jac_add(&r0, &r1, ctx, a_fe);
        let d0 = jac_double(&r0, ctx, a_fe);
        let d1 = jac_double(&r1, ctx, a_fe);
        let n0 = select_jac(d0, sum, mask);
        let n1 = select_jac(sum, d1, mask);
        r0 = n0;
        r1 = n1;
    }
    r0.to_affine(ctx)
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
    let ctx = &prm.mont_p;
    let a_fe = fe_from_biguint(&prm.a, ctx);
    let j = jac_add(
        &Jac::from_affine(&a, ctx),
        &Jac::from_affine(&b, ctx),
        ctx,
        a_fe,
    );
    j.to_affine(ctx)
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
        for c in Curve::ALL {
            let prm = c.params();
            let g = prm.generator();
            assert!(g.is_on_curve(&prm), "generator on curve for {:?}", c);
            let qm1 = &prm.q - BigUint::one();
            let last = point_mul(&qm1, &g, &prm);
            assert!(!last.infinity, "(q-1)*G != O for {:?}", c);
            let sum = point_mul_two(&BigUint::one(), &last, &BigUint::one(), &g, &prm);
            assert!(sum.infinity, "q*G = O for {:?}", c);
        }
    }

    #[test]
    fn public_key_bytes_roundtrip() {
        for c in Curve::ALL {
            let prm = c.params();
            let p = generator_mul(&BigUint::from(12345u32), &prm);
            let bytes = p.to_bytes_le(prm.size);
            let p2 = Point::from_bytes_le(&bytes).unwrap();
            assert_eq!(p, p2);
        }
    }

    #[test]
    fn field_ops_match_biguint_all_curves() {
        for c in Curve::ALL {
            let prm = c.params();
            let mut va = BigUint::from(0x1234_5678_9abc_def0u64);
            let mut vb = BigUint::from(0x0fed_cba9_8765_4321u64);
            for i in 0..20u32 {
                va = (&va * &va + BigUint::from(i + 7)) % &prm.p;
                vb = (&vb * &vb + BigUint::from(i + 11)) % &prm.p;
                assert_eq!(prm.add(&va, &vb), (&va + &vb) % &prm.p, "add {:?}", c);
                assert_eq!(
                    prm.sub(&va, &vb),
                    (&va + &prm.p - (&vb % &prm.p)) % &prm.p,
                    "sub {:?}",
                    c
                );
                assert_eq!(prm.mul(&va, &vb), (&va * &vb) % &prm.p, "mul {:?}", c);
                assert_eq!(prm.sq(&va), (&va * &va) % &prm.p, "sq {:?}", c);
            }
            // Inversion and Fermat power.
            let a = (&prm.p - BigUint::from(12345u32)) % &prm.p;
            let inv = prm.inv(&a).unwrap();
            assert_eq!(prm.mul(&a, &inv), BigUint::one(), "inv {:?}", c);
            assert!(prm.inv(&BigUint::zero()).is_none(), "inv zero {:?}", c);
            // Values >= p are reduced correctly.
            let big = &prm.p + BigUint::from(17u32);
            assert_eq!(prm.mul(&big, &a), prm.mul(&BigUint::from(17u32), &a));
            // Scalar arithmetic modulo q.
            let sa = (&prm.q - BigUint::from(3u32)) % &prm.q;
            let sb = (&prm.q - BigUint::from(5u32)) % &prm.q;
            assert_eq!(prm.q_mul(&sa, &sb), (&sa * &sb) % &prm.q, "q_mul {:?}", c);
            assert_eq!(
                prm.q_add(&sa, &sb),
                ((&sa + &sb) % &prm.q),
                "q_add {:?}",
                c
            );
        }
    }

    #[test]
    fn point_mul_edge_cases_all_curves() {
        for c in Curve::ALL {
            let prm = c.params();
            let g = prm.generator();
            assert!(point_mul(&BigUint::zero(), &g, &prm).infinity);
            assert!(point_mul(&prm.q, &g, &prm).infinity);
            let g1 = point_mul(&(&prm.q + BigUint::one()), &g, &prm);
            assert_eq!(g1, g, "q+1 -> G {:?}", c);
            let g2 = point_mul(&BigUint::from(2u32), &g, &prm);
            let sum = point_mul_two(&BigUint::one(), &g, &BigUint::one(), &g, &prm);
            assert_eq!(g2, sum, "2G via add {:?}", c);
            let neg = Point {
                x: g.x.clone(),
                y: (&prm.p - &g.y) % &prm.p,
                infinity: false,
            };
            assert!(
                point_mul_two(&BigUint::one(), &g, &BigUint::one(), &neg, &prm).infinity,
                "G + (-G) = O {:?}",
                c
            );
            let g3 = point_mul(&BigUint::from(3u32), &g, &prm);
            let g2_plus_g = point_mul_two(&BigUint::from(2u32), &g, &BigUint::one(), &g, &prm);
            assert_eq!(g3, g2_plus_g, "3G {:?}", c);
            assert!(point_mul(&BigUint::one(), &Point::infinity(), &prm).infinity);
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
