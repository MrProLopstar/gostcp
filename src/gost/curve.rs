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

    /// CryptoPro-B curve (RFC 4357 param set B, also used by TC26 256-bit
    /// paramSetC and 2001 paramSetB).
    pub fn p256_b() -> Self {
        Params {
            curve: Curve::P256C2012,
            p: h("8000000000000000000000000000000000000000000000000000000000000C99"),
            a: h("8000000000000000000000000000000000000000000000000000000000000C96"),
            b: h("3E1AF419A269A5F866A7D3C25C3DF80AE979259373FF2B182F49D4CE7E1BBC8B"),
            q: h("800000000000000000000000000000015F700CFFF1A624E5E497161BCC8A198F"),
            gx: BigUint::one(),
            gy: h("3FA8124359F96680B83D1C3EB2C070E5C545C9858D03ECFB744BF8D717717EFC"),
            size: 32,
        }
    }

    /// CryptoPro-C curve (RFC 4357 param set C, also used by TC26 256-bit
    /// paramSetD and 2001 paramSetC).
    pub fn p256_c() -> Self {
        let p = h("9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B");
        Params {
            curve: Curve::P256D2012,
            a: &p - BigUint::from(3u32),
            b: h("805A"),
            p,
            q: h("9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9"),
            gx: BigUint::zero(),
            gy: h("41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67"),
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

    /// RFC 7836 id-tc26-gost-3410-2012-256-paramSetA in Weierstrass form.
    pub fn p256ed() -> Self {
        Params {
            curve: Curve::P256Ed,
            p: h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97"),
            a: h("C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335"),
            b: h("295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513"),
            q: h("400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67"),
            gx: h("91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28"),
            gy: h("32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C"),
            size: 32,
        }
    }

    pub fn p512b() -> Self {
        Params {
            curve: Curve::P512B,
            p: h("8000000000000000000000000000000000000000000000000000000000000000\
                   000000000000000000000000000000000000000000000000000000000000006F"),
            a: h("8000000000000000000000000000000000000000000000000000000000000000\
                   000000000000000000000000000000000000000000000000000000000000006C"),
            b: h("687D1B459DC841457E3E06CF6F5E2517B97C7D614AF138BCBF85DC806C4B289F\
                   3E965D2DB1416D217F8B276FAD1AB69C50F78BEE1FA3106EFB8CCBC7C5140116"),
            q: h("8000000000000000000000000000000000000000000000000000000000000001\
                   49A1EC142565A545ACFDB77BD9D40CFA8B996712101BEA0EC6346C54374F25BD"),
            gx: BigUint::from(2u32),
            gy: h("1A8F7EDA389B094C2C071E3647A8940F3C123B697578C213BE6DD9E6C8EC7335\
                   DCB228FD1EDF4A39152CBCAAF8C0398828041055F94CEEEC7E21340780FE41BD"),
            size: 64,
        }
    }

    /// RFC 7836 id-tc26-gost-3410-2012-512-paramSetC in Weierstrass form.
    pub fn p512c() -> Self {
        Params {
            curve: Curve::P512C,
            p: h("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7"),
            a: h("DC9203E514A721875485A529D2C722FB187BC8980EB866644DE41C68E1430645\
                   46E861C0E2C9EDD92ADE71F46FCF50FF2AD97F951FDA9F2A2EB6546F39689BD3"),
            b: h("B4C4EE28CEBC6C2C8AC12952CF37F16AC7EFB6A9F69F4B57FFDA2E4F0DE5ADE0\
                   38CBC2FFF719D2C18DE0284B8BFEF3B52B8CC7A5F5BF0A3C8D2319A5312557E1"),
            q: h("3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                   C98CDBA46506AB004C33A9FF5147502CC8EDA9E7A769A12694623CEF47F023ED"),
            gx: h("E2E31EDFC23DE7BDEBE241CE593EF5DE2295B7A9CBAEF021D385F7074CEA043A\
                   A27272A7AE602BF2A7B9033DB9ED3610C6FB85487EAE97AAC5BC7928C1950148"),
            gy: h("F5CE40D95B5EB899ABBCCFF5911CB8577939804D6527378B8C108C3D2090FF9B\
                   E18E2D33E3021ED2EF32D85822423B6304F726AA854BAE07D0396E9A9ADDC40F"),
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
        if a.is_zero() {
            return None;
        }
        // Fermat inversion a^(p-2) mod p: fixed public exponent, no
        // value-dependent Euclid iteration count.
        let exp = &self.p - BigUint::from(2u32);
        Some(pow_mod(&(a % &self.p), &exp, &self.p))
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

/// `a^e mod m` with a fixed public exponent `e` (branch only on public
/// exponent bits).
fn pow_mod(a: &BigUint, e: &BigUint, m: &BigUint) -> BigUint {
    let mut result = BigUint::one();
    let mut base = a % m;
    let bits = e.bits();
    for i in 0..bits {
        if e.bit(i) {
            result = (&result * &base) % m;
        }
        base = (&base * &base) % m;
    }
    result
}

/// Constant-time-ish conditional select between two field elements (fixed
/// byte length, mask-generated XOR).
fn cselect(a: &BigUint, b: &BigUint, bit: bool, len: usize) -> BigUint {
    let ab = a.to_bytes_le();
    let bb = b.to_bytes_le();
    let mask = 0u8.wrapping_sub(bit as u8);
    let mut out = vec![0u8; len];
    for (i, slot) in out.iter_mut().enumerate() {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        *slot = x ^ ((x ^ y) & mask);
    }
    BigUint::from_bytes_le(&out)
}

fn cselect_jac(a: &Jac, b: &Jac, bit: bool, prm: &Params) -> Jac {
    let len = prm.size;
    let inf = (a.inf & !bit) | (b.inf & bit);
    Jac {
        x: cselect(&a.x, &b.x, bit, len),
        y: cselect(&a.y, &b.y, bit, len),
        z: cselect(&a.z, &b.z, bit, len),
        inf,
    }
}

/// Scalar multiplication `k * P` using a uniform double-and-add-always
/// (Montgomery-style) ladder: every scalar bit performs one addition and two
/// doublings, and the result is chosen with a branchless mask select.
/// Field arithmetic itself uses `num-bigint` (not formally constant-time).
pub fn point_mul(k: &BigUint, p: &Point, prm: &Params) -> Point {
    if p.infinity || k.is_zero() {
        return Point::infinity();
    }
    let kq = k % &prm.q;
    if kq.is_zero() {
        return Point::infinity();
    }
    let bits = kq.bits();
    let mut r0 = Jac::infinity();
    let mut r1 = Jac::from_affine(p);
    for i in (0..bits).rev() {
        let bit = kq.bit(i);
        let sum = jac_add(&r0, &r1, prm);
        let dbl0 = jac_double(&r0, prm);
        let dbl1 = jac_double(&r1, prm);
        // bit 0: (R0, R1) = (2*R0, R0+R1); bit 1: (R0+R1, 2*R1)
        let new_r0 = cselect_jac(&dbl0, &sum, bit, prm);
        let new_r1 = cselect_jac(&sum, &dbl1, bit, prm);
        r0 = new_r0;
        r1 = new_r1;
    }
    r0.to_affine(prm)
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
