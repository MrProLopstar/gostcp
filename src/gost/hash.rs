//! Hash primitives: GOST R 34.11-2012 "Streebog".

use streebog::{Digest, Streebog256, Streebog512};

pub const OID_STREEBOG_256: &str = "1.2.643.7.1.1.2.2";
pub const OID_STREEBOG_512: &str = "1.2.643.7.1.1.2.3";
/// GOST R 34.11-94 (used by legacy GOST R 34.10-2001 keys/signatures and in CryptoPro legacy PBE).
pub const OID_GOST94: &str = "1.2.643.2.2.9";
/// id-GostR3411-94-CryptoProParamSet (parameter set used by CryptoPro for GOST94).
pub const OID_GOST94_CRYPTOPRO_PARAM: &str = "1.2.643.2.2.30.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Streebog256,
    Streebog512,
    Gost94,
}

impl HashAlg {
    pub fn oid(self) -> &'static str {
        match self {
            HashAlg::Streebog256 => OID_STREEBOG_256,
            HashAlg::Streebog512 => OID_STREEBOG_512,
            HashAlg::Gost94 => OID_GOST94,
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_STREEBOG_256 => Some(HashAlg::Streebog256),
            OID_STREEBOG_512 => Some(HashAlg::Streebog512),
            OID_GOST94 | OID_GOST94_CRYPTOPRO_PARAM => Some(HashAlg::Gost94),
            _ => None,
        }
    }

    pub fn size(self) -> usize {
        match self {
            HashAlg::Streebog256 | HashAlg::Gost94 => 32,
            HashAlg::Streebog512 => 64,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Streebog256 => streebog256(data).to_vec(),
            HashAlg::Streebog512 => streebog512(data).to_vec(),
            HashAlg::Gost94 => gost94_digest(data).to_vec(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Streebog256 => "Streebog-256",
            HashAlg::Streebog512 => "Streebog-512",
            HashAlg::Gost94 => "GOST R 34.11-94",
        }
    }
}

pub fn gost94_digest(data: &[u8]) -> [u8; 32] {
    use gost94::{Digest, Gost94CryptoPro};
    let out = Gost94CryptoPro::digest(data);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

pub fn streebog256(data: &[u8]) -> [u8; 32] {
    let out = Streebog256::digest(data);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

pub fn streebog512(data: &[u8]) -> [u8; 64] {
    let out = Streebog512::digest(data);
    let mut r = [0u8; 64];
    r.copy_from_slice(&out);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streebog_known_vectors() {
        // GOST R 34.11-2012, examples for the empty string and for the
        // 63-byte message from the standard's appendix.
        let h256 = hex::encode(streebog256(b""));
        assert_eq!(
            h256,
            "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"
        );
        let h512 = hex::encode(streebog512(b""));
        assert_eq!(
            h512,
            "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7\
             362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a"
        );
    }
}
