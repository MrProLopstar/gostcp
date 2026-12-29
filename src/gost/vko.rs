//! VKO GOST R 34.10-2012 key agreement (RFC 7836, section 5.3 / CryptoPro).

use super::curve::point_mul;
use super::hash::{streebog256, streebog512};
use super::sign::{int_to_le_padded, PrivateKey, PublicKey};
use num_bigint::BigUint;
use num_traits::Zero;

/// VKO shared point: `(ukm * priv mod q) * peer_pub`.
pub fn vko_point(
    priv_key: &PrivateKey,
    peer: &PublicKey,
    ukm: &[u8],
) -> Result<super::curve::Point, String> {
    if priv_key.curve != peer.curve {
        return Err("VKO: keys are on different curves".into());
    }
    let prm = priv_key.curve.params();
    let u = BigUint::from_bytes_le(ukm);
    if u.is_zero() {
        return Err("VKO: UKM is zero".into());
    }
    // RFC 7836 section 4.3: K = (m/q * UKM * x mod q) * Y, where m/q is the
    // cofactor.  The Edwards curves (256ed, 512c) have cofactor 4; the other
    // parameter sets used here have cofactor 1.
    let cofactor = match priv_key.curve {
        super::curve::Curve::P256Ed | super::curve::Curve::P512C => 4u32,
        _ => 1u32,
    };
    let k = prm.q_mul(&prm.q_mul(&BigUint::from(cofactor), &u), &priv_key.d);
    let point = point_mul(&k, &peer.point, &prm);
    if point.infinity {
        return Err("VKO: shared point is at infinity".into());
    }
    Ok(point)
}

/// Raw VKO shared secret: `x_le || y_le` of `(ukm * priv mod q) * peer_pub`.
pub fn vko_raw(priv_key: &PrivateKey, peer: &PublicKey, ukm: &[u8]) -> Result<Vec<u8>, String> {
    let prm = priv_key.curve.params();
    let point = vko_point(priv_key, peer, ukm)?;
    let mut secret = Vec::with_capacity(prm.size * 2);
    secret.extend_from_slice(&int_to_le_padded(&point.x, prm.size));
    secret.extend_from_slice(&int_to_le_padded(&point.y, prm.size));
    Ok(secret)
}



/// CryptoPro VKO key: Streebog-256 of the raw shared secret (32 bytes).
/// This is what CryptoPro CMS key transport uses for 2012 keys (both 256- and
/// 512-bit).
pub fn vko_key(priv_key: &PrivateKey, peer: &PublicKey, ukm: &[u8]) -> Result<[u8; 32], String> {
    let raw = vko_raw(priv_key, peer, ukm)?;
    Ok(streebog256(&raw))
}

/// VKO_GOSTR3410_2012_512: Streebog-512 of the raw shared point (64 bytes).
pub fn vko_key_512(priv_key: &PrivateKey, peer: &PublicKey, ukm: &[u8]) -> Result<[u8; 64], String> {
    let raw = vko_raw(priv_key, peer, ukm)?;
    Ok(streebog512(&raw))
}

/// VKO key for the key's curve: Streebog-256 for 2012 keys, GOST R 34.11-94
/// for legacy GOST R 34.10-2001 keys.
pub fn vko_key_for_curve(
    priv_key: &PrivateKey,
    peer: &PublicKey,
    ukm: &[u8],
) -> Result<[u8; 32], String> {
    if priv_key.curve.is_2001() {
        let raw = vko_raw(priv_key, peer, ukm)?;
        Ok(super::hash::gost94_digest(&raw))
    } else {
        vko_key(priv_key, peer, ukm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;

    #[test]
    fn rfc7836_vko_512_vector() {
        // RFC 7836, Appendix B, test 7: VKO with 256-bit output on 512-bit
        // paramSetA keys. The RFC prints scalars/coordinates as little-endian
        // byte strings (reversed relative to the usual big-endian notation).
        use crate::gost::curve::Curve;
        use crate::gost::sign::{PrivateKey, PublicKey};
        let ukm = hex::decode("1d80603c8544c727").unwrap();
        let priv_a = hex::decode(
            "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8\
             c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667",
        )
        .unwrap();
        let pub_b = hex::decode(
            "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5e\
             fca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a651\
             04883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03b\
             b598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79",
        )
        .unwrap();
        let expected = "c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221";
        for priv_le in [true, false] {
            for pk_le in [true, false] {
                let mut pbytes = priv_a.clone();
                if !priv_le {
                    pbytes.reverse();
                }
                let key = PrivateKey::from_bytes_le(Curve::P512A, &pbytes).unwrap();
                let pb = if pk_le {
                    pub_b.clone()
                } else {
                    let mut v = Vec::new();
                    for chunk in pub_b.chunks(64) {
                        let mut c = chunk.to_vec();
                        c.reverse();
                        v.extend_from_slice(&c);
                    }
                    v
                };
                let peer = match PublicKey::from_bytes_le(Curve::P512A, &pb) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let k = vko_key(&key, &peer, &ukm).unwrap();
                println!("priv_le={} pk_le={} -> {}", priv_le, pk_le, hex::encode(k));
                assert_eq!(hex::encode(k), expected);
                return;
            }
        }
        panic!("RFC 7836 VKO vector did not match");
    }

    #[test]
    fn vko_is_symmetric_for_all_curves() {
        let ukm = [1u8, 2, 3, 4, 5, 6, 7, 8];
        for curve in Curve::ALL {
            let alice = PrivateKey::generate(curve).unwrap();
            let bob = PrivateKey::generate(curve).unwrap();
            let k1 = vko_key(&alice, &bob.public_key(), &ukm).unwrap();
            let k2 = vko_key(&bob, &alice.public_key(), &ukm).unwrap();
            assert_eq!(k1, k2, "VKO mismatch on {:?}", curve);
            let mut other_ukm = ukm;
            other_ukm[0] ^= 1;
            let k3 = vko_key(&bob, &alice.public_key(), &other_ukm).unwrap();
            assert_ne!(k1, k3);
        }
    }
}
