//! TLS 1.2 profile with GOST algorithms (RFC 9189).
//!
//! Cipher suites:
//! * `TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC` (0xC100)
//! * `TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC` (0xC101)
//!
//! Handshake uses VKO/KEG (RFC 7836, RFC 9189 section 8.3), KExp15/KImp15
//! (section 8.2) and Streebog-256 PRF (RFC 7836 section 4.2.1.1). Records
//! use TLSTREE key derivation and CTR-ACPKM + OMAC.

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::der;
use crate::gost::curve::Curve;
use crate::gost::hash::streebog256;
use crate::gost::hmac::{kdf_gost_256, kdf_tree_256, prf_tls_gost_256};
use crate::gost::keyexpimp::{kexp15, kimp15, KexpCipher};
use crate::gost::sign::{PrivateKey, PublicKey};
use crate::gost::{kuznyechik, magma, vko};
use crate::x509::{self, Certificate};
use num_bigint::BigUint;
use num_traits::Zero;

const TLS_VERSION: [u8; 2] = [0x03, 0x03];
const MAX_RECORD_PLAINTEXT: usize = 16384;

const RT_CHANGE_CIPHER_SPEC: u8 = 20;
const RT_ALERT: u8 = 21;
const RT_HANDSHAKE: u8 = 22;
const RT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsSuite {
    KuznyechikCtrOmac,
    MagmaCtrOmac,
}

impl TlsSuite {
    pub const ALL: [TlsSuite; 2] = [TlsSuite::KuznyechikCtrOmac, TlsSuite::MagmaCtrOmac];

    pub fn id(self) -> u16 {
        match self {
            TlsSuite::KuznyechikCtrOmac => 0xC100,
            TlsSuite::MagmaCtrOmac => 0xC101,
        }
    }

    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0xC100 => Some(TlsSuite::KuznyechikCtrOmac),
            0xC101 => Some(TlsSuite::MagmaCtrOmac),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            TlsSuite::KuznyechikCtrOmac => "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
            TlsSuite::MagmaCtrOmac => "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
        }
    }

    fn iv_len(self) -> usize {
        match self {
            TlsSuite::KuznyechikCtrOmac => 8,
            TlsSuite::MagmaCtrOmac => 4,
        }
    }

    fn mac_len(self) -> usize {
        match self {
            TlsSuite::KuznyechikCtrOmac => 16,
            TlsSuite::MagmaCtrOmac => 8,
        }
    }

    fn kexp_cipher(self) -> KexpCipher {
        match self {
            TlsSuite::KuznyechikCtrOmac => KexpCipher::Kuznyechik,
            TlsSuite::MagmaCtrOmac => KexpCipher::Magma,
        }
    }

    fn tlstree_consts(self) -> (u64, u64, u64) {
        match self {
            TlsSuite::KuznyechikCtrOmac => (
                0xFFFF_FFFF_0000_0000,
                0xFFFF_FFFF_FFF8_0000,
                0xFFFF_FFFF_FFFF_FFC0,
            ),
            TlsSuite::MagmaCtrOmac => (
                0xFFFF_FFC0_0000_0000,
                0xFFFF_FFFF_FE00_0000,
                0xFFFF_FFFF_FFFF_F000,
            ),
        }
    }

    fn omac(self, key: &[u8; 32], data: &[u8]) -> Vec<u8> {
        match self {
            TlsSuite::KuznyechikCtrOmac => kuznyechik::omac(key, data).to_vec(),
            TlsSuite::MagmaCtrOmac => magma::omac(key, data).to_vec(),
        }
    }

    fn ctr_acpkm(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            TlsSuite::KuznyechikCtrOmac => {
                let iv: [u8; 8] = iv.try_into().expect("kuznyechik IV must be 8 bytes");
                kuznyechik::ctr_acpkm(key, &iv, data)
            }
            TlsSuite::MagmaCtrOmac => {
                let iv: [u8; 4] = iv.try_into().expect("magma IV must be 4 bytes");
                magma::ctr_acpkm(key, &iv, data)
            }
        }
    }
}

/// TLSTREE (RFC 9189 section 8.1): three-level KDF_GOSTR3411_2012_256 tree.
pub fn tlstree(suite: TlsSuite, k_root: &[u8; 32], seq: u64) -> [u8; 32] {
    let (c1, c2, c3) = suite.tlstree_consts();
    let k1 = kdf_gost_256(k_root, b"level1", &(seq & c1).to_be_bytes());
    let k2 = kdf_gost_256(&k1, b"level2", &(seq & c2).to_be_bytes());
    kdf_gost_256(&k2, b"level3", &(seq & c3).to_be_bytes())
}

/// KEG (RFC 9189 section 8.3.1): KEG_256 or KEG_512 depending on curve order.
pub fn keg(priv_key: &PrivateKey, peer: &PublicKey, h: &[u8; 32]) -> Result<[u8; 64], String> {
    if priv_key.curve != peer.curve {
        return Err("TLS: KEG keys are on different curves".into());
    }
    let prm = priv_key.curve.params();
    let bits = prm.q.bits();
    let r = BigUint::from_bytes_be(&h[0..16]);
    // VKO takes UKM as an integer; our helper accepts little-endian bytes.
    let ukm = if r.is_zero() {
        vec![1u8]
    } else {
        r.to_bytes_le()
    };
    if bits > 254 && bits <= 256 {
        let kek = vko::vko_key(priv_key, peer, &ukm)?;
        let out = kdf_tree_256(&kek, b"kdf tree", &h[16..24], 1, 512);
        let mut res = [0u8; 64];
        res.copy_from_slice(&out);
        Ok(res)
    } else if bits > 508 && bits <= 512 {
        vko::vko_key_512(priv_key, peer, &ukm)
    } else {
        Err(format!("TLS: unsupported curve order bit length {}", bits))
    }
}

fn prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    prf_tls_gost_256(secret, label, seed, len)
}

fn random_array<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("RNG error: {}", e))?;
    Ok(b)
}

#[derive(Clone, Debug)]
struct DirectionKeys {
    suite: TlsSuite,
    mac_key: [u8; 32],
    enc_key: [u8; 32],
    iv: Vec<u8>,
}

impl DirectionKeys {
    fn into_state(self) -> RecordState {
        RecordState {
            suite: self.suite,
            mac_key: self.mac_key,
            enc_key: self.enc_key,
            iv: self.iv,
            seq: 0,
        }
    }
}

#[derive(Clone)]
struct RecordState {
    suite: TlsSuite,
    mac_key: [u8; 32],
    enc_key: [u8; 32],
    iv: Vec<u8>,
    seq: u64,
}

fn iv_add_seq(iv: &[u8], seq: u64) -> Vec<u8> {
    let mut acc: u128 = 0;
    for &b in iv {
        acc = (acc << 8) | b as u128;
    }
    let bits = iv.len() * 8;
    let mask: u128 = if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    let v = acc.wrapping_add(seq as u128) & mask;
    let mut out = vec![0u8; iv.len()];
    for i in 0..iv.len() {
        let shift = (iv.len() - 1 - i) * 8;
        out[i] = ((v >> shift) & 0xff) as u8;
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Protect one record using a fresh/updated state (advances `seq`).
fn protect_record(
    state: &mut RecordState,
    content_type: u8,
    fragment: &[u8],
) -> Result<Vec<u8>, String> {
    if fragment.len() > MAX_RECORD_PLAINTEXT {
        return Err("TLS: plaintext fragment exceeds 2^14 bytes".into());
    }
    if state.suite == TlsSuite::MagmaCtrOmac && state.seq > 0xFFFF_FFFF {
        return Err("TLS: Magma CTR-OMAC sequence number limit reached".into());
    }
    let suite = state.suite;
    let seq = state.seq;
    let k_mac = tlstree(suite, &state.mac_key, seq);
    let k_enc = tlstree(suite, &state.enc_key, seq);
    let iv = iv_add_seq(&state.iv, seq);
    let mut mac_input = Vec::with_capacity(13 + fragment.len());
    mac_input.extend_from_slice(&seq.to_be_bytes());
    mac_input.push(content_type);
    mac_input.extend_from_slice(&TLS_VERSION);
    mac_input.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    mac_input.extend_from_slice(fragment);
    let mac = suite.omac(&k_mac, &mac_input);
    let mut plain = Vec::with_capacity(fragment.len() + mac.len());
    plain.extend_from_slice(fragment);
    plain.extend_from_slice(&mac);
    let ct = suite.ctr_acpkm(&k_enc, &iv, &plain);
    let mut rec = Vec::with_capacity(5 + ct.len());
    rec.push(content_type);
    rec.extend_from_slice(&TLS_VERSION);
    rec.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    rec.extend_from_slice(&ct);
    state.seq += 1;
    Ok(rec)
}

/// Unprotect one record fragment (advances `seq` on success).
fn unprotect_record(
    state: &mut RecordState,
    content_type: u8,
    version: [u8; 2],
    fragment: &[u8],
) -> Result<Vec<u8>, String> {
    let suite = state.suite;
    let mac_len = suite.mac_len();
    if fragment.len() < mac_len {
        return Err("TLS: record shorter than MAC".into());
    }
    let pt_len = fragment.len() - mac_len;
    if pt_len > MAX_RECORD_PLAINTEXT {
        return Err("TLS: decrypted fragment exceeds 2^14 bytes".into());
    }
    let seq = state.seq;
    let k_mac = tlstree(suite, &state.mac_key, seq);
    let k_enc = tlstree(suite, &state.enc_key, seq);
    let iv = iv_add_seq(&state.iv, seq);
    let plain = suite.ctr_acpkm(&k_enc, &iv, fragment);
    let (data, mac) = plain.split_at(pt_len);
    let mut mac_input = Vec::with_capacity(13 + data.len());
    mac_input.extend_from_slice(&seq.to_be_bytes());
    mac_input.push(content_type);
    mac_input.extend_from_slice(&version);
    mac_input.extend_from_slice(&(data.len() as u16).to_be_bytes());
    mac_input.extend_from_slice(data);
    let expected = suite.omac(&k_mac, &mac_input);
    if !ct_eq(&expected, mac) {
        return Err("TLS: record MAC verification failed".into());
    }
    state.seq += 1;
    Ok(data.to_vec())
}

fn encode_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    push_u24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn push_u24(out: &mut Vec<u8>, n: usize) {
    out.push(((n >> 16) & 0xff) as u8);
    out.push(((n >> 8) & 0xff) as u8);
    out.push((n & 0xff) as u8);
}

fn read_u24(data: &[u8]) -> usize {
    ((data[0] as usize) << 16) | ((data[1] as usize) << 8) | data[2] as usize
}

struct SliceCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        SliceCursor { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.data.len() {
            return Err("TLS: truncated message".into());
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<usize, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    }
    fn u24(&mut self) -> Result<usize, String> {
        let b = self.take(3)?;
        Ok(read_u24(b))
    }
    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }
}

struct Conn {
    stream: TcpStream,
    write_state: Option<RecordState>,
    read_state: Option<RecordState>,
    hs_buf: Vec<u8>,
}

impl Conn {
    fn new(stream: TcpStream) -> Self {
        Conn {
            stream,
            write_state: None,
            read_state: None,
            hs_buf: Vec::new(),
        }
    }

    fn send_record(&mut self, content_type: u8, data: &[u8]) -> Result<(), String> {
        let rec = match &mut self.write_state {
            Some(state) => protect_record(state, content_type, data)?,
            None => {
                if data.len() > MAX_RECORD_PLAINTEXT {
                    return Err("TLS: plaintext record too large".into());
                }
                let mut r = Vec::with_capacity(5 + data.len());
                r.push(content_type);
                r.extend_from_slice(&TLS_VERSION);
                r.extend_from_slice(&(data.len() as u16).to_be_bytes());
                r.extend_from_slice(data);
                r
            }
        };
        self.stream
            .write_all(&rec)
            .map_err(|e| format!("TLS: write error: {}", e))?;
        self.stream
            .flush()
            .map_err(|e| format!("TLS: flush error: {}", e))
    }

    fn recv_raw_record(&mut self) -> Result<(u8, [u8; 2], Vec<u8>), String> {
        let mut hdr = [0u8; 5];
        self.stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("TLS: read error: {}", e))?;
        if hdr[1] != 3 {
            return Err(format!(
                "TLS: unsupported record version {}.{}",
                hdr[1], hdr[2]
            ));
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > MAX_RECORD_PLAINTEXT + 256 {
            return Err(format!("TLS: record too large ({} bytes)", len));
        }
        let mut payload = vec![0u8; len];
        self.stream
            .read_exact(&mut payload)
            .map_err(|e| format!("TLS: read error: {}", e))?;
        Ok((hdr[0], [hdr[1], hdr[2]], payload))
    }

    fn recv_processed_record(&mut self) -> Result<(u8, Vec<u8>), String> {
        let (ct, ver, payload) = self.recv_raw_record()?;
        if let Some(state) = &mut self.read_state {
            let data = unprotect_record(state, ct, ver, &payload)?;
            Ok((ct, data))
        } else {
            Ok((ct, payload))
        }
    }

    fn send_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<Vec<u8>, String> {
        let raw = encode_handshake(msg_type, body);
        self.send_record(RT_HANDSHAKE, &raw)?;
        Ok(raw)
    }

    fn recv_handshake(&mut self) -> Result<(u8, Vec<u8>, Vec<u8>), String> {
        loop {
            if self.hs_buf.len() >= 4 {
                let len = read_u24(&self.hs_buf[1..4]);
                if self.hs_buf.len() >= 4 + len {
                    let raw: Vec<u8> = self.hs_buf.drain(..4 + len).collect();
                    let msg_type = raw[0];
                    let body = raw[4..].to_vec();
                    return Ok((msg_type, body, raw));
                }
            }
            let (ct, data) = self.recv_processed_record()?;
            match ct {
                RT_HANDSHAKE => self.hs_buf.extend_from_slice(&data),
                RT_ALERT => {
                    return Err(format!("TLS: alert received during handshake: {}", alert_text(&data)))
                }
                _ => {
                    return Err(format!(
                        "TLS: unexpected record type {} during handshake",
                        ct
                    ))
                }
            }
        }
    }

    fn send_alert(&mut self, level: u8, desc: u8) -> Result<(), String> {
        self.send_record(RT_ALERT, &[level, desc])
    }

    fn send_change_cipher_spec(&mut self, keys: DirectionKeys) -> Result<(), String> {
        let rec = [RT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];
        self.stream
            .write_all(&rec)
            .map_err(|e| format!("TLS: write error: {}", e))?;
        self.stream
            .flush()
            .map_err(|e| format!("TLS: flush error: {}", e))?;
        self.write_state = Some(keys.into_state());
        Ok(())
    }

    fn recv_change_cipher_spec(&mut self, keys: DirectionKeys) -> Result<(), String> {
        let (ct, _ver, payload) = self.recv_raw_record()?;
        if ct != RT_CHANGE_CIPHER_SPEC || payload != [1] {
            return Err("TLS: expected ChangeCipherSpec(1)".into());
        }
        self.read_state = Some(keys.into_state());
        Ok(())
    }
}

fn alert_text(data: &[u8]) -> String {
    if data.len() >= 2 {
        format!("level {}, description {}", data[0], data[1])
    } else {
        "malformed alert".into()
    }
}

// ---------------------------------------------------------------------------
// Handshake message encoding / parsing helpers
// ---------------------------------------------------------------------------

fn parse_cert_list(body: &[u8]) -> Result<Vec<Certificate>, String> {
    let mut c = SliceCursor::new(body);
    let total = c.u24()?;
    let list = c.take(total)?;
    let mut pos = 0usize;
    let mut certs = Vec::new();
    while pos < list.len() {
        if list.len() - pos < 3 {
            return Err("TLS: truncated certificate list".into());
        }
        let len = read_u24(&list[pos..pos + 3]);
        pos += 3;
        if list.len() - pos < len {
            return Err("TLS: truncated certificate entry".into());
        }
        certs.push(Certificate::from_der(&list[pos..pos + len])?);
        pos += len;
    }
    Ok(certs)
}

fn encode_cert_list(certs: &[Certificate]) -> Vec<u8> {
    let mut entries = Vec::new();
    for cert in certs {
        push_u24(&mut entries, cert.raw.len());
        entries.extend_from_slice(&cert.raw);
    }
    let mut body = Vec::with_capacity(3 + entries.len());
    push_u24(&mut body, entries.len());
    body.extend_from_slice(&entries);
    body
}

fn parse_hello_extensions(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if data.len() - pos < 4 {
            return Err("TLS: truncated extension".into());
        }
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if data.len() - pos < len {
            return Err("TLS: truncated extension data".into());
        }
        out.push((ext_type, data[pos..pos + len].to_vec()));
        pos += len;
    }
    Ok(out)
}

fn parse_client_hello(body: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u16>, Vec<(u16, Vec<u8>)>), String> {
    let mut c = SliceCursor::new(body);
    let ver = c.take(2)?;
    if ver != [3, 3] {
        return Err(format!(
            "TLS: client version {}.{} is not TLS 1.2",
            ver[0], ver[1]
        ));
    }
    let random = c.take(32)?.to_vec();
    let sid_len = c.u8()? as usize;
    if sid_len > 32 {
        return Err("TLS: session_id too long".into());
    }
    let session_id = c.take(sid_len)?.to_vec();
    let suites_len = c.u16()?;
    if suites_len % 2 != 0 {
        return Err("TLS: bad cipher_suites length".into());
    }
    let suites_raw = c.take(suites_len)?;
    let mut suites = Vec::new();
    for pair in suites_raw.chunks(2) {
        suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    let comp_len = c.u8()? as usize;
    let comp = c.take(comp_len)?;
    if !comp.contains(&0) {
        return Err("TLS: client does not offer null compression".into());
    }
    let mut extensions = Vec::new();
    if c.rest().len() >= 2 {
        let ext_len = c.u16()?;
        extensions = parse_hello_extensions(c.take(ext_len)?)?;
    }
    Ok((random, session_id, suites, extensions))
}

fn encode_server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    suite: TlsSuite,
    ems: bool,
    renegotiation: bool,
) -> Vec<u8> {
    let mut ext = Vec::new();
    if renegotiation {
        ext.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
        ext.extend_from_slice(&1u16.to_be_bytes());
        ext.push(0x00);
    }
    if ems {
        ext.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut body = Vec::new();
    body.extend_from_slice(&TLS_VERSION);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0); // null compression
    if !ext.is_empty() {
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
    }
    body
}

fn parse_server_hello(
    body: &[u8],
    offered: &[TlsSuite],
) -> Result<(Vec<u8>, TlsSuite, bool), String> {
    let mut c = SliceCursor::new(body);
    let ver = c.take(2)?;
    if ver != [3, 3] {
        return Err(format!(
            "TLS: server version {}.{} is not TLS 1.2",
            ver[0], ver[1]
        ));
    }
    let random = c.take(32)?.to_vec();
    let sid_len = c.u8()? as usize;
    if sid_len > 32 {
        return Err("TLS: session_id too long".into());
    }
    let _sid = c.take(sid_len)?;
    let suite_id = c.u16()? as u16;
    let suite = TlsSuite::from_id(suite_id)
        .ok_or_else(|| format!("TLS: server chose unsupported cipher suite 0x{:04x}", suite_id))?;
    if !offered.contains(&suite) {
        return Err("TLS: server chose a cipher suite that was not offered".into());
    }
    if c.u8()? != 0 {
        return Err("TLS: server chose non-null compression".into());
    }
    let mut ems = false;
    if c.rest().len() >= 2 {
        let ext_len = c.u16()?;
        for (ext_type, data) in parse_hello_extensions(c.take(ext_len)?)? {
            if ext_type == EXT_EXTENDED_MASTER_SECRET {
                if !data.is_empty() {
                    return Err("TLS: malformed extended_master_secret extension".into());
                }
                ems = true;
            }
        }
    }
    Ok((random, suite, ems))
}

fn parse_certificate_request(body: &[u8]) -> Result<(), String> {
    let mut c = SliceCursor::new(body);
    let types_len = c.u8()? as usize;
    let _types = c.take(types_len)?;
    let sig_len = c.u16()?;
    let _sigs = c.take(sig_len)?;
    let ca_len = c.u16()?;
    let _cas = c.take(ca_len)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Handshake transcript helpers
// ---------------------------------------------------------------------------

fn compute_master_secret(
    pms: &[u8; 32],
    ems: bool,
    transcript: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> [u8; 48] {
    let out = if ems {
        let session_hash = streebog256(transcript);
        prf(pms, b"extended master secret", &session_hash, 48)
    } else {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(client_random);
        seed.extend_from_slice(server_random);
        prf(pms, b"master secret", &seed, 48)
    };
    let mut ms = [0u8; 48];
    ms.copy_from_slice(&out);
    ms
}

fn expand_keys(
    suite: TlsSuite,
    ms: &[u8; 48],
    client_random: &[u8],
    server_random: &[u8],
) -> (DirectionKeys, DirectionKeys) {
    let iv_len = suite.iv_len();
    let total = 4 * 32 + 2 * iv_len;
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let kb = prf(ms, b"key expansion", &seed, total);
    let mut off = 0usize;
    let take32 = |off: &mut usize| -> [u8; 32] {
        let mut k = [0u8; 32];
        k.copy_from_slice(&kb[*off..*off + 32]);
        *off += 32;
        k
    };
    let client_mac = take32(&mut off);
    let server_mac = take32(&mut off);
    let client_enc = take32(&mut off);
    let server_enc = take32(&mut off);
    let client_iv = kb[off..off + iv_len].to_vec();
    off += iv_len;
    let server_iv = kb[off..off + iv_len].to_vec();
    (
        DirectionKeys {
            suite,
            mac_key: client_mac,
            enc_key: client_enc,
            iv: client_iv,
        },
        DirectionKeys {
            suite,
            mac_key: server_mac,
            enc_key: server_enc,
            iv: server_iv,
        },
    )
}

fn finished_verify_data(ms: &[u8; 48], label: &[u8], transcript: &[u8]) -> [u8; 32] {
    let h = streebog256(transcript);
    let out = prf(ms, label, &h, 32);
    let mut v = [0u8; 32];
    v.copy_from_slice(&out);
    v
}

// ---------------------------------------------------------------------------
// GOST key transport (ClientKeyExchange)
// ---------------------------------------------------------------------------

fn make_client_key_exchange(
    server_pub: &PublicKey,
    h: &[u8; 32],
    pms: &[u8; 32],
    suite: TlsSuite,
) -> Result<Vec<u8>, String> {
    let eph = PrivateKey::generate(server_pub.curve)?;
    let keg = keg(&eph, server_pub, h)?;
    let mut mac = [0u8; 32];
    let mut enc = [0u8; 32];
    mac.copy_from_slice(&keg[0..32]);
    enc.copy_from_slice(&keg[32..64]);
    let iv_len = suite.iv_len();
    let ps_exp = kexp15(
        suite.kexp_cipher(),
        &mac,
        &enc,
        &h[24..24 + iv_len],
        pms,
    );
    let spki = x509::encode_spki(&eph.public_key());
    Ok(der::seq(&[der::octet_string(&ps_exp), spki]))
}

fn parse_client_key_exchange(
    server_key: &PrivateKey,
    h: &[u8; 32],
    suite: TlsSuite,
    body: &[u8],
) -> Result<[u8; 32], String> {
    let tlv = der::parse_one(body).map_err(|e| format!("TLS: bad GostKeyTransport: {}", e))?;
    der::expect(tlv, 0x30, "GostKeyTransport")?;
    let parts = der::children(tlv.content)?;
    if parts.len() < 2 {
        return Err("TLS: GostKeyTransport too short".into());
    }
    der::expect(parts[0], 0x04, "keyExp")?;
    let ps_exp = parts[0].content;
    let spki_tlv = der::parse_one(parts[1].full).map_err(|e| format!("TLS: bad SPKI: {}", e))?;
    der::expect(spki_tlv, 0x30, "SubjectPublicKeyInfo")?;
    let eph_pub = x509::decode_spki_implicit(spki_tlv.content)?;
    if eph_pub.curve != server_key.curve {
        return Err("TLS: ephemeral key curve does not match server key".into());
    }
    let keg = keg(server_key, &eph_pub, h)?;
    let mut mac = [0u8; 32];
    let mut enc = [0u8; 32];
    mac.copy_from_slice(&keg[0..32]);
    enc.copy_from_slice(&keg[32..64]);
    let iv_len = suite.iv_len();
    let pms = kimp15(
        suite.kexp_cipher(),
        &mac,
        &enc,
        &h[24..24 + iv_len],
        ps_exp,
    )
    .map_err(|e| format!("TLS: {}", e))?;
    Ok(pms)
}

// ---------------------------------------------------------------------------
// CertificateVerify signature conversion:
// our `sign_digest` returns s_be || r_be; RFC 9189 uses str_l(r) || str_l(s).
// ---------------------------------------------------------------------------

fn sig_to_wire(sig_cp: &[u8]) -> Result<Vec<u8>, String> {
    if sig_cp.len() % 2 != 0 {
        return Err("TLS: bad signature length".into());
    }
    let l = sig_cp.len() / 2;
    let s_be = &sig_cp[..l];
    let r_be = &sig_cp[l..];
    let mut out = Vec::with_capacity(sig_cp.len());
    out.extend(r_be.iter().rev());
    out.extend(s_be.iter().rev());
    Ok(out)
}

fn sig_from_wire(wire: &[u8]) -> Result<Vec<u8>, String> {
    if wire.len() % 2 != 0 {
        return Err("TLS: bad CertificateVerify signature length".into());
    }
    let l = wire.len() / 2;
    let r_le = &wire[..l];
    let s_le = &wire[l..];
    let mut out = Vec::with_capacity(wire.len());
    out.extend(s_le.iter().rev());
    out.extend(r_le.iter().rev());
    Ok(out)
}

fn sig_alg_byte(curve: Curve) -> u8 {
    if curve.size() == 32 {
        64
    } else {
        65
    }
}

// ---------------------------------------------------------------------------
// Client handshake
// ---------------------------------------------------------------------------

pub struct TlsConnection {
    conn: Conn,
    pub suite: TlsSuite,
    pub peer_cert: Option<Certificate>,
    pub peer_chain: Vec<Certificate>,
    pub ems: bool,
}

impl TlsConnection {
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let mut sent = 0usize;
        while sent < data.len() {
            let n = (data.len() - sent).min(MAX_RECORD_PLAINTEXT);
            self.conn.send_record(RT_APPLICATION_DATA, &data[sent..sent + n])?;
            sent += n;
        }
        Ok(())
    }

    pub fn read_record(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            let (ct, data) = self.conn.recv_processed_record()?;
            match ct {
                RT_APPLICATION_DATA => return Ok(Some(data)),
                RT_ALERT => {
                    if data.len() >= 2 && data[1] == 0 {
                        return Ok(None);
                    }
                    return Err(format!("TLS: alert received: {}", alert_text(&data)));
                }
                RT_HANDSHAKE => {
                    // Post-handshake messages (e.g. NewSessionTicket) are ignored.
                    continue;
                }
                _ => return Err(format!("TLS: unexpected record type {}", ct)),
            }
        }
    }

    pub fn send_close_notify(&mut self) -> Result<(), String> {
        self.conn.send_alert(1, 0)
    }

    pub fn shutdown(mut self) -> Result<(), String> {
        self.send_close_notify()?;
        let _ = self.conn.stream.shutdown(std::net::Shutdown::Both);
        Ok(())
    }
}

/// Perform a TLS 1.2 GOST client handshake over an established TCP stream.
/// `client_identity` is used if the server requests a client certificate.
pub fn client_handshake(
    stream: TcpStream,
    ca_certs: &[Certificate],
    insecure: bool,
    client_identity: Option<(&PrivateKey, &Certificate)>,
) -> Result<TlsConnection, String> {
    client_handshake_with_suites(stream, ca_certs, insecure, client_identity, &TlsSuite::ALL)
}

/// Like `client_handshake`, but offers only `suites` (in the given order).
pub fn client_handshake_with_suites(
    stream: TcpStream,
    ca_certs: &[Certificate],
    insecure: bool,
    client_identity: Option<(&PrivateKey, &Certificate)>,
    suites: &[TlsSuite],
) -> Result<TlsConnection, String> {
    if suites.is_empty() {
        return Err("TLS: no cipher suites offered".into());
    }
    stream
        .set_nodelay(true)
        .ok();
    let mut conn = Conn::new(stream);
    let mut transcript: Vec<u8> = Vec::new();

    let client_random = random_array::<32>()?;
    let mut hello_body = Vec::new();
    hello_body.extend_from_slice(&TLS_VERSION);
    hello_body.extend_from_slice(&client_random);
    hello_body.push(0); // session_id length
    hello_body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        hello_body.extend_from_slice(&s.id().to_be_bytes());
    }
    hello_body.push(1); // compression_methods length
    hello_body.push(0);
    // extensions: signature_algorithms (08,40),(08,41), renegotiation_info, EMS
    let mut ext = Vec::new();
    ext.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
    ext.extend_from_slice(&6u16.to_be_bytes());
    ext.extend_from_slice(&4u16.to_be_bytes());
    ext.extend_from_slice(&[0x08, 0x40, 0x08, 0x41]);
    ext.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
    ext.extend_from_slice(&1u16.to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
    ext.extend_from_slice(&0u16.to_be_bytes());
    hello_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hello_body.extend_from_slice(&ext);
    let raw = conn.send_handshake(HS_CLIENT_HELLO, &hello_body)?;
    transcript.extend_from_slice(&raw);

    // ServerHello
    let (mt, body, raw) = conn.recv_handshake()?;
    if mt != HS_SERVER_HELLO {
        return Err(format!("TLS: expected ServerHello, got message {}", mt));
    }
    transcript.extend_from_slice(&raw);
    let (server_random, suite, ems) = parse_server_hello(&body, suites)?;

    // Certificate, optional CertificateRequest, ServerHelloDone
    let (mt, body, raw) = conn.recv_handshake()?;
    if mt != HS_CERTIFICATE {
        return Err(format!("TLS: expected Certificate, got message {}", mt));
    }
    transcript.extend_from_slice(&raw);
    let certs = parse_cert_list(&body)?;
    let leaf = certs
        .first()
        .cloned()
        .ok_or("TLS: server certificate list is empty")?;
    if !insecure {
        if ca_certs.is_empty() {
            return Err("TLS: no --ca certificates provided (use --insecure to skip verification)".into());
        }
        x509::verify_chain(&leaf, ca_certs, &certs[1..])?;
        if !leaf.is_valid_at(der::now_unix()) {
            return Err("TLS: server certificate is outside its validity period".into());
        }
    }

    let mut client_auth_requested = false;
    let mut hello_done = false;
    while !hello_done {
        let (mt, body, raw) = conn.recv_handshake()?;
        match mt {
            HS_CERTIFICATE_REQUEST => {
                parse_certificate_request(&body)?;
                client_auth_requested = true;
                transcript.extend_from_slice(&raw);
            }
            HS_SERVER_HELLO_DONE => {
                if !body.is_empty() {
                    return Err("TLS: ServerHelloDone must be empty".into());
                }
                transcript.extend_from_slice(&raw);
                hello_done = true;
            }
            HS_SERVER_KEY_EXCHANGE => {
                return Err("TLS: ServerKeyExchange is not used by RFC 9189".into());
            }
            _ => {
                return Err(format!(
                    "TLS: unexpected handshake message {} before ServerHelloDone",
                    mt
                ))
            }
        }
    }

    let send_client_cert = client_auth_requested && client_identity.is_some();
    if client_auth_requested {
        if let Some((_, cert)) = client_identity {
            let body = encode_cert_list(&[cert.clone()]);
            let raw = conn.send_handshake(HS_CERTIFICATE, &body)?;
            transcript.extend_from_slice(&raw);
        } else {
            let body = encode_cert_list(&[]);
            let raw = conn.send_handshake(HS_CERTIFICATE, &body)?;
            transcript.extend_from_slice(&raw);
        }
    }

    let pms: [u8; 32] = random_array::<32>()?;
    let mut h = Vec::with_capacity(64);
    h.extend_from_slice(&client_random);
    h.extend_from_slice(&server_random);
    let h: [u8; 32] = streebog256(&h);
    let cke_body = make_client_key_exchange(&leaf.public_key, &h, &pms, suite)?;
    let raw = conn.send_handshake(HS_CLIENT_KEY_EXCHANGE, &cke_body)?;
    transcript.extend_from_slice(&raw);

    let ms = compute_master_secret(&pms, ems, &transcript, &client_random, &server_random);
    let (client_keys, server_keys) = expand_keys(suite, &ms, &client_random, &server_random);

    if send_client_cert {
        let (key, cert) = client_identity.unwrap();
        if cert.public_key != key.public_key() {
            return Err("TLS: client certificate does not match client private key".into());
        }
        let digest = cert.public_key.curve.hash_alg().digest(&transcript);
        let sig_cp = key.sign_digest(&digest)?;
        let sig_wire = sig_to_wire(&sig_cp)?;
        let mut cv_body = Vec::new();
        cv_body.push(0x08);
        cv_body.push(sig_alg_byte(cert.public_key.curve));
        cv_body.extend_from_slice(&(sig_wire.len() as u16).to_be_bytes());
        cv_body.extend_from_slice(&sig_wire);
        let raw = conn.send_handshake(HS_CERTIFICATE_VERIFY, &cv_body)?;
        transcript.extend_from_slice(&raw);
    }

    // Client CCS + Finished
    let client_finished = finished_verify_data(&ms, b"client finished", &transcript);
    let client_finished_raw = encode_handshake(HS_FINISHED, &client_finished);
    transcript.extend_from_slice(&client_finished_raw);
    conn.send_change_cipher_spec(client_keys)?;
    conn.send_record(RT_HANDSHAKE, &client_finished_raw)?;

    // Server CCS + Finished
    conn.recv_change_cipher_spec(server_keys)?;
    let (mt, body, raw) = conn.recv_handshake()?;
    if mt != HS_FINISHED || body.len() != 32 {
        return Err("TLS: expected server Finished".into());
    }
    let expected = finished_verify_data(&ms, b"server finished", &transcript);
    if !ct_eq(&body, &expected) {
        return Err("TLS: server Finished verify_data mismatch".into());
    }
    transcript.extend_from_slice(&raw);

    Ok(TlsConnection {
        conn,
        suite,
        peer_cert: Some(leaf),
        peer_chain: certs,
        ems,
    })
}

// ---------------------------------------------------------------------------
// Server handshake
// ---------------------------------------------------------------------------

/// Perform a TLS 1.2 GOST server handshake. If `client_ca` is non-empty the
/// server requests (and requires) a client certificate chaining to it.
pub fn server_handshake(
    stream: TcpStream,
    key: &PrivateKey,
    cert: &Certificate,
    chain: &[Certificate],
    client_ca: &[Certificate],
) -> Result<TlsConnection, String> {
    if cert.public_key != key.public_key() {
        return Err("TLS: server certificate does not match private key".into());
    }
    stream.set_nodelay(true).ok();
    let mut conn = Conn::new(stream);
    let mut transcript: Vec<u8> = Vec::new();

    let (mt, body, raw) = conn.recv_handshake()?;
    if mt != HS_CLIENT_HELLO {
        return Err(format!("TLS: expected ClientHello, got message {}", mt));
    }
    transcript.extend_from_slice(&raw);
    let (client_random, _session_id, suites, extensions) = parse_client_hello(&body)?;
    let suite = suites
        .iter()
        .find_map(|id| TlsSuite::from_id(*id))
        .ok_or("TLS: client does not offer a supported GOST cipher suite")?;
    let client_ems = extensions
        .iter()
        .any(|(t, d)| *t == EXT_EXTENDED_MASTER_SECRET && d.is_empty());
    let client_reneg = extensions.iter().any(|(t, _)| *t == EXT_RENEGOTIATION_INFO);
    let ems = client_ems;

    let server_random = random_array::<32>()?;
    let sh_body = encode_server_hello(&server_random, &[], suite, ems, client_reneg);
    let raw = conn.send_handshake(HS_SERVER_HELLO, &sh_body)?;
    transcript.extend_from_slice(&raw);

    let mut server_chain = vec![cert.clone()];
    for c in chain {
        if c.raw != cert.raw {
            server_chain.push(c.clone());
        }
    }
    let cert_body = encode_cert_list(&server_chain);
    let raw = conn.send_handshake(HS_CERTIFICATE, &cert_body)?;
    transcript.extend_from_slice(&raw);

    let require_client_auth = !client_ca.is_empty();
    if require_client_auth {
        let mut body = Vec::new();
        body.push(2);
        body.extend_from_slice(&[0x43, 0x44]);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0x08, 0x40, 0x08, 0x41]);
        body.extend_from_slice(&0u16.to_be_bytes());
        let raw = conn.send_handshake(HS_CERTIFICATE_REQUEST, &body)?;
        transcript.extend_from_slice(&raw);
    }

    let raw = conn.send_handshake(HS_SERVER_HELLO_DONE, &[])?;
    transcript.extend_from_slice(&raw);

    let mut client_leaf: Option<Certificate> = None;
    if require_client_auth {
        let (mt, body, raw) = conn.recv_handshake()?;
        if mt != HS_CERTIFICATE {
            return Err(format!("TLS: expected client Certificate, got message {}", mt));
        }
        transcript.extend_from_slice(&raw);
        let certs = parse_cert_list(&body)?;
        if certs.is_empty() {
            return Err("TLS: client did not provide a certificate".into());
        }
        let leaf = certs[0].clone();
        x509::verify_chain(&leaf, client_ca, &certs[1..])?;
        if !leaf.is_valid_at(der::now_unix()) {
            return Err("TLS: client certificate is outside its validity period".into());
        }
        client_leaf = Some(leaf);
    }

    let (mt, body, raw) = conn.recv_handshake()?;
    if mt != HS_CLIENT_KEY_EXCHANGE {
        return Err(format!(
            "TLS: expected ClientKeyExchange, got message {}",
            mt
        ));
    }
    transcript.extend_from_slice(&raw);

    let mut h = Vec::with_capacity(64);
    h.extend_from_slice(&client_random);
    h.extend_from_slice(&server_random);
    let h: [u8; 32] = streebog256(&h);
    let pms = parse_client_key_exchange(key, &h, suite, &body)?;
    let ms = compute_master_secret(&pms, ems, &transcript, &client_random, &server_random);
    let (client_keys, server_keys) = expand_keys(suite, &ms, &client_random, &server_random);

    if let Some(leaf) = &client_leaf {
        let (mt, body, raw) = conn.recv_handshake()?;
        if mt != HS_CERTIFICATE_VERIFY {
            return Err(format!(
                "TLS: expected CertificateVerify, got message {}",
                mt
            ));
        }
        let mut c = SliceCursor::new(&body);
        let hash_byte = c.u8()?;
        let sig_byte = c.u8()?;
        let sig_len = c.u16()?;
        let sig_wire = c.take(sig_len)?;
        let curve = leaf.public_key.curve;
        if hash_byte != 0x08 || sig_byte != sig_alg_byte(curve) {
            return Err(format!(
                "TLS: CertificateVerify algorithm ({}, {}) does not match client key",
                hash_byte, sig_byte
            ));
        }
        let digest = curve.hash_alg().digest(&transcript);
        let sig_cp = sig_from_wire(sig_wire)?;
        if !leaf.public_key.verify_digest(&digest, &sig_cp)? {
            return Err("TLS: CertificateVerify signature is invalid".into());
        }
        transcript.extend_from_slice(&raw);
    }

    // Client CCS + Finished
    conn.recv_change_cipher_spec(client_keys)?;
    let (mt, body, raw) = conn.recv_handshake()?;
    if mt != HS_FINISHED || body.len() != 32 {
        return Err("TLS: expected client Finished".into());
    }
    let expected = finished_verify_data(&ms, b"client finished", &transcript);
    if !ct_eq(&body, &expected) {
        return Err("TLS: client Finished verify_data mismatch".into());
    }
    transcript.extend_from_slice(&raw);

    // Server CCS + Finished
    let server_finished = finished_verify_data(&ms, b"server finished", &transcript);
    let server_finished_raw = encode_handshake(HS_FINISHED, &server_finished);
    transcript.extend_from_slice(&server_finished_raw);
    conn.send_change_cipher_spec(server_keys)?;
    conn.send_record(RT_HANDSHAKE, &server_finished_raw)?;

    Ok(TlsConnection {
        conn,
        suite,
        peer_cert: client_leaf,
        peer_chain: Vec::new(),
        ems,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gost::curve::Curve;
    use crate::gost::sign::PrivateKey;
    use crate::x509;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn hx(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(clean).unwrap()
    }

    fn arr32(s: &str) -> [u8; 32] {
        hx(s).try_into().unwrap()
    }

    fn arr48(s: &str) -> [u8; 48] {
        hx(s).try_into().unwrap()
    }

    fn pubkey_be(curve: Curve, x: &str, y: &str) -> PublicKey {
        let mut b = hx(x);
        b.reverse();
        let mut yb = hx(y);
        yb.reverse();
        b.extend_from_slice(&yb);
        PublicKey::from_bytes_le(curve, &b).unwrap()
    }

    fn privkey_be(curve: Curve, d: &str) -> PrivateKey {
        let mut b = hx(d);
        b.reverse();
        PrivateKey::from_bytes_le(curve, &b).unwrap()
    }

    #[test]
    fn rfc9189_tlstree_vectors() {
        let root = arr32("00112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a00");
        let magma = TlsSuite::MagmaCtrOmac;
        assert_eq!(
            hex::encode(tlstree(magma, &root, 0)),
            "19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d"
        );
        assert_eq!(
            hex::encode(tlstree(magma, &root, 4096)),
            "fb30ee53cfcf89d748fc0c72ef160b8b53cbbbfd031282b026214ab2e07758ff"
        );
        assert_eq!(
            hex::encode(tlstree(magma, &root, 33_554_432)),
            "0fd7c09efdf8e81573eeccf86e4b95e3af7f34dab1177cfd7db97b6da906408a"
        );
        let kuz = TlsSuite::KuznyechikCtrOmac;
        assert_eq!(
            hex::encode(tlstree(kuz, &root, 0)),
            "19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d"
        );
        assert_eq!(
            hex::encode(tlstree(kuz, &root, 64)),
            "aebe1ef418713bf044b9fcd9e572d437fb38b5d829567a6f7918396d9f4e096b"
        );
        assert_eq!(
            hex::encode(tlstree(kuz, &root, 524_288)),
            "e54b16415b3b663e780b062d24f736c4495463c3a891e1fa46f7ae99fff9f378"
        );
    }

    #[test]
    fn rfc9189_record_vectors() {
        let mac_key = arr32("00112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a00");
        let enc_key = arr32("2233445566778899aabbcceeff0a001133445566778899aabbcceeff0a001122");

        // Magma, seqnum 0, 7 zero bytes.
        let mut state = RecordState {
            suite: TlsSuite::MagmaCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0u8; 4],
            seq: 0,
        };
        let rec = protect_record(&mut state, RT_APPLICATION_DATA, &[0u8; 7]).unwrap();
        assert_eq!(
            hex::encode(&rec),
            "170303000f9b420da86faf367f051443ce9c1072"
        );
        let mut rd = RecordState {
            suite: TlsSuite::MagmaCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0u8; 4],
            seq: 0,
        };
        let pt = unprotect_record(&mut rd, rec[0], [rec[1], rec[2]], &rec[5..]).unwrap();
        assert_eq!(pt, vec![0u8; 7]);

        // Magma, seqnum 4095, 1024 zero bytes (prefix from RFC 9189).
        let mut state = RecordState {
            suite: TlsSuite::MagmaCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0u8; 4],
            seq: 4095,
        };
        let rec = protect_record(&mut state, RT_APPLICATION_DATA, &vec![0u8; 0x400]).unwrap();
        assert_eq!(rec.len(), 5 + 0x408);
        assert_eq!(
            hex::encode(&rec[..16]),
            "1703030408b711438b16201f3c493395"
        );

        // Kuznyechik, seqnum 0, 15 zero bytes.
        let mut state = RecordState {
            suite: TlsSuite::KuznyechikCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0u8; 8],
            seq: 0,
        };
        let rec = protect_record(&mut state, RT_APPLICATION_DATA, &[0u8; 15]).unwrap();
        assert_eq!(
            hex::encode(&rec),
            "170303001f4d1a305236573bffc14e46dcbe746db6c99a175a81c4711e2f84c392c5407c"
        );
        // Large record roundtrip across ACPKM re-keying.
        let payload: Vec<u8> = (0..MAX_RECORD_PLAINTEXT).map(|i| (i * 31 + 7) as u8).collect();
        let mut st = RecordState {
            suite: TlsSuite::KuznyechikCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0x11; 8],
            seq: 63,
        };
        let rec = protect_record(&mut st, RT_APPLICATION_DATA, &payload).unwrap();
        let mut rd = RecordState {
            suite: TlsSuite::KuznyechikCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0x11; 8],
            seq: 63,
        };
        let pt = unprotect_record(&mut rd, rec[0], [rec[1], rec[2]], &rec[5..]).unwrap();
        assert_eq!(pt, payload);
        // Tampering must be detected.
        let mut bad = rec.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let mut rd = RecordState {
            suite: TlsSuite::KuznyechikCtrOmac,
            mac_key,
            enc_key,
            iv: vec![0x11; 8],
            seq: 63,
        };
        assert!(unprotect_record(&mut rd, bad[0], [bad[1], bad[2]], &bad[5..]).is_err());
    }

    #[test]
    fn rfc9189_keg_kexp_prf_vectors() {
        let h = arr32("c3ef0428d4b7a1f4c5025f2e65dd2b2ea583aeefdb67c7f4214a6a298e99e325");
        let pms = arr32("a5576ce7924a24f58113808dbd9ef856f5bdc3b183ce5dadca36a53aa077651d");

        // Magma / 256-bit curve example (A.1.3.1).
        let qs = pubkey_be(
            Curve::P256A,
            "6531d4a72e655bfc9dfb94293b26070282fabf10d5c49b7366148c60e0bf8167",
            "37f8cc71dc5d917fc4a66f7826e727508270b4ffc266c26cd4363e77b553a5b8",
        );
        let ds = privkey_be(
            Curve::P256A,
            "5f308355dfd6a8acaee0837b100a3b1f6d63fb29b78ef27d3967757f0527144c",
        );
        let qe = pubkey_be(
            Curve::P256A,
            "a8f36d63d262a203978f1b3b6795cdbbf1ae7fb8ef7f47f1f18871c198e00793",
            "34ca5d6b4485640ea195435993beb1f8b016ed610496b5cc175ac2ea1f14f887",
        );
        let de = privkey_be(
            Curve::P256A,
            "a5c77c7482373de16ce4a6f73cce7f78471493ff2c0709b8b706c9e8a25e6c1e",
        );
        let keg_expected = hx(
            "2d8ba8c84cb232ff41f10c3ad924134223254f71e5696d3d29c3e4c9daa6b293\
             849eb6340bffae6928a3c3e4ff92eccb1e8f0cf7a188368e6b748e52ea378b0c",
        );
        let keg_client = keg(&de, &qs, &h).unwrap();
        let keg_server = keg(&ds, &qe, &h).unwrap();
        assert_eq!(keg_client.as_slice(), keg_expected.as_slice());
        assert_eq!(keg_server.as_slice(), keg_expected.as_slice());
        let mut mac = [0u8; 32];
        let mut enc = [0u8; 32];
        mac.copy_from_slice(&keg_client[..32]);
        enc.copy_from_slice(&keg_client[32..]);
        let ps_exp = kexp15(
            KexpCipher::Magma,
            &mac,
            &enc,
            &h[24..28],
            &pms,
        );
        assert_eq!(
            hex::encode(&ps_exp),
            "d7f0f0422367867b25fa4233a954f58bde92e9c9bbfb8816c99f15e6398722a0b2b7bfe8493e9a5c"
        );
        assert_eq!(
            kimp15(KexpCipher::Magma, &mac, &enc, &h[24..28], &ps_exp).unwrap(),
            pms
        );

        // PRF, master secret, key expansion and Finished vectors.
        let hash_hm = arr32("7e1f59d3649db60900ea4f8a585a657a9277b30450584cf54351198cdea30c49");
        let ms_expected = arr48(
            "fdd27cb404ad4e4449684f7c5590e9e702ef4101933b5277a4a96df500b07cc3\
             324fd8a6d907cbb03df3fb331f1c4d0c",
        );
        let ms = prf(&pms, b"extended master secret", &hash_hm, 48);
        assert_eq!(ms.as_slice(), ms_expected.as_slice());
        let cr = hx("933ea21ec3802a561550ec78d6ed51ac2439d7e749c31bc3a3456165889684ca");
        let sr = hx("933ea21e49c31bc3a3456165889684caa5576ce7924a24f58113808dbd9ef856");
        let (ck, sk) = expand_keys(TlsSuite::MagmaCtrOmac, &ms_expected, &cr, &sr);
        assert_eq!(
            hex::encode(&ck.mac_key),
            "dd4e1017e3091ffd8675658a780090093bbe69eca693315ca85be0a6143dc9f8"
        );
        assert_eq!(
            hex::encode(&sk.mac_key),
            "1d64d023465f8bea17f812f8c2d8bfc0d9bbaba7b4dfd3a17ce0e13b2d6365f3"
        );
        assert_eq!(
            hex::encode(&ck.enc_key),
            "fc8b3459cf54fe449a04076453730800751032559d07b6c4eac6754871bc978a"
        );
        assert_eq!(
            hex::encode(&sk.enc_key),
            "b90e2aee987714bbd8f757aef784ff2447b3942eb43e2635731c4c2822d02d79"
        );
        assert_eq!(hex::encode(&ck.iv), "2b6a813f");
        assert_eq!(hex::encode(&sk.iv), "93eda6fa");
        let client_finished = prf(&ms_expected, b"client finished", &hash_hm, 32);
        assert_eq!(
            hex::encode(&client_finished),
            "b461c5ad25ea1e62b370bd1f1bcb1691fcccba378bbc1343be54b38df553b7a5"
        );
        let hash_srv = arr32("dbd7d893824aedfdd5fb7b754b47e1e6afe077dae6d113634207c7ee0fc6f3b1");
        let server_finished = prf(&ms_expected, b"server finished", &hash_srv, 32);
        assert_eq!(
            hex::encode(&server_finished),
            "4539ec8d0af7b1a62041ab434a437771d34c4719d86ebbfd0f28c3e953550cd0"
        );

        // Kuznyechik / 512-bit curve example (A.1.3.2).
        let qs512 = pubkey_be(
            Curve::P512C,
            "f14589da479ad972c66563669b3ff58092e6a30a288bf447cd9ff6c3133e97247a9706b267703c9b4e239f0d7c7e3310c22d2752b35bd2e4fd39b8f11deb833a",
            "f305e95b36502d4e60a1059fb20ab30bfc7c95727f3a2c04b1dfddb53b0413f299f2dfe66a5e1ccb4101a7a01d612be6bd78e1e3b3d567ebb16abe587a11f4ea",
        );
        let ds512 = privkey_be(
            Curve::P512C,
            "12fd7a70067479a0f66c59f9a25534adfbc7abfd3cc72d79806f8b402601644b3005ed365a2d8989a8ccae640d5fc08dd27dfbbfe137cf528e1ac6d445192e01",
        );
        let qe512 = pubkey_be(
            Curve::P512C,
            "c941be5193189b476d5a0334114a3e04bbe5b37c738ae40f150b334135288664febfc5622818894a07b1f7ad60e28480b4b637b90ea7d4ba980186b605d75bc6",
            "a154f7b93e8148652011f4fd52c9a06a6471adb28d0a949ae26bc786de874153abc00b35164f3214a8a83c00ece27831b093528456234efe766224fc2a7e9abe",
        );
        let de512 = privkey_be(
            Curve::P512C,
            "150acd11b66dd695ad18418fa7a2dc636b7e29dca24536aabc826ee3175bb1fadc3aa0d01d3092e120b0fcf7eb872f4b7e26ea17849d689222a48cf95a6e4831",
        );
        let keg512_expected = hx(
            "7dac56e48a4dc170faa8fcbae20db845450cccc4c6328bdc8d01157cefa2a5f1\
             1f1cbad8866166f01ffaab0152e24bf4609d5f46a5c899c787900d08b9fcad24",
        );
        let keg512_client = keg(&de512, &qs512, &h).unwrap();
        let keg512_server = keg(&ds512, &qe512, &h).unwrap();
        assert_eq!(keg512_client.as_slice(), keg512_expected.as_slice());
        assert_eq!(keg512_server.as_slice(), keg512_expected.as_slice());
        let mut mac = [0u8; 32];
        let mut enc = [0u8; 32];
        mac.copy_from_slice(&keg512_client[..32]);
        enc.copy_from_slice(&keg512_client[32..]);
        let ps_exp = kexp15(KexpCipher::Kuznyechik, &mac, &enc, &h[24..32], &pms);
        assert_eq!(
            hex::encode(&ps_exp),
            "250d1b67a270ab04d3f65418e1d380b4cb945f0a3dca51500cf3a1bef37f76c07341a9839ccf6cba7189da61eb67176c"
        );
        assert_eq!(
            kimp15(KexpCipher::Kuznyechik, &mac, &enc, &h[24..32], &ps_exp).unwrap(),
            pms
        );
    }

    fn make_self_signed(curve: Curve, cn: &str) -> (PrivateKey, Certificate) {
        let key = PrivateKey::generate(curve).unwrap();
        let der = x509::create_self_signed(&key, cn, 30, false).unwrap();
        (key, Certificate::from_der(&der).unwrap())
    }

    fn echo_handshake(
        server_curve: Curve,
        suites: &[TlsSuite],
        client_auth: bool,
    ) -> (TlsSuite, bool) {
        let (server_key, server_cert) = make_self_signed(server_curve, "CN=TLS Server, O=gostcp, C=RU");
        let (client_key, client_cert) = make_self_signed(Curve::P256A, "CN=TLS Client, O=gostcp, C=RU");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let sk = server_key.clone();
        let sc = server_cert.clone();
        let client_ca = if client_auth {
            vec![client_cert.clone()]
        } else {
            Vec::new()
        };
        let server_thread = thread::spawn(move || -> Result<(Vec<u8>, bool, TlsSuite), String> {
            let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut conn = server_handshake(stream, &sk, &sc, &[], &client_ca)?;
            let mut echoed = Vec::new();
            loop {
                match conn.read_record()? {
                    Some(data) => {
                        conn.write_all(&data)?;
                        echoed.extend_from_slice(&data);
                    }
                    None => break,
                }
            }
            conn.send_close_notify()?;
            Ok((echoed, conn.peer_cert.is_some(), conn.suite))
        });

        let stream = TcpStream::connect(addr).unwrap();
        let identity = if client_auth {
            Some((&client_key, &client_cert))
        } else {
            None
        };
        let mut conn =
            client_handshake_with_suites(stream, &[server_cert.clone()], false, identity, suites)
                .unwrap();
        let suite = conn.suite;
        let ems = conn.ems;
        assert!(ems, "EMS should be negotiated between gostcp endpoints");
        assert_eq!(conn.peer_cert.as_ref().unwrap().raw, server_cert.raw);
        let mut message = b"hello tls gost".to_vec();
        message.extend((0..4000).map(|i| (i * 7 + 3) as u8));
        conn.write_all(&message).unwrap();
        conn.send_close_notify().unwrap();
        let mut got = Vec::new();
        while let Some(data) = conn.read_record().unwrap() {
            got.extend_from_slice(&data);
        }
        assert_eq!(got, message);
        let (echoed, had_client_cert, server_suite) = server_thread.join().unwrap().unwrap();
        assert_eq!(echoed, message);
        assert_eq!(had_client_cert, client_auth);
        assert_eq!(server_suite, suite);
        (suite, ems)
    }

    #[test]
    fn rfc9189_handshake_echo_256_kuznyechik() {
        let (suite, _) = echo_handshake(Curve::P256A, &[TlsSuite::KuznyechikCtrOmac], false);
        assert_eq!(suite, TlsSuite::KuznyechikCtrOmac);
    }

    #[test]
    fn rfc9189_handshake_echo_256_magma_client_auth() {
        let (suite, _) = echo_handshake(Curve::P256A, &[TlsSuite::MagmaCtrOmac], true);
        assert_eq!(suite, TlsSuite::MagmaCtrOmac);
    }

    #[test]
    fn rfc9189_handshake_echo_512_kuznyechik() {
        let (suite, _) = echo_handshake(Curve::P512C, &[TlsSuite::KuznyechikCtrOmac], false);
        assert_eq!(suite, TlsSuite::KuznyechikCtrOmac);
    }
}
