//! GOST 28147-89 block cipher (as used by CryptoPro CMS / key wrap) and
//! GOST R 34.12-2015 "Magma" parameter set Z substitution block.
//!
//! This is a direct port of the logic of gost-engine's `gost89.c`
//! (CryptoPro-compatible conventions):
//! * 64-bit blocks and 32-bit key words are little-endian ("old" GOST order);
//! * S-box matrix is stored rotated by 90 degrees, exactly as in RFC 4357;
//! * supported substitution blocks: CryptoPro-A (1.2.643.2.2.31.1) and
//!   TC26 param Z (1.2.643.7.1.2.5.1.1, the Magma S-box).

pub type SubstBlock = [[u8; 16]; 8];

/// 1.2.643.2.2.31.1
pub const SBOX_CRYPTOPRO_A: SubstBlock = [
    [0xB, 0xA, 0xF, 0x5, 0x0, 0xC, 0xE, 0x8, 0x6, 0x2, 0x3, 0x9, 0x1, 0x7, 0xD, 0x4],
    [0x1, 0xD, 0x2, 0x9, 0x7, 0xA, 0x6, 0x0, 0x8, 0xC, 0x4, 0x5, 0xF, 0x3, 0xB, 0xE],
    [0x3, 0xA, 0xD, 0xC, 0x1, 0x2, 0x0, 0xB, 0x7, 0x5, 0x9, 0x4, 0x8, 0xF, 0xE, 0x6],
    [0xB, 0x5, 0x1, 0x9, 0x8, 0xD, 0xF, 0x0, 0xE, 0x4, 0x2, 0x3, 0xC, 0x7, 0xA, 0x6],
    [0xE, 0x7, 0xA, 0xC, 0xD, 0x1, 0x3, 0x9, 0x0, 0x2, 0xB, 0x4, 0xF, 0x8, 0x5, 0x6],
    [0xE, 0x4, 0x6, 0x2, 0xB, 0x3, 0xD, 0x8, 0xC, 0xF, 0x5, 0xA, 0x0, 0x7, 0x1, 0x9],
    [0x3, 0x7, 0xE, 0x9, 0x8, 0xA, 0xF, 0x0, 0x5, 0x2, 0x6, 0xC, 0xB, 0x4, 0xD, 0x1],
    [0x9, 0x6, 0x3, 0x2, 0x8, 0xB, 0x1, 0x7, 0xA, 0x4, 0xE, 0xF, 0xC, 0x0, 0xD, 0x5],
];

/// 1.2.643.2.2.31.2 (CryptoPro-B S-box).
pub const SBOX_CRYPTOPRO_B: SubstBlock = [
    [0x0, 0x4, 0xB, 0xE, 0x8, 0x3, 0x7, 0x1, 0xA, 0x2, 0x9, 0x6, 0xF, 0xD, 0x5, 0xC],
    [0x5, 0x2, 0xA, 0xB, 0x9, 0x1, 0xC, 0x3, 0x7, 0x4, 0xD, 0x0, 0x6, 0xF, 0x8, 0xE],
    [0x8, 0x3, 0x2, 0x6, 0x4, 0xD, 0xE, 0xB, 0xC, 0x1, 0x7, 0xF, 0xA, 0x0, 0x9, 0x5],
    [0x2, 0x7, 0xC, 0xF, 0x9, 0x5, 0xA, 0xB, 0x1, 0x4, 0x0, 0xD, 0x6, 0x8, 0xE, 0x3],
    [0x7, 0x5, 0x0, 0xD, 0xB, 0x6, 0x1, 0x2, 0x3, 0xA, 0xC, 0xF, 0x4, 0xE, 0x9, 0x8],
    [0xE, 0xC, 0x0, 0xA, 0x9, 0x2, 0xD, 0xB, 0x7, 0x5, 0x8, 0xF, 0x3, 0x6, 0x1, 0x4],
    [0x0, 0x1, 0x2, 0xA, 0x4, 0xD, 0x5, 0xC, 0x9, 0x7, 0x3, 0xF, 0xB, 0x8, 0x6, 0xE],
    [0x8, 0x4, 0xB, 0x1, 0x3, 0x5, 0x0, 0x9, 0x2, 0xE, 0xA, 0xC, 0xD, 0x6, 0x7, 0xF],
];

/// 1.2.643.2.2.31.3 (CryptoPro-C S-box).
pub const SBOX_CRYPTOPRO_C: SubstBlock = [
    [0x7, 0x4, 0x0, 0x5, 0xA, 0x2, 0xF, 0xE, 0xC, 0x6, 0x1, 0xB, 0xD, 0x9, 0x3, 0x8],
    [0xA, 0x9, 0x6, 0x8, 0xD, 0xE, 0x2, 0x0, 0xF, 0x3, 0x5, 0xB, 0x4, 0x1, 0xC, 0x7],
    [0xC, 0x9, 0xB, 0x1, 0x8, 0xE, 0x2, 0x4, 0x7, 0x3, 0x6, 0x5, 0xA, 0x0, 0xF, 0xD],
    [0x8, 0xD, 0xB, 0x0, 0x4, 0x5, 0x1, 0x2, 0x9, 0x3, 0xC, 0xE, 0x6, 0xF, 0xA, 0x7],
    [0x3, 0x6, 0x0, 0x1, 0x5, 0xD, 0xA, 0x8, 0xB, 0x2, 0x9, 0x7, 0xE, 0xF, 0xC, 0x4],
    [0x8, 0x2, 0x5, 0x0, 0x4, 0x9, 0xF, 0xA, 0x3, 0x7, 0xC, 0xD, 0x6, 0xE, 0x1, 0xB],
    [0x0, 0x1, 0x7, 0xD, 0xB, 0x4, 0x5, 0x2, 0x8, 0xE, 0xF, 0xC, 0x9, 0xA, 0x6, 0x3],
    [0x1, 0xB, 0xC, 0x2, 0x9, 0xD, 0x0, 0xF, 0x4, 0x5, 0x8, 0xE, 0xA, 0x7, 0x6, 0x3],
];

/// 1.2.643.7.1.2.5.1.1 (TC26 param Z, the Magma S-box).
pub const SBOX_TC26_Z: SubstBlock = [
    [0x1, 0x7, 0xe, 0xd, 0x0, 0x5, 0x8, 0x3, 0x4, 0xf, 0xa, 0x6, 0x9, 0xc, 0xb, 0x2],
    [0x8, 0xe, 0x2, 0x5, 0x6, 0x9, 0x1, 0xc, 0xf, 0x4, 0xb, 0x0, 0xd, 0xa, 0x3, 0x7],
    [0x5, 0xd, 0xf, 0x6, 0x9, 0x2, 0xc, 0xa, 0xb, 0x7, 0x8, 0x1, 0x4, 0x3, 0xe, 0x0],
    [0x7, 0xf, 0x5, 0xa, 0x8, 0x1, 0x6, 0xd, 0x0, 0x9, 0x3, 0xe, 0xb, 0x4, 0x2, 0xc],
    [0xc, 0x8, 0x2, 0x1, 0xd, 0x4, 0xf, 0x6, 0x7, 0x0, 0xa, 0x5, 0x3, 0xe, 0x9, 0xb],
    [0xb, 0x3, 0x5, 0x8, 0x2, 0xf, 0xa, 0xd, 0xe, 0x1, 0x7, 0x4, 0xc, 0x9, 0x6, 0x0],
    [0x6, 0x8, 0x2, 0x3, 0x9, 0xa, 0x5, 0xc, 0x1, 0xe, 0x4, 0x7, 0xb, 0xd, 0x0, 0xf],
    [0xc, 0x4, 0x6, 0x2, 0xa, 0x5, 0xb, 0x9, 0xe, 0x8, 0xd, 0x7, 0x0, 0x3, 0xf, 0x1],
];

/// CryptoPro key meshing constant (RFC 4357, section 6.6).
const CRYPTOPRO_KEY_MESHING_KEY: [u8; 32] = [
    0x69, 0x00, 0x72, 0x22, 0x64, 0xC9, 0x04, 0x23, 0x8D, 0x3A, 0xDB, 0x96, 0x46, 0xE9, 0x2A,
    0xC4, 0x18, 0xFE, 0xAC, 0x94, 0x00, 0xED, 0x07, 0x12, 0xC0, 0x86, 0xDC, 0xC2, 0xEF, 0x4C,
    0xA9, 0x2B,
];

#[derive(Clone)]
pub struct Gost89 {
    k87: [u32; 256],
    k65: [u32; 256],
    k43: [u32; 256],
    k21: [u32; 256],
    key: [u32; 8],
}

impl Gost89 {
    pub fn new(sbox: &SubstBlock, key: &[u8; 32]) -> Self {
        let mut k87 = [0u32; 256];
        let mut k65 = [0u32; 256];
        let mut k43 = [0u32; 256];
        let mut k21 = [0u32; 256];
        // NOTE: gost_subst_block stores rows as k8, k7, ..., k1 (see gost89.h),
        // so sbox[0] is k8 and sbox[7] is k1.
        for i in 0..256 {
            k87[i] = (((sbox[0][i >> 4] << 4) | sbox[1][i & 15]) as u32) << 24;
            k65[i] = (((sbox[2][i >> 4] << 4) | sbox[3][i & 15]) as u32) << 16;
            k43[i] = (((sbox[4][i >> 4] << 4) | sbox[5][i & 15]) as u32) << 8;
            k21[i] = ((sbox[6][i >> 4] << 4) | sbox[7][i & 15]) as u32;
        }
        let mut kw = [0u32; 8];
        for (i, w) in kw.iter_mut().enumerate() {
            *w = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
        }
        Gost89 {
            k87,
            k65,
            k43,
            k21,
            key: kw,
        }
    }

    fn f(&self, x: u32) -> u32 {
        let y = self.k87[(x >> 24) as usize & 255]
            | self.k65[(x >> 16) as usize & 255]
            | self.k43[(x >> 8) as usize & 255]
            | self.k21[(x & 255) as usize];
        y.rotate_left(11)
    }

    fn rounds(&self, input: &[u8; 8], decrypt: bool) -> [u8; 8] {
        let mut n1 = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        let mut n2 = u32::from_le_bytes([input[4], input[5], input[6], input[7]]);
        for r in 0..32usize {
            let k = if decrypt {
                if r < 8 {
                    r
                } else {
                    7 - ((r - 8) % 8)
                }
            } else if r < 24 {
                r % 8
            } else {
                31 - r
            };
            if r % 2 == 0 {
                n2 ^= self.f(n1.wrapping_add(self.key[k]));
            } else {
                n1 ^= self.f(n2.wrapping_add(self.key[k]));
            }
        }
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&n2.to_le_bytes());
        out[4..8].copy_from_slice(&n1.to_le_bytes());
        out
    }

    pub fn encrypt_block(&self, input: &[u8; 8]) -> [u8; 8] {
        self.rounds(input, false)
    }

    pub fn decrypt_block(&self, input: &[u8; 8]) -> [u8; 8] {
        self.rounds(input, true)
    }

    pub fn encrypt_ecb(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks(8) {
            let block: [u8; 8] = chunk.try_into().expect("ECB data must be block-aligned");
            out.extend_from_slice(&self.encrypt_block(&block));
        }
        out
    }

    pub fn decrypt_ecb(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks(8) {
            let block: [u8; 8] = chunk.try_into().expect("ECB data must be block-aligned");
            out.extend_from_slice(&self.decrypt_block(&block));
        }
        out
    }

    /// GOST 28147-89 CFB encryption of full 8-byte blocks (gost_enc_cfb).
    pub fn encrypt_cfb_blocks(&self, iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
        let mut cur_iv = *iv;
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks(8) {
            let gamma = self.encrypt_block(&cur_iv);
            let mut block = [0u8; 8];
            for j in 0..8 {
                block[j] = chunk[j] ^ gamma[j];
            }
            cur_iv = block;
            out.extend_from_slice(&block);
        }
        out
    }

    fn mac_block(&self, buffer: &mut [u8; 8], block: &[u8; 8]) {
        for i in 0..8 {
            buffer[i] ^= block[i];
        }
        let mut n1 = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
        let mut n2 = u32::from_le_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]);
        // MAC uses 16 Feistel rounds (the 8-round key schedule is repeated twice).
        for r in 0..16usize {
            let k = r % 8;
            if r % 2 == 0 {
                n2 ^= self.f(n1.wrapping_add(self.key[k]));
            } else {
                n1 ^= self.f(n2.wrapping_add(self.key[k]));
            }
        }
        buffer[0..4].copy_from_slice(&n1.to_le_bytes());
        buffer[4..8].copy_from_slice(&n2.to_le_bytes());
    }

    /// GOST 28147-89 MAC (imitovstavka) with the given IV, `bits` bits output.
    pub fn mac_with_iv(&self, iv: &[u8; 8], data: &[u8], bits: usize) -> Vec<u8> {
        let mut buffer = *iv;
        let mut i = 0usize;
        while i + 8 <= data.len() {
            let block: [u8; 8] = data[i..i + 8].try_into().unwrap();
            self.mac_block(&mut buffer, &block);
            i += 8;
        }
        if i < data.len() {
            let mut block = [0u8; 8];
            block[..data.len() - i].copy_from_slice(&data[i..]);
            self.mac_block(&mut buffer, &block);
            i += 8;
        }
        if i == 8 {
            self.mac_block(&mut buffer, &[0u8; 8]);
        }
        let nbytes = bits / 8;
        let rembits = bits % 8;
        let mut out = buffer[..nbytes].to_vec();
        if rembits > 0 {
            out.push(buffer[nbytes] & ((1u8 << rembits) - 1));
        }
        out
    }
}

/// RFC 4357 section 6.5 key diversification (CryptoPro).
pub fn key_diversify(sbox: &SubstBlock, input_key: &[u8; 32], ukm: &[u8; 8]) -> [u8; 32] {
    let mut output = *input_key;
    for i in 0..8 {
        let mut s1 = 0u32;
        let mut s2 = 0u32;
        for j in 0..8 {
            let k = u32::from_le_bytes(output[4 * j..4 * j + 4].try_into().unwrap());
            if ukm[i] & (1 << j) != 0 {
                s1 = s1.wrapping_add(k);
            } else {
                s2 = s2.wrapping_add(k);
            }
        }
        let mut iv = [0u8; 8];
        iv[0..4].copy_from_slice(&s1.to_le_bytes());
        iv[4..8].copy_from_slice(&s2.to_le_bytes());
        let cipher = Gost89::new(sbox, &output);
        let enc = cipher.encrypt_cfb_blocks(&iv, &output);
        output.copy_from_slice(&enc);
    }
    output
}

/// RFC 4357 section 6.3 CryptoPro key wrap (CryptoPro variation).
pub fn key_wrap(sbox: &SubstBlock, kek: &[u8; 32], ukm: &[u8; 8], key: &[u8; 32]) -> [u8; 44] {
    let kek_ukm = key_diversify(sbox, kek, ukm);
    let cipher = Gost89::new(sbox, &kek_ukm);
    let mut out = [0u8; 44];
    out[0..8].copy_from_slice(ukm);
    let enc = cipher.encrypt_ecb(key);
    out[8..40].copy_from_slice(&enc);
    let mac = cipher.mac_with_iv(ukm, key, 32);
    out[40..44].copy_from_slice(&mac);
    out
}

/// RFC 4357 section 6.4 CryptoPro key unwrap. Returns the key only if the MAC matches.
pub fn key_unwrap(sbox: &SubstBlock, kek: &[u8; 32], wrapped: &[u8; 44]) -> Option<[u8; 32]> {
    let ukm: [u8; 8] = wrapped[0..8].try_into().unwrap();
    let kek_ukm = key_diversify(sbox, kek, &ukm);
    let cipher = Gost89::new(sbox, &kek_ukm);
    let dec = cipher.decrypt_ecb(&wrapped[8..40]);
    let key: [u8; 32] = dec.try_into().ok()?;
    let mac = cipher.mac_with_iv(&ukm, &key, 32);
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= mac[i] ^ wrapped[40 + i];
    }
    if diff == 0 {
        Some(key)
    } else {
        None
    }
}

/// GOST 28147-89 CFB stream cipher as used for CMS content encryption by
/// gost-engine (`gost89`), including CryptoPro key meshing every 1024 bytes.
pub struct Gost89Cfb {
    sbox: SubstBlock,
    cipher: Gost89,
    iv: [u8; 8],
    /// keystream for the partially processed block
    gamma: [u8; 8],
    /// ciphertext feedback for the partially processed block
    feedback: [u8; 8],
    num: usize,
    count: usize,
}

impl Gost89Cfb {
    pub fn new(sbox: SubstBlock, key: &[u8; 32], iv: [u8; 8]) -> Self {
        Gost89Cfb {
            sbox,
            cipher: Gost89::new(&sbox, key),
            iv,
            gamma: [0u8; 8],
            feedback: [0u8; 8],
            num: 0,
            count: 0,
        }
    }

    fn next_gamma(&mut self) -> [u8; 8] {
        if self.count == 1024 {
            // cryptopro_key_meshing: decrypt the meshing key with the old key,
            // then encrypt the current IV with the new key.
            let new_key = self.cipher.decrypt_ecb(&CRYPTOPRO_KEY_MESHING_KEY);
            let new_key: [u8; 32] = new_key.try_into().unwrap();
            self.cipher = Gost89::new(&self.sbox, &new_key);
            self.iv = self.cipher.encrypt_block(&self.iv);
        }
        let gamma = self.cipher.encrypt_block(&self.iv);
        self.count = self.count % 1024 + 8;
        gamma
    }

    /// Encrypt or decrypt arbitrary data (same operation for CFB).
    pub fn process(&mut self, data: &[u8], encrypt: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0usize;
        if self.num > 0 {
            while self.num < 8 && i < data.len() {
                let o = self.gamma[self.num] ^ data[i];
                out.push(o);
                self.feedback[self.num] = if encrypt { o } else { data[i] };
                self.num += 1;
                i += 1;
            }
            if self.num == 8 {
                self.iv = self.feedback;
                self.num = 0;
            } else {
                return out;
            }
        }
        while i + 8 <= data.len() {
            let gamma = self.next_gamma();
            let mut block = [0u8; 8];
            for j in 0..8 {
                block[j] = gamma[j] ^ data[i + j];
            }
            out.extend_from_slice(&block);
            if encrypt {
                self.iv = block;
            } else {
                self.iv.copy_from_slice(&data[i..i + 8]);
            }
            i += 8;
        }
        if i < data.len() {
            self.gamma = self.next_gamma();
            let start = data.len() - i;
            for (j, &b) in data[i..].iter().enumerate() {
                let o = self.gamma[j] ^ b;
                out.push(o);
                self.feedback[j] = if encrypt { o } else { b };
            }
            self.num = start;
        } else {
            self.num = 0;
        }
        out
    }
}

/// GOST 28147-89 counter (CNT) mode keystream with CryptoPro key meshing.
/// The stream state is continuous across calls (used by TLS CNT_IMIT records).
#[derive(Clone)]
pub struct Gost89Cnt {
    sbox: SubstBlock,
    cipher: Gost89,
    iv: [u8; 8],
    gamma: [u8; 8],
    num: usize,
    count: usize,
}

fn cnt_inc(buf: &mut [u8; 8]) {
    let g = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]).wrapping_add(0x0101_0101);
    buf[0..4].copy_from_slice(&g.to_le_bytes());
    let old = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut g = old.wrapping_add(0x0101_0104);
    if old > g {
        g = g.wrapping_add(1);
    }
    buf[4..8].copy_from_slice(&g.to_le_bytes());
}

impl Gost89Cnt {
    pub fn new(sbox: SubstBlock, key: &[u8; 32], iv: [u8; 8]) -> Self {
        Gost89Cnt {
            sbox,
            cipher: Gost89::new(&sbox, key),
            iv,
            gamma: [0u8; 8],
            num: 0,
            count: 0,
        }
    }

    fn next_gamma(&mut self) -> [u8; 8] {
        if self.count == 1024 {
            let new_key = self.cipher.decrypt_ecb(&CRYPTOPRO_KEY_MESHING_KEY);
            let new_key: [u8; 32] = new_key.try_into().unwrap();
            self.cipher = Gost89::new(&self.sbox, &new_key);
            self.iv = self.cipher.encrypt_block(&self.iv);
        }
        let mut buf1 = if self.count == 0 {
            self.cipher.encrypt_block(&self.iv)
        } else {
            self.iv
        };
        cnt_inc(&mut buf1);
        self.iv = buf1;
        let gamma = self.cipher.encrypt_block(&buf1);
        self.count = self.count % 1024 + 8;
        gamma
    }

    /// XOR `data` with the continuous CNT keystream (encrypt == decrypt).
    pub fn process(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0usize;
        if self.num > 0 {
            while self.num < 8 && i < data.len() {
                out.push(self.gamma[self.num] ^ data[i]);
                self.num += 1;
                i += 1;
            }
            if self.num < 8 {
                return out;
            }
            self.num = 0;
        }
        while i + 8 <= data.len() {
            let gamma = self.next_gamma();
            for j in 0..8 {
                out.push(gamma[j] ^ data[i + j]);
            }
            i += 8;
        }
        if i < data.len() {
            self.gamma = self.next_gamma();
            let mut j = 0usize;
            while i < data.len() {
                out.push(self.gamma[j] ^ data[i]);
                j += 1;
                i += 1;
            }
            self.num = j;
        }
        out
    }
}

/// Stateful GOST 28147-89 MAC (16-round imitovstavka) with CryptoPro key
/// meshing, for the CNT_IMIT TLS cipher suite (RFC 9189 section 8.4).
#[derive(Clone)]
pub struct Gost89Mac {
    sbox: SubstBlock,
    cipher: Gost89,
    state: [u8; 8],
    pending: [u8; 8],
    pending_len: usize,
    count: usize,
    total_len: usize,
}

impl Gost89Mac {
    pub fn new(sbox: SubstBlock, key: &[u8; 32], iv: [u8; 8]) -> Self {
        Gost89Mac {
            sbox,
            cipher: Gost89::new(&sbox, key),
            state: iv,
            pending: [0u8; 8],
            pending_len: 0,
            count: 0,
            total_len: 0,
        }
    }

    fn mesh(&mut self) {
        // In MAC mode CryptoPro key meshing changes only the key; the current
        // MAC state is kept (RFC 4357 meshing in CBC-MAC/imit mode).
        let new_key = self.cipher.decrypt_ecb(&CRYPTOPRO_KEY_MESHING_KEY);
        let new_key: [u8; 32] = new_key.try_into().unwrap();
        self.cipher = Gost89::new(&self.sbox, &new_key);
    }

    fn process_block(&mut self, block: &[u8; 8]) {
        if self.count == 1024 {
            self.mesh();
            self.count = 0;
        }
        self.cipher.mac_block(&mut self.state, block);
        self.count += 8;
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.total_len += 1;
            self.pending[self.pending_len] = b;
            self.pending_len += 1;
            if self.pending_len == 8 {
                let block = self.pending;
                self.pending = [0u8; 8];
                self.pending_len = 0;
                self.process_block(&block);
            }
        }
    }

    /// MAC value (first 4 bytes) over the stream fed so far, zero-padding the
    /// trailing partial block without mutating the live state.
    pub fn mac4(&self) -> [u8; 4] {
        let mut tmp = self.clone();
        if tmp.pending_len > 0 {
            let mut block = [0u8; 8];
            block[..tmp.pending_len].copy_from_slice(&tmp.pending[..tmp.pending_len]);
            tmp.pending = [0u8; 8];
            tmp.pending_len = 0;
            tmp.process_block(&block);
        }
        if tmp.total_len >= 1 && tmp.total_len <= 8 {
            tmp.process_block(&[0u8; 8]);
        }
        [tmp.state[0], tmp.state[1], tmp.state[2], tmp.state[3]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, v) in k.iter_mut().enumerate() {
            *v = b.wrapping_add(i as u8);
        }
        k
    }

    #[test]
    fn block_encrypt_decrypt_roundtrip() {
        for sbox in [&SBOX_CRYPTOPRO_A, &SBOX_TC26_Z] {
            let c = Gost89::new(sbox, &key(7));
            let pt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            let ct = c.encrypt_block(&pt);
            assert_ne!(ct, pt);
            assert_eq!(c.decrypt_block(&ct), pt);
        }
    }

    #[test]
    fn magma_standard_vector_in_old_order() {
        // GOST R 34.12-2015 Magma test vector: same cipher and S-box (param Z),
        // but Magma reads blocks/keys in reversed byte order compared to GOST 28147-89.
        // magmacrypt(in) == gostcrypt(reverse(in), key with each 32-bit word reversed).
        let key = hex::decode("FFEEDDCCBBAA99887766554433221100F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF").unwrap();
        let mut key_rev = [0u8; 32];
        for i in 0..8 {
            let w = &key[4 * i..4 * i + 4];
            key_rev[4 * i..4 * i + 4].copy_from_slice(&[w[3], w[2], w[1], w[0]]);
        }
        let c = Gost89::new(&SBOX_TC26_Z, &key_rev);
        let mut pt = hex::decode("FEDCBA9876543210").unwrap();
        pt.reverse();
        let pt: [u8; 8] = pt.try_into().unwrap();
        let mut ct = c.encrypt_block(&pt);
        ct.reverse(); // magmacrypt writes the block in reversed byte order
        assert_eq!(hex::encode(&ct), "4ee901e5c2d8ca3d");
        ct.reverse();
        assert_eq!(c.decrypt_block(&ct), pt);
    }

    #[test]
    fn cfb_roundtrip_and_meshing() {
        let mut data = vec![0u8; 5000];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 31 + 17) as u8;
        }
        let k = key(0x33);
        let iv = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut enc = Gost89Cfb::new(SBOX_TC26_Z, &k, iv);
        let ct = enc.process(&data, true);
        assert_eq!(ct.len(), data.len());
        assert_ne!(ct, data);
        let mut dec = Gost89Cfb::new(SBOX_TC26_Z, &k, iv);
        let pt = dec.process(&ct, false);
        assert_eq!(pt, data);
        // chunked processing must give the same result
        let mut enc2 = Gost89Cfb::new(SBOX_TC26_Z, &k, iv);
        let mut ct2 = Vec::new();
        for chunk in data.chunks(7) {
            ct2.extend_from_slice(&enc2.process(chunk, true));
        }
        assert_eq!(ct2, ct);
    }

    #[test]
    fn rfc7836_b11_ecb_and_mac_vector() {
        let kek = hex::decode("A1AA5F7DE402D7B3D323F2991C8D4534013137010A83754FD0AF6D7CD4922ED9").unwrap();
        let seed = hex::decode("AF21434145656378").unwrap();
        let key = hex::decode("202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F").unwrap();
        let cek_enc = hex::decode("D15547F8EE85121BC87D4B1027D26027ECC071BBA6E72F3FEC6F620F56834C5A").unwrap();
        let cek_mac = hex::decode("BE33F052").unwrap();
        let k: [u8; 32] = kek.try_into().unwrap();
        let c = Gost89::new(&SBOX_TC26_Z, &k);
        assert_eq!(c.encrypt_ecb(&key), cek_enc);
        assert_eq!(c.decrypt_ecb(&cek_enc), key);
        let seed8: [u8; 8] = seed.try_into().unwrap();
        assert_eq!(c.mac_with_iv(&seed8, &key, 32), cek_mac);
    }

    #[test]
    fn rfc9189_a22_cryptopro_key_wrap_vector() {
        let kek: [u8; 32] = hex::decode("3FD999D1684A15CC9BDD5A35067AF69817150022E09554AC791A60F161F55349")
            .unwrap()
            .try_into()
            .unwrap();
        let ukm: [u8; 8] = hex::decode("FBF39D10E800AF70").unwrap().try_into().unwrap();
        let pms: [u8; 32] = hex::decode("CE0DD6B6704212152BE4695A7E89F64C8929A40DBF0A5A55C2CE002B06BAB62F")
            .unwrap()
            .try_into()
            .unwrap();
        let expected = hex::decode(
            "FBF39D10E800AF70D622D167A5642E29525A295CB9F28F96F28B0EFAA7D3A2BE\
             E149B01178C2DFD54C933657",
        )
        .unwrap();
        let wrapped = key_wrap(&SBOX_TC26_Z, &kek, &ukm, &pms);
        assert_eq!(hex::encode_upper(wrapped), hex::encode_upper(&expected));
        assert_eq!(key_unwrap(&SBOX_TC26_Z, &kek, &wrapped).unwrap(), pms);
    }

    #[test]
    fn key_wrap_roundtrip() {
        let kek = key(0x41);
        let ukm = [9u8, 8, 7, 6, 5, 4, 3, 2];
        let session = key(0x99);
        let wrapped = key_wrap(&SBOX_TC26_Z, &kek, &ukm, &session);
        assert_eq!(key_unwrap(&SBOX_TC26_Z, &kek, &wrapped).unwrap(), session);
        let mut bad = wrapped;
        bad[43] ^= 1;
        assert!(key_unwrap(&SBOX_TC26_Z, &kek, &bad).is_none());
        let mut badkek = kek;
        badkek[0] ^= 1;
        assert!(key_unwrap(&SBOX_TC26_Z, &badkek, &wrapped).is_none());
    }
}
