//! Node cryptography: SHA-256 HMAC, AES, CRC-32, ECIES, and OS randomness.

use crate::keccak::keccak256;
use crate::secp256k1;
use crate::sha256::sha256;
use crate::u256::U256;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut file, &mut out);
    }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !c
}

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn xtime(x: u8) -> u8 {
    let h = x & 0x80;
    let mut y = x << 1;
    if h != 0 {
        y ^= 0x1b;
    }
    y
}

pub struct Aes {
    round_keys: Vec<u8>,
    rounds: usize,
}

impl Aes {
    pub fn new(key: &[u8]) -> Aes {
        let nk = key.len() / 4;
        let rounds = nk + 6;
        let mut w = vec![0u8; 16 * (rounds + 1)];
        w[..key.len()].copy_from_slice(key);
        let mut rcon = 1u8;
        let mut i = nk;
        let total = 4 * (rounds + 1);
        while i < total {
            let mut t = [
                w[(i - 1) * 4],
                w[(i - 1) * 4 + 1],
                w[(i - 1) * 4 + 2],
                w[(i - 1) * 4 + 3],
            ];
            if i % nk == 0 {
                t = [
                    SBOX[t[1] as usize] ^ rcon,
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = [
                    SBOX[t[0] as usize],
                    SBOX[t[1] as usize],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                ];
            }
            for j in 0..4 {
                w[i * 4 + j] = w[(i - nk) * 4 + j] ^ t[j];
            }
            i += 1;
        }
        Aes {
            round_keys: w,
            rounds,
        }
    }

    pub fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        add_round_key(&mut s, &self.round_keys, 0);
        for round in 1..self.rounds {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, &self.round_keys, round);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.round_keys, self.rounds);
        s
    }
}

fn add_round_key(s: &mut [u8; 16], keys: &[u8], round: usize) {
    let off = round * 16;
    for i in 0..16 {
        s[i] ^= keys[off + i];
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        s[i] = xtime(a0) ^ xtime(a1) ^ a1 ^ a2 ^ a3;
        s[i + 1] = a0 ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3;
        s[i + 2] = a0 ^ a1 ^ xtime(a2) ^ xtime(a3) ^ a3;
        s[i + 3] = xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3);
    }
}

pub struct Ctr {
    aes: Aes,
    counter: [u8; 16],
    stream: [u8; 16],
    used: usize,
}

impl Ctr {
    pub fn new(key: &[u8], iv: [u8; 16]) -> Ctr {
        Ctr {
            aes: Aes::new(key),
            counter: iv,
            stream: [0u8; 16],
            used: 16,
        }
    }

    pub fn xor(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.used == 16 {
                self.stream = self.aes.encrypt_block(&self.counter);
                inc_counter(&mut self.counter);
                self.used = 0;
            }
            *b ^= self.stream[self.used];
            self.used += 1;
        }
    }
}

fn inc_counter(counter: &mut [u8; 16]) {
    let mut i = 16;
    while i > 0 {
        i -= 1;
        counter[i] = counter[i].wrapping_add(1);
        if counter[i] != 0 {
            break;
        }
    }
}

fn concat_kdf(z: &[u8], s1: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < len {
        let mut buf = Vec::new();
        buf.extend_from_slice(&counter.to_be_bytes());
        buf.extend_from_slice(z);
        buf.extend_from_slice(s1);
        out.extend_from_slice(&sha256(&buf));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// ECIES encrypt for secp256k1 (AES-128-CTR, HMAC-SHA256).
pub fn ecies_encrypt(remote_pub: &[u8; 64], plaintext: &[u8], s2: &[u8]) -> Result<Vec<u8>, String> {
    let mut eph = [0u8; 32];
    loop {
        let rnd = random_bytes(32);
        eph.copy_from_slice(&rnd);
        let secret = U256::from_be_bytes(&eph);
        if let Some((x, y)) = secp256k1::public_key(secret) {
            let mut pub64 = [0u8; 64];
            pub64[..32].copy_from_slice(&x);
            pub64[32..].copy_from_slice(&y);
            let z = secp256k1::ecdh_x(secret, remote_pub).ok_or_else(|| String::from("ecdh"))?;
            let kdf = concat_kdf(&z, &[], 32);
            let ke = &kdf[..16];
            let km_raw = &kdf[16..];
            let km = sha256(km_raw);
            let iv_bytes = random_bytes(16);
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&iv_bytes);
            let mut ct = plaintext.to_vec();
            let mut ctr = Ctr::new(ke, iv);
            ctr.xor(&mut ct);
            let mut em = Vec::with_capacity(16 + ct.len());
            em.extend_from_slice(&iv);
            em.extend_from_slice(&ct);
            let mut mac_input = em.clone();
            mac_input.extend_from_slice(s2);
            let tag = hmac_sha256(&km, &mac_input);
            let mut out = Vec::with_capacity(65 + em.len() + 32);
            out.push(0x04);
            out.extend_from_slice(&pub64);
            out.extend_from_slice(&em);
            out.extend_from_slice(&tag);
            return Ok(out);
        }
    }
}

pub fn ecies_decrypt(secret: U256, packet: &[u8], s2: &[u8]) -> Result<Vec<u8>, String> {
    if packet.len() < 65 + 16 + 32 {
        return Err(String::from("ecies packet too short"));
    }
    if packet[0] != 0x04 {
        return Err(String::from("ecies pubkey"));
    }
    let mut remote = [0u8; 64];
    remote.copy_from_slice(&packet[1..65]);
    let z = secp256k1::ecdh_x(secret, &remote).ok_or_else(|| String::from("ecdh"))?;
    let kdf = concat_kdf(&z, &[], 32);
    let ke = &kdf[..16];
    let km = sha256(&kdf[16..]);
    let em = &packet[65..packet.len() - 32];
    let tag = &packet[packet.len() - 32..];
    let mut mac_input = em.to_vec();
    mac_input.extend_from_slice(s2);
    let expect = hmac_sha256(&km, &mac_input);
    if expect.as_slice() != tag {
        return Err(String::from("ecies mac"));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&em[..16]);
    let mut plain = em[16..].to_vec();
    let mut ctr = Ctr::new(ke, iv);
    ctr.xor(&mut plain);
    Ok(plain)
}

pub fn keccak_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(a.len() + b.len());
    buf.extend_from_slice(a);
    buf.extend_from_slice(b);
    keccak256(&buf)
}
