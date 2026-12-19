//! Keccak-256 (Ethereum padding, not NIST SHA-3).

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f(state: &mut [u64; 25]) {
    for round in 0..24 {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut last = state[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = state[j];
            state[j] = last.rotate_left(ROT[i]);
            last = tmp;
        }
        for y in 0..5 {
            let mut row = [0u64; 5];
            for x in 0..5 {
                row[x] = state[x + 5 * y];
            }
            for x in 0..5 {
                state[x + 5 * y] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }
        state[0] ^= RC[round];
    }
}

pub struct Keccak256 {
    state: [u64; 25],
    buf: [u8; 136],
    filled: usize,
}

impl Keccak256 {
    pub fn new() -> Keccak256 {
        Keccak256 {
            state: [0u64; 25],
            buf: [0u8; 136],
            filled: 0,
        }
    }

    fn absorb_block(&mut self) {
        for i in 0..17 {
            let mut v = 0u64;
            for j in 0..8 {
                v |= (self.buf[i * 8 + j] as u64) << (8 * j);
            }
            self.state[i] ^= v;
        }
        keccak_f(&mut self.state);
        self.filled = 0;
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut offset = 0;
        while offset < data.len() {
            let take = core::cmp::min(136 - self.filled, data.len() - offset);
            self.buf[self.filled..self.filled + take].copy_from_slice(&data[offset..offset + take]);
            self.filled += take;
            offset += take;
            if self.filled == 136 {
                self.absorb_block();
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.buf[self.filled] = 0x01;
        for i in self.filled + 1..136 {
            self.buf[i] = 0;
        }
        self.buf[135] |= 0x80;
        self.absorb_block();
        let mut out = [0u8; 32];
        for i in 0..4 {
            let v = self.state[i];
            for j in 0..8 {
                out[i * 8 + j] = (v >> (8 * j)) as u8;
            }
        }
        out
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize()
}

pub fn keccak256_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(a);
    h.update(b);
    h.finalize()
}
