//! 256-bit unsigned integer, little-endian limbs.

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256 {
    pub limbs: [u64; 4],
}

impl U256 {
    pub const ZERO: U256 = U256 { limbs: [0, 0, 0, 0] };
    pub const ONE: U256 = U256 { limbs: [1, 0, 0, 0] };
    pub const MAX: U256 = U256 {
        limbs: [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
    };

    pub fn from_u64(x: u64) -> U256 {
        U256 {
            limbs: [x, 0, 0, 0],
        }
    }

    pub fn from_usize(x: usize) -> U256 {
        U256::from_u64(x as u64)
    }

    pub fn from_be_bytes(bytes: &[u8]) -> U256 {
        let mut buf = [0u8; 32];
        if bytes.len() >= 32 {
            buf.copy_from_slice(&bytes[bytes.len() - 32..]);
        } else {
            buf[32 - bytes.len()..].copy_from_slice(bytes);
        }
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut v = 0u64;
            for j in 0..8 {
                v = (v << 8) | buf[i * 8 + j] as u64;
            }
            limbs[3 - i] = v;
        }
        U256 { limbs }
    }

    pub fn from_le_bytes(bytes: &[u8]) -> U256 {
        let mut buf = [0u8; 32];
        let n = if bytes.len() > 32 { 32 } else { bytes.len() };
        buf[..n].copy_from_slice(&bytes[..n]);
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut v = 0u64;
            for j in 0..8 {
                v |= (buf[i * 8 + j] as u64) << (8 * j);
            }
            limbs[i] = v;
        }
        U256 { limbs }
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.limbs[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.limbs[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.limbs[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.limbs[0].to_be_bytes());
        out
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let v = self.limbs[i];
            for j in 0..8 {
                out[i * 8 + j] = (v >> (8 * j)) as u8;
            }
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self.limbs[0] == 0 && self.limbs[1] == 0 && self.limbs[2] == 0 && self.limbs[3] == 0
    }

    pub fn bit(self, i: usize) -> bool {
        if i >= 256 {
            return false;
        }
        (self.limbs[i / 64] >> (i % 64)) & 1 == 1
    }

    pub fn bits(self) -> usize {
        for i in (0..4).rev() {
            if self.limbs[i] != 0 {
                return i * 64 + (64 - self.limbs[i].leading_zeros() as usize);
            }
        }
        0
    }

    pub fn low_u64(self) -> u64 {
        self.limbs[0]
    }

    pub fn as_usize(self) -> Option<usize> {
        if self.limbs[1] != 0 || self.limbs[2] != 0 || self.limbs[3] != 0 {
            return None;
        }
        if self.limbs[0] > usize::MAX as u64 {
            return None;
        }
        Some(self.limbs[0] as usize)
    }

    pub fn byte(self, i: usize) -> u8 {
        if i >= 32 {
            return 0;
        }
        self.to_be_bytes()[i]
    }

    pub fn cmp(self, other: U256) -> i32 {
        for i in (0..4).rev() {
            if self.limbs[i] < other.limbs[i] {
                return -1;
            }
            if self.limbs[i] > other.limbs[i] {
                return 1;
            }
        }
        0
    }

    pub fn lt(self, other: U256) -> bool {
        self.cmp(other) < 0
    }
    pub fn gt(self, other: U256) -> bool {
        self.cmp(other) > 0
    }
    pub fn lte(self, other: U256) -> bool {
        self.cmp(other) <= 0
    }
    pub fn gte(self, other: U256) -> bool {
        self.cmp(other) >= 0
    }

    pub fn overflowing_add(self, other: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.limbs[i] as u128 + other.limbs[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (U256 { limbs: out }, carry != 0)
    }

    pub fn wrapping_add(self, other: U256) -> U256 {
        self.overflowing_add(other).0
    }

    pub fn overflowing_sub(self, other: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = self.limbs[i] as i128 - other.limbs[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        (U256 { limbs: out }, borrow != 0)
    }

    pub fn wrapping_sub(self, other: U256) -> U256 {
        self.overflowing_sub(other).0
    }

    pub fn wrapping_mul(self, other: U256) -> U256 {
        let mut prod = [0u128; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let idx = i + j;
                let cur = prod[idx] + (self.limbs[i] as u128) * (other.limbs[j] as u128) + carry;
                prod[idx] = cur & 0xffff_ffff_ffff_ffff;
                carry = cur >> 64;
            }
            prod[i + 4] += carry;
        }
        U256 {
            limbs: [
                prod[0] as u64,
                prod[1] as u64,
                prod[2] as u64,
                prod[3] as u64,
            ],
        }
    }

    pub fn overflowing_mul(self, other: U256) -> (U256, bool) {
        let mut prod = [0u128; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let idx = i + j;
                let cur = prod[idx] + (self.limbs[i] as u128) * (other.limbs[j] as u128) + carry;
                prod[idx] = cur & 0xffff_ffff_ffff_ffff;
                carry = cur >> 64;
            }
            prod[i + 4] += carry;
        }
        let overflow = prod[4] != 0 || prod[5] != 0 || prod[6] != 0 || prod[7] != 0;
        (
            U256 {
                limbs: [
                    prod[0] as u64,
                    prod[1] as u64,
                    prod[2] as u64,
                    prod[3] as u64,
                ],
            },
            overflow,
        )
    }

    pub fn bitand(self, other: U256) -> U256 {
        U256 {
            limbs: [
                self.limbs[0] & other.limbs[0],
                self.limbs[1] & other.limbs[1],
                self.limbs[2] & other.limbs[2],
                self.limbs[3] & other.limbs[3],
            ],
        }
    }

    pub fn bitor(self, other: U256) -> U256 {
        U256 {
            limbs: [
                self.limbs[0] | other.limbs[0],
                self.limbs[1] | other.limbs[1],
                self.limbs[2] | other.limbs[2],
                self.limbs[3] | other.limbs[3],
            ],
        }
    }

    pub fn bitxor(self, other: U256) -> U256 {
        U256 {
            limbs: [
                self.limbs[0] ^ other.limbs[0],
                self.limbs[1] ^ other.limbs[1],
                self.limbs[2] ^ other.limbs[2],
                self.limbs[3] ^ other.limbs[3],
            ],
        }
    }

    pub fn bitnot(self) -> U256 {
        U256 {
            limbs: [
                !self.limbs[0],
                !self.limbs[1],
                !self.limbs[2],
                !self.limbs[3],
            ],
        }
    }

    pub fn shl(self, shift: usize) -> U256 {
        if shift >= 256 {
            return U256::ZERO;
        }
        let limb_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in (0..4).rev() {
            if i < limb_shift {
                continue;
            }
            let src = i - limb_shift;
            let mut v = self.limbs[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                v |= self.limbs[src - 1] >> (64 - bit_shift);
            }
            out[i] = v;
        }
        U256 { limbs: out }
    }

    pub fn shr(self, shift: usize) -> U256 {
        if shift >= 256 {
            return U256::ZERO;
        }
        let limb_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in 0..4 {
            let src = i + limb_shift;
            if src >= 4 {
                continue;
            }
            let mut v = self.limbs[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 4 {
                v |= self.limbs[src + 1] << (64 - bit_shift);
            }
            out[i] = v;
        }
        U256 { limbs: out }
    }

    pub fn sar(self, shift: usize) -> U256 {
        let negative = self.bit(255);
        if shift >= 256 {
            return if negative { U256::MAX } else { U256::ZERO };
        }
        let mut out = self.shr(shift);
        if negative && shift > 0 {
            let fill = U256::MAX.shl(256 - shift);
            out = out.bitor(fill);
        }
        out
    }

    pub fn div_mod(self, other: U256) -> (U256, U256) {
        if other.is_zero() {
            return (U256::ZERO, U256::ZERO);
        }
        if self.lt(other) {
            return (U256::ZERO, self);
        }
        if other.limbs[1] == 0 && other.limbs[2] == 0 && other.limbs[3] == 0 {
            return self.div_mod_u64(other.limbs[0]);
        }
        let mut quot = U256::ZERO;
        let mut rem = U256::ZERO;
        for i in (0..256).rev() {
            rem = rem.shl(1);
            if self.bit(i) {
                rem.limbs[0] |= 1;
            }
            if rem.gte(other) {
                rem = rem.wrapping_sub(other);
                quot.limbs[i / 64] |= 1u64 << (i % 64);
            }
        }
        (quot, rem)
    }

    fn div_mod_u64(self, d: u64) -> (U256, U256) {
        let mut rem = 0u128;
        let mut quot = [0u64; 4];
        for i in (0..4).rev() {
            let cur = (rem << 64) | self.limbs[i] as u128;
            quot[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        (U256 { limbs: quot }, U256::from_u64(rem as u64))
    }

    pub fn wrapping_div(self, other: U256) -> U256 {
        self.div_mod(other).0
    }

    pub fn wrapping_rem(self, other: U256) -> U256 {
        self.div_mod(other).1
    }

    pub fn is_negative(self) -> bool {
        self.bit(255)
    }

    pub fn signed_neg(self) -> U256 {
        U256::ZERO.wrapping_sub(self)
    }

    pub fn sdiv(self, other: U256) -> U256 {
        if other.is_zero() {
            return U256::ZERO;
        }
        let min = U256::ONE.shl(255);
        if self == min && other == U256::MAX {
            return min;
        }
        let (a, a_neg) = if self.is_negative() {
            (self.signed_neg(), true)
        } else {
            (self, false)
        };
        let (b, b_neg) = if other.is_negative() {
            (other.signed_neg(), true)
        } else {
            (other, false)
        };
        let q = a.wrapping_div(b);
        if a_neg != b_neg {
            q.signed_neg()
        } else {
            q
        }
    }

    pub fn smod(self, other: U256) -> U256 {
        if other.is_zero() {
            return U256::ZERO;
        }
        let a_neg = self.is_negative();
        let a = if a_neg { self.signed_neg() } else { self };
        let b = if other.is_negative() {
            other.signed_neg()
        } else {
            other
        };
        let r = a.wrapping_rem(b);
        if a_neg {
            r.signed_neg()
        } else {
            r
        }
    }

    pub fn slt(self, other: U256) -> bool {
        let sa = self.is_negative();
        let sb = other.is_negative();
        if sa != sb {
            return sa;
        }
        self.lt(other)
    }

    pub fn sgt(self, other: U256) -> bool {
        other.slt(self)
    }

    pub fn addmod(self, other: U256, modulo: U256) -> U256 {
        if modulo.is_zero() {
            return U256::ZERO;
        }
        let (sum, overflow) = self.overflowing_add(other);
        if !overflow {
            return sum.wrapping_rem(modulo);
        }
        // 2^256 + sum  (mod m). Compute via 512-bit reduction by repeated subtract of m shifted.
        let mut wide = [0u64; 5];
        wide[0] = sum.limbs[0];
        wide[1] = sum.limbs[1];
        wide[2] = sum.limbs[2];
        wide[3] = sum.limbs[3];
        wide[4] = 1;
        reduce_wide5(wide, modulo)
    }

    pub fn mulmod(self, other: U256, modulo: U256) -> U256 {
        if modulo.is_zero() {
            return U256::ZERO;
        }
        let mut prod = [0u128; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let idx = i + j;
                let cur = prod[idx] + (self.limbs[i] as u128) * (other.limbs[j] as u128) + carry;
                prod[idx] = cur & 0xffff_ffff_ffff_ffff;
                carry = cur >> 64;
            }
            prod[i + 4] += carry;
        }
        let mut wide = [0u64; 8];
        for i in 0..8 {
            wide[i] = prod[i] as u64;
        }
        reduce_wide8(wide, modulo)
    }

    pub fn exp(self, mut exponent: U256) -> U256 {
        let mut base = self;
        let mut result = U256::ONE;
        while !exponent.is_zero() {
            if exponent.limbs[0] & 1 == 1 {
                result = result.wrapping_mul(base);
            }
            exponent = exponent.shr(1);
            if !exponent.is_zero() {
                base = base.wrapping_mul(base);
            }
        }
        result
    }

    pub fn exp_mod(self, mut exponent: U256, modulo: U256) -> U256 {
        if modulo.is_zero() {
            return U256::ZERO;
        }
        if modulo == U256::ONE {
            return U256::ZERO;
        }
        let mut base = self.wrapping_rem(modulo);
        let mut result = U256::ONE;
        while !exponent.is_zero() {
            if exponent.limbs[0] & 1 == 1 {
                result = result.mulmod(base, modulo);
            }
            exponent = exponent.shr(1);
            if !exponent.is_zero() {
                base = base.mulmod(base, modulo);
            }
        }
        result
    }

    pub fn signextend(self, byte_index: U256) -> U256 {
        if byte_index.gte(U256::from_u64(31)) {
            return self;
        }
        let idx = byte_index.low_u64() as usize;
        let bit = idx * 8 + 7;
        let mask = U256::ONE.shl(bit + 1).wrapping_sub(U256::ONE);
        if self.bit(bit) {
            self.bitor(mask.bitnot())
        } else {
            self.bitand(mask)
        }
    }

    pub fn byte_op(self, index: U256) -> U256 {
        if index.gte(U256::from_u64(32)) {
            return U256::ZERO;
        }
        let i = index.low_u64() as usize;
        U256::from_u64(self.byte(i) as u64)
    }
}

fn reduce_wide5(wide: [u64; 5], modulo: U256) -> U256 {
    reduce_bits(&wide, 320, modulo)
}

fn reduce_wide8(wide: [u64; 8], modulo: U256) -> U256 {
    reduce_bits(&wide, 512, modulo)
}

fn reduce_bits(wide: &[u64], bits: usize, modulo: U256) -> U256 {
    let mut rem = U256::ZERO;
    let mut rem_hi = false;
    for i in (0..bits).rev() {
        rem_hi = rem.bit(255);
        rem = rem.shl(1);
        let bit = (wide[i / 64] >> (i % 64)) & 1;
        if bit == 1 {
            rem.limbs[0] |= 1;
        }
        if rem_hi || rem.gte(modulo) {
            rem = rem.wrapping_sub(modulo);
            rem_hi = false;
        }
    }
    rem
}

pub fn u256_from_hex(text: &str) -> Result<U256, String> {
    let trimmed = text.trim();
    let (prefix, digits) = if let Some(rest) = trimmed.strip_prefix("0x") {
        ("0x", rest)
    } else if let Some(rest) = trimmed.strip_prefix("0X") {
        ("0x", rest)
    } else {
        ("", trimmed)
    };
    let padded;
    let hex = if digits.len() % 2 == 1 {
        padded = format!("{prefix}0{digits}");
        padded.as_str()
    } else {
        trimmed
    };
    let bytes = crate::hex::decode(hex)?;
    Ok(U256::from_be_bytes(&bytes))
}
