//! secp256k1 ECDSA public-key recovery.

use crate::keccak::keccak256;
use crate::u256::U256;

fn p() -> U256 {
    U256::from_be_bytes(&[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
    ])
}

fn n() -> U256 {
    U256::from_be_bytes(&[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ])
}

fn gx() -> U256 {
    U256::from_be_bytes(&[
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    ])
}

fn gy() -> U256 {
    U256::from_be_bytes(&[
        0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
        0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
    ])
}

fn fadd(a: U256, b: U256) -> U256 {
    a.addmod(b, p())
}
fn fsub(a: U256, b: U256) -> U256 {
    if a.gte(b) {
        a.wrapping_sub(b)
    } else {
        p().wrapping_sub(b.wrapping_sub(a))
    }
}
fn fmul(a: U256, b: U256) -> U256 {
    a.mulmod(b, p())
}
fn finv(a: U256) -> U256 {
    a.exp_mod(p().wrapping_sub(U256::from_u64(2)), p())
}
fn fsqrt(a: U256) -> U256 {
    // p % 4 == 3
    let exp = p().wrapping_add(U256::ONE).shr(2);
    a.exp_mod(exp, p())
}

#[derive(Clone, Copy)]
struct Jacobian {
    x: U256,
    y: U256,
    z: U256,
}

impl Jacobian {
    fn infinity() -> Jacobian {
        Jacobian {
            x: U256::ZERO,
            y: U256::ONE,
            z: U256::ZERO,
        }
    }
    fn from_affine(x: U256, y: U256) -> Jacobian {
        Jacobian {
            x,
            y,
            z: U256::ONE,
        }
    }
    fn is_infinity(self) -> bool {
        self.z.is_zero()
    }
    fn double(self) -> Jacobian {
        if self.is_infinity() || self.y.is_zero() {
            return Jacobian::infinity();
        }
        let a = fmul(self.x, self.x);
        let b = fmul(self.y, self.y);
        let c = fmul(b, b);
        let mut d = fadd(self.x, b);
        d = fmul(d, d);
        d = fsub(d, a);
        d = fsub(d, c);
        d = fadd(d, d);
        let e = fadd(fadd(a, a), a);
        let f = fmul(e, e);
        let x3 = fsub(f, fadd(d, d));
        let mut c8 = fadd(c, c);
        c8 = fadd(c8, c8);
        c8 = fadd(c8, c8);
        let y3 = fsub(fmul(e, fsub(d, x3)), c8);
        let z3 = fmul(fadd(self.y, self.y), self.z);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn add(self, other: Jacobian) -> Jacobian {
        if self.is_infinity() {
            return other;
        }
        if other.is_infinity() {
            return self;
        }
        let z1z1 = fmul(self.z, self.z);
        let z2z2 = fmul(other.z, other.z);
        let u1 = fmul(self.x, z2z2);
        let u2 = fmul(other.x, z1z1);
        let s1 = fmul(self.y, fmul(other.z, z2z2));
        let s2 = fmul(other.y, fmul(self.z, z1z1));
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            }
            return Jacobian::infinity();
        }
        let h = fsub(u2, u1);
        let i = fmul(fadd(h, h), fadd(h, h));
        let j = fmul(h, i);
        let r = fadd(fsub(s2, s1), fsub(s2, s1));
        let v = fmul(u1, i);
        let x3 = fsub(fsub(fmul(r, r), j), fadd(v, v));
        let y3 = fsub(fmul(r, fsub(v, x3)), fadd(fmul(s1, j), fmul(s1, j)));
        let z3 = fmul(fsub(fsub(fmul(fadd(self.z, other.z), fadd(self.z, other.z)), z1z1), z2z2), h);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn mul(self, scalar: U256) -> Jacobian {
        let mut result = Jacobian::infinity();
        let mut base = self;
        let mut k = scalar;
        while !k.is_zero() {
            if k.limbs[0] & 1 == 1 {
                result = result.add(base);
            }
            base = base.double();
            k = k.shr(1);
        }
        result
    }
    fn to_affine(self) -> Option<(U256, U256)> {
        if self.is_infinity() {
            return None;
        }
        let zinv = finv(self.z);
        let zinv2 = fmul(zinv, zinv);
        let zinv3 = fmul(zinv2, zinv);
        Some((fmul(self.x, zinv2), fmul(self.y, zinv3)))
    }
}

fn generator() -> Jacobian {
    Jacobian::from_affine(gx(), gy())
}

fn on_curve(x: U256, y: U256) -> bool {
    if x.gte(p()) || y.gte(p()) {
        return false;
    }
    let y2 = fmul(y, y);
    let x3 = fmul(fmul(x, x), x);
    y2 == fadd(x3, U256::from_u64(7))
}

pub fn ecrecover(msg: &[u8; 32], recid: u8, r: U256, s: U256) -> Option<[u8; 20]> {
    if r.is_zero() || s.is_zero() || r.gte(n()) || s.gte(n()) {
        return None;
    }
    if recid > 3 {
        return None;
    }
    let x = if recid >= 2 {
        r.wrapping_add(n())
    } else {
        r
    };
    if x.gte(p()) {
        return None;
    }
    let y2 = fadd(fmul(fmul(x, x), x), U256::from_u64(7));
    let mut y = fsqrt(y2);
    if fmul(y, y) != y2 {
        return None;
    }
    let y_odd = y.limbs[0] & 1 == 1;
    let want_odd = recid & 1 == 1;
    if y_odd != want_odd {
        y = p().wrapping_sub(y);
    }
    if !on_curve(x, y) {
        return None;
    }
    let r_point = Jacobian::from_affine(x, y);
    let e = U256::from_be_bytes(msg);
    let r_inv = r.exp_mod(n().wrapping_sub(U256::from_u64(2)), n());
    let u1 = n().wrapping_sub(e.wrapping_rem(n())).mulmod(r_inv, n());
    let u2 = s.mulmod(r_inv, n());
    let q = generator().mul(u1).add(r_point.mul(u2));
    let (qx, qy) = q.to_affine()?;
    let mut pub_bytes = [0u8; 64];
    pub_bytes[..32].copy_from_slice(&qx.to_be_bytes());
    pub_bytes[32..].copy_from_slice(&qy.to_be_bytes());
    let hash = keccak256(&pub_bytes);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    Some(addr)
}

pub fn public_key(secret: U256) -> Option<([u8; 32], [u8; 32])> {
    if secret.is_zero() || secret.gte(n()) {
        return None;
    }
    generator().mul(secret).to_affine().map(|(x, y)| (x.to_be_bytes(), y.to_be_bytes()))
}

pub fn sign(msg: &[u8; 32], secret: U256) -> (u8, U256, U256) {
    let e = U256::from_be_bytes(msg).wrapping_rem(n());
    let mut counter = 1u64;
    loop {
        let mut seed = Vec::with_capacity(72);
        seed.extend_from_slice(&secret.to_be_bytes());
        seed.extend_from_slice(msg);
        seed.extend_from_slice(&counter.to_be_bytes());
        let k = U256::from_be_bytes(&keccak256(&seed)).wrapping_rem(n());
        counter += 1;
        if k.is_zero() {
            continue;
        }
        let Some((rx, ry)) = generator().mul(k).to_affine() else {
            continue;
        };
        let r = rx.wrapping_rem(n());
        if r.is_zero() {
            continue;
        }
        let k_inv = k.exp_mod(n().wrapping_sub(U256::from_u64(2)), n());
        let mut s = e.addmod(r.mulmod(secret, n()), n()).mulmod(k_inv, n());
        if s.is_zero() {
            continue;
        }
        let mut recid = if ry.limbs[0] & 1 == 1 { 1u8 } else { 0u8 };
        if rx.gte(n()) {
            recid |= 2;
        }
        let half = n().shr(1);
        if s.gt(half) {
            s = n().wrapping_sub(s);
            recid ^= 1;
        }
        return (recid, r, s);
    }
}

pub fn recover_address(msg: &[u8; 32], v: u64, r: U256, s: U256) -> Option<[u8; 20]> {
    let recid = if v >= 35 {
        ((v - 35) % 2) as u8
    } else if v >= 27 {
        (v - 27) as u8
    } else {
        v as u8
    };
    ecrecover(msg, recid, r, s)
}
