//! BN254 (alt_bn128) curve operations for precompiles 0x06, 0x07 and 0x08.

use crate::u256::U256;

fn fp_mod() -> U256 {
    U256::from_be_bytes(&[
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
    ])
}

fn curve_order() -> U256 {
    U256::from_be_bytes(&[
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
    ])
}

fn fadd(a: U256, b: U256) -> U256 {
    a.addmod(b, fp_mod())
}
fn fsub(a: U256, b: U256) -> U256 {
    if a.gte(b) {
        a.wrapping_sub(b)
    } else {
        fp_mod().wrapping_sub(b.wrapping_sub(a))
    }
}
fn fmul(a: U256, b: U256) -> U256 {
    a.mulmod(b, fp_mod())
}
fn finv(a: U256) -> U256 {
    a.exp_mod(fp_mod().wrapping_sub(U256::from_u64(2)), fp_mod())
}
fn fneg(a: U256) -> U256 {
    if a.is_zero() {
        a
    } else {
        fp_mod().wrapping_sub(a)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp2 {
    c0: U256,
    c1: U256,
}

impl Fp2 {
    fn zero() -> Self {
        Self {
            c0: U256::ZERO,
            c1: U256::ZERO,
        }
    }
    fn one() -> Self {
        Self {
            c0: U256::ONE,
            c1: U256::ZERO,
        }
    }
    fn is_zero(self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }
    fn add(self, o: Self) -> Self {
        Self {
            c0: fadd(self.c0, o.c0),
            c1: fadd(self.c1, o.c1),
        }
    }
    fn sub(self, o: Self) -> Self {
        Self {
            c0: fsub(self.c0, o.c0),
            c1: fsub(self.c1, o.c1),
        }
    }
    fn neg(self) -> Self {
        Self {
            c0: fneg(self.c0),
            c1: fneg(self.c1),
        }
    }
    fn mul(self, o: Self) -> Self {
        // (a+bu)(c+du) = (ac-bd) + (ad+bc)u, u^2 = -1
        let ac = fmul(self.c0, o.c0);
        let bd = fmul(self.c1, o.c1);
        let ad = fmul(self.c0, o.c1);
        let bc = fmul(self.c1, o.c0);
        Self {
            c0: fsub(ac, bd),
            c1: fadd(ad, bc),
        }
    }
    fn square(self) -> Self {
        self.mul(self)
    }
    fn mul_fp(self, k: U256) -> Self {
        Self {
            c0: fmul(self.c0, k),
            c1: fmul(self.c1, k),
        }
    }
    fn conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: fneg(self.c1),
        }
    }
    fn inv(self) -> Self {
        let n = fadd(fmul(self.c0, self.c0), fmul(self.c1, self.c1));
        let inv = finv(n);
        Self {
            c0: fmul(self.c0, inv),
            c1: fneg(fmul(self.c1, inv)),
        }
    }
    /// Multiply by the non-residue 9 + u.
    fn mul_xi(self) -> Self {
        let nine = U256::from_u64(9);
        // (c0 + c1 u)(9 + u) = (9 c0 - c1) + (c0 + 9 c1) u
        Self {
            c0: fsub(fmul(self.c0, nine), self.c1),
            c1: fadd(self.c0, fmul(self.c1, nine)),
        }
    }
}

#[derive(Clone, Copy)]
struct G1 {
    x: U256,
    y: U256,
    inf: bool,
}

impl G1 {
    fn infinity() -> Self {
        Self {
            x: U256::ZERO,
            y: U256::ZERO,
            inf: true,
        }
    }
    fn on_curve(self) -> bool {
        if self.inf {
            return true;
        }
        let y2 = fmul(self.y, self.y);
        let x3 = fmul(fmul(self.x, self.x), self.x);
        y2 == fadd(x3, U256::from_u64(3))
    }
    fn neg(self) -> Self {
        if self.inf {
            self
        } else {
            Self {
                x: self.x,
                y: fneg(self.y),
                inf: false,
            }
        }
    }
    fn double(self) -> Self {
        if self.inf || self.y.is_zero() {
            return Self::infinity();
        }
        let xx = fmul(self.x, self.x);
        let three_xx = fadd(fadd(xx, xx), xx);
        let two_y = fadd(self.y, self.y);
        let lambda = fmul(three_xx, finv(two_y));
        let x3 = fsub(fmul(lambda, lambda), fadd(self.x, self.x));
        let y3 = fsub(fmul(lambda, fsub(self.x, x3)), self.y);
        Self {
            x: x3,
            y: y3,
            inf: false,
        }
    }
    fn add(self, o: Self) -> Self {
        if self.inf {
            return o;
        }
        if o.inf {
            return self;
        }
        if self.x == o.x {
            if self.y == o.y {
                return self.double();
            }
            return Self::infinity();
        }
        let lambda = fmul(fsub(o.y, self.y), finv(fsub(o.x, self.x)));
        let x3 = fsub(fsub(fmul(lambda, lambda), self.x), o.x);
        let y3 = fsub(fmul(lambda, fsub(self.x, x3)), self.y);
        Self {
            x: x3,
            y: y3,
            inf: false,
        }
    }
    fn mul(self, mut k: U256) -> Self {
        let mut acc = Self::infinity();
        let mut base = self;
        while !k.is_zero() {
            if k.bit(0) {
                acc = acc.add(base);
            }
            base = base.double();
            k = k.shr(1);
        }
        acc
    }
}

#[derive(Clone, Copy)]
struct G2 {
    x: Fp2,
    y: Fp2,
    inf: bool,
}

impl G2 {
    fn infinity() -> Self {
        Self {
            x: Fp2::zero(),
            y: Fp2::zero(),
            inf: true,
        }
    }
    fn on_curve(self) -> bool {
        if self.inf {
            return true;
        }
        let y2 = self.y.square();
        let x3 = self.x.square().mul(self.x);
        // twist b = 3 / (9+u) = 3 * (9+u)^{-1}
        let b = Fp2 {
            c0: U256::from_u64(3),
            c1: U256::ZERO,
        }
        .mul(
            Fp2 {
                c0: U256::from_u64(9),
                c1: U256::ONE,
            }
            .inv(),
        );
        y2 == x3.add(b)
    }
    fn neg(self) -> Self {
        if self.inf {
            self
        } else {
            Self {
                x: self.x,
                y: self.y.neg(),
                inf: false,
            }
        }
    }
    fn double(self) -> Self {
        if self.inf || self.y.is_zero() {
            return Self::infinity();
        }
        let xx = self.x.square();
        let three_xx = xx.add(xx).add(xx);
        let two_y = self.y.add(self.y);
        let lambda = three_xx.mul(two_y.inv());
        let x3 = lambda.square().sub(self.x.add(self.x));
        let y3 = lambda.mul(self.x.sub(x3)).sub(self.y);
        Self {
            x: x3,
            y: y3,
            inf: false,
        }
    }
    fn add(self, o: Self) -> Self {
        if self.inf {
            return o;
        }
        if o.inf {
            return self;
        }
        if self.x == o.x {
            if self.y == o.y {
                return self.double();
            }
            return Self::infinity();
        }
        let lambda = o.y.sub(self.y).mul(o.x.sub(self.x).inv());
        let x3 = lambda.square().sub(self.x).sub(o.x);
        let y3 = lambda.mul(self.x.sub(x3)).sub(self.y);
        Self {
            x: x3,
            y: y3,
            inf: false,
        }
    }
    fn mul(self, mut k: U256) -> Self {
        let mut acc = Self::infinity();
        let mut base = self;
        while !k.is_zero() {
            if k.bit(0) {
                acc = acc.add(base);
            }
            base = base.double();
            k = k.shr(1);
        }
        acc
    }
    fn in_subgroup(self) -> bool {
        self.on_curve() && self.mul(curve_order()).inf
    }
    /// Untwist to E over Fp12, used by the pairing. Coordinates land in Fp2.
    fn frobenius(self) -> Self {
        if self.inf {
            return self;
        }
        // (x, y) -> (x^p * gamma_x, y^p * gamma_y)
        // For BN254, Frobenius on the twist uses conjugation times constants.
        let x = self.x.conjugate().mul(frobenius_x());
        let y = self.y.conjugate().mul(frobenius_y());
        Self { x, y, inf: false }
    }
}

fn frobenius_x() -> Fp2 {
    // (9+u)^((p-1)/3)
    let exp = fp_mod().wrapping_sub(U256::ONE).div_mod(U256::from_u64(3)).0;
    fp2_pow(
        Fp2 {
            c0: U256::from_u64(9),
            c1: U256::ONE,
        },
        exp,
    )
}

fn frobenius_y() -> Fp2 {
    let exp = fp_mod().wrapping_sub(U256::ONE).div_mod(U256::from_u64(2)).0;
    fp2_pow(
        Fp2 {
            c0: U256::from_u64(9),
            c1: U256::ONE,
        },
        exp,
    )
}

fn fp2_pow(mut base: Fp2, mut exp: U256) -> Fp2 {
    let mut acc = Fp2::one();
    while !exp.is_zero() {
        if exp.bit(0) {
            acc = acc.mul(base);
        }
        base = base.square();
        exp = exp.shr(1);
    }
    acc
}

fn read_fp(input: &[u8], offset: usize) -> Option<U256> {
    let mut buf = [0u8; 32];
    if offset < input.len() {
        let n = core::cmp::min(32, input.len() - offset);
        buf[32 - n..].copy_from_slice(&input[offset..offset + n]);
        // values are big-endian and right-padded? Precompile inputs are left-aligned
        // 32-byte words. If the slice is short, the missing bytes are trailing zeros
        // only when we padded the whole input. Callers pass a padded buffer.
        if n < 32 && offset + n == input.len() {
            // already handled by zeroed buf if we copied into the high side. Redo.
        }
    }
    let _ = buf;
    let mut word = [0u8; 32];
    for i in 0..32 {
        let idx = offset + i;
        word[i] = if idx < input.len() { input[idx] } else { 0 };
    }
    let v = U256::from_be_bytes(&word);
    if v.gte(fp_mod()) {
        None
    } else {
        Some(v)
    }
}

fn read_g1(input: &[u8], offset: usize) -> Option<G1> {
    let x = read_fp(input, offset)?;
    let y = read_fp(input, offset + 32)?;
    if x.is_zero() && y.is_zero() {
        return Some(G1::infinity());
    }
    let p = G1 { x, y, inf: false };
    if p.on_curve() {
        Some(p)
    } else {
        None
    }
}

fn read_g2(input: &[u8], offset: usize) -> Option<G2> {
    // Encoding: x_imag, x_real, y_imag, y_real
    let x1 = read_fp(input, offset)?;
    let x0 = read_fp(input, offset + 32)?;
    let y1 = read_fp(input, offset + 64)?;
    let y0 = read_fp(input, offset + 96)?;
    if x0.is_zero() && x1.is_zero() && y0.is_zero() && y1.is_zero() {
        return Some(G2::infinity());
    }
    let p = G2 {
        x: Fp2 { c0: x0, c1: x1 },
        y: Fp2 { c0: y0, c1: y1 },
        inf: false,
    };
    if p.in_subgroup() {
        Some(p)
    } else {
        None
    }
}

fn encode_g1(p: G1) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    if !p.inf {
        out[..32].copy_from_slice(&p.x.to_be_bytes());
        out[32..].copy_from_slice(&p.y.to_be_bytes());
    }
    out
}

pub fn ec_add(input: &[u8]) -> Option<Vec<u8>> {
    let a = read_g1(input, 0)?;
    let b = read_g1(input, 64)?;
    Some(encode_g1(a.add(b)))
}

pub fn ec_mul(input: &[u8]) -> Option<Vec<u8>> {
    let a = read_g1(input, 0)?;
    let mut kbuf = [0u8; 32];
    for i in 0..32 {
        kbuf[i] = if 64 + i < input.len() { input[64 + i] } else { 0 };
    }
    let k = U256::from_be_bytes(&kbuf);
    Some(encode_g1(a.mul(k)))
}

// ---- pairing ----

#[derive(Clone, Copy)]
struct Fp6 {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
}

impl Fp6 {
    fn zero() -> Self {
        Self {
            c0: Fp2::zero(),
            c1: Fp2::zero(),
            c2: Fp2::zero(),
        }
    }
    fn one() -> Self {
        Self {
            c0: Fp2::one(),
            c1: Fp2::zero(),
            c2: Fp2::zero(),
        }
    }
    fn add(self, o: Self) -> Self {
        Self {
            c0: self.c0.add(o.c0),
            c1: self.c1.add(o.c1),
            c2: self.c2.add(o.c2),
        }
    }
    fn sub(self, o: Self) -> Self {
        Self {
            c0: self.c0.sub(o.c0),
            c1: self.c1.sub(o.c1),
            c2: self.c2.sub(o.c2),
        }
    }
    fn neg(self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
            c2: self.c2.neg(),
        }
    }
    fn mul(self, o: Self) -> Self {
        // v^3 = 9+u
        let a = self.c0.mul(o.c0);
        let b = self.c1.mul(o.c1);
        let c = self.c2.mul(o.c2);
        let c0 = a.add(self.c1.add(self.c2).mul(o.c1.add(o.c2)).sub(b).sub(c).mul_xi());
        let c1 = self.c0.add(self.c1).mul(o.c0.add(o.c1)).sub(a).sub(b).add(c.mul_xi());
        let c2 = self.c0.add(self.c2).mul(o.c0.add(o.c2)).sub(a).sub(c).add(b);
        Self { c0, c1, c2 }
    }
    fn square(self) -> Self {
        self.mul(self)
    }
    fn mul_fp2(self, k: Fp2) -> Self {
        Self {
            c0: self.c0.mul(k),
            c1: self.c1.mul(k),
            c2: self.c2.mul(k),
        }
    }
    fn mul_v(self) -> Self {
        // (c0 + c1 v + c2 v^2) * v = c2 * xi + c0 v + c1 v^2
        Self {
            c0: self.c2.mul_xi(),
            c1: self.c0,
            c2: self.c1,
        }
    }
    fn inv(self) -> Self {
        let a = self.c0.square().sub(self.c1.mul(self.c2).mul_xi());
        let b = self.c2.square().mul_xi().sub(self.c0.mul(self.c1));
        let c = self.c1.square().sub(self.c0.mul(self.c2));
        let f = self.c0.mul(a).add(self.c2.mul(b).mul_xi()).add(self.c1.mul(c).mul_xi());
        let inv = f.inv();
        Self {
            c0: a.mul(inv),
            c1: b.mul(inv),
            c2: c.mul(inv),
        }
    }
}

#[derive(Clone, Copy)]
struct Fp12 {
    c0: Fp6,
    c1: Fp6,
}

impl Fp12 {
    fn one() -> Self {
        Self {
            c0: Fp6::one(),
            c1: Fp6::zero(),
        }
    }
    fn mul(self, o: Self) -> Self {
        let a = self.c0.mul(o.c0);
        let b = self.c1.mul(o.c1);
        Self {
            c0: a.add(b.mul_v()),
            c1: self.c0.add(self.c1).mul(o.c0.add(o.c1)).sub(a).sub(b),
        }
    }
    fn square(self) -> Self {
        self.mul(self)
    }
    fn conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }
    fn inv(self) -> Self {
        let t = self.c0.square().sub(self.c1.square().mul_v());
        let inv = t.inv();
        Self {
            c0: self.c0.mul(inv),
            c1: self.c1.neg().mul(inv),
        }
    }
    fn is_one(self) -> bool {
        self.c0.c0 == Fp2::one()
            && self.c0.c1.is_zero()
            && self.c0.c2.is_zero()
            && self.c1.c0.is_zero()
            && self.c1.c1.is_zero()
            && self.c1.c2.is_zero()
    }
    fn frobenius(self) -> Self {
        // p mod 6 == 1 for BN254? p = 3 mod 4, p = 1 mod 6 is false.
        // Use explicit conjugation-based Frobenius for the tower v^3 = 9+u, w^2 = v.
        let c0 = fp6_frobenius(self.c0);
        let mut c1 = fp6_frobenius(self.c1);
        c1 = c1.mul_fp2(fp2_pow(
            Fp2 {
                c0: U256::from_u64(9),
                c1: U256::ONE,
            },
            fp_mod().wrapping_sub(U256::ONE).div_mod(U256::from_u64(6)).0,
        ));
        Self { c0, c1 }
    }
    fn frobenius2(self) -> Self {
        self.frobenius().frobenius()
    }
    fn frobenius3(self) -> Self {
        self.frobenius2().frobenius()
    }
    fn pow(self, mut exp: U256) -> Self {
        let mut acc = Self::one();
        let mut base = self;
        while !exp.is_zero() {
            if exp.bit(0) {
                acc = acc.mul(base);
            }
            base = base.square();
            exp = exp.shr(1);
        }
        acc
    }
}

fn fp2_limbs(c0: [u64; 4], c1: [u64; 4]) -> Fp2 {
    Fp2 {
        c0: U256 { limbs: c0 },
        c1: U256 { limbs: c1 },
    }
}

// Ordinary (non-Montgomery) values. Cloudflare stores these in Montgomery form
// with the imaginary limb first; this implementation uses c0 + c1*u.
fn xi_p_minus_1_over_6() -> Fp2 {
    fp2_limbs(
        [0xd60b35dadcc9e470, 0x5c521e08292f2176, 0xe8b99fdd76e68b60, 0x1284b71c2865a7df],
        [0xca5cf05f80f362ac, 0x747992778eeec7e5, 0xa6327cfe12150b8e, 0x246996f3b4fae7e6],
    )
}
fn xi_p_minus_1_over_3() -> Fp2 {
    fp2_limbs(
        [0x99e39557176f553d, 0xb78cc310c2c3330c, 0x4c0bec3cf559b143, 0x2fb347984f7911f7],
        [0x1665d51c640fcba2, 0x32ae2a1d0b7c9dce, 0x4ba4cc8bd75a0794, 0x16c9e55061ebae20],
    )
}
fn xi_p_minus_1_over_2() -> Fp2 {
    fp2_limbs(
        [0xdc54014671a0135a, 0xdbaae0eda9c95998, 0xdc5ec698b6e2f9b9, 0x063cf305489af5dc],
        [0x82d37f632623b0e3, 0x21807dc98fa25bd2, 0x0704b5a7ec796f2b, 0x07c03cbcac41049a],
    )
}
fn xi_2p_minus_2_over_3() -> Fp2 {
    fp2_limbs(
        [0x848a1f55921ea762, 0xd33365f7be94ec72, 0x80f3c0b75a181e84, 0x05b54f5e64eea801],
        [0xc13b4711cd2b8126, 0x3685d2ea1bdec763, 0x9f3a80b03b0b1c92, 0x2c145edbe7fd8aee],
    )
}
fn xi_p2_minus_1_over_3() -> U256 {
    U256 { limbs: [0xe4bd44e5607cfd48, 0xc28f069fbb966e3d, 0x5e6dd9e7e0acccb0, 0x30644e72e131a029] }
}
fn xi_2p2_minus_2_over_3() -> U256 {
    U256 { limbs: [0x5763473177fffffe, 0xd4f263f1acdb5c4f, 0x59e26bcea0d48bac, 0x0000000000000000] }
}
fn xi_p2_minus_1_over_6() -> U256 {
    U256 { limbs: [0xe4bd44e5607cfd49, 0xc28f069fbb966e3d, 0x5e6dd9e7e0acccb0, 0x30644e72e131a029] }
}

// Cloudflare layout: Fp6 = x*tau^2 + y*tau + z, stored as (c2, c1, c0).
fn fp6_frobenius(a: Fp6) -> Fp6 {
    fp6_frob(a)
}

fn fp6_frob(a: Fp6) -> Fp6 {
    Fp6 {
        c2: a.c2.conjugate().mul(xi_2p_minus_2_over_3()),
        c1: a.c1.conjugate().mul(xi_p_minus_1_over_3()),
        c0: a.c0.conjugate(),
    }
}
fn fp6_frob_p2(a: Fp6) -> Fp6 {
    Fp6 {
        c2: a.c2.mul_fp(xi_2p2_minus_2_over_3()),
        c1: a.c1.mul_fp(xi_p2_minus_1_over_3()),
        c0: a.c0,
    }
}
fn fp6_mul_tau(a: Fp6) -> Fp6 {
    // tau * (x tau^2 + y tau + z) = y tau^2 + z tau + x xi
    Fp6 {
        c2: a.c1,
        c1: a.c0,
        c0: a.c2.mul_xi(),
    }
}

impl Fp12 {
    fn cf_frobenius(self) -> Self {
        Self {
            c1: fp6_frob(self.c1).mul_fp2(xi_p_minus_1_over_6()),
            c0: fp6_frob(self.c0),
        }
    }
    fn cf_frobenius_p2(self) -> Self {
        Self {
            c1: fp6_frob_p2(self.c1).mul_fp2(Fp2 {
                c0: xi_p2_minus_1_over_6(),
                c1: U256::ZERO,
            }),
            c0: fp6_frob_p2(self.c0),
        }
    }
    fn cf_conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }
}

#[derive(Clone, Copy)]
struct Twist {
    x: Fp2,
    y: Fp2,
    z: Fp2,
    t: Fp2,
}

impl Twist {
    fn from_g2(p: G2) -> Self {
        if p.inf {
            Self {
                x: Fp2::zero(),
                y: Fp2::one(),
                z: Fp2::zero(),
                t: Fp2::zero(),
            }
        } else {
            Self {
                x: p.x,
                y: p.y,
                z: Fp2::one(),
                t: Fp2::one(),
            }
        }
    }
    fn neg(self) -> Self {
        Self {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
            t: self.t,
        }
    }
}

fn line_add(r: Twist, p: Twist, q: G1, r2: Fp2) -> (Fp2, Fp2, Fp2, Twist) {
    let b = p.x.mul(r.t);
    let mut d = p.y.add(r.z);
    d = d.square().sub(r2).sub(r.t).mul(r.t);
    let h = b.sub(r.x);
    let i = h.square();
    let mut e = i.add(i);
    e = e.add(e);
    let j = h.mul(e);
    let mut l1 = d.sub(r.y);
    l1 = l1.sub(r.y);
    let v = r.x.mul(e);
    let mut out = Twist {
        x: Fp2::zero(),
        y: Fp2::zero(),
        z: Fp2::zero(),
        t: Fp2::zero(),
    };
    out.x = l1.square().sub(j).sub(v).sub(v);
    out.z = r.z.add(h).square().sub(r.t).sub(i);
    let mut t = v.sub(out.x).mul(l1);
    let mut t2 = r.y.mul(j);
    t2 = t2.add(t2);
    out.y = t.sub(t2);
    out.t = out.z.square();
    t = p.y.add(out.z).square().sub(r2).sub(out.t);
    t2 = l1.mul(p.x);
    t2 = t2.add(t2);
    let a = t2.sub(t);
    let mut c = out.z.mul_fp(q.y);
    c = c.add(c);
    let mut bcoef = l1.neg();
    bcoef = bcoef.mul_fp(q.x);
    bcoef = bcoef.add(bcoef);
    (a, bcoef, c, out)
}

fn line_double(r: Twist, q: G1) -> (Fp2, Fp2, Fp2, Twist) {
    let a = r.x.square();
    let b = r.y.square();
    let c = b.square();
    let mut d = r.x.add(b);
    d = d.square().sub(a).sub(c);
    d = d.add(d);
    let mut e = a.add(a);
    e = e.add(a);
    let g = e.square();
    let mut out = Twist {
        x: Fp2::zero(),
        y: Fp2::zero(),
        z: Fp2::zero(),
        t: Fp2::zero(),
    };
    out.x = g.sub(d).sub(d);
    out.z = r.y.add(r.z).square().sub(b).sub(r.t);
    out.y = d.sub(out.x).mul(e);
    let mut t = c.add(c);
    t = t.add(t);
    t = t.add(t);
    out.y = out.y.sub(t);
    out.t = out.z.square();
    t = e.mul(r.t);
    t = t.add(t);
    let mut bcoef = t.neg();
    bcoef = bcoef.mul_fp(q.x);
    let mut acoef = r.x.add(e);
    acoef = acoef.square().sub(a).sub(g);
    t = b.add(b);
    t = t.add(t);
    acoef = acoef.sub(t);
    let mut ccoef = out.z.mul(r.t);
    ccoef = ccoef.add(ccoef).mul_fp(q.y);
    (acoef, bcoef, ccoef, out)
}

fn mul_line(ret: Fp12, a: Fp2, b: Fp2, c: Fp2) -> Fp12 {
    // ret = x*omega + y. a,b,c are the sparse line coefficients.
    let mut a2 = Fp6 {
        c2: Fp2::zero(),
        c1: a,
        c0: b,
    };
    let a2_saved = a2;
    a2 = a2.mul(ret.c1);
    let t3 = ret.c0.mul_fp2(c);
    let t = b.add(c);
    let t2 = Fp6 {
        c2: Fp2::zero(),
        c1: a,
        c0: t,
    };
    let mut x = ret.c1.add(ret.c0);
    let y = t3;
    x = x.mul(t2).sub(a2).sub(y);
    let y = y.add(fp6_mul_tau(a2_saved.mul(ret.c1)));
    Fp12 { c0: y, c1: x }
}

const SIXU_PLUS_2_NAF: [i8; 65] = [
    0, 0, 0, 1, 0, 1, 0, -1, 0, 0, 1, -1, 0, 0, 1, 0, 0, 1, 1, 0, -1, 0, 0, 1, 0, -1, 0, 0, 0, 0,
    1, 1, 1, 0, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, 1, 1, 0, 0, -1, 0, 0, 0, 1, 1, 0, -1, 0,
    0, 1, 0, 1, 1,
];

fn miller(q: G2, p: G1) -> Fp12 {
    if p.inf || q.inf {
        return Fp12::one();
    }
    let a_affine = Twist::from_g2(q);
    let minus_a = a_affine.neg();
    let mut r = a_affine;
    let mut r2 = a_affine.y.square();
    let mut ret = Fp12::one();
    let n = SIXU_PLUS_2_NAF.len();
    let mut i = n - 1;
    while i > 0 {
        let (a, b, c, new_r) = line_double(r, p);
        if i != n - 1 {
            ret = ret.square();
        }
        ret = mul_line(ret, a, b, c);
        r = new_r;
        match SIXU_PLUS_2_NAF[i - 1] {
            1 => {
                let (a, b, c, new_r) = line_add(r, a_affine, p, r2);
                ret = mul_line(ret, a, b, c);
                r = new_r;
            }
            -1 => {
                let (a, b, c, new_r) = line_add(r, minus_a, p, r2);
                ret = mul_line(ret, a, b, c);
                r = new_r;
            }
            _ => {}
        }
        i -= 1;
    }
    let q1 = Twist {
        x: a_affine.x.conjugate().mul(xi_p_minus_1_over_3()),
        y: a_affine.y.conjugate().mul(xi_p_minus_1_over_2()),
        z: Fp2::one(),
        t: Fp2::one(),
    };
    let minus_q2 = Twist {
        x: a_affine.x.mul_fp(xi_p2_minus_1_over_3()),
        y: a_affine.y,
        z: Fp2::one(),
        t: Fp2::one(),
    };
    r2 = q1.y.square();
    let (a, b, c, new_r) = line_add(r, q1, p, r2);
    ret = mul_line(ret, a, b, c);
    r = new_r;
    r2 = minus_q2.y.square();
    let (a, b, c, _) = line_add(r, minus_q2, p, r2);
    ret = mul_line(ret, a, b, c);
    ret
}

fn final_exp(input: Fp12) -> Fp12 {
    // Easy part: (f^(p^6) / f) * (that ^ (p^2) + that)
    let mut t1 = Fp12 {
        c0: input.c0,
        c1: input.c1.neg(),
    };
    let inv = input.inv();
    t1 = t1.mul(inv);
    let t2 = t1.cf_frobenius_p2();
    t1 = t1.mul(t2);

    let fp = t1.cf_frobenius();
    let fp2 = t1.cf_frobenius_p2();
    let fp3 = fp2.cf_frobenius();
    let u = U256::from_u64(4965661367192848881);
    let fu = t1.pow(u);
    let fu2 = fu.pow(u);
    let fu3 = fu2.pow(u);
    let mut y3 = fu.cf_frobenius();
    let fu2p = fu2.cf_frobenius();
    let fu3p = fu3.cf_frobenius();
    let y2 = fu2.cf_frobenius_p2();
    let y0 = fp.mul(fp2).mul(fp3);
    let y1 = t1.cf_conjugate();
    let y5 = fu2.cf_conjugate();
    y3 = y3.cf_conjugate();
    let y4 = fu.mul(fu2p).cf_conjugate();
    let y6 = fu3.mul(fu3p).cf_conjugate();
    let mut t0 = y6.square();
    t0 = t0.mul(y4).mul(y5);
    t1 = y3.mul(y5).mul(t0);
    t0 = t0.mul(y2);
    t1 = t1.square().mul(t0).square();
    t0 = t1.mul(y1);
    t1 = t1.mul(y0);
    t0 = t0.square().mul(t1);
    t0
}

pub fn pairing(input: &[u8]) -> Option<bool> {
    if input.len() % 192 != 0 {
        return None;
    }
    let mut acc = Fp12::one();
    let mut off = 0;
    while off < input.len() {
        let g1 = read_g1(input, off)?;
        let g2 = read_g2(input, off + 64)?;
        if !g1.inf && !g2.inf {
            acc = acc.mul(miller(g2, g1));
        }
        off += 192;
    }
    if input.is_empty() {
        return Some(true);
    }
    Some(final_exp(acc).is_one())
}

pub fn pairing_output(ok: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    if ok {
        out[31] = 1;
    }
    out
}
