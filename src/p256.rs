//! secp256r1 (P-256) ECDSA verification for EIP-7951.
//!
//! Input is 160 bytes: hash || r || s || qx || qy.
//! High-s signatures are accepted. Gas is charged by the caller.

const P: [u64; 4] = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
];
const N: [u64; 4] = [
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
];
const R2_P: [u64; 4] = [
    0x0000000000000003,
    0xfffffffbffffffff,
    0xfffffffffffffffe,
    0x00000004fffffffd,
];
const GX: [u64; 4] = [
    0xf4a13945d898c296,
    0x77037d812deb33a0,
    0xf8bce6e563a440f2,
    0x6b17d1f2e12c4247,
];
const GY: [u64; 4] = [
    0xcbb6406837bf51f5,
    0x2bce33576b315ece,
    0x8ee7eb4a7c0f9e16,
    0x4fe342e2fe1a7f9b,
];
const B: [u64; 4] = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe {
    l: [u64; 4],
}

#[derive(Clone, Copy)]
struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
}

fn fe_zero() -> Fe {
    Fe { l: [0, 0, 0, 0] }
}
fn fe_is_zero(a: Fe) -> bool {
    a.l[0] == 0 && a.l[1] == 0 && a.l[2] == 0 && a.l[3] == 0
}

fn gte4(a: [u64; 4], b: [u64; 4]) -> bool {
    let mut i = 3;
    loop {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
        if i == 0 {
            return true;
        }
        i -= 1;
    }
}

fn add4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let mut r = [0u64; 4];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 4 {
        let s = a[i] as u128 + b[i] as u128 + carry;
        r[i] = s as u64;
        carry = s >> 64;
        i += 1;
    }
    (r, carry as u64)
}

fn sub4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let mut r = [0u64; 4];
    let mut borrow = 0u128;
    let mut i = 0;
    while i < 4 {
        let bi = b[i] as u128 + borrow;
        if (a[i] as u128) < bi {
            r[i] = ((a[i] as u128) + (1u128 << 64) - bi) as u64;
            borrow = 1;
        } else {
            r[i] = (a[i] as u128 - bi) as u64;
            borrow = 0;
        }
        i += 1;
    }
    (r, borrow as u64)
}

#[inline(always)]
fn fe_add(a: Fe, b: Fe) -> Fe {
    let (s, c) = add4(a.l, b.l);
    if c != 0 {
        // a + b = s + 2^256, and s < p, so a + b - p = s + (2^256 - p) = wrapping(s - p)
        Fe { l: sub4(s, P).0 }
    } else if gte4(s, P) {
        Fe { l: sub4(s, P).0 }
    } else {
        Fe { l: s }
    }
}

#[inline(always)]
fn fe_sub(a: Fe, b: Fe) -> Fe {
    let (d, br) = sub4(a.l, b.l);
    if br != 0 {
        Fe { l: add4(d, P).0 }
    } else {
        Fe { l: d }
    }
}

#[inline(always)]
fn mul_wide4(a: [u64; 4], b: [u64; 4]) -> [u64; 8] {
    let (t0, c) = a[0].carrying_mul(b[0], 0);
    let (t1, c) = a[0].carrying_mul(b[1], c);
    let (t2, c) = a[0].carrying_mul(b[2], c);
    let (t3, t4) = a[0].carrying_mul(b[3], c);

    let (t1, c) = a[1].carrying_mul_add(b[0], 0, t1);
    let (t2, c) = a[1].carrying_mul_add(b[1], c, t2);
    let (t3, c) = a[1].carrying_mul_add(b[2], c, t3);
    let (t4, c) = a[1].carrying_mul_add(b[3], c, t4);
    let t5 = c;

    let (t2, c) = a[2].carrying_mul_add(b[0], 0, t2);
    let (t3, c) = a[2].carrying_mul_add(b[1], c, t3);
    let (t4, c) = a[2].carrying_mul_add(b[2], c, t4);
    let (t5, c) = a[2].carrying_mul_add(b[3], c, t5);
    let t6 = c;

    let (t3, c) = a[3].carrying_mul_add(b[0], 0, t3);
    let (t4, c) = a[3].carrying_mul_add(b[1], c, t4);
    let (t5, c) = a[3].carrying_mul_add(b[2], c, t5);
    let (t6, t7) = a[3].carrying_mul_add(b[3], c, t6);
    [t0, t1, t2, t3, t4, t5, t6, t7]
}


#[inline(always)]
fn mont_reduce_p(t: [u64; 8]) -> [u64; 4] {
    // n0 = -p^{-1} mod 2^64 = 1 for P-256.
    let mut r0 = t[0];
    let mut r1 = t[1];
    let mut r2 = t[2];
    let mut r3 = t[3];
    let mut r4 = t[4];
    let mut r5 = t[5];
    let mut r6 = t[6];
    let mut r7 = t[7];
    let mut r8 = 0u64;

    let m = r0;
    let (lo, mut carry) = m.carrying_mul(P[0], 0);
    let s = (r0 as u128) + (lo as u128);
    r0 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[1], carry);
    let s = (r1 as u128) + (lo as u128);
    r1 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[2], carry);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[3], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r4 as u128) + (carry as u128);
    r4 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r5 as u128) + (c2 as u128);
    r5 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r6 as u128) + (c2 as u128);
    r6 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    r8 = r8.wrapping_add((s >> 64) as u64);

    let m = r1;
    let (lo, mut carry) = m.carrying_mul(P[0], 0);
    let s = (r1 as u128) + (lo as u128);
    r1 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[1], carry);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[2], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[3], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r5 as u128) + (carry as u128);
    r5 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r6 as u128) + (c2 as u128);
    r6 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    c2 = (s >> 64) as u64;
    r8 = r8.wrapping_add(c2);

    let m = r2;
    let (lo, mut carry) = m.carrying_mul(P[0], 0);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[1], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[2], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[3], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r6 as u128) + (carry as u128);
    r6 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    c2 = (s >> 64) as u64;
    r8 = r8.wrapping_add(c2);

    let m = r3;
    let (lo, mut carry) = m.carrying_mul(P[0], 0);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[1], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[2], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(P[3], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r7 as u128) + (carry as u128);
    r7 = s as u64;
    r8 = r8.wrapping_add((s >> 64) as u64);

    let mut out = [r4, r5, r6, r7];
    let mut hi = r8;
    while hi != 0 || gte4(out, P) {
        let (d, br) = sub4(out, P);
        out = d;
        if br != 0 {
            hi = hi.wrapping_sub(1);
        }
    }
    out
}

fn fe_to_mont(raw: [u64; 4]) -> Fe {
    Fe {
        l: mont_reduce_p(mul_wide4(raw, R2_P)),
    }
}
fn fe_from_mont(a: Fe) -> [u64; 4] {
    let mut t = [0u64; 8];
    t[0] = a.l[0];
    t[1] = a.l[1];
    t[2] = a.l[2];
    t[3] = a.l[3];
    mont_reduce_p(t)
}
#[inline(always)]
fn fe_mul(a: Fe, b: Fe) -> Fe {
    Fe {
        l: mont_reduce_p(mul_wide4(a.l, b.l)),
    }
}


#[inline(always)]
fn sqr_wide4(a: [u64; 4]) -> [u64; 8] {
    let mut t = [0u64; 8];

    let (v, c) = a[0].carrying_mul(a[1], 0);
    t[1] = v;
    let (v, c) = a[0].carrying_mul(a[2], c);
    t[2] = v;
    let (v, c) = a[0].carrying_mul(a[3], c);
    t[3] = v;
    t[4] = c;

    let (v, c) = a[1].carrying_mul_add(a[2], 0, t[3]);
    t[3] = v;
    let (v, c) = a[1].carrying_mul_add(a[3], c, t[4]);
    t[4] = v;
    t[5] = c;

    let (v, c) = a[2].carrying_mul_add(a[3], 0, t[5]);
    t[5] = v;
    t[6] = c;

    let mut cbit = 0u64;
    let n1 = (t[1] << 1) | cbit;
    cbit = t[1] >> 63;
    t[1] = n1;
    let n2 = (t[2] << 1) | cbit;
    cbit = t[2] >> 63;
    t[2] = n2;
    let n3 = (t[3] << 1) | cbit;
    cbit = t[3] >> 63;
    t[3] = n3;
    let n4 = (t[4] << 1) | cbit;
    cbit = t[4] >> 63;
    t[4] = n4;
    let n5 = (t[5] << 1) | cbit;
    cbit = t[5] >> 63;
    t[5] = n5;
    let n6 = (t[6] << 1) | cbit;
    cbit = t[6] >> 63;
    t[6] = n6;
    t[7] = cbit;

    let (lo, hi) = a[0].carrying_mul(a[0], 0);
    t[0] = lo;
    let (v, c) = t[1].carrying_add(hi, false);
    t[1] = v;
    let (lo, hi) = a[1].carrying_mul(a[1], 0);
    let (v, c1) = t[2].carrying_add(lo, c);
    t[2] = v;
    let (v, c2) = t[3].carrying_add(hi, c1);
    t[3] = v;
    let (lo, hi) = a[2].carrying_mul(a[2], 0);
    let (v, c1) = t[4].carrying_add(lo, c2);
    t[4] = v;
    let (v, c2) = t[5].carrying_add(hi, c1);
    t[5] = v;
    let (lo, hi) = a[3].carrying_mul(a[3], 0);
    let (v, c1) = t[6].carrying_add(lo, c2);
    t[6] = v;
    let (v, _) = t[7].carrying_add(hi, c1);
    t[7] = v;
    t
}

#[inline(always)]
fn fe_sqr(a: Fe) -> Fe {
    Fe {
        l: mont_reduce_p(sqr_wide4(a.l)),
    }
}

fn fe_neg(a: Fe) -> Fe {
    if fe_is_zero(a) {
        a
    } else {
        fe_sub(fe_zero(), a)
    }
}

fn fe_dbl(a: Fe) -> Fe {
    fe_add(a, a)
}
fn fe_one() -> Fe {
    fe_to_mont([1, 0, 0, 0])
}

fn is_one4(a: [u64; 4]) -> bool {
    a[0] == 1 && a[1] == 0 && a[2] == 0 && a[3] == 0
}

fn shr1_4(a: [u64; 4]) -> [u64; 4] {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        a[3] >> 1,
    ]
}

fn shr1_4_carry(a: [u64; 4], carry: u64) -> [u64; 4] {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        (a[3] >> 1) | (carry << 63),
    ]
}

/// Binary extended gcd inversion. `a` must be in `1..m` and `m` must be odd.
fn inv_mod4(a: [u64; 4], m: [u64; 4]) -> Option<[u64; 4]> {
    if is_zero4(a) || !gte4(m, a) || gte4(a, m) {
        return None;
    }
    let mut u = a;
    let mut v = m;
    let mut x1 = [1u64, 0, 0, 0];
    let mut x2 = [0u64, 0, 0, 0];
    while !is_one4(u) && !is_one4(v) {
        if is_zero4(u) || is_zero4(v) {
            return None;
        }
        while (u[0] & 1) == 0 {
            u = shr1_4(u);
            if (x1[0] & 1) == 0 {
                x1 = shr1_4(x1);
            } else {
                let (sum, carry) = add4(x1, m);
                x1 = shr1_4_carry(sum, carry);
            }
        }
        while (v[0] & 1) == 0 {
            v = shr1_4(v);
            if (x2[0] & 1) == 0 {
                x2 = shr1_4(x2);
            } else {
                let (sum, carry) = add4(x2, m);
                x2 = shr1_4_carry(sum, carry);
            }
        }
        if gte4(u, v) {
            u = sub4(u, v).0;
            if !gte4(x1, x2) {
                x1 = add4(x1, m).0;
            }
            x1 = sub4(x1, x2).0;
        } else {
            v = sub4(v, u).0;
            if !gte4(x2, x1) {
                x2 = add4(x2, m).0;
            }
            x2 = sub4(x2, x1).0;
        }
    }
    if is_one4(u) {
        Some(x1)
    } else if is_one4(v) {
        Some(x2)
    } else {
        None
    }
}

fn fe_inv(a: Fe) -> Fe {
    if fe_is_zero(a) {
        return fe_zero();
    }
    let raw = fe_from_mont(a);
    let inv = safegcd_inv(raw, &MODINFO_P);
    fe_to_mont(inv)
}

fn from_be32(bytes: &[u8]) -> [u64; 4] {
    let mut l = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let mut v = 0u64;
        let mut j = 0;
        while j < 8 {
            v = (v << 8) | bytes[i * 8 + j] as u64;
            j += 1;
        }
        l[3 - i] = v;
        i += 1;
    }
    l
}

fn is_zero4(a: [u64; 4]) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0
}

fn jac_inf() -> Jac {
    Jac {
        x: fe_one(),
        y: fe_one(),
        z: fe_zero(),
    }
}
fn jac_is_inf(p: Jac) -> bool {
    fe_is_zero(p.z)
}

fn jac_from_affine(x: [u64; 4], y: [u64; 4]) -> Jac {
    Jac {
        x: fe_to_mont(x),
        y: fe_to_mont(y),
        z: fe_one(),
    }
}

#[inline(always)]
fn mul4(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    mont_reduce_p(mul_wide4(a, b))
}

#[inline(always)]
fn sqr4(a: [u64; 4]) -> [u64; 4] {
    mont_reduce_p(sqr_wide4(a))
}

#[inline(always)]
fn addm(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    fe_add(Fe { l: a }, Fe { l: b }).l
}

#[inline(always)]
fn subm(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    fe_sub(Fe { l: a }, Fe { l: b }).l
}

#[inline(always)]
fn dblm(a: [u64; 4]) -> [u64; 4] {
    addm(a, a)
}

#[inline(always)]
fn jac_double(p: Jac) -> Jac {
    // P-256 has a = -3, so doubling is 4 multiplies and 4 squares.
    if jac_is_inf(p) || fe_is_zero(p.y) {
        return jac_inf();
    }
    let yy = sqr4(p.y.l);
    let yyyy = sqr4(yy);
    let s = dblm(dblm(mul4(p.x.l, yy)));
    let zz = sqr4(p.z.l);
    let m = {
        let t = mul4(subm(p.x.l, zz), addm(p.x.l, zz));
        addm(dblm(t), t)
    };
    let x3 = subm(sqr4(m), dblm(s));
    let y3 = subm(mul4(m, subm(s, x3)), dblm(dblm(dblm(yyyy))));
    let z3 = dblm(mul4(p.y.l, p.z.l));
    Jac {
        x: Fe { l: x3 },
        y: Fe { l: y3 },
        z: Fe { l: z3 },
    }
}

#[derive(Clone, Copy)]
struct Aff {
    x: Fe,
    y: Fe,
}

fn aff_inf() -> Aff {
    Aff {
        x: fe_zero(),
        y: fe_zero(),
    }
}

fn batch_affine(points: &[Jac; 16]) -> [Aff; 16] {
    let mut out = [aff_inf(); 16];
    let mut prefix = [fe_one(); 16];
    let mut acc = fe_one();
    let mut i = 1;
    while i < 16 {
        if !jac_is_inf(points[i]) {
            acc = fe_mul(acc, points[i].z);
        }
        prefix[i] = acc;
        i += 1;
    }
    let mut inv = fe_inv(acc);
    i = 15;
    loop {
        if !jac_is_inf(points[i]) {
            let zinv = if i == 1 {
                inv
            } else {
                fe_mul(inv, prefix[i - 1])
            };
            inv = fe_mul(inv, points[i].z);
            let z2 = fe_sqr(zinv);
            let z3 = fe_mul(z2, zinv);
            out[i] = Aff {
                x: fe_mul(points[i].x, z2),
                y: fe_mul(points[i].y, z3),
            };
        }
        if i == 1 {
            break;
        }
        i -= 1;
    }
    out
}

#[inline(always)]
fn jac_add_mixed(p: Jac, q: Aff) -> Jac {
    if jac_is_inf(p) {
        return Jac {
            x: q.x,
            y: q.y,
            z: fe_one(),
        };
    }
    // Same limb helpers as jac_double, so the Shamir loop can inline both.
    let z1z1 = sqr4(p.z.l);
    let u2 = mul4(q.x.l, z1z1);
    let s2 = mul4(q.y.l, mul4(p.z.l, z1z1));
    if p.x.l[0] == u2[0] && p.x.l[1] == u2[1] && p.x.l[2] == u2[2] && p.x.l[3] == u2[3] {
        if p.y.l[0] == s2[0] && p.y.l[1] == s2[1] && p.y.l[2] == s2[2] && p.y.l[3] == s2[3] {
            return jac_double(p);
        }
        return jac_inf();
    }
    let h = subm(u2, p.x.l);
    let rr = subm(s2, p.y.l);
    let hh = sqr4(h);
    let hhh = mul4(h, hh);
    let v = mul4(p.x.l, hh);
    let x3 = subm(subm(sqr4(rr), hhh), dblm(v));
    let y3 = subm(mul4(rr, subm(v, x3)), mul4(p.y.l, hhh));
    let z3 = mul4(h, p.z.l);
    Jac {
        x: Fe { l: x3 },
        y: Fe { l: y3 },
        z: Fe { l: z3 },
    }
}

fn jac_add(p: Jac, q: Jac) -> Jac {
    if jac_is_inf(p) {
        return q;
    }
    if jac_is_inf(q) {
        return p;
    }
    let z1z1 = fe_sqr(p.z);
    let z2z2 = fe_sqr(q.z);
    let u1 = fe_mul(p.x, z2z2);
    let u2 = fe_mul(q.x, z1z1);
    let s1 = fe_mul(p.y, fe_mul(q.z, z2z2));
    let s2 = fe_mul(q.y, fe_mul(p.z, z1z1));
    if u1 == u2 {
        if s1 == s2 {
            return jac_double(p);
        }
        return jac_inf();
    }
    let h = fe_sub(u2, u1);
    let rr = fe_sub(s2, s1);
    let hh = fe_sqr(h);
    let hhh = fe_mul(h, hh);
    let v = fe_mul(u1, hh);
    let x3 = fe_sub(fe_sub(fe_sqr(rr), hhh), fe_add(v, v));
    let y3 = fe_sub(fe_mul(rr, fe_sub(v, x3)), fe_mul(s1, hhh));
    let z3 = fe_mul(fe_mul(h, p.z), q.z);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn aff_neg(p: Aff) -> Aff {
    Aff {
        x: p.x,
        y: fe_neg(p.y),
    }
}

fn batch_affine_odd(points: &[Jac], out: &mut [Aff]) {
    let n = points.len();
    let mut prefix = [fe_one(); 16];
    let mut acc = fe_one();
    let mut i = 0;
    while i < n {
        if !jac_is_inf(points[i]) {
            acc = fe_mul(acc, points[i].z);
        }
        prefix[i] = acc;
        i += 1;
    }
    let mut inv = fe_inv(acc);
    i = n;
    while i > 0 {
        i -= 1;
        if !jac_is_inf(points[i]) {
            let zinv = if i == 0 {
                inv
            } else {
                fe_mul(inv, prefix[i - 1])
            };
            inv = fe_mul(inv, points[i].z);
            let z2 = fe_sqr(zinv);
            let z3 = fe_mul(z2, zinv);
            out[i] = Aff {
                x: fe_mul(points[i].x, z2),
                y: fe_mul(points[i].y, z3),
            };
        }
    }
}

fn odd_multiples(base: Jac, out_jac: &mut [Jac]) {
    let n = out_jac.len();
    if n == 0 {
        return;
    }
    out_jac[0] = base;
    if n == 1 {
        return;
    }
    let two = jac_double(base);
    let mut i = 1;
    while i < n {
        out_jac[i] = jac_add(out_jac[i - 1], two);
        i += 1;
    }
}

fn generator_odd_table() -> &'static [Aff; 16] {
    static TABLE: std::sync::OnceLock<[Aff; 16]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let g = jac_from_affine(GX, GY);
        let mut jac = [jac_inf(); 16];
        odd_multiples(g, &mut jac);
        let mut aff = [aff_inf(); 16];
        batch_affine_odd(&jac, &mut aff);
        aff
    })
}

fn scalar_bit(k: [u64; 4], bit: u32) -> i32 {
    if bit >= 256 {
        0
    } else {
        ((k[(bit / 64) as usize] >> (bit % 64)) & 1) as i32
    }
}

fn scalar_bits(k: [u64; 4], bit: u32, width: u32) -> i32 {
    let mut v = 0i32;
    let mut i = 0u32;
    while i < width {
        v |= scalar_bit(k, bit + i) << i;
        i += 1;
    }
    v
}

fn wnaf256(k: [u64; 4], w: u32, out: &mut [i32; 257]) -> usize {
    let mut i = 0;
    while i < 257 {
        out[i] = 0;
        i += 1;
    }
    let mut carry = 0i32;
    let mut bit = 0u32;
    let mut last = 0usize;
    while bit < 256 {
        let cur = scalar_bit(k, bit);
        if cur == carry {
            bit += 1;
            continue;
        }
        let mut now = w;
        if now > 256 - bit {
            now = 256 - bit;
        }
        let mut word = scalar_bits(k, bit, now) + carry;
        carry = (word >> (w - 1)) & 1;
        word -= carry << w;
        out[bit as usize] = word;
        last = bit as usize;
        bit += now;
    }
    if carry != 0 {
        out[256] = carry;
        last = 256;
    }
    last + 1
}

fn lookup_odd(table: &[Aff], digit: i32) -> Aff {
    let mag = if digit < 0 { -digit } else { digit };
    let idx = ((mag - 1) / 2) as usize;
    let p = table[idx];
    if digit < 0 {
        aff_neg(p)
    } else {
        p
    }
}

fn shamir(u1: [u64; 4], u2: [u64; 4], q: Jac) -> Jac {
    let gtab = generator_odd_table();
    let mut qjac = [jac_inf(); 8];
    odd_multiples(q, &mut qjac);
    let mut qtab = [aff_inf(); 8];
    batch_affine_odd(&qjac, &mut qtab);
    let mut n1 = [0i32; 257];
    let mut n2 = [0i32; 257];
    let l1 = wnaf256(u1, 6, &mut n1);
    let l2 = wnaf256(u2, 5, &mut n2);
    let mut len = l1;
    if l2 > len {
        len = l2;
    }
    let mut acc = jac_inf();
    let mut i = len;
    while i > 0 {
        i -= 1;
        if !jac_is_inf(acc) {
            acc = jac_double(acc);
        }
        let d1 = n1[i];
        if d1 != 0 {
            acc = jac_add_mixed(acc, lookup_odd(gtab, d1));
        }
        let d2 = n2[i];
        if d2 != 0 {
            acc = jac_add_mixed(acc, lookup_odd(&qtab, d2));
        }
    }
    acc
}

fn jac_affine_x(p: Jac) -> Option<[u64; 4]> {
    if jac_is_inf(p) {
        return None;
    }
    let zinv = fe_inv(p.z);
    let zinv2 = fe_sqr(zinv);
    let x = fe_mul(p.x, zinv2);
    Some(fe_from_mont(x))
}

fn on_curve(x: [u64; 4], y: [u64; 4]) -> bool {
    let xm = fe_to_mont(x);
    let ym = fe_to_mont(y);
    let y2 = fe_sqr(ym);
    let x2 = fe_sqr(xm);
    let x3 = fe_mul(x2, xm);
    let three_x = fe_add(fe_add(xm, xm), xm);
    let rhs = fe_add(fe_sub(x3, three_x), fe_to_mont(B));
    y2 == rhs
}

const N0: u64 = 0xccd1c8aaee00bc4f;
const R2_N: [u64; 4] = [
    0x83244c95be79eea2,
    0x4699799c49bd6fa6,
    0x2845b2392b6bec59,
    0x66e12d94f3d95620,
];

fn mont_reduce_n(t: [u64; 8]) -> [u64; 4] {
    let mut r0 = t[0];
    let mut r1 = t[1];
    let mut r2 = t[2];
    let mut r3 = t[3];
    let mut r4 = t[4];
    let mut r5 = t[5];
    let mut r6 = t[6];
    let mut r7 = t[7];
    let mut r8 = 0u64;

    let m = r0.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(N[0], 0);
    let s = (r0 as u128) + (lo as u128);
    r0 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[1], carry);
    let s = (r1 as u128) + (lo as u128);
    r1 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[2], carry);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[3], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r4 as u128) + (carry as u128);
    r4 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r5 as u128) + (c2 as u128);
    r5 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r6 as u128) + (c2 as u128);
    r6 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    r8 = r8.wrapping_add((s >> 64) as u64);

    let m = r1.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(N[0], 0);
    let s = (r1 as u128) + (lo as u128);
    r1 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[1], carry);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[2], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[3], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r5 as u128) + (carry as u128);
    r5 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r6 as u128) + (c2 as u128);
    r6 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    c2 = (s >> 64) as u64;
    r8 = r8.wrapping_add(c2);

    let m = r2.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(N[0], 0);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[1], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[2], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[3], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r6 as u128) + (carry as u128);
    r6 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    c2 = (s >> 64) as u64;
    r8 = r8.wrapping_add(c2);

    let m = r3.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(N[0], 0);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[1], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[2], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(N[3], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r7 as u128) + (carry as u128);
    r7 = s as u64;
    r8 = r8.wrapping_add((s >> 64) as u64);

    let mut out = [r4, r5, r6, r7];
    let mut hi = r8;
    while hi != 0 || gte4(out, N) {
        let (d, br) = sub4(out, N);
        out = d;
        if br != 0 {
            hi = hi.wrapping_sub(1);
        }
    }
    out
}

fn sc_mul_mod_n(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mont = mont_reduce_n(mul_wide4(a, b));
    mont_reduce_n(mul_wide4(mont, R2_N))
}

fn gte5(a: [u64; 5], b: [u64; 5]) -> bool {
    let mut i = 4;
    loop {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
        if i == 0 {
            return true;
        }
        i -= 1;
    }
}

fn sub5(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
    let mut r = [0u64; 5];
    let mut borrow = 0u128;
    let mut i = 0;
    while i < 5 {
        let bi = b[i] as u128 + borrow;
        if (a[i] as u128) < bi {
            r[i] = ((a[i] as u128) + (1u128 << 64) - bi) as u64;
            borrow = 1;
        } else {
            r[i] = (a[i] as u128 - bi) as u64;
            borrow = 0;
        }
        i += 1;
    }
    r
}

fn n_shl(k: u32) -> [u64; 5] {
    if k == 0 {
        return [N[0], N[1], N[2], N[3], 0];
    }
    if k == 64 {
        return [0, N[0], N[1], N[2], N[3]];
    }
    let back = 64 - k;
    [
        N[0] << k,
        (N[1] << k) | (N[0] >> back),
        (N[2] << k) | (N[1] >> back),
        (N[3] << k) | (N[2] >> back),
        N[3] >> back,
    ]
}

fn rem_wide_n(wide: [u64; 8]) -> [u64; 4] {
    let mut rem = [0u64; 5];
    let mut i = 8;
    while i > 0 {
        i -= 1;
        rem[4] = rem[3];
        rem[3] = rem[2];
        rem[2] = rem[1];
        rem[1] = rem[0];
        rem[0] = wide[i];
        let mut k = 64;
        loop {
            let shifted = n_shl(k);
            if gte5(rem, shifted) {
                rem = sub5(rem, shifted);
            }
            if k == 0 {
                break;
            }
            k -= 1;
        }
    }
    [rem[0], rem[1], rem[2], rem[3]]
}

fn sc_inv_n(a: [u64; 4]) -> [u64; 4] {
    if is_zero4(a) {
        [0, 0, 0, 0]
    } else {
        safegcd_inv(a, &MODINFO_N)
    }
}

/// EIP-7951: verify a P-256 signature. Returns true only for a valid signature.
pub fn verify(input: &[u8]) -> bool {
    if input.len() != 160 {
        return false;
    }
    let hash = from_be32(&input[0..32]);
    let r = from_be32(&input[32..64]);
    let s = from_be32(&input[64..96]);
    let qx = from_be32(&input[96..128]);
    let qy = from_be32(&input[128..160]);

    if is_zero4(r) || gte4(r, N) {
        return false;
    }
    if is_zero4(s) || gte4(s, N) {
        return false;
    }
    if gte4(qx, P) || gte4(qy, P) {
        return false;
    }
    if is_zero4(qx) && is_zero4(qy) {
        return false;
    }
    if !on_curve(qx, qy) {
        return false;
    }

    let w = sc_inv_n(s);
    let mut z = hash;
    if gte4(z, N) {
        z = sub4(z, N).0;
    }
    let u1 = sc_mul_mod_n(z, w);
    let u2 = sc_mul_mod_n(r, w);

    let q = jac_from_affine(qx, qy);
    let point = shamir(u1, u2, q);
    let Some(x) = jac_affine_x(point) else {
        return false;
    };
    let mut xr = x;
    if gte4(xr, N) {
        xr = sub4(xr, N).0;
    }
    xr[0] == r[0] && xr[1] == r[1] && xr[2] == r[2] && xr[3] == r[3]
}

const M62: u64 = u64::MAX >> 2;

#[derive(Clone, Copy)]
struct Signed62 {
    v: [i64; 5],
}

struct ModInfo {
    modulus: Signed62,
    inv62: u64,
}

const MODINFO_P: ModInfo = ModInfo {
    modulus: Signed62 {
        v: [
            0x3fffffffffffffff,
            0x3ffffffff,
            0x0,
            0x3fffffc000000040,
            0xff,
        ],
    },
    inv62: 0x3fffffffffffffff,
};

const MODINFO_N: ModInfo = ModInfo {
    modulus: Signed62 {
        v: [
            0x33b9cac2fc632551,
            0x339beab69c5e7a13,
            0x3ffffffffffffffb,
            0x3fffffc00000003f,
            0xff,
        ],
    },
    inv62: 0x332e375511ff43b1,
};

fn limbs_to_signed62(l: [u64; 4]) -> Signed62 {
    Signed62 {
        v: [
            (l[0] & M62) as i64,
            (((l[0] >> 62) | (l[1] << 2)) & M62) as i64,
            (((l[1] >> 60) | (l[2] << 4)) & M62) as i64,
            (((l[2] >> 58) | (l[3] << 6)) & M62) as i64,
            (l[3] >> 56) as i64,
        ],
    }
}

fn signed62_to_limbs(a: Signed62) -> [u64; 4] {
    let a0 = a.v[0] as u64;
    let a1 = a.v[1] as u64;
    let a2 = a.v[2] as u64;
    let a3 = a.v[3] as u64;
    let a4 = a.v[4] as u64;
    [
        a0 | (a1 << 62),
        (a1 >> 2) | (a2 << 60),
        (a2 >> 4) | (a3 << 58),
        (a3 >> 6) | (a4 << 56),
    ]
}

fn i128_mul_i64(a: i64, b: i64) -> i128 {
    (a as i128) * (b as i128)
}

fn divsteps_62_var(eta_in: i64, f0: u64, g0: u64) -> (i64, i64, i64, i64, i64) {
    let mut eta = eta_in;
    let mut u = 1u64;
    let mut v = 0u64;
    let mut q = 0u64;
    let mut r = 1u64;
    let mut f = f0;
    let mut g = g0;
    let mut i = 62i32;
    loop {
        let zeros = (g | (u64::MAX << (i as u32))).trailing_zeros() as i32;
        g >>= zeros as u32;
        u <<= zeros as u32;
        v <<= zeros as u32;
        eta -= zeros as i64;
        i -= zeros;
        if i == 0 {
            break;
        }
        let mut w: u64;
        if eta < 0 {
            eta = -eta;
            let tmpf = f;
            f = g;
            g = tmpf.wrapping_neg();
            let tmpu = u;
            u = q;
            q = tmpu.wrapping_neg();
            let tmpv = v;
            v = r;
            r = tmpv.wrapping_neg();
            let mut limit = (eta as i32) + 1;
            if limit > i {
                limit = i;
            }
            let m = (u64::MAX >> ((64 - limit) as u32)) & 63;
            w = f.wrapping_mul(g).wrapping_mul(f.wrapping_mul(f).wrapping_sub(2)) & m;
        } else {
            let mut limit = (eta as i32) + 1;
            if limit > i {
                limit = i;
            }
            let m = (u64::MAX >> ((64 - limit) as u32)) & 15;
            w = f.wrapping_add((f.wrapping_add(1) & 4) << 1);
            w = w.wrapping_neg().wrapping_mul(g) & m;
        }
        g = g.wrapping_add(f.wrapping_mul(w));
        q = q.wrapping_add(u.wrapping_mul(w));
        r = r.wrapping_add(v.wrapping_mul(w));
    }
    (eta, u as i64, v as i64, q as i64, r as i64)
}

fn update_fg_62_var(len: usize, f: &mut Signed62, g: &mut Signed62, u: i64, v: i64, q: i64, r: i64) {
    let mut cf = i128_mul_i64(u, f.v[0]) + i128_mul_i64(v, g.v[0]);
    let mut cg = i128_mul_i64(q, f.v[0]) + i128_mul_i64(r, g.v[0]);
    cf >>= 62;
    cg >>= 62;
    let mut i = 1;
    while i < len {
        cf += i128_mul_i64(u, f.v[i]) + i128_mul_i64(v, g.v[i]);
        cg += i128_mul_i64(q, f.v[i]) + i128_mul_i64(r, g.v[i]);
        f.v[i - 1] = ((cf as u64) & M62) as i64;
        g.v[i - 1] = ((cg as u64) & M62) as i64;
        cf >>= 62;
        cg >>= 62;
        i += 1;
    }
    f.v[len - 1] = cf as i64;
    g.v[len - 1] = cg as i64;
}

fn update_de_62(d: &mut Signed62, e: &mut Signed62, u: i64, v: i64, q: i64, r: i64, info: &ModInfo) {
    let sd = d.v[4] >> 63;
    let se = e.v[4] >> 63;
    let mut md = (u & sd).wrapping_add(v & se);
    let mut me = (q & sd).wrapping_add(r & se);
    let mut cd = i128_mul_i64(u, d.v[0]) + i128_mul_i64(v, e.v[0]);
    let mut ce = i128_mul_i64(q, d.v[0]) + i128_mul_i64(r, e.v[0]);
    md = md.wrapping_sub(((info.inv62.wrapping_mul(cd as u64).wrapping_add(md as u64)) & M62) as i64);
    me = me.wrapping_sub(((info.inv62.wrapping_mul(ce as u64).wrapping_add(me as u64)) & M62) as i64);
    cd += i128_mul_i64(info.modulus.v[0], md);
    ce += i128_mul_i64(info.modulus.v[0], me);
    cd >>= 62;
    ce >>= 62;
    cd += i128_mul_i64(u, d.v[1]) + i128_mul_i64(v, e.v[1]);
    ce += i128_mul_i64(q, d.v[1]) + i128_mul_i64(r, e.v[1]);
    if info.modulus.v[1] != 0 {
        cd += i128_mul_i64(info.modulus.v[1], md);
        ce += i128_mul_i64(info.modulus.v[1], me);
    }
    d.v[0] = ((cd as u64) & M62) as i64;
    e.v[0] = ((ce as u64) & M62) as i64;
    cd >>= 62;
    ce >>= 62;
    cd += i128_mul_i64(u, d.v[2]) + i128_mul_i64(v, e.v[2]);
    ce += i128_mul_i64(q, d.v[2]) + i128_mul_i64(r, e.v[2]);
    if info.modulus.v[2] != 0 {
        cd += i128_mul_i64(info.modulus.v[2], md);
        ce += i128_mul_i64(info.modulus.v[2], me);
    }
    d.v[1] = ((cd as u64) & M62) as i64;
    e.v[1] = ((ce as u64) & M62) as i64;
    cd >>= 62;
    ce >>= 62;
    cd += i128_mul_i64(u, d.v[3]) + i128_mul_i64(v, e.v[3]);
    ce += i128_mul_i64(q, d.v[3]) + i128_mul_i64(r, e.v[3]);
    if info.modulus.v[3] != 0 {
        cd += i128_mul_i64(info.modulus.v[3], md);
        ce += i128_mul_i64(info.modulus.v[3], me);
    }
    d.v[2] = ((cd as u64) & M62) as i64;
    e.v[2] = ((ce as u64) & M62) as i64;
    cd >>= 62;
    ce >>= 62;
    cd += i128_mul_i64(u, d.v[4]) + i128_mul_i64(v, e.v[4]);
    ce += i128_mul_i64(q, d.v[4]) + i128_mul_i64(r, e.v[4]);
    cd += i128_mul_i64(info.modulus.v[4], md);
    ce += i128_mul_i64(info.modulus.v[4], me);
    d.v[3] = ((cd as u64) & M62) as i64;
    e.v[3] = ((ce as u64) & M62) as i64;
    cd >>= 62;
    ce >>= 62;
    d.v[4] = cd as i64;
    e.v[4] = ce as i64;
}

fn normalize_62(r: &mut Signed62, sign: i64, info: &ModInfo) {
    let mut r0 = r.v[0];
    let mut r1 = r.v[1];
    let mut r2 = r.v[2];
    let mut r3 = r.v[3];
    let mut r4 = r.v[4];
    let cond_add = r4 >> 63;
    r0 = r0.wrapping_add(info.modulus.v[0] & cond_add);
    r1 = r1.wrapping_add(info.modulus.v[1] & cond_add);
    r2 = r2.wrapping_add(info.modulus.v[2] & cond_add);
    r3 = r3.wrapping_add(info.modulus.v[3] & cond_add);
    r4 = r4.wrapping_add(info.modulus.v[4] & cond_add);
    let cond_negate = sign >> 63;
    r0 = (r0 ^ cond_negate).wrapping_sub(cond_negate);
    r1 = (r1 ^ cond_negate).wrapping_sub(cond_negate);
    r2 = (r2 ^ cond_negate).wrapping_sub(cond_negate);
    r3 = (r3 ^ cond_negate).wrapping_sub(cond_negate);
    r4 = (r4 ^ cond_negate).wrapping_sub(cond_negate);
    r1 = r1.wrapping_add(r0 >> 62);
    r0 &= M62 as i64;
    r2 = r2.wrapping_add(r1 >> 62);
    r1 &= M62 as i64;
    r3 = r3.wrapping_add(r2 >> 62);
    r2 &= M62 as i64;
    r4 = r4.wrapping_add(r3 >> 62);
    r3 &= M62 as i64;
    let cond_add = r4 >> 63;
    r0 = r0.wrapping_add(info.modulus.v[0] & cond_add);
    r1 = r1.wrapping_add(info.modulus.v[1] & cond_add);
    r2 = r2.wrapping_add(info.modulus.v[2] & cond_add);
    r3 = r3.wrapping_add(info.modulus.v[3] & cond_add);
    r4 = r4.wrapping_add(info.modulus.v[4] & cond_add);
    r1 = r1.wrapping_add(r0 >> 62);
    r0 &= M62 as i64;
    r2 = r2.wrapping_add(r1 >> 62);
    r1 &= M62 as i64;
    r3 = r3.wrapping_add(r2 >> 62);
    r2 &= M62 as i64;
    r4 = r4.wrapping_add(r3 >> 62);
    r3 &= M62 as i64;
    r.v[0] = r0;
    r.v[1] = r1;
    r.v[2] = r2;
    r.v[3] = r3;
    r.v[4] = r4;
}

fn modinv64_var(x: Signed62, info: &ModInfo) -> Signed62 {
    let mut d = Signed62 { v: [0, 0, 0, 0, 0] };
    let mut e = Signed62 { v: [1, 0, 0, 0, 0] };
    let mut f = info.modulus;
    let mut g = x;
    let mut eta = -1i64;
    let mut len = 5usize;
    let mut steps = 0;
    loop {
        let (eta_n, u, v, q, r) = divsteps_62_var(eta, f.v[0] as u64, g.v[0] as u64);
        eta = eta_n;
        update_de_62(&mut d, &mut e, u, v, q, r, info);
        update_fg_62_var(len, &mut f, &mut g, u, v, q, r);
        if g.v[0] == 0 {
            let mut cond = 0i64;
            let mut j = 1;
            while j < len {
                cond |= g.v[j];
                j += 1;
            }
            if cond == 0 {
                break;
            }
        }
        let fn_ = f.v[len - 1];
        let gn = g.v[len - 1];
        let mut cond = ((len as i64) - 2) >> 63;
        cond |= fn_ ^ (fn_ >> 63);
        cond |= gn ^ (gn >> 63);
        if cond == 0 {
            f.v[len - 2] |= ((fn_ as u64) << 62) as i64;
            g.v[len - 2] |= ((gn as u64) << 62) as i64;
            len -= 1;
        }
        steps += 1;
        if steps > 16 {
            break;
        }
    }
    normalize_62(&mut d, f.v[len - 1], info);
    d
}

fn safegcd_inv(x: [u64; 4], info: &ModInfo) -> [u64; 4] {
    let s = modinv64_var(limbs_to_signed62(x), info);
    signed62_to_limbs(s)
}
