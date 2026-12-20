//! secp256k1 ECDSA public-key recovery.
//!
//! Field arithmetic uses 4x64 limbs and Solinas reduction for
//! `p = 2^256 - 2^32 - 977`. Scalar multiplication uses Jacobian
//! coordinates, GLV decomposition, width-5 wNAF, and a precomputed
//! table of odd multiples of the generator.

use crate::keccak::keccak256;
use crate::secp_g_tables::{PRE_G, PRE_G128};
use crate::u256::U256;

const FE_P: Fe = Fe {
    l: [
        0xfffffffefffffc2f,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
};
const FE_BETA: Fe = Fe {
    l: [
        0xc1396c28719501ee,
        0x9cf0497512f58995,
        0x6e64479eac3434e9,
        0x7ae96a2b657c0710,
    ],
};
const SC_N: Sc = Sc {
    l: [
        0xbfd25e8cd0364141,
        0xbaaedce6af48a03b,
        0xfffffffffffffffe,
        0xffffffffffffffff,
    ],
};
const SC_NC: [u64; 3] = [0x402da1732fc9bebf, 0x4551231950b75fc4, 0x1];

// GLV lattice basis. a1 + b1*lambda ≡ 0 and a2 + b2*lambda ≡ 0 (mod n).
const GLV_A1: [u64; 2] = [0xe86c90e49284eb15, 0x3086d221a7d46bcd];
const GLV_MINUS_B1: [u64; 2] = [0x6f547fa90abfe4c3, 0xe4437ed6010e8828];
const GLV_A2: [u64; 3] = [0x57c1108d9d44cfd8, 0x14ca50f7a8e2f3f6, 0x1];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe {
    l: [u64; 4],
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sc {
    l: [u64; 4],
}

#[derive(Clone, Copy)]
struct Affine {
    x: Fe,
    y: Fe,
}

#[derive(Clone, Copy)]
struct Jacobian {
    x: Fe,
    y: Fe,
    z: Fe,
}

#[derive(Clone, Copy)]
struct SignedSc {
    neg: bool,
    mag: Sc,
}

const WINDOW_G: u32 = 15;
const WINDOW_A: u32 = 5;
const A_TABLE_SIZE: usize = 1 << (WINDOW_A - 2);

fn fe_zero() -> Fe {
    Fe { l: [0, 0, 0, 0] }
}
fn fe_one() -> Fe {
    Fe { l: [1, 0, 0, 0] }
}
#[inline(always)]
fn fe_is_zero(a: Fe) -> bool {
    a.l[0] == 0 && a.l[1] == 0 && a.l[2] == 0 && a.l[3] == 0
}
#[inline(always)]
fn fe_gte(a: Fe, b: Fe) -> bool {
    let mut i = 3;
    loop {
        if a.l[i] > b.l[i] {
            return true;
        }
        if a.l[i] < b.l[i] {
            return false;
        }
        if i == 0 {
            return true;
        }
        i -= 1;
    }
}
fn fe_from_u256(v: U256) -> Fe {
    Fe { l: v.limbs }
}
fn fe_to_u256(a: Fe) -> U256 {
    U256 { limbs: a.l }
}
fn fe_odd(a: Fe) -> bool {
    a.l[0] & 1 == 1
}

#[inline(always)]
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
#[inline(always)]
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
            r[i] = ((a[i] as u128) - bi) as u64;
            borrow = 0;
        }
        i += 1;
    }
    (r, borrow as u64)
}

#[inline(always)]
fn fe_add(a: Fe, b: Fe) -> Fe {
    let s0 = a.l[0] as u128 + b.l[0] as u128;
    let s1 = a.l[1] as u128 + b.l[1] as u128 + (s0 >> 64);
    let s2 = a.l[2] as u128 + b.l[2] as u128 + (s1 >> 64);
    let s3 = a.l[3] as u128 + b.l[3] as u128 + (s2 >> 64);
    let mut out = Fe {
        l: [s0 as u64, s1 as u64, s2 as u64, s3 as u64],
    };
    if (s3 >> 64) != 0 {
        let c0 = out.l[0] as u128 + 0x1000003d1;
        let c1 = out.l[1] as u128 + (c0 >> 64);
        let c2 = out.l[2] as u128 + (c1 >> 64);
        let c3 = out.l[3] as u128 + (c2 >> 64);
        out = Fe {
            l: [c0 as u64, c1 as u64, c2 as u64, c3 as u64],
        };
    }
    if fe_gte(out, FE_P) {
        out = fe_sub(out, FE_P);
    }
    out
}

#[inline(always)]
fn fe_sub(a: Fe, b: Fe) -> Fe {
    let d0 = a.l[0] as u128 + (1u128 << 64) - b.l[0] as u128;
    let borrow0 = if a.l[0] < b.l[0] { 1u128 } else { 0u128 };
    let d0 = if borrow0 == 1 { d0 } else { a.l[0] as u128 - b.l[0] as u128 };
    let b1 = b.l[1] as u128 + borrow0;
    let borrow1 = if (a.l[1] as u128) < b1 { 1u128 } else { 0u128 };
    let d1 = if borrow1 == 1 { a.l[1] as u128 + (1u128 << 64) - b1 } else { a.l[1] as u128 - b1 };
    let b2 = b.l[2] as u128 + borrow1;
    let borrow2 = if (a.l[2] as u128) < b2 { 1u128 } else { 0u128 };
    let d2 = if borrow2 == 1 { a.l[2] as u128 + (1u128 << 64) - b2 } else { a.l[2] as u128 - b2 };
    let b3 = b.l[3] as u128 + borrow2;
    let borrow3 = if (a.l[3] as u128) < b3 { 1u128 } else { 0u128 };
    let d3 = if borrow3 == 1 { a.l[3] as u128 + (1u128 << 64) - b3 } else { a.l[3] as u128 - b3 };
    if borrow3 == 1 {
        let s0 = d0 + FE_P.l[0] as u128;
        let s1 = d1 + FE_P.l[1] as u128 + (s0 >> 64);
        let s2 = d2 + FE_P.l[2] as u128 + (s1 >> 64);
        let s3 = d3 + FE_P.l[3] as u128 + (s2 >> 64);
        Fe { l: [s0 as u64, s1 as u64, s2 as u64, s3 as u64] }
    } else {
        Fe { l: [d0 as u64, d1 as u64, d2 as u64, d3 as u64] }
    }
}

#[inline(always)]
fn fe_neg(a: Fe) -> Fe {
    if fe_is_zero(a) {
        a
    } else {
        fe_sub(fe_zero(), a)
    }
}
#[inline(always)]
fn fe_dbl(a: Fe) -> Fe {
    fe_add(a, a)
}

#[inline(always)]
fn mul_wide4(a: [u64; 4], b: [u64; 4]) -> [u64; 8] {
    let mut t = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u128;
        let mut j = 0;
        while j < 4 {
            let idx = i + j;
            let prod = (a[i] as u128) * (b[j] as u128) + (t[idx] as u128) + carry;
            t[idx] = prod as u64;
            carry = prod >> 64;
            j += 1;
        }
        t[i + 4] = carry as u64;
        i += 1;
    }
    t
}

#[inline(always)]
fn fe_reduce8(t: [u64; 8]) -> Fe {
    let mut acc = [0u64; 6];
    let mut i = 0;
    while i < 4 {
        acc[i] = t[i];
        i += 1;
    }
    let mut carry = 0u128;
    i = 0;
    while i < 4 {
        let prod = (t[4 + i] as u128) * 977 + (acc[i] as u128) + carry;
        acc[i] = prod as u64;
        carry = prod >> 64;
        i += 1;
    }
    acc[4] = carry as u64;

    let shifted = [
        t[4] << 32,
        (t[4] >> 32) | (t[5] << 32),
        (t[5] >> 32) | (t[6] << 32),
        (t[6] >> 32) | (t[7] << 32),
        t[7] >> 32,
    ];
    carry = 0;
    i = 0;
    while i < 5 {
        let sum = (acc[i] as u128) + (shifted[i] as u128) + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    acc[5] = ((acc[5] as u128) + carry) as u64;

    let mut guard = 0;
    while (acc[4] != 0 || acc[5] != 0) && guard < 6 {
        let h0 = acc[4];
        let h1 = acc[5];
        acc[4] = 0;
        acc[5] = 0;
        carry = (h0 as u128) * 977 + (acc[0] as u128);
        acc[0] = carry as u64;
        carry >>= 64;
        carry += (h1 as u128) * 977 + (acc[1] as u128);
        acc[1] = carry as u64;
        carry >>= 64;
        let mut k = 2;
        while carry != 0 && k < 6 {
            let sum = (acc[k] as u128) + carry;
            acc[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
        let sh = [h0 << 32, (h0 >> 32) | (h1 << 32), h1 >> 32];
        carry = 0;
        k = 0;
        while k < 3 {
            let sum = (acc[k] as u128) + (sh[k] as u128) + carry;
            acc[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
        while carry != 0 && k < 6 {
            let sum = (acc[k] as u128) + carry;
            acc[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
        guard += 1;
    }

    let mut out = Fe {
        l: [acc[0], acc[1], acc[2], acc[3]],
    };
    while fe_gte(out, FE_P) {
        let (r, _) = sub4(out.l, FE_P.l);
        out = Fe { l: r };
    }
    out
}

#[inline(always)]
fn fe_mul(a: Fe, b: Fe) -> Fe {
    let a0 = a.l[0];
    let a1 = a.l[1];
    let a2 = a.l[2];
    let a3 = a.l[3];
    let b0 = b.l[0];
    let b1 = b.l[1];
    let b2 = b.l[2];
    let b3 = b.l[3];
    let (t0, carry0) = a0.carrying_mul(b0, 0);
    let mut carry = carry0;
    let (t1, hi) = a0.carrying_mul(b1, carry);
    carry = hi;
    let (t2, hi) = a0.carrying_mul(b2, carry);
    carry = hi;
    let (t3, t4) = a0.carrying_mul(b3, carry);

    let (t1, carry_a) = a1.carrying_mul_add(b0, 0, t1);
    let mut carry = carry_a;
    let (t2, hi) = a1.carrying_mul_add(b1, carry, t2);
    carry = hi;
    let (t3, hi) = a1.carrying_mul_add(b2, carry, t3);
    carry = hi;
    let (t4, hi) = a1.carrying_mul_add(b3, carry, t4);
    let t5 = hi;

    let (t2, carry_b) = a2.carrying_mul_add(b0, 0, t2);
    let mut carry = carry_b;
    let (t3, hi) = a2.carrying_mul_add(b1, carry, t3);
    carry = hi;
    let (t4, hi) = a2.carrying_mul_add(b2, carry, t4);
    carry = hi;
    let (t5, hi) = a2.carrying_mul_add(b3, carry, t5);
    let t6 = hi;

    let (t3, carry_c) = a3.carrying_mul_add(b0, 0, t3);
    let mut carry = carry_c;
    let (t4, hi) = a3.carrying_mul_add(b1, carry, t4);
    carry = hi;
    let (t5, hi) = a3.carrying_mul_add(b2, carry, t5);
    carry = hi;
    let (t6, t7) = a3.carrying_mul_add(b3, carry, t6);
    fe_reduce8([t0, t1, t2, t3, t4, t5, t6, t7])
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
    fe_reduce8(sqr_wide4(a.l))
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

const MODINFO_FE: ModInfo = ModInfo {
    modulus: Signed62 {
        v: [-0x1000003d1, 0, 0, 0, 256],
    },
    inv62: 0x27c7f6e22ddacacf,
};

const MODINFO_SC: ModInfo = ModInfo {
    modulus: Signed62 {
        v: [
            0x3fd25e8cd0364141,
            0x2abb739abd2280ee,
            -0x15,
            0,
            256,
        ],
    },
    inv62: 0x34f20099aa774ec1,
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

fn fe_inv_safegcd(x: Fe) -> Fe {
    if fe_is_zero(x) {
        return fe_zero();
    }
    let s = modinv64_var(limbs_to_signed62(x.l), &MODINFO_FE);
    Fe {
        l: signed62_to_limbs(s),
    }
}

fn sc_inv_safegcd(x: Sc) -> Sc {
    if sc_is_zero(x) {
        return sc_zero();
    }
    let s = modinv64_var(limbs_to_signed62(x.l), &MODINFO_SC);
    Sc {
        l: signed62_to_limbs(s),
    }
}

fn fe_inv(x: Fe) -> Fe {
    fe_inv_safegcd(x)
}

fn fe_sqr_n(mut a: Fe, n: u32) -> Fe {
    let mut i = 0;
    while i < n {
        a = fe_sqr(a);
        i += 1;
    }
    a
}

fn fe_sqrt(x: Fe) -> Fe {
    // Addition chain for (p+1)/4. p % 4 == 3, so this is a square root.
    let x2 = fe_mul(fe_sqr(x), x);
    let x3 = fe_mul(fe_sqr(x2), x);
    let x6 = fe_mul(fe_sqr_n(x3, 3), x3);
    let x9 = fe_mul(fe_sqr_n(x6, 3), x3);
    let x11 = fe_mul(fe_sqr_n(x9, 2), x2);
    let x22 = fe_mul(fe_sqr_n(x11, 11), x11);
    let x44 = fe_mul(fe_sqr_n(x22, 22), x22);
    let x88 = fe_mul(fe_sqr_n(x44, 44), x44);
    let x176 = fe_mul(fe_sqr_n(x88, 88), x88);
    let x220 = fe_mul(fe_sqr_n(x176, 44), x44);
    let x223 = fe_mul(fe_sqr_n(x220, 3), x3);
    let mut t = fe_sqr(x223);
    t = fe_mul(fe_sqr_n(t, 22), x22);
    t = fe_sqr_n(t, 4);
    t = fe_mul(fe_sqr_n(t, 2), x2);
    fe_sqr_n(t, 2)
}

fn sc_zero() -> Sc {
    Sc { l: [0, 0, 0, 0] }
}
#[inline(always)]
fn sc_is_zero(a: Sc) -> bool {
    a.l[0] == 0 && a.l[1] == 0 && a.l[2] == 0 && a.l[3] == 0
}
#[inline(always)]
fn sc_gte(a: Sc, b: Sc) -> bool {
    let mut i = 3;
    loop {
        if a.l[i] > b.l[i] {
            return true;
        }
        if a.l[i] < b.l[i] {
            return false;
        }
        if i == 0 {
            return true;
        }
        i -= 1;
    }
}
fn sc_from_u256(v: U256) -> Sc {
    Sc { l: v.limbs }
}
fn sc_to_u256(a: Sc) -> U256 {
    U256 { limbs: a.l }
}
fn sc_from_be(bytes: &[u8; 32]) -> Sc {
    sc_reduce_u256(U256::from_be_bytes(bytes))
}
fn sc_reduce_u256(v: U256) -> Sc {
    let mut s = Sc { l: v.limbs };
    while sc_gte(s, SC_N) {
        let (r, _) = sub4(s.l, SC_N.l);
        s = Sc { l: r };
    }
    s
}

#[inline(always)]
fn sc_reduce8(t: [u64; 8]) -> Sc {
    // value = low + high * NC, NC < 2^129, so high*NC < 2^385.
    let mut prod = [0u64; 8];
    let hi = [t[4], t[5], t[6], t[7]];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u128;
        let mut j = 0;
        while j < 3 {
            let idx = i + j;
            let sum = (hi[i] as u128) * (SC_NC[j] as u128) + (prod[idx] as u128) + carry;
            prod[idx] = sum as u64;
            carry = sum >> 64;
            j += 1;
        }
        let mut idx = i + 3;
        while carry != 0 && idx < 8 {
            let sum = (prod[idx] as u128) + carry;
            prod[idx] = sum as u64;
            carry = sum >> 64;
            idx += 1;
        }
        i += 1;
    }
    let mut acc = [0u64; 8];
    let mut carry = 0u128;
    i = 0;
    while i < 4 {
        let sum = (t[i] as u128) + (prod[i] as u128) + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    while i < 8 {
        let sum = (prod[i] as u128) + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }

    let mut guard = 0;
    while (acc[4] | acc[5] | acc[6] | acc[7]) != 0 && guard < 8 {
        let hi2 = [acc[4], acc[5], acc[6], acc[7]];
        let mut prod2 = [0u64; 8];
        i = 0;
        while i < 4 {
            let mut c = 0u128;
            let mut j = 0;
            while j < 3 {
                let idx = i + j;
                let sum = (hi2[i] as u128) * (SC_NC[j] as u128) + (prod2[idx] as u128) + c;
                prod2[idx] = sum as u64;
                c = sum >> 64;
                j += 1;
            }
            let mut idx = i + 3;
            while c != 0 && idx < 8 {
                let sum = (prod2[idx] as u128) + c;
                prod2[idx] = sum as u64;
                c = sum >> 64;
                idx += 1;
            }
            i += 1;
        }
        let mut next = [0u64; 8];
        let mut c = 0u128;
        i = 0;
        while i < 4 {
            let sum = (acc[i] as u128) + (prod2[i] as u128) + c;
            next[i] = sum as u64;
            c = sum >> 64;
            i += 1;
        }
        while i < 8 {
            let sum = (prod2[i] as u128) + c;
            next[i] = sum as u64;
            c = sum >> 64;
            i += 1;
        }
        acc = next;
        guard += 1;
    }

    let mut out = Sc {
        l: [acc[0], acc[1], acc[2], acc[3]],
    };
    while sc_gte(out, SC_N) {
        let (r, _) = sub4(out.l, SC_N.l);
        out = Sc { l: r };
    }
    out
}

#[inline(always)]
fn sc_mul(a: Sc, b: Sc) -> Sc {
    sc_reduce8(mul_wide4(a.l, b.l))
}
#[inline(always)]
fn sc_add(a: Sc, b: Sc) -> Sc {
    let (sum, carry) = add4(a.l, b.l);
    let mut out = Sc { l: sum };
    if carry != 0 {
        // (2^256 + sum) ≡ sum + NC (mod n). The wrapped limb difference
        // already equals sum + NC, so the reduction adds NC to the low sum.
        out = sc_add_nc(out);
    } else if sc_gte(out, SC_N) {
        let (r, _) = sub4(out.l, SC_N.l);
        out = Sc { l: r };
    }
    out
}
fn sc_add_nc(a: Sc) -> Sc {
    let mut r = a.l;
    let mut carry = 0u128;
    let mut i = 0;
    while i < 3 {
        let sum = (r[i] as u128) + (SC_NC[i] as u128) + carry;
        r[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    while carry != 0 && i < 4 {
        let sum = (r[i] as u128) + carry;
        r[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    let mut out = Sc { l: r };
    if carry != 0 || sc_gte(out, SC_N) {
        let (s, _) = sub4(out.l, SC_N.l);
        out = Sc { l: s };
    }
    out
}
#[inline(always)]
fn sc_sub(a: Sc, b: Sc) -> Sc {
    let (diff, borrow) = sub4(a.l, b.l);
    if borrow != 0 {
        let (r, _) = add4(diff, SC_N.l);
        Sc { l: r }
    } else {
        Sc { l: diff }
    }
}
#[inline(always)]
fn sc_neg(a: Sc) -> Sc {
    if sc_is_zero(a) {
        a
    } else {
        sc_sub(sc_zero(), a)
    }
}
#[inline(always)]
fn sc_inv(a: Sc) -> Sc {
    sc_inv_safegcd(a)
}

fn sc_shr1(a: Sc) -> Sc {
    Sc {
        l: [
            (a.l[0] >> 1) | (a.l[1] << 63),
            (a.l[1] >> 1) | (a.l[2] << 63),
            (a.l[2] >> 1) | (a.l[3] << 63),
            a.l[3] >> 1,
        ],
    }
}
fn sc_add_u64(a: Sc, v: u64) -> Sc {
    let (sum, carry) = add4(a.l, [v, 0, 0, 0]);
    let mut out = Sc { l: sum };
    if carry != 0 || sc_gte(out, SC_N) {
        // magnitudes used by wNAF stay far below n
        let (r, _) = sub4(out.l, SC_N.l);
        out = Sc { l: r };
    }
    out
}
fn sc_sub_u64(a: Sc, v: u64) -> Sc {
    let (diff, _) = sub4(a.l, [v, 0, 0, 0]);
    Sc { l: diff }
}

fn jac_inf() -> Jacobian {
    Jacobian {
        x: fe_zero(),
        y: fe_one(),
        z: fe_zero(),
    }
}
fn jac_is_inf(p: Jacobian) -> bool {
    fe_is_zero(p.z)
}
fn jac_from_affine(p: Affine) -> Jacobian {
    Jacobian {
        x: p.x,
        y: p.y,
        z: fe_one(),
    }
}


#[inline(always)]
fn fe_half(a: Fe) -> Fe {
    if a.l[0] & 1 == 0 {
        Fe {
            l: [
                (a.l[0] >> 1) | (a.l[1] << 63),
                (a.l[1] >> 1) | (a.l[2] << 63),
                (a.l[2] >> 1) | (a.l[3] << 63),
                a.l[3] >> 1,
            ],
        }
    } else {
        let (sum, carry) = add4(a.l, FE_P.l);
        let mut out = Fe {
            l: [
                (sum[0] >> 1) | (sum[1] << 63),
                (sum[1] >> 1) | (sum[2] << 63),
                (sum[2] >> 1) | (sum[3] << 63),
                sum[3] >> 1,
            ],
        };
        if carry != 0 {
            out.l[3] |= 1u64 << 63;
        }
        out
    }
}

fn jac_double(p: Jacobian) -> Jacobian {
    if jac_is_inf(p) || fe_is_zero(p.y) {
        return jac_inf();
    }
    let mut s = fe_sqr(p.y);
    let mut l = fe_sqr(p.x);
    l = fe_add(fe_dbl(l), l);
    l = fe_half(l);
    let mut t = fe_neg(s);
    t = fe_mul(t, p.x);
    let mut x3 = fe_sqr(l);
    x3 = fe_add(x3, t);
    x3 = fe_add(x3, t);
    s = fe_sqr(s);
    t = fe_add(t, x3);
    let mut y3 = fe_mul(t, l);
    y3 = fe_add(y3, s);
    y3 = fe_neg(y3);
    let z3 = fe_mul(p.y, p.z);
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

#[inline(always)]
fn jac_add_mixed(p: Jacobian, q: Affine) -> Jacobian {
    jac_add_mixed_h(p, q).0
}

fn jac_add_mixed_h(p: Jacobian, q: Affine) -> (Jacobian, Fe) {
    if jac_is_inf(p) {
        return (jac_from_affine(q), fe_one());
    }
    let z12 = fe_sqr(p.z);
    let u1 = p.x;
    let u2 = fe_mul(q.x, z12);
    let s1 = p.y;
    let mut s2 = fe_mul(q.y, z12);
    s2 = fe_mul(s2, p.z);
    let h = fe_sub(u2, u1);
    let i = fe_sub(s1, s2);
    if fe_is_zero(h) {
        if fe_is_zero(i) {
            return (jac_double(p), fe_one());
        }
        return (jac_inf(), fe_zero());
    }
    let z3 = fe_mul(p.z, h);
    let mut h2 = fe_sqr(h);
    h2 = fe_neg(h2);
    let mut h3 = fe_mul(h2, h);
    let mut t = fe_mul(u1, h2);
    let mut x3 = fe_sqr(i);
    x3 = fe_add(x3, h3);
    x3 = fe_add(x3, t);
    x3 = fe_add(x3, t);
    t = fe_add(t, x3);
    let mut y3 = fe_mul(t, i);
    h3 = fe_mul(h3, s1);
    y3 = fe_add(y3, h3);
    (
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        },
        h,
    )
}

fn jac_add_zinv(p: Jacobian, q: Affine, bzinv: Fe) -> Jacobian {
    if jac_is_inf(p) {
        let bzinv2 = fe_sqr(bzinv);
        let bzinv3 = fe_mul(bzinv2, bzinv);
        return Jacobian {
            x: fe_mul(q.x, bzinv2),
            y: fe_mul(q.y, bzinv3),
            z: fe_one(),
        };
    }
    let az = fe_mul(p.z, bzinv);
    let z12 = fe_sqr(az);
    let u1 = p.x;
    let u2 = fe_mul(q.x, z12);
    let s1 = p.y;
    let mut s2 = fe_mul(q.y, z12);
    s2 = fe_mul(s2, az);
    let h = fe_sub(u2, u1);
    let i = fe_sub(s1, s2);
    if fe_is_zero(h) {
        if fe_is_zero(i) {
            return jac_double(p);
        }
        return jac_inf();
    }
    let z3 = fe_mul(p.z, h);
    let mut h2 = fe_sqr(h);
    h2 = fe_neg(h2);
    let mut h3 = fe_mul(h2, h);
    let mut t = fe_mul(u1, h2);
    let mut x3 = fe_sqr(i);
    x3 = fe_add(x3, h3);
    x3 = fe_add(x3, t);
    x3 = fe_add(x3, t);
    t = fe_add(t, x3);
    let mut y3 = fe_mul(t, i);
    h3 = fe_mul(h3, s1);
    y3 = fe_add(y3, h3);
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn affine_zinv(p: Affine, zi: Fe) -> Affine {
    let zi2 = fe_sqr(zi);
    let zi3 = fe_mul(zi2, zi);
    Affine {
        x: fe_mul(p.x, zi2),
        y: fe_mul(p.y, zi3),
    }
}

#[inline(always)]
fn jac_to_affine(p: Jacobian) -> Option<Affine> {
    if jac_is_inf(p) {
        return None;
    }
    let zinv = fe_inv(p.z);
    let zinv2 = fe_sqr(zinv);
    let zinv3 = fe_mul(zinv2, zinv);
    Some(Affine {
        x: fe_mul(p.x, zinv2),
        y: fe_mul(p.y, zinv3),
    })
}

#[inline(always)]
fn affine_neg(p: Affine) -> Affine {
    Affine {
        x: p.x,
        y: fe_neg(p.y),
    }
}
fn build_pair_tables(base: Affine) -> ([Affine; 8], [Affine; 8], Fe) {
    let aj = jac_from_affine(base);
    let d = jac_double(aj);
    let d_ge = Affine { x: d.x, y: d.y };
    let c = d.z;
    let mut pre = [Affine {
        x: fe_zero(),
        y: fe_zero(),
    }; 8];
    pre[0] = affine_zinv(base, c);
    let mut ai = Jacobian {
        x: pre[0].x,
        y: pre[0].y,
        z: aj.z,
    };
    let mut zr = [fe_one(); 8];
    zr[0] = c;
    let mut i = 1;
    while i < A_TABLE_SIZE {
        let (next, h) = jac_add_mixed_h(ai, d_ge);
        ai = next;
        zr[i] = h;
        pre[i] = Affine { x: ai.x, y: ai.y };
        i += 1;
    }
    let global_z = fe_mul(ai.z, c);
    let last = A_TABLE_SIZE - 1;
    let mut zs = zr[last];
    i = last;
    while i > 0 {
        if i != last {
            zs = fe_mul(zs, zr[i]);
        }
        i -= 1;
        pre[i] = affine_zinv(pre[i], zs);
    }
    let mut pe = pre;
    i = 0;
    while i < A_TABLE_SIZE {
        pe[i] = Affine {
            x: fe_mul(pre[i].x, FE_BETA),
            y: pre[i].y,
        };
        i += 1;
    }
    (pre, pe, global_z)
}

fn sc_get_bits(k: Sc, bit: u32, count: u32) -> u32 {
    if bit >= 256 || count == 0 {
        return 0;
    }
    let limb = (bit / 64) as usize;
    let off = bit % 64;
    let mut v = k.l[limb] >> off;
    if off + count > 64 && limb + 1 < 4 {
        v |= k.l[limb + 1] << (64 - off);
    }
    let mask = if count >= 32 {
        0xffff_ffffu32
    } else {
        (1u32 << count) - 1
    };
    (v as u32) & mask
}

#[inline(always)]
fn wnaf_w(k: Sc, w: u32, out: &mut [i32; 130]) -> usize {
    let mut i = 0usize;
    while i < 130 {
        out[i] = 0;
        i += 1;
    }
    let mut carry = 0i32;
    let mut bit = 0u32;
    let mut last = 0usize;
    while bit < 129 {
        let cur = sc_get_bits(k, bit, 1) as i32;
        if cur == carry {
            bit += 1;
            continue;
        }
        let mut now = w;
        if now > 129 - bit {
            now = 129 - bit;
        }
        let mut word = sc_get_bits(k, bit, now) as i32 + carry;
        carry = (word >> (w - 1)) & 1;
        word -= carry << w;
        out[bit as usize] = word;
        last = bit as usize;
        bit += now;
    }
    last + 1
}

fn split_128(k: Sc) -> (Sc, Sc) {
    (
        Sc {
            l: [k.l[0], k.l[1], 0, 0],
        },
        Sc {
            l: [k.l[2], k.l[3], 0, 0],
        },
    )
}

#[inline(always)]
fn affine_from_limbs(l: [u64; 8]) -> Affine {
    Affine {
        x: Fe {
            l: [l[0], l[1], l[2], l[3]],
        },
        y: Fe {
            l: [l[4], l[5], l[6], l[7]],
        },
    }
}

#[inline(always)]
fn lookup_pre_g(digit: i32) -> Affine {
    let mag = if digit < 0 { -digit } else { digit };
    let idx = (((mag - 1) / 2) as usize) & 8191;
    let p = affine_from_limbs(PRE_G[idx]);
    if digit < 0 {
        affine_neg(p)
    } else {
        p
    }
}

#[inline(always)]
fn lookup_pre_g128(digit: i32) -> Affine {
    let mag = if digit < 0 { -digit } else { digit };
    let idx = (((mag - 1) / 2) as usize) & 8191;
    let p = affine_from_limbs(PRE_G128[idx]);
    if digit < 0 {
        affine_neg(p)
    } else {
        p
    }
}

fn mul_small_sc(a: Sc, coeff: [u64; 3]) -> [u64; 7] {
    // a is at most 128 bits for the rounded quotients we use, but accept 4 limbs.
    let mut out = [0u64; 7];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u128;
        let mut j = 0;
        while j < 3 {
            let idx = i + j;
            let sum = (a.l[i] as u128) * (coeff[j] as u128) + (out[idx] as u128) + carry;
            out[idx] = sum as u64;
            carry = sum >> 64;
            j += 1;
        }
        let mut idx = i + 3;
        while carry != 0 && idx < 7 {
            let sum = (out[idx] as u128) + carry;
            out[idx] = sum as u64;
            carry = sum >> 64;
            idx += 1;
        }
        i += 1;
    }
    out
}

fn add7(a: [u64; 7], b: [u64; 7]) -> [u64; 7] {
    let mut out = [0u64; 7];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 7 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    out
}

fn sub_sc_wide(k: Sc, wide: [u64; 7]) -> SignedSc {
    // returns k - wide, wide fits in the range produced by the GLV products
    let kk = [
        k.l[0], k.l[1], k.l[2], k.l[3], 0, 0, 0,
    ];
    if cmp_wide7(kk, wide) >= 0 {
        let d = sub_wide7(kk, wide);
        SignedSc {
            neg: false,
            mag: Sc {
                l: [d[0], d[1], d[2], d[3]],
            },
        }
    } else {
        let d = sub_wide7(wide, kk);
        SignedSc {
            neg: true,
            mag: Sc {
                l: [d[0], d[1], d[2], d[3]],
            },
        }
    }
}

fn cmp_wide7(a: [u64; 7], b: [u64; 7]) -> i32 {
    let mut i = 6;
    loop {
        if a[i] > b[i] {
            return 1;
        }
        if a[i] < b[i] {
            return -1;
        }
        if i == 0 {
            return 0;
        }
        i -= 1;
    }
}
fn sub_wide7(a: [u64; 7], b: [u64; 7]) -> [u64; 7] {
    let mut out = [0u64; 7];
    let mut borrow = 0u128;
    let mut i = 0;
    while i < 7 {
        let bi = b[i] as u128 + borrow;
        if (a[i] as u128) < bi {
            out[i] = ((a[i] as u128) + (1u128 << 64) - bi) as u64;
            borrow = 1;
        } else {
            out[i] = ((a[i] as u128) - bi) as u64;
            borrow = 0;
        }
        i += 1;
    }
    out
}

const GLV_G1: [u64; 4] = [
    0xe893209a45dbb031,
    0x3daa8a1471e8ca7f,
    0xe86c90e49284eb15,
    0x3086d221a7d46bcd,
];
const GLV_G2: [u64; 4] = [
    0x1571b4ae8ac47f71,
    0x221208ac9df506c6,
    0x6f547fa90abfe4c4,
    0xe4437ed6010e8828,
];

fn mul_shift_round(k: Sc, g: [u64; 4]) -> Sc {
    let prod = mul_wide4(k.l, g);
    let mut c0 = prod[6];
    let mut c1 = prod[7];
    if prod[5] >> 63 == 1 {
        let (sum, carry) = add4([c0, c1, 0, 0], [1, 0, 0, 0]);
        c0 = sum[0];
        c1 = sum[1];
        let _ = carry;
    }
    Sc {
        l: [c0, c1, 0, 0],
    }
}

fn glv_split(k: Sc) -> (SignedSc, SignedSc) {
    let c1 = mul_shift_round(k, GLV_G1);
    let c2 = mul_shift_round(k, GLV_G2);
    let a1 = [GLV_A1[0], GLV_A1[1], 0];
    let a2 = GLV_A2;
    let p1 = mul_small_sc(c1, a1);
    let p2 = mul_small_sc(c2, a2);
    let t1 = add7(p1, p2);
    let k1 = sub_sc_wide(k, t1);
    let mb1 = [GLV_MINUS_B1[0], GLV_MINUS_B1[1], 0];
    let left = mul_small_sc(c1, mb1);
    let right = mul_small_sc(c2, a1);
    let k2 = if cmp_wide7(left, right) >= 0 {
        let d = sub_wide7(left, right);
        SignedSc {
            neg: false,
            mag: Sc {
                l: [d[0], d[1], d[2], d[3]],
            },
        }
    } else {
        let d = sub_wide7(right, left);
        SignedSc {
            neg: true,
            mag: Sc {
                l: [d[0], d[1], d[2], d[3]],
            },
        }
    };
    (k1, k2)
}

#[inline(always)]
fn apply_sign(digit: i32, neg: bool) -> i32 {
    if neg {
        -digit
    } else {
        digit
    }
}

#[inline(always)]
fn lookup_odd(table: &[Affine], digit: i32) -> Affine {
    let mag = if digit < 0 { -digit } else { digit };
    let idx = (((mag - 1) / 2) as usize) & (A_TABLE_SIZE - 1);
    let p = table[idx];
    if digit < 0 {
        affine_neg(p)
    } else {
        p
    }
}

#[inline(always)]
fn mul_g(k: Sc) -> Jacobian {
    if sc_is_zero(k) {
        return jac_inf();
    }
    let (k1, k2) = split_128(k);
    let mut n1 = [0i32; 130];
    let mut n2 = [0i32; 130];
    let l1 = wnaf_w(k1, WINDOW_G, &mut n1);
    let l2 = wnaf_w(k2, WINDOW_G, &mut n2);
    let mut len = l1;
    if l2 > len {
        len = l2;
    }
    mul_g_loop(&n1, &n2, len)
}

fn mul_g_loop(n1: &[i32; 130], n2: &[i32; 130], len: usize) -> Jacobian {
    let mut r = jac_inf();
    let mut i = len;
    if i > 129 {
        i = 129;
    }
    while i > 0 {
        i -= 1;
        if !jac_is_inf(r) {
            r = jac_double(r);
        }
        let d1 = n1[i];
        if d1 != 0 {
            r = jac_add_mixed(r, lookup_pre_g(d1));
        }
        let d2 = n2[i];
        if d2 != 0 {
            r = jac_add_mixed(r, lookup_pre_g128(d2));
        }
    }
    r
}

#[inline(always)]
fn mul_shamir(k1: Sc, p: Affine, k2: Sc) -> Jacobian {
    // k1*G + k2*P
    let (a1, a2) = split_128(k1);
    let (b1, b2) = glv_split(k2);
    let (p_tab, pe_tab, global_z) = build_pair_tables(p);
    let mut na1 = [0i32; 130];
    let mut na2 = [0i32; 130];
    let mut nb1 = [0i32; 130];
    let mut nb2 = [0i32; 130];
    let la1 = wnaf_w(a1, WINDOW_G, &mut na1);
    let la2 = wnaf_w(a2, WINDOW_G, &mut na2);
    let lb1 = wnaf_w(b1.mag, WINDOW_A, &mut nb1);
    let lb2 = wnaf_w(b2.mag, WINDOW_A, &mut nb2);
    let mut len = la1;
    if la2 > len {
        len = la2;
    }
    if lb1 > len {
        len = lb1;
    }
    if lb2 > len {
        len = lb2;
    }
    let mut r = shamir_loop(&na1, &na2, &nb1, &nb2, len, &p_tab, &pe_tab, b1.neg, b2.neg, global_z);
    if !jac_is_inf(r) {
        r.z = fe_mul(r.z, global_z);
    }
    r
}

fn shamir_loop(
    na1: &[i32; 130],
    na2: &[i32; 130],
    nb1: &[i32; 130],
    nb2: &[i32; 130],
    len: usize,
    p_tab: &[Affine; 8],
    pe_tab: &[Affine; 8],
    neg1: bool,
    neg2: bool,
    global_z: Fe,
) -> Jacobian {
    let mut r = jac_inf();
    let mut i = len;
    if i > 129 {
        i = 129;
    }
    while i > 0 {
        i -= 1;
        if !jac_is_inf(r) {
            r = jac_double(r);
        }
        let d = na1[i];
        if d != 0 {
            r = jac_add_zinv(r, lookup_pre_g(d), global_z);
        }
        let d = na2[i];
        if d != 0 {
            r = jac_add_zinv(r, lookup_pre_g128(d), global_z);
        }
        let d = apply_sign(nb1[i], neg1);
        if d != 0 {
            r = jac_add_mixed(r, lookup_odd(p_tab, d));
        }
        let d = apply_sign(nb2[i], neg2);
        if d != 0 {
            r = jac_add_mixed(r, lookup_odd(pe_tab, d));
        }
    }
    r
}









fn lift_x(x: Fe, odd: bool) -> Option<Affine> {
    if fe_gte(x, FE_P) {
        return None;
    }
    let y2 = fe_add(fe_mul(fe_sqr(x), x), Fe { l: [7, 0, 0, 0] });
    let mut y = fe_sqrt(y2);
    if fe_sqr(y) != y2 {
        return None;
    }
    if fe_odd(y) != odd {
        y = fe_neg(y);
    }
    Some(Affine { x, y })
}

fn x_from_r(r: Sc, recid: u8) -> Option<Fe> {
    if recid < 2 {
        let x = Fe { l: r.l };
        if fe_gte(x, FE_P) {
            None
        } else {
            Some(x)
        }
    } else {
        // x = r + n, which can exceed 256 bits.
        let (sum, carry) = add4(r.l, SC_N.l);
        if carry != 0 {
            return None;
        }
        let x = Fe { l: sum };
        if fe_gte(x, FE_P) {
            None
        } else {
            Some(x)
        }
    }
}

fn pubkey_bytes(p: Affine) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&fe_to_u256(p.x).to_be_bytes());
    out[32..].copy_from_slice(&fe_to_u256(p.y).to_be_bytes());
    out
}

fn address_of(p: Affine) -> [u8; 20] {
    let hash = keccak256(&pubkey_bytes(p));
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

fn recover_jac(msg: &[u8; 32], recid: u8, r: U256, s: U256) -> Option<Jacobian> {
    if r.is_zero() || s.is_zero() {
        return None;
    }
    let rs = Sc { l: r.limbs };
    let ss = Sc { l: s.limbs };
    if sc_gte(rs, SC_N) || sc_gte(ss, SC_N) || recid > 3 {
        return None;
    }
    let x = x_from_r(rs, recid)?;
    let point = lift_x(x, recid & 1 == 1)?;
    let e = sc_from_be(msg);
    let r_inv = sc_inv(rs);
    let u1 = sc_mul(sc_neg(e), r_inv);
    let u2 = sc_mul(ss, r_inv);
    let q = mul_shamir(u1, point, u2);
    if jac_is_inf(q) {
        None
    } else {
        Some(q)
    }
}

pub fn ecrecover(msg: &[u8; 32], recid: u8, r: U256, s: U256) -> Option<[u8; 20]> {
    let q = jac_to_affine(recover_jac(msg, recid, r, s)?)?;
    Some(address_of(q))
}

fn recid_from_v(v: u64) -> u8 {
    if v >= 35 {
        ((v - 35) % 2) as u8
    } else if v >= 27 {
        (v - 27) as u8
    } else {
        v as u8
    }
}

pub fn recover_addresses_batch(items: &[([u8; 32], u64, U256, U256)]) -> Vec<Option<[u8; 20]>> {
    let n = items.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        out.push(None);
        i += 1;
    }
    if n == 0 {
        return out;
    }
    if n == 1 {
        let (msg, v, r, s) = items[0];
        out[0] = ecrecover(&msg, recid_from_v(v), r, s);
        return out;
    }
    let mut jacs = Vec::with_capacity(n);
    let mut map = Vec::with_capacity(n);
    i = 0;
    while i < n {
        let (msg, v, r, s) = items[i];
        if let Some(q) = recover_jac(&msg, recid_from_v(v), r, s) {
            jacs.push(q);
            map.push(i);
        }
        i += 1;
    }
    let m = jacs.len();
    if m == 0 {
        return out;
    }
    let mut prefix = Vec::with_capacity(m);
    let mut acc = fe_one();
    i = 0;
    while i < m {
        prefix.push(acc);
        acc = fe_mul(acc, jacs[i].z);
        i += 1;
    }
    let mut inv = fe_inv(acc);
    i = m;
    while i > 0 {
        i -= 1;
        let zinv = fe_mul(inv, prefix[i]);
        inv = fe_mul(inv, jacs[i].z);
        let z2 = fe_sqr(zinv);
        let z3 = fe_mul(z2, zinv);
        let aff = Affine {
            x: fe_mul(jacs[i].x, z2),
            y: fe_mul(jacs[i].y, z3),
        };
        out[map[i]] = Some(address_of(aff));
    }
    out
}

pub fn public_key(secret: U256) -> Option<([u8; 32], [u8; 32])> {
    if secret.is_zero() || !secret_in_range(secret) {
        return None;
    }
    let p = jac_to_affine(mul_g(sc_from_u256(secret)))?;
    Some((fe_to_u256(p.x).to_be_bytes(), fe_to_u256(p.y).to_be_bytes()))
}

fn secret_in_range(secret: U256) -> bool {
    let s = Sc { l: secret.limbs };
    !sc_gte(s, SC_N)
}

pub fn sign(msg: &[u8; 32], secret: U256) -> (u8, U256, U256) {
    let e = sc_from_be(msg);
    let d = sc_from_u256(secret);
    let mut counter = 1u64;
    loop {
        let mut seed = Vec::with_capacity(72);
        seed.extend_from_slice(&secret.to_be_bytes());
        seed.extend_from_slice(msg);
        seed.extend_from_slice(&counter.to_be_bytes());
        let k_u = U256::from_be_bytes(&keccak256(&seed));
        counter += 1;
        let k = sc_reduce_u256(k_u);
        if sc_is_zero(k) {
            continue;
        }
        let Some(rp) = jac_to_affine(mul_g(k)) else {
            continue;
        };
        let r = sc_reduce_u256(fe_to_u256(rp.x));
        if sc_is_zero(r) {
            continue;
        }
        let k_inv = sc_inv(k);
        let mut s = sc_mul(sc_add(e, sc_mul(r, d)), k_inv);
        if sc_is_zero(s) {
            continue;
        }
        let mut recid = if fe_odd(rp.y) { 1u8 } else { 0u8 };
        if fe_gte(rp.x, Fe { l: SC_N.l }) {
            recid |= 2;
        }
        let half = Sc {
            l: [
                0xdfe92f46681b20a0,
                0x5d576e7357a4501d,
                0xffffffffffffffff,
                0x7fffffffffffffff,
            ],
        };
        if sc_gte(s, half) && s != half {
            s = sc_neg(s);
            recid ^= 1;
        }
        return (recid, sc_to_u256(r), sc_to_u256(s));
    }
}














pub fn half_n() -> U256 {
    U256::from_be_bytes(&[
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b,
        0x20, 0xa0,
    ])
}

pub fn recover_address(msg: &[u8; 32], v: u64, r: U256, s: U256) -> Option<[u8; 20]> {
    ecrecover(msg, recid_from_v(v), r, s)
}

/// Recover the uncompressed public key (64 bytes, no 0x04 prefix).
pub fn recover_pubkey(msg: &[u8; 32], recid: u8, r: U256, s: U256) -> Option<[u8; 64]> {
    let q = jac_to_affine(recover_jac(msg, recid, r, s)?)?;
    Some(pubkey_bytes(q))
}

fn point_on_curve(p: Affine) -> bool {
    let y2 = fe_sqr(p.y);
    let x2 = fe_sqr(p.x);
    let x3 = fe_mul(x2, p.x);
    let seven = Fe {
        l: [7, 0, 0, 0],
    };
    y2 == fe_add(x3, seven)
}

/// ECDH shared secret: x-coordinate of `secret * pubkey`.
pub fn ecdh_x(secret: U256, pubkey: &[u8; 64]) -> Option<[u8; 32]> {
    if secret.is_zero() || !secret_in_range(secret) {
        return None;
    }
    let point = Affine {
        x: fe_from_u256(U256::from_be_bytes(&pubkey[..32])),
        y: fe_from_u256(U256::from_be_bytes(&pubkey[32..])),
    };
    if !point_on_curve(point) {
        return None;
    }
    let mut acc = jac_inf();
    let mut i = 256;
    while i > 0 {
        i -= 1;
        acc = jac_double(acc);
        if secret.bit(i) {
            acc = jac_add_mixed(acc, point);
        }
    }
    let aff = jac_to_affine(acc)?;
    Some(fe_to_u256(aff.x).to_be_bytes())
}
