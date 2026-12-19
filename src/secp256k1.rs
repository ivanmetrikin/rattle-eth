//! secp256k1 ECDSA public-key recovery.
//!
//! Field arithmetic uses 4x64 limbs and Solinas reduction for
//! `p = 2^256 - 2^32 - 977`. Scalar multiplication uses Jacobian
//! coordinates, GLV decomposition, width-5 wNAF, and a precomputed
//! table of odd multiples of the generator.

use crate::keccak::keccak256;
use crate::u256::U256;
use std::sync::OnceLock;

const FE_P: Fe = Fe {
    l: [
        0xfffffffefffffc2f,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
};
const FE_C: u64 = 0x1_0000_03d1;
const FE_BETA: Fe = Fe {
    l: [
        0xc1396c28719501ee,
        0x9cf0497512f58995,
        0x6e64479eac3434e9,
        0x7ae96a2b657c0710,
    ],
};
const FE_GX: Fe = Fe {
    l: [
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
    ],
};
const FE_GY: Fe = Fe {
    l: [
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ],
};
const FE_EXP_INV: [u64; 4] = [
    0xfffffffefffffc2d,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];
const FE_EXP_SQRT: [u64; 4] = [
    0xffffffffbfffff0c,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x3fffffffffffffff,
];

const SC_N: Sc = Sc {
    l: [
        0xbfd25e8cd0364141,
        0xbaaedce6af48a03b,
        0xfffffffffffffffe,
        0xffffffffffffffff,
    ],
};
const SC_NC: [u64; 3] = [0x402da1732fc9bebf, 0x4551231950b75fc4, 0x1];
const SC_EXP_INV: [u64; 4] = [
    0xbfd25e8cd036413f,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
];

// GLV lattice basis. a1 + b1*lambda ≡ 0 and a2 + b2*lambda ≡ 0 (mod n).
const GLV_A1: [u64; 2] = [0xe86c90e49284eb15, 0x3086d221a7d46bcd];
const GLV_MINUS_B1: [u64; 2] = [0x6f547fa90abfe4c3, 0xe4437ed6010e8828];
const GLV_A2: [u64; 3] = [0x57c1108d9d44cfd8, 0x14ca50f7a8e2f3f6, 0x1];
const GLV_B2: [u64; 2] = [0xe86c90e49284eb15, 0x3086d221a7d46bcd];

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

struct Tables {
    g: [Affine; 8],
    ge: [Affine; 8],
}

static TABLES: OnceLock<Tables> = OnceLock::new();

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

fn fe_add_c(a: Fe) -> Fe {
    let (sum, carry) = add4(a.l, [FE_C, 0, 0, 0]);
    let mut out = Fe { l: sum };
    if carry != 0 {
        out = fe_add_c(out);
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
fn fe_sqr(a: Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_pow(base: Fe, exp: [u64; 4]) -> Fe {
    let mut result = fe_one();
    let mut i = 256;
    while i > 0 {
        i -= 1;
        result = fe_sqr(result);
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            result = fe_mul(result, base);
        }
    }
    result
}
#[inline(always)]
fn fe_sqr_n(mut a: Fe, n: u32) -> Fe {
    let mut i = 0;
    while i < n {
        a = fe_sqr(a);
        i += 1;
    }
    a
}

#[inline(always)]
fn fe_half_if_even(a: Fe) -> Fe {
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

fn fe_sub_raw(a: Fe, b: Fe) -> Fe {
    let (diff, _) = sub4(a.l, b.l);
    Fe { l: diff }
}

fn fe_inv_gcd(a: Fe) -> Fe {
    let mut u = a;
    let mut v = FE_P;
    let mut x1 = fe_one();
    let mut x2 = fe_zero();
    while !fe_is_zero(u) && !fe_is_zero(v) {
        while u.l[0] & 1 == 0 {
            u = Fe {
                l: [
                    (u.l[0] >> 1) | (u.l[1] << 63),
                    (u.l[1] >> 1) | (u.l[2] << 63),
                    (u.l[2] >> 1) | (u.l[3] << 63),
                    u.l[3] >> 1,
                ],
            };
            x1 = fe_half_if_even(x1);
        }
        while v.l[0] & 1 == 0 {
            v = Fe {
                l: [
                    (v.l[0] >> 1) | (v.l[1] << 63),
                    (v.l[1] >> 1) | (v.l[2] << 63),
                    (v.l[2] >> 1) | (v.l[3] << 63),
                    v.l[3] >> 1,
                ],
            };
            x2 = fe_half_if_even(x2);
        }
        if fe_gte(u, v) {
            u = fe_sub_raw(u, v);
            x1 = fe_sub(x1, x2);
        } else {
            v = fe_sub_raw(v, u);
            x2 = fe_sub(x2, x1);
        }
    }
    if !fe_is_zero(u) {
        x1
    } else {
        x2
    }
}

fn fe_inv(x: Fe) -> Fe {
    fe_inv_chain(x)
}

fn fe_inv_chain(x: Fe) -> Fe {
    // Addition chain for p-2.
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
    let mut t = fe_mul(fe_sqr_n(x223, 23), x22);
    t = fe_mul(fe_sqr_n(t, 7), x2);
    t = fe_mul(fe_sqr_n(t, 2), x3);
    fe_mul(fe_sqr_n(t, 1), x3)
}
#[inline(always)]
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
fn sc_half_if_even(a: Sc, modulus: Sc) -> Sc {
    if a.l[0] & 1 == 0 {
        sc_shr1(a)
    } else {
        let (sum, carry) = add4(a.l, modulus.l);
        let mut shifted = sc_shr1(Sc { l: sum });
        if carry != 0 {
            shifted.l[3] |= 1u64 << 63;
        }
        shifted
    }
}

fn sc_inv(a: Sc) -> Sc {
    // Variable-time binary extended gcd.
    let mut u = a;
    let mut v = SC_N;
    let mut x1 = Sc { l: [1, 0, 0, 0] };
    let mut x2 = sc_zero();
    while !sc_is_zero(u) && !sc_is_zero(v) {
        while u.l[0] & 1 == 0 {
            u = sc_shr1(u);
            x1 = sc_half_if_even(x1, SC_N);
        }
        while v.l[0] & 1 == 0 {
            v = sc_shr1(v);
            x2 = sc_half_if_even(x2, SC_N);
        }
        if sc_gte(u, v) {
            u = sc_sub_raw(u, v);
            x1 = sc_sub(x1, x2);
        } else {
            v = sc_sub_raw(v, u);
            x2 = sc_sub(x2, x1);
        }
    }
    if !sc_is_zero(u) {
        x1
    } else {
        x2
    }
}

fn sc_sub_raw(a: Sc, b: Sc) -> Sc {
    let (diff, _) = sub4(a.l, b.l);
    Sc { l: diff }
}

fn sc_inv_window(a: Sc) -> Sc {
    // 4-bit window exponentiation for n-2.
    let mut table = [Sc { l: [1, 0, 0, 0] }; 16];
    table[1] = a;
    let mut i = 2;
    while i < 16 {
        table[i] = sc_mul(table[i - 1], a);
        i += 1;
    }
    let mut result = Sc { l: [1, 0, 0, 0] };
    let mut started = false;
    let mut nibble = 64;
    while nibble > 0 {
        nibble -= 1;
        let limb = SC_EXP_INV[nibble / 16];
        let shift = (nibble % 16) * 4;
        let win = ((limb >> shift) & 0xf) as usize;
        if started {
            result = sc_mul(result, result);
            result = sc_mul(result, result);
            result = sc_mul(result, result);
            result = sc_mul(result, result);
        }
        if win != 0 {
            result = sc_mul(result, table[win]);
            started = true;
        } else if started {
            // window of zeros still consumed the four squares above
        }
    }
    result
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
fn jac_double(p: Jacobian) -> Jacobian {
    if jac_is_inf(p) || fe_is_zero(p.y) {
        return jac_inf();
    }
    let a = fe_sqr(p.x);
    let b = fe_sqr(p.y);
    let c = fe_sqr(b);
    let xb = fe_add(p.x, b);
    let mut d = fe_sub(fe_sub(fe_sqr(xb), a), c);
    d = fe_dbl(d);
    let e = fe_add(fe_dbl(a), a);
    let f = fe_sqr(e);
    let x3 = fe_sub(f, fe_dbl(d));
    let mut c8 = fe_dbl(c);
    c8 = fe_dbl(c8);
    c8 = fe_dbl(c8);
    let y3 = fe_sub(fe_mul(e, fe_sub(d, x3)), c8);
    let z3 = fe_mul(fe_dbl(p.y), p.z);
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

#[inline(always)]
fn jac_add(p: Jacobian, q: Jacobian) -> Jacobian {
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
    let h = fe_sub(u2, u1);
    let rr = fe_sub(s2, s1);
    if fe_is_zero(h) {
        if fe_is_zero(rr) {
            return jac_double(p);
        }
        return jac_inf();
    }
    let i = fe_sqr(fe_dbl(h));
    let j = fe_mul(h, i);
    let r = fe_dbl(rr);
    let v = fe_mul(u1, i);
    let x3 = fe_sub(fe_sub(fe_sqr(r), j), fe_dbl(v));
    let y3 = fe_sub(fe_mul(r, fe_sub(v, x3)), fe_dbl(fe_mul(s1, j)));
    let z3 = fe_mul(
        fe_sub(fe_sub(fe_sqr(fe_add(p.z, q.z)), z1z1), z2z2),
        h,
    );
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_add_mixed(p: Jacobian, q: Affine) -> Jacobian {
    if jac_is_inf(p) {
        return jac_from_affine(q);
    }
    let z1z1 = fe_sqr(p.z);
    let u2 = fe_mul(q.x, z1z1);
    let s2 = fe_mul(q.y, fe_mul(p.z, z1z1));
    let h = fe_sub(u2, p.x);
    let rr = fe_sub(s2, p.y);
    if fe_is_zero(h) {
        if fe_is_zero(rr) {
            return jac_double(p);
        }
        return jac_inf();
    }
    let hh = fe_sqr(h);
    let i = fe_dbl(fe_dbl(hh));
    let j = fe_mul(h, i);
    let r = fe_dbl(rr);
    let v = fe_mul(p.x, i);
    let x3 = fe_sub(fe_sub(fe_sqr(r), j), fe_dbl(v));
    let y3 = fe_sub(fe_mul(r, fe_sub(v, x3)), fe_dbl(fe_mul(p.y, j)));
    let z3 = fe_sub(fe_sub(fe_sqr(fe_add(p.z, h)), z1z1), hh);
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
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
#[inline(always)]
fn affine_endo(p: Affine) -> Affine {
    Affine {
        x: fe_mul(p.x, FE_BETA),
        y: p.y,
    }
}

fn on_curve(p: Affine) -> bool {
    if fe_gte(p.x, FE_P) || fe_gte(p.y, FE_P) {
        return false;
    }
    let y2 = fe_sqr(p.y);
    let x3 = fe_mul(fe_sqr(p.x), p.x);
    y2 == fe_add(x3, Fe { l: [7, 0, 0, 0] })
}

fn generator() -> Affine {
    Affine { x: FE_GX, y: FE_GY }
}

fn batch_affine8(src: [Jacobian; 8]) -> [Affine; 8] {
    let mut prefix = [fe_one(); 8];
    let mut acc = fe_one();
    let mut i = 0;
    while i < 8 {
        prefix[i] = acc;
        acc = fe_mul(acc, src[i].z);
        i += 1;
    }
    let mut inv = fe_inv(acc);
    let mut out = [Affine {
        x: fe_zero(),
        y: fe_zero(),
    }; 8];
    i = 8;
    while i > 0 {
        i -= 1;
        let zinv = fe_mul(inv, prefix[i]);
        inv = fe_mul(inv, src[i].z);
        let z2 = fe_sqr(zinv);
        let z3 = fe_mul(z2, zinv);
        out[i] = Affine {
            x: fe_mul(src[i].x, z2),
            y: fe_mul(src[i].y, z3),
        };
    }
    out
}

fn odd_jacobians(base: Affine) -> [Jacobian; 8] {
    let mut jac = [jac_from_affine(base); 8];
    let two = jac_double(jac[0]);
    let mut i = 1;
    while i < 8 {
        jac[i] = jac_add(jac[i - 1], two);
        i += 1;
    }
    jac
}

fn batch_affine16(src: [Jacobian; 16]) -> [Affine; 16] {
    let mut prefix = [fe_one(); 16];
    let mut acc = fe_one();
    let mut i = 0;
    while i < 16 {
        prefix[i] = acc;
        if !fe_is_zero(src[i].z) {
            acc = fe_mul(acc, src[i].z);
        }
        i += 1;
    }
    let mut inv = fe_inv(acc);
    let mut out = [Affine {
        x: fe_zero(),
        y: fe_zero(),
    }; 16];
    i = 16;
    while i > 0 {
        i -= 1;
        if fe_is_zero(src[i].z) {
            continue;
        }
        let zinv = fe_mul(inv, prefix[i]);
        inv = fe_mul(inv, src[i].z);
        let z2 = fe_sqr(zinv);
        let z3 = fe_mul(z2, zinv);
        out[i] = Affine {
            x: fe_mul(src[i].x, z2),
            y: fe_mul(src[i].y, z3),
        };
    }
    out
}

fn build_pair_tables(base: Affine) -> ([Affine; 8], [Affine; 8]) {
    let left = odd_jacobians(base);
    let right = odd_jacobians(affine_endo(base));
    let mut all = [jac_inf(); 16];
    let mut i = 0;
    while i < 8 {
        all[i] = left[i];
        all[i + 8] = right[i];
        i += 1;
    }
    let aff = batch_affine16(all);
    let mut a = [aff[0]; 8];
    let mut b = [aff[8]; 8];
    i = 0;
    while i < 8 {
        a[i] = aff[i];
        b[i] = aff[i + 8];
        i += 1;
    }
    (a, b)
}

fn build_odd_table(base: Affine) -> [Affine; 8] {
    batch_affine8(odd_jacobians(base))
}

fn batch_affine_n(src: &[Jacobian], out: &mut [Affine]) {
    let n = src.len();
    let mut prefix = [fe_one(); 32];
    let mut acc = fe_one();
    let mut i = 0;
    while i < n {
        prefix[i] = acc;
        if !fe_is_zero(src[i].z) {
            acc = fe_mul(acc, src[i].z);
        }
        i += 1;
    }
    let mut inv = fe_inv(acc);
    i = n;
    while i > 0 {
        i -= 1;
        if fe_is_zero(src[i].z) {
            out[i] = Affine {
                x: fe_zero(),
                y: fe_zero(),
            };
            continue;
        }
        let zinv = fe_mul(inv, prefix[i]);
        inv = fe_mul(inv, src[i].z);
        let z2 = fe_sqr(zinv);
        let z3 = fe_mul(z2, zinv);
        out[i] = Affine {
            x: fe_mul(src[i].x, z2),
            y: fe_mul(src[i].y, z3),
        };
    }
}

fn mult_jacobians(base: Affine) -> [Jacobian; 16] {
    let mut jac = [jac_inf(); 16];
    jac[1] = jac_from_affine(base);
    let mut i = 2;
    while i < 16 {
        jac[i] = jac_add_mixed(jac[i - 1], base);
        i += 1;
    }
    jac
}

fn build_mult_table(base: Affine) -> [Affine; 16] {
    let jac = mult_jacobians(base);
    let mut out = [Affine {
        x: fe_zero(),
        y: fe_zero(),
    }; 16];
    batch_affine_n(&jac, &mut out);
    out
}

fn build_pair_mult_tables(base: Affine) -> ([Affine; 16], [Affine; 16]) {
    let left = mult_jacobians(base);
    let right = mult_jacobians(affine_endo(base));
    let mut all = [jac_inf(); 32];
    let mut i = 0;
    while i < 16 {
        all[i] = left[i];
        all[i + 16] = right[i];
        i += 1;
    }
    let mut aff = [Affine {
        x: fe_zero(),
        y: fe_zero(),
    }; 32];
    batch_affine_n(&all, &mut aff);
    let mut a = [aff[0]; 16];
    let mut b = [aff[16]; 16];
    i = 0;
    while i < 16 {
        a[i] = aff[i];
        b[i] = aff[i + 16];
        i += 1;
    }
    (a, b)
}

fn window4(k: Sc, index: usize) -> usize {
    let limb = index / 16;
    if limb >= 4 {
        return 0;
    }
    ((k.l[limb] >> ((index % 16) * 4)) & 15) as usize
}

fn lookup_mult(table: &[Affine; 16], digit: usize, neg: bool) -> Affine {
    let p = table[digit];
    if neg {
        affine_neg(p)
    } else {
        p
    }
}

fn tables() -> &'static Tables {
    TABLES.get_or_init(|| {
        let g = generator();
        Tables {
            g: build_odd_table(g),
            ge: build_odd_table(affine_endo(g)),
        }
    })
}

#[inline(always)]
fn wnaf(k: Sc, out: &mut [i32; 192]) -> usize {
    let mut len = 0usize;
    let mut cur = k;
    while !sc_is_zero(cur) && len < 192 {
        let mut digit = 0i32;
        if cur.l[0] & 1 == 1 {
            let mut d = (cur.l[0] & 31) as i32;
            if d >= 16 {
                d -= 32;
            }
            digit = d;
            if d > 0 {
                cur = sc_sub_u64(cur, d as u64);
            } else {
                cur = sc_add_u64(cur, (-d) as u64);
            }
        }
        out[len] = digit;
        len += 1;
        cur = sc_shr1(cur);
    }
    len
}

fn mul_u128_sc(coeff: [u64; 2], k: Sc) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut i = 0;
    while i < 2 {
        let mut carry = 0u128;
        let mut j = 0;
        while j < 4 {
            let idx = i + j;
            let sum = (coeff[i] as u128) * (k.l[j] as u128) + (out[idx] as u128) + carry;
            out[idx] = sum as u64;
            carry = sum >> 64;
            j += 1;
        }
        let mut idx = i + 4;
        while carry != 0 && idx < 6 {
            let sum = (out[idx] as u128) + carry;
            out[idx] = sum as u64;
            carry = sum >> 64;
            idx += 1;
        }
        i += 1;
    }
    out
}

fn wide_gte_n(rem: [u64; 5]) -> bool {
    if rem[4] != 0 {
        return true;
    }
    sc_gte(Sc { l: [rem[0], rem[1], rem[2], rem[3]] }, SC_N)
}

fn div_wide_by_n(prod: [u64; 6]) -> (Sc, Sc) {
    let mut rem = [0u64; 5];
    let mut quot = [0u64; 4];
    let mut bit = 384;
    while bit > 0 {
        bit -= 1;
        // rem <<= 1
        rem[4] = (rem[4] << 1) | (rem[3] >> 63);
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] <<= 1;
        let limb = bit / 64;
        let off = bit % 64;
        if limb < 6 && ((prod[limb] >> off) & 1) == 1 {
            rem[0] |= 1;
        }
        if wide_gte_n(rem) {
            let (d, borrow) = sub4([rem[0], rem[1], rem[2], rem[3]], SC_N.l);
            rem[0] = d[0];
            rem[1] = d[1];
            rem[2] = d[2];
            rem[3] = d[3];
            if borrow != 0 {
                rem[4] = rem[4].wrapping_sub(1);
            }
            if bit < 256 {
                quot[bit / 64] |= 1u64 << (bit % 64);
            }
        }
    }
    (
        Sc { l: quot },
        Sc {
            l: [rem[0], rem[1], rem[2], rem[3]],
        },
    )
}

fn round_div_n(prod: [u64; 6]) -> Sc {
    let (mut q, r) = div_wide_by_n(prod);
    // round if 2*r >= n
    let (twice, carry) = add4(r.l, r.l);
    if carry != 0 || sc_gte(Sc { l: twice }, SC_N) {
        q = sc_add_u64(q, 1);
    }
    q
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
fn lookup_odd(table: &[Affine; 8], digit: i32) -> Affine {
    let mag = if digit < 0 { -digit } else { digit };
    let idx = ((mag - 1) / 2) as usize;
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
    let (k1, k2) = glv_split(k);
    let tab = tables();
    let mut n1 = [0i32; 192];
    let mut n2 = [0i32; 192];
    let l1 = wnaf(k1.mag, &mut n1);
    let l2 = wnaf(k2.mag, &mut n2);
    let mut len = l1;
    if l2 > len {
        len = l2;
    }
    let mut r = jac_inf();
    let mut i = len;
    while i > 0 {
        i -= 1;
        if !jac_is_inf(r) {
            r = jac_double(r);
        }
        let d1 = apply_sign(n1[i], k1.neg);
        if d1 != 0 {
            r = jac_add_mixed(r, lookup_odd(&tab.g, d1));
        }
        let d2 = apply_sign(n2[i], k2.neg);
        if d2 != 0 {
            r = jac_add_mixed(r, lookup_odd(&tab.ge, d2));
        }
    }
    r
}

#[inline(always)]
fn mul_shamir(k1: Sc, p: Affine, k2: Sc) -> Jacobian {
    // k1*G + k2*P
    let (a1, a2) = glv_split(k1);
    let (b1, b2) = glv_split(k2);
    let tab = tables();
    let (p_tab, pe_tab) = build_pair_tables(p);
    let mut na1 = [0i32; 192];
    let mut na2 = [0i32; 192];
    let mut nb1 = [0i32; 192];
    let mut nb2 = [0i32; 192];
    let la1 = wnaf(a1.mag, &mut na1);
    let la2 = wnaf(a2.mag, &mut na2);
    let lb1 = wnaf(b1.mag, &mut nb1);
    let lb2 = wnaf(b2.mag, &mut nb2);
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
    let mut r = jac_inf();
    let mut i = len;
    while i > 0 {
        i -= 1;
        if !jac_is_inf(r) {
            r = jac_double(r);
        }
        let d = apply_sign(na1[i], a1.neg);
        if d != 0 {
            r = jac_add_mixed(r, lookup_odd(&tab.g, d));
        }
        let d = apply_sign(na2[i], a2.neg);
        if d != 0 {
            r = jac_add_mixed(r, lookup_odd(&tab.ge, d));
        }
        let d = apply_sign(nb1[i], b1.neg);
        if d != 0 {
            r = jac_add_mixed(r, lookup_odd(&p_tab, d));
        }
        let d = apply_sign(nb2[i], b2.neg);
        if d != 0 {
            r = jac_add_mixed(r, lookup_odd(&pe_tab, d));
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
    let p = Affine { x, y };
    if on_curve(p) {
        Some(p)
    } else {
        None
    }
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

pub fn ecrecover(msg: &[u8; 32], recid: u8, r: U256, s: U256) -> Option<[u8; 20]> {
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
    let q = jac_to_affine(mul_shamir(u1, point, u2))?;
    Some(address_of(q))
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
