fn f(j: usize, x: u32, y: u32, z: u32) -> u32 {
    if j < 16 {
        x ^ y ^ z
    } else if j < 32 {
        (x & y) | ((!x) & z)
    } else if j < 48 {
        (x | !y) ^ z
    } else if j < 64 {
        (x & z) | (y & (!z))
    } else {
        x ^ (y | !z)
    }
}

const R: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2,
    14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3,
    7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RP: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4,
    9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2,
    13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const S: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9,
    11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9,
    8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const SP: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7,
    6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14,
    6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

fn k(j: usize) -> u32 {
    if j < 16 {
        0x00000000
    } else if j < 32 {
        0x5a827999
    } else if j < 48 {
        0x6ed9eba1
    } else if j < 64 {
        0x8f1bbcdc
    } else {
        0xa953fd4e
    }
}
fn kp(j: usize) -> u32 {
    if j < 16 {
        0x50a28be6
    } else if j < 32 {
        0x5c4dd124
    } else if j < 48 {
        0x6d703ef3
    } else if j < 64 {
        0x7a6d76e9
    } else {
        0x00000000
    }
}

pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = data.to_vec();
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    for i in 0..8 {
        buf.push((bit_len >> (i * 8)) as u8);
    }
    let mut offset = 0;
    while offset < buf.len() {
        let mut x = [0u32; 16];
        for i in 0..16 {
            let j = offset + i * 4;
            x[i] = (buf[j] as u32)
                | ((buf[j + 1] as u32) << 8)
                | ((buf[j + 2] as u32) << 16)
                | ((buf[j + 3] as u32) << 24);
        }
        let mut al = h[0];
        let mut bl = h[1];
        let mut cl = h[2];
        let mut dl = h[3];
        let mut el = h[4];
        let mut ar = h[0];
        let mut br = h[1];
        let mut cr = h[2];
        let mut dr = h[3];
        let mut er = h[4];
        for j in 0..80 {
            let t = al
                .wrapping_add(f(j, bl, cl, dl))
                .wrapping_add(x[R[j]])
                .wrapping_add(k(j))
                .rotate_left(S[j])
                .wrapping_add(el);
            al = el;
            el = dl;
            dl = cl.rotate_left(10);
            cl = bl;
            bl = t;
            let t = ar
                .wrapping_add(f(79 - j, br, cr, dr))
                .wrapping_add(x[RP[j]])
                .wrapping_add(kp(j))
                .rotate_left(SP[j])
                .wrapping_add(er);
            ar = er;
            er = dr;
            dr = cr.rotate_left(10);
            cr = br;
            br = t;
        }
        let t = h[1].wrapping_add(cl).wrapping_add(dr);
        h[1] = h[2].wrapping_add(dl).wrapping_add(er);
        h[2] = h[3].wrapping_add(el).wrapping_add(ar);
        h[3] = h[4].wrapping_add(al).wrapping_add(br);
        h[4] = h[0].wrapping_add(bl).wrapping_add(cr);
        h[0] = t;
        offset += 64;
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4] = h[i] as u8;
        out[i * 4 + 1] = (h[i] >> 8) as u8;
        out[i * 4 + 2] = (h[i] >> 16) as u8;
        out[i * 4 + 3] = (h[i] >> 24) as u8;
    }
    out
}
