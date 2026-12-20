use crate::blake2f;
use crate::bn256;
use crate::ripemd160::ripemd160;
use crate::secp256k1;
use crate::sha256::sha256;
use crate::u256::U256;

pub struct PrecompileResult {
    pub success: bool,
    pub gas_used: u64,
    pub output: Vec<u8>,
}

pub fn is_precompile(addr: &[u8; 20]) -> bool {
    is_precompile_for(addr, crate::fork::Fork::Cancun)
}

pub fn is_precompile_for(addr: &[u8; 20], fork: crate::fork::Fork) -> bool {
    if addr[..18].iter().any(|&b| b != 0) {
        return false;
    }
    if addr[18] == 0 && addr[19] >= 1 && addr[19] <= 10 {
        return true;
    }
    if fork.at_least_prague() && addr[18] == 0 && addr[19] >= 0x0b && addr[19] <= 0x11 {
        return true;
    }
    fork.at_least_osaka() && addr[18] == 0x01 && addr[19] == 0x00
}

pub fn run(addr: u8, input: &[u8], gas: u64) -> PrecompileResult {
    let mut full = [0u8; 20];
    full[19] = addr;
    run_for(&full, input, gas, crate::fork::Fork::Cancun)
}

pub fn run_for(addr: &[u8; 20], input: &[u8], gas: u64, fork: crate::fork::Fork) -> PrecompileResult {
    if addr[18] == 0x01 && addr[19] == 0x00 {
        return p256_pre(input, gas);
    }
    match addr[19] {
        1 => ecrecover(input, gas),
        2 => sha256_pre(input, gas),
        3 => ripemd_pre(input, gas),
        4 => identity(input, gas),
        5 => modexp(input, gas, fork),
        6 => bn_add(input, gas),
        7 => bn_mul(input, gas),
        8 => bn_pairing(input, gas),
        9 => blake2f_pre(input, gas),
        10 => {
            if gas < 50_000 {
                fail(gas)
            } else {
                match crate::bls12::kzg_point_evaluation(input) {
                    Ok(output) => PrecompileResult {
                        success: true,
                        gas_used: 50_000,
                        output,
                    },
                    Err(()) => fail(gas),
                }
            }
        }
        0x0b => bls_call(input, gas, 375, crate::bls12::g1_add),
        0x0c => bls_msm(input, gas, true),
        0x0d => bls_call(input, gas, 600, crate::bls12::g2_add),
        0x0e => bls_msm(input, gas, false),
        0x0f => bls_pairing(input, gas),
        0x10 => bls_call(input, gas, 5500, crate::bls12::g1_map),
        0x11 => bls_call(input, gas, 23800, crate::bls12::g2_map),
        _ => PrecompileResult {
            success: false,
            gas_used: gas,
            output: Vec::new(),
        },
    }
}

fn bls_call(input: &[u8], gas: u64, cost: u64, f: fn(&[u8]) -> Result<Vec<u8>, ()>) -> PrecompileResult {
    if gas < cost {
        return fail(gas);
    }
    match f(input) {
        Ok(output) => PrecompileResult {
            success: true,
            gas_used: cost,
            output,
        },
        Err(()) => fail(gas),
    }
}

fn bls_msm(input: &[u8], gas: u64, g1: bool) -> PrecompileResult {
    let pair = if g1 { 160 } else { 288 };
    if input.is_empty() || input.len() % pair != 0 {
        return fail(gas);
    }
    let k = input.len() / pair;
    let discount = if g1 {
        msm_discount(k, &G1_DISCOUNT, 519)
    } else {
        msm_discount(k, &G2_DISCOUNT, 524)
    };
    let mul = if g1 { 12000u64 } else { 22500u64 };
    let cost = (k as u64).saturating_mul(mul).saturating_mul(discount) / 1000;
    if gas < cost {
        return fail(gas);
    }
    let result = if g1 {
        crate::bls12::g1_msm(input)
    } else {
        crate::bls12::g2_msm(input)
    };
    match result {
        Ok(output) => PrecompileResult {
            success: true,
            gas_used: cost,
            output,
        },
        Err(()) => fail(gas),
    }
}

fn bls_pairing(input: &[u8], gas: u64) -> PrecompileResult {
    if input.is_empty() || input.len() % 384 != 0 {
        return fail(gas);
    }
    let k = (input.len() / 384) as u64;
    let cost = 32600u64.saturating_mul(k).saturating_add(37700);
    if gas < cost {
        return fail(gas);
    }
    match crate::bls12::pairing(input) {
        Ok(ok) => {
            let mut output = vec![0u8; 32];
            if ok {
                output[31] = 1;
            }
            PrecompileResult {
                success: true,
                gas_used: cost,
                output,
            }
        }
        Err(()) => fail(gas),
    }
}

fn p256_pre(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 6900;
    if gas < cost {
        return fail(gas);
    }
    let mut output = Vec::new();
    if crate::p256::verify(input) {
        output = vec![0u8; 32];
        output[31] = 1;
    }
    PrecompileResult {
        success: true,
        gas_used: cost,
        output,
    }
}

fn msm_discount(k: usize, table: &[u16], max: u64) -> u64 {
    if k == 0 {
        return max;
    }
    if k <= table.len() {
        table[k - 1] as u64
    } else {
        max
    }
}

fn fail(gas: u64) -> PrecompileResult {
    PrecompileResult {
        success: false,
        gas_used: gas,
        output: Vec::new(),
    }
}

fn words(len: usize) -> u64 {
    ((len as u64) + 31) / 32
}

fn ecrecover(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 3000;
    if gas < cost {
        return fail(gas);
    }
    let mut buf = [0u8; 128];
    let n = core::cmp::min(input.len(), 128);
    buf[..n].copy_from_slice(&input[..n]);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&buf[0..32]);
    let v = U256::from_be_bytes(&buf[32..64]);
    let r = U256::from_be_bytes(&buf[64..96]);
    let s = U256::from_be_bytes(&buf[96..128]);
    if v != U256::from_u64(27) && v != U256::from_u64(28) {
        return PrecompileResult {
            success: true,
            gas_used: cost,
            output: Vec::new(),
        };
    }
    match secp256k1::ecrecover(&hash, (v.low_u64() - 27) as u8, r, s) {
        Some(addr) => {
            let mut out = vec![0u8; 32];
            out[12..].copy_from_slice(&addr);
            PrecompileResult {
                success: true,
                gas_used: cost,
                output: out,
            }
        }
        None => PrecompileResult {
            success: true,
            gas_used: cost,
            output: Vec::new(),
        },
    }
}

fn sha256_pre(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 60 + 12 * words(input.len());
    if gas < cost {
        return fail(gas);
    }
    PrecompileResult {
        success: true,
        gas_used: cost,
        output: sha256(input).to_vec(),
    }
}

fn ripemd_pre(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 600 + 120 * words(input.len());
    if gas < cost {
        return fail(gas);
    }
    let mut out = vec![0u8; 32];
    out[12..].copy_from_slice(&ripemd160(input));
    PrecompileResult {
        success: true,
        gas_used: cost,
        output: out,
    }
}

fn bn_add(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 150;
    if gas < cost {
        return fail(gas);
    }
    match bn256::ec_add(input) {
        Some(output) => PrecompileResult {
            success: true,
            gas_used: cost,
            output,
        },
        None => fail(gas),
    }
}

fn bn_mul(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 6000;
    if gas < cost {
        return fail(gas);
    }
    match bn256::ec_mul(input) {
        Some(output) => PrecompileResult {
            success: true,
            gas_used: cost,
            output,
        },
        None => fail(gas),
    }
}

fn bn_pairing(input: &[u8], gas: u64) -> PrecompileResult {
    if input.len() % 192 != 0 {
        return fail(gas);
    }
    let pairs = (input.len() / 192) as u64;
    let cost = 45_000 + 34_000 * pairs;
    if gas < cost {
        return fail(gas);
    }
    match bn256::pairing(input) {
        Some(ok) => PrecompileResult {
            success: true,
            gas_used: cost,
            output: bn256::pairing_output(ok),
        },
        None => fail(gas),
    }
}

fn blake2f_pre(input: &[u8], gas: u64) -> PrecompileResult {
    let Some(rounds) = blake2f::rounds(input) else {
        return fail(gas);
    };
    if input.len() != 213 || (input[212] != 0 && input[212] != 1) {
        return fail(gas);
    }
    let cost = rounds as u64;
    if gas < cost {
        return fail(gas);
    }
    match blake2f::precompile(input) {
        Some(output) => PrecompileResult {
            success: true,
            gas_used: cost,
            output,
        },
        None => fail(gas),
    }
}

fn identity(input: &[u8], gas: u64) -> PrecompileResult {
    let cost = 15 + 3 * words(input.len());
    if gas < cost {
        return fail(gas);
    }
    PrecompileResult {
        success: true,
        gas_used: cost,
        output: input.to_vec(),
    }
}

fn read_word(input: &[u8], offset: usize) -> U256 {
    let mut tmp = [0u8; 32];
    if offset < input.len() {
        let n = core::cmp::min(32, input.len() - offset);
        tmp[..n].copy_from_slice(&input[offset..offset + n]);
    }
    U256::from_be_bytes(&tmp)
}

fn word_u64_or_max(v: U256) -> u64 {
    match v.as_usize() {
        Some(n) => n as u64,
        None => u64::MAX,
    }
}

fn slice_pad(input: &[u8], start: usize, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if start < input.len() && len > 0 {
        let n = core::cmp::min(len, input.len() - start);
        out[..n].copy_from_slice(&input[start..start + n]);
    }
    out
}

fn modexp(input: &[u8], gas: u64, fork: crate::fork::Fork) -> PrecompileResult {
    // Cancun charges EIP-2565 (Berlin) modexp gas and has no EIP-7823 length cap.
    let b_word = read_word(input, 0);
    let e_word = read_word(input, 32);
    let m_word = read_word(input, 64);
    let b_len = word_u64_or_max(b_word);
    let e_len = word_u64_or_max(e_word);
    let m_len = word_u64_or_max(m_word);
    if fork.at_least_osaka() && (b_len > 1024 || e_len > 1024 || m_len > 1024) {
        return fail(gas);
    }
    let head = modexp_exp_head(input, b_len, e_len);
    let cost = if fork.at_least_osaka() {
        modexp_gas_osaka(b_len, e_len, m_len, head)
    } else {
        modexp_gas(b_len, e_len, m_len, head)
    };
    if cost == u64::MAX || gas < cost {
        return fail(gas);
    }
    // Geth returns empty output when both base and modulus lengths are zero,
    // even if the exponent length is enormous.
    if b_len == 0 && m_len == 0 {
        return PrecompileResult {
            success: true,
            gas_used: cost,
            output: Vec::new(),
        };
    }
    let Some(b_len) = usize::try_from(b_len).ok() else {
        return fail(gas);
    };
    let Some(e_len) = usize::try_from(e_len).ok() else {
        return fail(gas);
    };
    let Some(m_len) = usize::try_from(m_len).ok() else {
        return fail(gas);
    };
    // Gas that fit in a u64 cannot pay for multi-megabyte operands.
    if b_len > 1_048_576 || e_len > 1_048_576 || m_len > 1_048_576 {
        return fail(gas);
    }
    let base = slice_pad(input, 96, b_len);
    let exp = slice_pad(input, 96usize.saturating_add(b_len), e_len);
    let modulus = slice_pad(input, 96usize.saturating_add(b_len).saturating_add(e_len), m_len);
    if m_len == 0 {
        return PrecompileResult {
            success: true,
            gas_used: cost,
            output: Vec::new(),
        };
    }
    let result = modexp_bytes(&base, &exp, &modulus);
    let mut out = vec![0u8; m_len];
    if result.len() >= m_len {
        out.copy_from_slice(&result[result.len() - m_len..]);
    } else {
        out[m_len - result.len()..].copy_from_slice(&result);
    }
    PrecompileResult {
        success: true,
        gas_used: cost,
        output: out,
    }
}

fn modexp_exp_head(input: &[u8], b_len: u64, e_len: u64) -> U256 {
    if b_len == u64::MAX || e_len == 0 {
        return U256::ZERO;
    }
    let start = 96u64.saturating_add(b_len);
    let take = core::cmp::min(e_len, 32) as usize;
    let mut tmp = [0u8; 32];
    if start < input.len() as u64 && take > 0 {
        let off = start as usize;
        let n = core::cmp::min(take, input.len() - off);
        if e_len >= 32 {
            // First 32 exponent bytes, missing bytes are zero on the right.
            tmp[..n].copy_from_slice(&input[off..off + n]);
        } else {
            // Short exponent is an integer, so place the bytes at the low end.
            tmp[32 - take..32 - take + n].copy_from_slice(&input[off..off + n]);
        }
    }
    U256::from_be_bytes(&tmp)
}

fn modexp_gas(b_len: u64, e_len: u64, m_len: u64, exp_head: U256) -> u64 {
    let max_len = core::cmp::max(b_len, m_len);
    let words = max_len.saturating_add(7) / 8;
    let multiplication = match words.checked_mul(words) {
        Some(v) => v,
        None => return u64::MAX,
    };
    let iter = iteration_count(e_len, exp_head, false);
    let product = (multiplication as u128).saturating_mul(iter as u128);
    let gas = product / 3;
    if gas > u64::MAX as u128 {
        u64::MAX
    } else if gas < 200 {
        200
    } else {
        gas as u64
    }
}

fn modexp_gas_osaka(b_len: u64, e_len: u64, m_len: u64, exp_head: U256) -> u64 {
    let max_len = core::cmp::max(b_len, m_len);
    let complexity = if max_len <= 32 {
        16
    } else {
        let words = max_len.saturating_add(7) / 8;
        2u64.saturating_mul(words.saturating_mul(words))
    };
    let iter = iteration_count(e_len, exp_head, true);
    let gas = complexity.saturating_mul(iter);
    if gas < 500 {
        500
    } else {
        gas
    }
}

fn iteration_count(e_len: u64, exp_head: U256, osaka: bool) -> u64 {
    let mut bits = 0u64;
    if e_len > 32 {
        // EIP-2565 counts 8 bits per extra exponent byte. EIP-7883 counts 16.
        let per_byte = if osaka { 16 } else { 8 };
        bits = (e_len - 32).saturating_mul(per_byte);
    }
    let bl = bit_length_u256(exp_head);
    if bl > 0 {
        bits = bits.saturating_add(bl - 1);
    }
    if bits == 0 {
        1
    } else {
        bits
    }
}

fn bit_length_u256(v: U256) -> u64 {
    let bytes = v.to_be_bytes();
    for i in 0..32 {
        if bytes[i] != 0 {
            return ((32 - i) as u64) * 8 - bytes[i].leading_zeros() as u64;
        }
    }
    0
}

fn modexp_bytes(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    if modulus.iter().all(|&b| b == 0) {
        return vec![0u8; modulus.len()];
    }
    // Use U256 when values fit; otherwise big-endian schoolbook with Vec limbs of u32.
    if base.len() <= 32 && exp.len() <= 32 && modulus.len() <= 32 {
        let b = U256::from_be_bytes(base);
        let e = U256::from_be_bytes(exp);
        let m = U256::from_be_bytes(modulus);
        if m.is_zero() {
            return vec![0u8; modulus.len()];
        }
        return trim(b.exp_mod(e, m).to_be_bytes().to_vec());
    }
    big_modexp(base, exp, modulus)
}

fn trim(mut v: Vec<u8>) -> Vec<u8> {
    while v.len() > 1 && v[0] == 0 {
        v.remove(0);
    }
    v
}

fn big_modexp(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    let m = to_u32(modulus);
    if is_zero(&m) {
        return vec![0u8; modulus.len()];
    }
    let mut b = rem(&to_u32(base), &m);
    let mut result = vec![1u32];
    for &byte in exp {
        for bit in (0..8).rev() {
            result = mulmod_big(&result, &result, &m);
            if (byte >> bit) & 1 == 1 {
                result = mulmod_big(&result, &b, &m);
            }
        }
    }
    let _ = &mut b;
    from_u32(&result)
}

fn to_u32(bytes: &[u8]) -> Vec<u32> {
    let mut v = Vec::new();
    let mut i = bytes.len();
    while i > 0 {
        let mut limb = 0u32;
        let take = core::cmp::min(4, i);
        let start = i - take;
        for j in 0..take {
            limb |= (bytes[start + take - 1 - j] as u32) << (8 * j);
        }
        v.push(limb);
        i -= take;
    }
    while v.len() > 1 && v[v.len() - 1] == 0 {
        v.pop();
    }
    if v.is_empty() {
        v.push(0);
    }
    v
}

fn from_u32(limbs: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in (0..limbs.len()).rev() {
        let v = limbs[i];
        out.push((v >> 24) as u8);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    }
    trim(out)
}

fn is_zero(v: &[u32]) -> bool {
    v.iter().all(|&x| x == 0)
}

fn cmp_big(a: &[u32], b: &[u32]) -> i32 {
    let n = core::cmp::max(a.len(), b.len());
    for i in (0..n).rev() {
        let av = if i < a.len() { a[i] } else { 0 };
        let bv = if i < b.len() { b[i] } else { 0 };
        if av < bv {
            return -1;
        }
        if av > bv {
            return 1;
        }
    }
    0
}

fn sub_big(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut borrow = 0i64;
    for i in 0..a.len() {
        let bv = if i < b.len() { b[i] as i64 } else { 0 };
        let mut diff = a[i] as i64 - bv - borrow;
        if diff < 0 {
            diff += 1i64 << 32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u32);
    }
    while out.len() > 1 && out[out.len() - 1] == 0 {
        out.pop();
    }
    out
}

fn mul_big(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = vec![0u32; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry = 0u64;
        for j in 0..b.len() {
            let cur = out[i + j] as u64 + (a[i] as u64) * (b[j] as u64) + carry;
            out[i + j] = cur as u32;
            carry = cur >> 32;
        }
        let mut k = i + b.len();
        while carry > 0 {
            if k >= out.len() {
                out.push(0);
            }
            let cur = out[k] as u64 + carry;
            out[k] = cur as u32;
            carry = cur >> 32;
            k += 1;
        }
    }
    while out.len() > 1 && out[out.len() - 1] == 0 {
        out.pop();
    }
    out
}

fn rem(a: &[u32], m: &[u32]) -> Vec<u32> {
    if cmp_big(a, m) < 0 {
        return a.to_vec();
    }
    // bit-by-bit remainder
    let mut rem = vec![0u32];
    let bits = bit_len(a);
    for i in (0..bits).rev() {
        rem = shl1(&rem);
        if bit(a, i) {
            rem[0] |= 1;
        }
        if cmp_big(&rem, m) >= 0 {
            rem = sub_big(&rem, m);
        }
    }
    rem
}

fn mulmod_big(a: &[u32], b: &[u32], m: &[u32]) -> Vec<u32> {
    rem(&mul_big(a, b), m)
}

fn bit_len(a: &[u32]) -> usize {
    if a.is_empty() {
        return 0;
    }
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        if a[i] != 0 {
            return i * 32 + (32 - a[i].leading_zeros() as usize);
        }
    }
    0
}

fn bit(a: &[u32], i: usize) -> bool {
    let limb = i / 32;
    if limb >= a.len() {
        return false;
    }
    (a[limb] >> (i % 32)) & 1 == 1
}

fn shl1(a: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = 0u32;
    for &limb in a {
        out.push((limb << 1) | carry);
        carry = limb >> 31;
    }
    if carry != 0 {
        out.push(carry);
    }
    out
}
const G1_DISCOUNT: [u16; 128] = [1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519];
const G2_DISCOUNT: [u16; 128] = [1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704, 699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535, 534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524];
