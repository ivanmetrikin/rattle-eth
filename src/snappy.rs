//! Snappy block compression used by devp2p after the protocol handshake.

pub fn encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, input.len() as u64);
    let mut i = 0;
    while i < input.len() {
        let n = core::cmp::min(60, input.len() - i);
        out.push((((n - 1) as u8) << 2) | 0);
        out.extend_from_slice(&input[i..i + n]);
        i += n;
    }
    out
}

pub fn decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let (len, mut pos) = get_varint(input, 0)?;
    if len > 16 * 1024 * 1024 {
        return Err(String::from("snappy length"));
    }
    let mut out = Vec::with_capacity(len as usize);
    while pos < input.len() {
        let tag = input[pos];
        pos += 1;
        match tag & 3 {
            0 => {
                let mut lit = (tag >> 2) as usize;
                if lit >= 60 {
                    let extra = lit - 59;
                    if pos + extra > input.len() {
                        return Err(String::from("snappy literal"));
                    }
                    lit = 0;
                    for i in 0..extra {
                        lit |= (input[pos + i] as usize) << (8 * i);
                    }
                    pos += extra;
                }
                lit += 1;
                if pos + lit > input.len() {
                    return Err(String::from("snappy literal bytes"));
                }
                out.extend_from_slice(&input[pos..pos + lit]);
                pos += lit;
            }
            1 => {
                if pos >= input.len() {
                    return Err(String::from("snappy copy"));
                }
                let len = (((tag >> 2) & 7) as usize) + 4;
                let offset = (((tag >> 5) as usize) << 8) | input[pos] as usize;
                pos += 1;
                copy_within(&mut out, offset, len)?;
            }
            2 => {
                if pos + 2 > input.len() {
                    return Err(String::from("snappy copy"));
                }
                let len = ((tag >> 2) as usize) + 1;
                let offset = (input[pos] as usize) | ((input[pos + 1] as usize) << 8);
                pos += 2;
                copy_within(&mut out, offset, len)?;
            }
            _ => {
                if pos + 4 > input.len() {
                    return Err(String::from("snappy copy"));
                }
                let len = ((tag >> 2) as usize) + 1;
                let offset = (input[pos] as usize)
                    | ((input[pos + 1] as usize) << 8)
                    | ((input[pos + 2] as usize) << 16)
                    | ((input[pos + 3] as usize) << 24);
                pos += 4;
                copy_within(&mut out, offset, len)?;
            }
        }
    }
    if out.len() != len as usize {
        return Err(String::from("snappy size"));
    }
    Ok(out)
}

fn copy_within(out: &mut Vec<u8>, offset: usize, len: usize) -> Result<(), String> {
    if offset == 0 || offset > out.len() {
        return Err(String::from("snappy offset"));
    }
    for _ in 0..len {
        let b = out[out.len() - offset];
        out.push(b);
    }
    Ok(())
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 128 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_varint(input: &[u8], mut pos: usize) -> Result<(u64, usize), String> {
    let mut shift = 0;
    let mut v = 0u64;
    loop {
        if pos >= input.len() || shift > 28 {
            return Err(String::from("snappy varint"));
        }
        let b = input[pos];
        pos += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok((v, pos));
        }
        shift += 7;
    }
}
