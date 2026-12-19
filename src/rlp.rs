//! Recursive Length Prefix encoding and decoding.

#[derive(Clone, Debug)]
pub enum Rlp {
    Bytes(Vec<u8>),
    List(Vec<Rlp>),
}

impl Rlp {
    pub fn bytes(data: Vec<u8>) -> Rlp {
        Rlp::Bytes(data)
    }

    pub fn from_u64(v: u64) -> Rlp {
        if v == 0 {
            return Rlp::Bytes(Vec::new());
        }
        let mut tmp = [0u8; 8];
        let mut n = 0;
        let mut x = v;
        while x > 0 {
            tmp[7 - n] = x as u8;
            x >>= 8;
            n += 1;
        }
        Rlp::Bytes(tmp[8 - n..].to_vec())
    }

    pub fn from_u256(v: crate::u256::U256) -> Rlp {
        if v.is_zero() {
            return Rlp::Bytes(Vec::new());
        }
        let be = v.to_be_bytes();
        let mut i = 0;
        while i < 32 && be[i] == 0 {
            i += 1;
        }
        Rlp::Bytes(be[i..].to_vec())
    }

    pub fn as_bytes(&self) -> Result<&[u8], String> {
        match self {
            Rlp::Bytes(b) => Ok(b),
            Rlp::List(_) => Err(String::from("expected RLP bytes")),
        }
    }

    pub fn as_list(&self) -> Result<&[Rlp], String> {
        match self {
            Rlp::List(l) => Ok(l),
            Rlp::Bytes(_) => Err(String::from("expected RLP list")),
        }
    }

    pub fn to_u64(&self) -> Result<u64, String> {
        let b = self.as_bytes()?;
        if b.len() > 8 {
            return Err(String::from("RLP integer too large"));
        }
        if b.len() > 0 && b[0] == 0 {
            return Err(String::from("RLP integer has leading zero"));
        }
        let mut v = 0u64;
        for &x in b {
            v = (v << 8) | x as u64;
        }
        Ok(v)
    }

    pub fn to_u256(&self) -> Result<crate::u256::U256, String> {
        let b = self.as_bytes()?;
        if b.len() > 32 {
            return Err(String::from("RLP integer wider than 256 bits"));
        }
        if b.len() > 0 && b[0] == 0 {
            return Err(String::from("RLP integer has leading zero"));
        }
        Ok(crate::u256::U256::from_be_bytes(b))
    }
}

fn encode_len(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let mut tmp = [0u8; 8];
        let mut n = 0;
        let mut x = len;
        while x > 0 {
            tmp[7 - n] = x as u8;
            x >>= 8;
            n += 1;
        }
        out.push(offset + 55 + n as u8);
        out.extend_from_slice(&tmp[8 - n..]);
    }
}

pub fn encode(item: &Rlp) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(item, &mut out);
    out
}

fn encode_into(item: &Rlp, out: &mut Vec<u8>) {
    match item {
        Rlp::Bytes(b) => {
            if b.len() == 1 && b[0] < 0x80 {
                out.push(b[0]);
            } else {
                encode_len(b.len(), 0x80, out);
                out.extend_from_slice(b);
            }
        }
        Rlp::List(items) => {
            let mut payload = Vec::new();
            for it in items {
                encode_into(it, &mut payload);
            }
            encode_len(payload.len(), 0xc0, out);
            out.extend_from_slice(&payload);
        }
    }
}

pub fn decode(data: &[u8]) -> Result<Rlp, String> {
    let (item, rest) = decode_one(data)?;
    if !rest.is_empty() {
        return Err(String::from("trailing bytes after RLP item"));
    }
    Ok(item)
}

pub fn decode_one(data: &[u8]) -> Result<(Rlp, &[u8]), String> {
    if data.is_empty() {
        return Err(String::from("empty RLP input"));
    }
    let prefix = data[0];
    if prefix < 0x80 {
        return Ok((Rlp::Bytes(vec![prefix]), &data[1..]));
    }
    if prefix < 0xb8 {
        let len = (prefix - 0x80) as usize;
        if data.len() < 1 + len {
            return Err(String::from("truncated RLP short string"));
        }
        if len == 1 && data[1] < 0x80 {
            return Err(String::from("non-canonical RLP single byte"));
        }
        return Ok((Rlp::Bytes(data[1..1 + len].to_vec()), &data[1 + len..]));
    }
    if prefix < 0xc0 {
        let len_of_len = (prefix - 0xb7) as usize;
        if data.len() < 1 + len_of_len {
            return Err(String::from("truncated RLP long string length"));
        }
        if data[1] == 0 {
            return Err(String::from("RLP length has leading zero"));
        }
    let mut len = 0usize;
    for i in 0..len_of_len {
        len = match len.checked_shl(8) {
            Some(v) => v | data[1 + i] as usize,
            None => return Err(String::from("RLP length overflow")),
        };
    }
    if len < 56 {
        return Err(String::from("non-canonical RLP long string"));
    }
    let start = 1 + len_of_len;
    let end = match start.checked_add(len) {
        Some(v) => v,
        None => return Err(String::from("RLP length overflow")),
    };
    if data.len() < end {
        return Err(String::from("truncated RLP long string"));
    }
        return Ok((Rlp::Bytes(data[start..end].to_vec()), &data[end..]));
    }
    if prefix < 0xf8 {
        let len = (prefix - 0xc0) as usize;
        if data.len() < 1 + len {
            return Err(String::from("truncated RLP short list"));
        }
        let payload = &data[1..1 + len];
        let items = decode_list_payload(payload)?;
        return Ok((Rlp::List(items), &data[1 + len..]));
    }
    let len_of_len = (prefix - 0xf7) as usize;
    if data.len() < 1 + len_of_len {
        return Err(String::from("truncated RLP long list length"));
    }
    if data[1] == 0 {
        return Err(String::from("RLP list length has leading zero"));
    }
    let mut len = 0usize;
    for i in 0..len_of_len {
        len = match len.checked_shl(8) {
            Some(v) => v | data[1 + i] as usize,
            None => return Err(String::from("RLP length overflow")),
        };
    }
    if len < 56 {
        return Err(String::from("non-canonical RLP long list"));
    }
    let start = 1 + len_of_len;
    let end = match start.checked_add(len) {
        Some(v) => v,
        None => return Err(String::from("RLP length overflow")),
    };
    if data.len() < end {
        return Err(String::from("truncated RLP long list"));
    }
    let items = decode_list_payload(&data[start..end])?;
    Ok((Rlp::List(items), &data[end..]))
}

fn decode_list_payload(mut payload: &[u8]) -> Result<Vec<Rlp>, String> {
    let mut items = Vec::new();
    while !payload.is_empty() {
        let (item, rest) = decode_one(payload)?;
        items.push(item);
        payload = rest;
    }
    Ok(items)
}

pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    encode(&Rlp::Bytes(data.to_vec()))
}
