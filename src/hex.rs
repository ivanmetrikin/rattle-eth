pub fn encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn encode_prefixed(bytes: &[u8]) -> String {
    let mut s = String::from("0x");
    s.push_str(&encode(bytes));
    s
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let mut s = text.trim();
    if s.starts_with("0x") || s.starts_with("0X") {
        s = &s[2..];
    }
    if s.len() % 2 == 1 {
        return Err(format!("odd hex length: {text}"));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = nibble(bytes[i]).ok_or_else(|| format!("bad hex: {text}"))?;
        let lo = nibble(bytes[i + 1]).ok_or_else(|| format!("bad hex: {text}"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub fn decode_fixed<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let v = decode(text)?;
    if v.len() != N {
        return Err(format!("expected {N} bytes, got {}", v.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}
