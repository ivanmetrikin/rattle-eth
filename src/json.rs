#[derive(Clone)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => {
                for (k, v) in fields {
                    if k == key {
                        return Some(v);
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(o) => Some(o),
            _ => None,
        }
    }
}

pub fn parse(text: &str) -> Result<Json, String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    skip_ws(bytes, &mut i);
    let value = parse_value(bytes, &mut i)?;
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err(String::from("trailing JSON"));
    }
    Ok(value)
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() {
        match bytes[*i] {
            b' ' | b'\n' | b'\r' | b'\t' => *i += 1,
            _ => break,
        }
    }
}

fn parse_value(bytes: &[u8], i: &mut usize) -> Result<Json, String> {
    skip_ws(bytes, i);
    if *i >= bytes.len() {
        return Err(String::from("unexpected end of JSON"));
    }
    match bytes[*i] {
        b'n' => {
            expect(bytes, i, b"null")?;
            Ok(Json::Null)
        }
        b't' => {
            expect(bytes, i, b"true")?;
            Ok(Json::Bool(true))
        }
        b'f' => {
            expect(bytes, i, b"false")?;
            Ok(Json::Bool(false))
        }
        b'"' => Ok(Json::String(parse_string(bytes, i)?)),
        b'[' => parse_array(bytes, i),
        b'{' => parse_object(bytes, i),
        b'-' | b'0'..=b'9' => Ok(Json::Number(parse_number(bytes, i)?)),
        other => Err(format!("unexpected JSON byte {other}")),
    }
}

fn expect(bytes: &[u8], i: &mut usize, lit: &[u8]) -> Result<(), String> {
    if *i + lit.len() > bytes.len() || &bytes[*i..*i + lit.len()] != lit {
        return Err(String::from("bad JSON literal"));
    }
    *i += lit.len();
    Ok(())
}

fn parse_string(bytes: &[u8], i: &mut usize) -> Result<String, String> {
    *i += 1;
    let mut out = String::new();
    while *i < bytes.len() {
        let c = bytes[*i];
        *i += 1;
        if c == b'"' {
            return Ok(out);
        }
        if c == b'\\' {
            if *i >= bytes.len() {
                return Err(String::from("bad JSON escape"));
            }
            let e = bytes[*i];
            *i += 1;
            match e {
                b'"' | b'\\' | b'/' => out.push(e as char),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if *i + 4 > bytes.len() {
                        return Err(String::from("bad unicode escape"));
                    }
                    let hex = std::str::from_utf8(&bytes[*i..*i + 4])
                        .map_err(|_| String::from("bad unicode escape"))?;
                    let code = u32::from_str_radix(hex, 16)
                        .map_err(|_| String::from("bad unicode escape"))?;
                    let ch = char::from_u32(code).ok_or_else(|| String::from("bad unicode escape"))?;
                    out.push(ch);
                    *i += 4;
                }
                _ => return Err(String::from("bad JSON escape")),
            }
        } else {
            out.push(c as char);
        }
    }
    Err(String::from("unterminated JSON string"))
}

fn parse_number(bytes: &[u8], i: &mut usize) -> Result<String, String> {
    let start = *i;
    if bytes[*i] == b'-' {
        *i += 1;
    }
    while *i < bytes.len() && bytes[*i] >= b'0' && bytes[*i] <= b'9' {
        *i += 1;
    }
    if *i < bytes.len() && bytes[*i] == b'.' {
        *i += 1;
        while *i < bytes.len() && bytes[*i] >= b'0' && bytes[*i] <= b'9' {
            *i += 1;
        }
    }
    let mut s = String::new();
    for &b in &bytes[start..*i] {
        s.push(b as char);
    }
    Ok(s)
}

fn parse_array(bytes: &[u8], i: &mut usize) -> Result<Json, String> {
    *i += 1;
    let mut items = Vec::new();
    skip_ws(bytes, i);
    if *i < bytes.len() && bytes[*i] == b']' {
        *i += 1;
        return Ok(Json::Array(items));
    }
    loop {
        items.push(parse_value(bytes, i)?);
        skip_ws(bytes, i);
        if *i >= bytes.len() {
            return Err(String::from("unterminated JSON array"));
        }
        if bytes[*i] == b']' {
            *i += 1;
            return Ok(Json::Array(items));
        }
        if bytes[*i] != b',' {
            return Err(String::from("expected comma in JSON array"));
        }
        *i += 1;
    }
}

fn parse_object(bytes: &[u8], i: &mut usize) -> Result<Json, String> {
    *i += 1;
    let mut fields = Vec::new();
    skip_ws(bytes, i);
    if *i < bytes.len() && bytes[*i] == b'}' {
        *i += 1;
        return Ok(Json::Object(fields));
    }
    loop {
        skip_ws(bytes, i);
        if *i >= bytes.len() || bytes[*i] != b'"' {
            return Err(String::from("expected JSON object key"));
        }
        let key = parse_string(bytes, i)?;
        skip_ws(bytes, i);
        if *i >= bytes.len() || bytes[*i] != b':' {
            return Err(String::from("expected colon in JSON object"));
        }
        *i += 1;
        let value = parse_value(bytes, i)?;
        fields.push((key, value));
        skip_ws(bytes, i);
        if *i >= bytes.len() {
            return Err(String::from("unterminated JSON object"));
        }
        if bytes[*i] == b'}' {
            *i += 1;
            return Ok(Json::Object(fields));
        }
        if bytes[*i] != b',' {
            return Err(String::from("expected comma in JSON object"));
        }
        *i += 1;
    }
}
