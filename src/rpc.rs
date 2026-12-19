use crate::hex;
use crate::state::State;
use std::io::{Read, Write};
use std::net::TcpListener;

pub fn serve(addr: &str, state: &State) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind failed: {e}"))?;
    println!("rattle-eth JSON-RPC listening on {addr}");
    loop {
        let (mut stream, _) = listener
            .accept()
            .map_err(|e| format!("accept failed: {e}"))?;
        let mut buf = vec![0u8; 65536];
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req = match std::str::from_utf8(&buf[..n]) {
            Ok(s) => String::from(s),
            Err(_) => continue,
        };
        let body = handle(&req, state);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}

fn handle(req: &str, state: &State) -> String {
    let body = req.split("\r\n\r\n").nth(1).unwrap_or(req);
    let method = extract_method(body);
    let id = extract_id(body);
    let result = match method.as_str() {
        "eth_chainId" => String::from("\"0x1\""),
        "eth_blockNumber" => String::from("\"0x0\""),
        "net_version" => String::from("\"1\""),
        "web3_clientVersion" => String::from("\"rattle-eth/0.1.0\""),
        "eth_gasPrice" => String::from("\"0x3b9aca00\""),
        "eth_getBalance" => {
            if let Some(addr) = extract_first_address(body) {
                format!("\"0x{}\"", trim_hex(&state.balance(&addr).to_be_bytes()))
            } else {
                String::from("\"0x0\"")
            }
        }
        "eth_getTransactionCount" => {
            if let Some(addr) = extract_first_address(body) {
                format!("\"0x{:x}\"", state.nonce(&addr))
            } else {
                String::from("\"0x0\"")
            }
        }
        _ => {
            return format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}"
            );
        }
    };
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}")
}

fn extract_method(body: &str) -> String {
    if let Some(json) = crate::json::parse(body).ok() {
        if let Some(m) = json.get("method").and_then(|v| v.as_str()) {
            return String::from(m);
        }
    }
    String::new()
}

fn extract_id(body: &str) -> String {
    if let Some(json) = crate::json::parse(body).ok() {
        if let Some(crate::json::Json::Number(n)) = json.get("id") {
            return n.clone();
        }
        if let Some(crate::json::Json::String(s)) = json.get("id") {
            return format!("\"{s}\"");
        }
    }
    String::from("1")
}

fn extract_first_address(body: &str) -> Option<[u8; 20]> {
    let json = crate::json::parse(body).ok()?;
    let params = json.get("params")?.as_array()?;
    let s = params.get(0)?.as_str()?;
    hex::decode_fixed::<20>(s).ok()
}

fn trim_hex(bytes: &[u8]) -> String {
    let h = hex::encode(bytes);
    let trimmed = h.trim_start_matches('0');
    if trimmed.is_empty() {
        String::from("0")
    } else {
        String::from(trimmed)
    }
}
