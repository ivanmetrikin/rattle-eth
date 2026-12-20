//! Engine API (JWT) and execution JSON-RPC.

use crate::block::Header;
use crate::chainspec::{self, parse32, parse_addr};
use crate::hex;
use crate::json::{self, Json};
use crate::keccak::keccak256;
use crate::node::{self, Node};
use crate::nodecrypto;
use crate::stf::Withdrawal;
use crate::u256::U256;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn serve_eth(addr: &str, node: Arc<Mutex<Node>>) -> Result<(), String> {
    serve(addr, node, None)
}

pub fn serve_engine(addr: &str, node: Arc<Mutex<Node>>, secret: [u8; 32]) -> Result<(), String> {
    serve(addr, node, Some(secret))
}

fn serve(addr: &str, node: Arc<Mutex<Node>>, secret: Option<[u8; 32]>) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    println!("rattle-eth JSON-RPC listening on {addr}");
    loop {
        let (stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let _ = stream.set_nodelay(true);
        let node = node.clone();
        std::thread::spawn(move || {
            let _ = handle_conn(stream, node, secret);
        });
    }
}

fn handle_conn(mut stream: TcpStream, node: Arc<Mutex<Node>>, secret: Option<[u8; 32]>) -> Result<(), String> {
    let mut pending = Vec::new();
    loop {
        let req = match read_http(&mut stream, &mut pending)? {
            Some(req) => req,
            None => return Ok(()),
        };
        let keep = !req.to_ascii_lowercase().contains("connection: close");
        if let Some(secret) = secret {
            if !jwt_ok(&req, &secret) {
                let body = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"unauthorized\"}}";
                write_http(&mut stream, 401, body, keep)?;
                if !keep {
                    return Ok(());
                }
                continue;
            }
        }
        let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
        let response = dispatch(body, &node, secret.is_some());
        write_http(&mut stream, 200, &response, keep)?;
        if !keep {
            return Ok(());
        }
    }
}

fn read_http(stream: &mut TcpStream, pending: &mut Vec<u8>) -> Result<Option<String>, String> {
    let mut tmp = [0u8; 8192];
    loop {
        if let Some(header_end) = find_headers(pending) {
            let headers = std::str::from_utf8(&pending[..header_end]).unwrap_or("");
            let len = content_length(headers);
            let end = header_end + 4 + len;
            if pending.len() >= end {
                let req = pending[..end].to_vec();
                pending.drain(..end);
                return String::from_utf8(req)
                    .map(Some)
                    .map_err(|_| String::from("utf8"));
            }
        }
        let n = stream.read(&mut tmp).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            if pending.is_empty() {
                return Ok(None);
            }
            return Err(String::from("short request"));
        }
        pending.extend_from_slice(&tmp[..n]);
        if pending.len() > 16 * 1024 * 1024 {
            return Err(String::from("request too large"));
        }
    }
}

fn find_headers(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn content_length(headers: &str) -> usize {
    for line in headers.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            return rest.trim().parse::<usize>().unwrap_or(0);
        }
    }
    0
}

fn write_http(stream: &mut TcpStream, status: u16, body: &str, keep: bool) -> Result<(), String> {
    let reason = if status == 200 { "OK" } else { "Unauthorized" };
    let conn = if keep { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| format!("write: {e}"))
}

fn jwt_ok(req: &str, secret: &[u8; 32]) -> bool {
    let mut token = "";
    for line in req.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("authorization:") {
            if let Some(idx) = line.find(' ') {
                token = line[idx + 1..].trim();
                if let Some(rest) = token.strip_prefix("Bearer ").or_else(|| token.strip_prefix("bearer ")) {
                    token = rest.trim();
                }
            }
        }
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let signing = format!("{}.{}", parts[0], parts[1]);
    let sig = match b64url_decode(parts[2]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let expect = nodecrypto::hmac_sha256(secret, signing.as_bytes());
    if sig.as_slice() != expect.as_slice() {
        return false;
    }
    let payload = match b64url_decode(parts[1]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let text = match std::str::from_utf8(&payload) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let json = match json::parse(text) {
        Ok(j) => j,
        Err(_) => return false,
    };
    let iat = json
        .get("iat")
        .and_then(|v| match v {
            Json::Number(n) => n.parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.abs_diff(iat) <= 60
}

fn dispatch(body: &str, node: &Arc<Mutex<Node>>, engine: bool) -> String {
    let parsed = match json::parse(body) {
        Ok(v) => v,
        Err(_) => {
            return String::from(
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}",
            )
        }
    };
    if let Some(items) = parsed.as_array() {
        let mut out = String::from("[");
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&dispatch_one(item, node, engine));
        }
        out.push(']');
        return out;
    }
    dispatch_one(&parsed, node, engine)
}

fn dispatch_one(req: &Json, node: &Arc<Mutex<Node>>, engine: bool) -> String {
    let id = id_json(req.get("id"));
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").and_then(|v| v.as_array()).unwrap_or(&[]);
    let result = if engine {
        engine_call(method, params, node)
    } else {
        eth_call(method, params, node)
    };
    match result {
        Ok(value) => format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{value}}}"),
        Err(err) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32000,\"message\":\"{}\"}}}}",
            json_escape(&err)
        ),
    }
}

fn engine_call(method: &str, params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    match method {
        "engine_exchangeCapabilities" => Ok(capabilities()),
        "engine_exchangeTransitionConfigurationV1" => {
            let mut guard = node.lock().unwrap();
            let ttd = "0x0";
            let _ = ttd;
            Ok(format!(
                "{{\"terminalTotalDifficulty\":\"0x0\",\"terminalBlockHash\":\"0x0000000000000000000000000000000000000000000000000000000000000000\",\"terminalBlockNumber\":\"0x0\",\"chainId\":\"{}\"}}",
                chainspec::hex_qty(guard.spec.chain_id)
            ))
        }
        "engine_forkchoiceUpdatedV1"
        | "engine_forkchoiceUpdatedV2"
        | "engine_forkchoiceUpdatedV3"
        | "engine_forkchoiceUpdatedV4" => forkchoice(params, node),
        "engine_newPayloadV1"
        | "engine_newPayloadV2"
        | "engine_newPayloadV3"
        | "engine_newPayloadV4"
        | "engine_newPayloadV5" => new_payload(method, params, node),
        "engine_getPayloadV1"
        | "engine_getPayloadV2"
        | "engine_getPayloadV3"
        | "engine_getPayloadV4"
        | "engine_getPayloadV5" => get_payload(method, params, node),
        "engine_getPayloadBodiesByHashV1" | "engine_getPayloadBodiesByHashV2" => {
            bodies_by_hash(params, node)
        }
        "engine_getPayloadBodiesByRangeV1" | "engine_getPayloadBodiesByRangeV2" => {
            bodies_by_range(params, node)
        }
        "engine_getBlobsV1" | "engine_getBlobsV2" | "engine_getBlobsV3" => get_blobs(params),
        "engine_getClientVersionV1" => Ok(String::from(
            "[{\"code\":\"RT\",\"name\":\"rattle-eth\",\"version\":\"0.2.0\",\"commit\":\"00000000\"}]",
        )),
        _ => eth_call(method, params, node),
    }
}

fn capabilities() -> String {
    String::from("[\"engine_newPayloadV1\",\"engine_newPayloadV2\",\"engine_newPayloadV3\",\"engine_newPayloadV4\",\"engine_newPayloadV5\",\"engine_forkchoiceUpdatedV1\",\"engine_forkchoiceUpdatedV2\",\"engine_forkchoiceUpdatedV3\",\"engine_forkchoiceUpdatedV4\",\"engine_getPayloadV1\",\"engine_getPayloadV2\",\"engine_getPayloadV3\",\"engine_getPayloadV4\",\"engine_getPayloadV5\",\"engine_getPayloadBodiesByHashV1\",\"engine_getPayloadBodiesByRangeV1\",\"engine_getBlobsV1\",\"engine_getBlobsV2\",\"engine_exchangeTransitionConfigurationV1\"]")
}

fn forkchoice(params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    let state = params.first().ok_or_else(|| String::from("forkchoice state"))?;
    let head = parse32(state.get("headBlockHash").and_then(|v| v.as_str()).unwrap_or(""))?;
    let safe = state
        .get("safeBlockHash")
        .and_then(|v| v.as_str())
        .and_then(|s| parse32(s).ok())
        .unwrap_or(head);
    let finalized = state
        .get("finalizedBlockHash")
        .and_then(|v| v.as_str())
        .and_then(|s| parse32(s).ok())
        .unwrap_or(head);
    let mut guard = node.lock().unwrap();
    if guard.block_by_hash(&head).is_none() {
        return Ok(format!(
            "{{\"payloadStatus\":{{\"status\":\"SYNCING\",\"latestValidHash\":null,\"validationError\":null}},\"payloadId\":null}}"
        ));
    }
    guard.set_head(head)?;
    guard.safe = safe;
    guard.finalized = finalized;
    let mut payload_id = String::from("null");
    if let Some(attrs) = params.get(1) {
        if !matches!(attrs, Json::Null) {
            let timestamp = chainspec::json_u64(attrs.get("timestamp").ok_or_else(|| String::from("timestamp"))?)?;
            let random = parse32(attrs.get("prevRandao").and_then(|v| v.as_str()).unwrap_or(""))?;
            let fee = parse_addr(
                attrs
                    .get("suggestedFeeRecipient")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0x0000000000000000000000000000000000000000"),
            )?;
            let withdrawals = parse_withdrawals(attrs.get("withdrawals"))?;
            let beacon = attrs
                .get("parentBeaconBlockRoot")
                .and_then(|v| v.as_str())
                .and_then(|s| parse32(s).ok())
                .unwrap_or([0u8; 32]);
            let slot = attrs
                .get("slotNumber")
                .and_then(|v| chainspec::json_u64(v).ok())
                .unwrap_or(0);
            let built = guard.build_payload(timestamp, random, fee, withdrawals, beacon, slot)?;
            payload_id = format!("\"0x{}\"", hex::encode(&built.id));
        }
    }
    Ok(format!(
        "{{\"payloadStatus\":{{\"status\":\"VALID\",\"latestValidHash\":\"{}\",\"validationError\":null}},\"payloadId\":{payload_id}}}",
        hex::encode_prefixed(&head)
    ))
}

fn new_payload(method: &str, params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    let payload = params.first().ok_or_else(|| String::from("payload"))?;
    let mut header = header_from_execution_payload(payload)?;
    let txs = parse_txs(payload.get("transactions"))?;
    header.transactions_root = crate::block::transactions_root(&txs);
    let withdrawals = parse_withdrawals(payload.get("withdrawals"))?;
    if method.ends_with("V3") || method.ends_with("V4") || method.ends_with("V5") {
        let beacon = params
            .get(2)
            .and_then(|v| v.as_str())
            .ok_or_else(|| String::from("beacon root"))?;
        header.parent_beacon_block_root = Some(parse32(beacon)?);
    }
    if method.ends_with("V4") || method.ends_with("V5") {
        let requests = params.get(3).and_then(|v| v.as_array()).unwrap_or(&[]);
        let mut raw = Vec::new();
        for item in requests {
            raw.push(hex::decode(item.as_str().unwrap_or("0x"))?);
        }
        header.requests_hash = Some(requests_hash(&raw));
    }
    if method.ends_with("V5") {
        let bal = payload
            .get("blockAccessList")
            .and_then(|v| v.as_str())
            .ok_or_else(|| String::from("blockAccessList"))?;
        let bytes = hex::decode(bal)?;
        header.block_access_list_hash = Some(keccak256(&bytes));
        let slot = payload
            .get("slotNumber")
            .ok_or_else(|| String::from("slotNumber"))?;
        header.slot_number = Some(chainspec::json_u64(slot)?);
    }
    let expect = parse32(payload.get("blockHash").and_then(|v| v.as_str()).unwrap_or(""))?;
    let mut guard = node.lock().unwrap();
    match guard.import_payload(header, txs, withdrawals, Some(expect)) {
        Ok(hash) => Ok(format!(
            "{{\"status\":\"VALID\",\"latestValidHash\":\"{}\",\"validationError\":null}}",
            hex::encode_prefixed(&hash)
        )),
        Err(err) if err.contains("unknown parent") => Ok(String::from(
            "{\"status\":\"SYNCING\",\"latestValidHash\":null,\"validationError\":null}",
        )),
        Err(err) => Ok(format!(
            "{{\"status\":\"INVALID\",\"latestValidHash\":null,\"validationError\":\"{}\"}}",
            json_escape(&err)
        )),
    }
}

fn get_payload(method: &str, params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    let id_hex = params
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| String::from("payload id"))?;
    let bytes = hex::decode(id_hex)?;
    if bytes.len() != 8 {
        return Err(String::from("payload id length"));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&bytes);
    let guard = node.lock().unwrap();
    let built = guard
        .payloads
        .get(&id)
        .ok_or_else(|| String::from("unknown payload"))?;
    let payload = execution_payload_json(&built.block);
    if method.ends_with("V1") {
        return Ok(payload);
    }
    let mut requests = String::from("[");
    for (i, req) in built.block.requests.iter().enumerate() {
        if i > 0 {
            requests.push(',');
        }
        requests.push_str(&format!("\"{}\"", hex::encode_prefixed(req)));
    }
    requests.push(']');
    Ok(format!(
        "{{\"executionPayload\":{payload},\"blockValue\":\"0x0\",\"blobsBundle\":{{\"commitments\":[],\"proofs\":[],\"blobs\":[]}},\"executionRequests\":{requests},\"shouldOverrideBuilder\":false}}"
    ))
}

fn bodies_by_hash(params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    let hashes = params.first().and_then(|v| v.as_array()).unwrap_or(&[]);
    let guard = node.lock().unwrap();
    let mut out = String::from("[");
    for (i, item) in hashes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let hash = parse32(item.as_str().unwrap_or(""))?;
        if let Some(block) = guard.block_by_hash(&hash) {
            out.push_str(&body_json(block));
        } else {
            out.push_str("null");
        }
    }
    out.push(']');
    Ok(out)
}

fn bodies_by_range(params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    let start = chainspec::json_u64(params.first().ok_or_else(|| String::from("start"))?)?;
    let count = chainspec::json_u64(params.get(1).ok_or_else(|| String::from("count"))?)?;
    let guard = node.lock().unwrap();
    let mut out = String::from("[");
    for i in 0..count {
        if i > 0 {
            out.push(',');
        }
        if let Some(block) = guard.block_by_number(start + i) {
            out.push_str(&body_json(block));
        } else {
            out.push_str("null");
        }
    }
    out.push(']');
    Ok(out)
}

fn get_blobs(params: &[Json]) -> Result<String, String> {
    let hashes = params.first().and_then(|v| v.as_array()).unwrap_or(&[]);
    let mut out = String::from("[");
    for (i, _) in hashes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("null");
    }
    out.push(']');
    Ok(out)
}

fn eth_call(method: &str, params: &[Json], node: &Arc<Mutex<Node>>) -> Result<String, String> {
    let guard = node.lock().unwrap();
    match method {
        "eth_chainId" => Ok(format!("\"{}\"", chainspec::hex_qty(guard.spec.chain_id))),
        "eth_blockNumber" => Ok(format!("\"{}\"", chainspec::hex_qty(guard.head().header.number))),
        "net_version" => Ok(format!("\"{}\"", guard.spec.chain_id)),
        "web3_clientVersion" => Ok(String::from("\"rattle-eth/0.2.0\"")),
        "eth_syncing" => Ok(String::from("false")),
        "eth_gasPrice" => Ok(String::from("\"0x3b9aca00\"")),
        "eth_config" => Ok(format!(
            "{{\"chainId\":\"{}\",\"fork\":\"{}\"}}",
            chainspec::hex_qty(guard.spec.chain_id),
            fork_name(guard.head().header.fork)
        )),
        "eth_getBalance" => {
            let addr = parse_addr(param_str(params, 0)?)?;
            Ok(format!("\"{}\"", chainspec::hex_u256(guard.state.balance(&addr))))
        }
        "eth_getTransactionCount" => {
            let addr = parse_addr(param_str(params, 0)?)?;
            Ok(format!("\"{}\"", chainspec::hex_qty(guard.state.nonce(&addr))))
        }
        "eth_getCode" => {
            let addr = parse_addr(param_str(params, 0)?)?;
            Ok(format!("\"{}\"", hex::encode_prefixed(&guard.state.code(&addr))))
        }
        "eth_getStorageAt" => {
            let addr = parse_addr(param_str(params, 0)?)?;
            let slot = parse32_qty(param_str(params, 1)?)?;
            let value = guard.state.storage(&addr, &slot);
            Ok(format!("\"{}\"", hex::encode_prefixed(&value.to_be_bytes())))
        }
        "eth_getBlockByNumber" => {
            let number = block_number(param_str(params, 0)?, &guard)?;
            let full = params.get(1).and_then(|v| match v {
                Json::Bool(b) => Some(*b),
                _ => None,
            }).unwrap_or(false);
            if number == guard.head().header.number {
                let cached = if full {
                    guard.latest_json_full.clone()
                } else {
                    guard.latest_json.clone()
                };
                if let Some(json) = cached {
                    return Ok(json);
                }
            }
            match guard.block_by_number(number) {
                Some(block) => Ok(node::block_json(block, full)),
                None => Ok(String::from("null")),
            }
        }
        "eth_getBlockByHash" => {
            let hash = parse32(param_str(params, 0)?)?;
            let full = params.get(1).and_then(|v| match v {
                Json::Bool(b) => Some(*b),
                _ => None,
            }).unwrap_or(false);
            match guard.block_by_hash(&hash) {
                Some(block) => Ok(node::block_json(block, full)),
                None => Ok(String::from("null")),
            }
        }
        "eth_getTransactionReceipt" => {
            let hash = parse32(param_str(params, 0)?)?;
            let Some((number, index)) = guard.tx_index.get(&hash).copied() else {
                return Ok(String::from("null"));
            };
            let block = guard.block_by_number(number).ok_or_else(|| String::from("block"))?;
            let receipt = block
                .receipts
                .get(index as usize)
                .ok_or_else(|| String::from("receipt"))?;
            Ok(node::receipt_json(receipt, &hash, block, index))
        }
        "eth_call" => {
            let call = params.first().ok_or_else(|| String::from("call object"))?;
            let from = call
                .get("from")
                .and_then(|v| v.as_str())
                .and_then(|s| parse_addr(s).ok())
                .unwrap_or([0u8; 20]);
            let to = call.get("to").and_then(|v| v.as_str()).and_then(|s| parse_addr(s).ok());
            let data = call
                .get("data")
                .or_else(|| call.get("input"))
                .and_then(|v| v.as_str())
                .map(hex::decode)
                .transpose()?
                .unwrap_or_default();
            let value = call
                .get("value")
                .map(chainspec::json_u256)
                .transpose()?
                .unwrap_or(U256::ZERO);
            let gas = call
                .get("gas")
                .map(chainspec::json_u64)
                .transpose()?
                .unwrap_or(guard.head().header.gas_limit);
            drop(guard);
            let mut guard = node.lock().unwrap();
            let output = guard.call(from, to, data, value, gas)?;
            Ok(format!("\"{}\"", hex::encode_prefixed(&output)))
        }
        _ => Err(format!("method not found: {method}")),
    }
}

fn block_number(text: &str, node: &Node) -> Result<u64, String> {
    match text {
        "latest" | "pending" | "safe" | "finalized" => Ok(node.head().header.number),
        "earliest" => Ok(0),
        other => chainspec::parse_u64_text(other),
    }
}

fn header_from_execution_payload(payload: &Json) -> Result<Header, String> {
    let bloom_bytes = hex::decode(payload.get("logsBloom").and_then(|v| v.as_str()).unwrap_or("0x"))?;
    if bloom_bytes.len() != 256 {
        return Err(String::from("logsBloom"));
    }
    let mut bloom = [0u8; 256];
    bloom.copy_from_slice(&bloom_bytes);
    let withdrawals_root = if payload.get("withdrawals").is_some() {
        let withdrawals = parse_withdrawals(payload.get("withdrawals"))?;
        Some(crate::block::withdrawals_root(&withdrawals))
    } else {
        None
    };
    Ok(node::header_from_payload_fields(
        parse32(field(payload, "parentHash")?)?,
        parse_addr(field(payload, "feeRecipient")?)?,
        parse32(field(payload, "stateRoot")?)?,
        parse32(field(payload, "receiptsRoot")?)?,
        bloom,
        parse32(field(payload, "prevRandao")?)?,
        chainspec::json_u64(payload.get("blockNumber").ok_or_else(|| String::from("blockNumber"))?)?,
        chainspec::json_u64(payload.get("gasLimit").ok_or_else(|| String::from("gasLimit"))?)?,
        chainspec::json_u64(payload.get("gasUsed").ok_or_else(|| String::from("gasUsed"))?)?,
        chainspec::json_u64(payload.get("timestamp").ok_or_else(|| String::from("timestamp"))?)?,
        hex::decode(payload.get("extraData").and_then(|v| v.as_str()).unwrap_or("0x"))?,
        chainspec::json_u256(payload.get("baseFeePerGas").ok_or_else(|| String::from("baseFee"))?)?,
        withdrawals_root,
        payload.get("blobGasUsed").map(chainspec::json_u64).transpose()?,
        payload.get("excessBlobGas").map(chainspec::json_u64).transpose()?,
        None,
        None,
        None,
        payload.get("slotNumber").map(chainspec::json_u64).transpose()?,
    ))
}

fn execution_payload_json(block: &node::StoredBlock) -> String {
    let h = &block.header;
    let mut txs = String::from("[");
    for (i, raw) in block.txs.iter().enumerate() {
        if i > 0 {
            txs.push(',');
        }
        txs.push_str(&format!("\"{}\"", hex::encode_prefixed(raw)));
    }
    txs.push(']');
    let mut withdrawals = String::from("[");
    for (i, wd) in block.withdrawals.iter().enumerate() {
        if i > 0 {
            withdrawals.push(',');
        }
        withdrawals.push_str(&format!(
            "{{\"index\":\"{}\",\"validatorIndex\":\"{}\",\"address\":\"{}\",\"amount\":\"{}\"}}",
            chainspec::hex_qty(wd.index),
            chainspec::hex_qty(wd.validator_index),
            hex::encode_prefixed(&wd.address),
            chainspec::hex_qty(wd.amount_gwei)
        ));
    }
    withdrawals.push(']');
    let mut extra = String::new();
    if h.withdrawals_root.is_some() {
        extra.push_str(&format!(",\"withdrawals\":{withdrawals}"));
    }
    if let Some(v) = h.blob_gas_used {
        extra.push_str(&format!(",\"blobGasUsed\":\"{}\"", chainspec::hex_qty(v)));
    }
    if let Some(v) = h.excess_blob_gas {
        extra.push_str(&format!(",\"excessBlobGas\":\"{}\"", chainspec::hex_qty(v)));
    }
    if let Some(slot) = h.slot_number {
        extra.push_str(&format!(",\"slotNumber\":\"{}\"", chainspec::hex_qty(slot)));
        extra.push_str(&format!(
            ",\"blockAccessList\":\"{}\"",
            hex::encode_prefixed(&block.block_access_list)
        ));
    }
    format!(
        "{{\"parentHash\":\"{}\",\"feeRecipient\":\"{}\",\"stateRoot\":\"{}\",\"receiptsRoot\":\"{}\",\"logsBloom\":\"{}\",\"prevRandao\":\"{}\",\"blockNumber\":\"{}\",\"gasLimit\":\"{}\",\"gasUsed\":\"{}\",\"timestamp\":\"{}\",\"extraData\":\"{}\",\"baseFeePerGas\":\"{}\",\"blockHash\":\"{}\",\"transactions\":{txs}{extra}}}",
        hex::encode_prefixed(&h.parent_hash),
        hex::encode_prefixed(&h.beneficiary),
        hex::encode_prefixed(&h.state_root),
        hex::encode_prefixed(&h.receipts_root),
        hex::encode_prefixed(&h.logs_bloom),
        hex::encode_prefixed(&h.mix_hash),
        chainspec::hex_qty(h.number),
        chainspec::hex_qty(h.gas_limit),
        chainspec::hex_qty(h.gas_used),
        chainspec::hex_qty(h.timestamp),
        hex::encode_prefixed(&h.extra_data),
        chainspec::hex_u256(h.base_fee.unwrap_or(U256::ZERO)),
        hex::encode_prefixed(&block.hash)
    )
}

fn body_json(block: &node::StoredBlock) -> String {
    let mut txs = String::from("[");
    for (i, raw) in block.txs.iter().enumerate() {
        if i > 0 {
            txs.push(',');
        }
        txs.push_str(&format!("\"{}\"", hex::encode_prefixed(raw)));
    }
    txs.push(']');
    let mut withdrawals = String::from("[");
    for (i, wd) in block.withdrawals.iter().enumerate() {
        if i > 0 {
            withdrawals.push(',');
        }
        withdrawals.push_str(&format!(
            "{{\"index\":\"{}\",\"validatorIndex\":\"{}\",\"address\":\"{}\",\"amount\":\"{}\"}}",
            chainspec::hex_qty(wd.index),
            chainspec::hex_qty(wd.validator_index),
            hex::encode_prefixed(&wd.address),
            chainspec::hex_qty(wd.amount_gwei)
        ));
    }
    withdrawals.push(']');
    format!("{{\"transactions\":{txs},\"withdrawals\":{withdrawals}}}")
}

fn parse_txs(value: Option<&Json>) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    if let Some(items) = value.and_then(|v| v.as_array()) {
        for item in items {
            out.push(hex::decode(item.as_str().ok_or_else(|| String::from("tx"))?)?);
        }
    }
    Ok(out)
}

fn parse_withdrawals(value: Option<&Json>) -> Result<Vec<Withdrawal>, String> {
    let mut out = Vec::new();
    let Some(items) = value.and_then(|v| v.as_array()) else {
        return Ok(out);
    };
    for item in items {
        out.push(Withdrawal {
            index: chainspec::json_u64(item.get("index").ok_or_else(|| String::from("index"))?)?,
            validator_index: chainspec::json_u64(
                item.get("validatorIndex").ok_or_else(|| String::from("validatorIndex"))?,
            )?,
            address: parse_addr(item.get("address").and_then(|v| v.as_str()).unwrap_or(""))?,
            amount_gwei: chainspec::json_u64(item.get("amount").ok_or_else(|| String::from("amount"))?)?,
        });
    }
    Ok(out)
}

fn requests_hash(requests: &[Vec<u8>]) -> [u8; 32] {
    let mut concat = Vec::new();
    for request in requests {
        concat.extend_from_slice(&crate::sha256::sha256(request));
    }
    crate::sha256::sha256(&concat)
}

fn field<'a>(payload: &'a Json, name: &str) -> Result<&'a str, String> {
    payload
        .get(name)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing {name}"))
}

fn param_str<'a>(params: &'a [Json], i: usize) -> Result<&'a str, String> {
    params
        .get(i)
        .and_then(|v| v.as_str())
        .ok_or_else(|| String::from("missing param"))
}

fn parse32_qty(text: &str) -> Result<[u8; 32], String> {
    let value = chainspec::parse_u256_text(text)?;
    Ok(value.to_be_bytes())
}

fn fork_name(fork: crate::fork::Fork) -> &'static str {
    match fork {
        crate::fork::Fork::Cancun => "cancun",
        crate::fork::Fork::Prague => "prague",
        crate::fork::Fork::Osaka => "osaka",
        crate::fork::Fork::Amsterdam => "amsterdam",
    }
}

fn id_json(id: Option<&Json>) -> String {
    match id {
        Some(Json::Number(n)) => n.clone(),
        Some(Json::String(s)) => format!("\"{}\"", json_escape(s)),
        Some(Json::Null) | None => String::from("null"),
        _ => String::from("null"),
    }
}

fn json_escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

fn b64url_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut input = text.replace('-', "+").replace('_', "/");
    while input.len() % 4 != 0 {
        input.push('=');
    }
    b64_decode(&input)
}

fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let a = val(bytes[i]).unwrap_or(0);
        let b = if i + 1 < bytes.len() { val(bytes[i + 1]).unwrap_or(0) } else { 0 };
        let c = if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            val(bytes[i + 2]).unwrap_or(0)
        } else {
            0
        };
        let d = if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
            val(bytes[i + 3]).unwrap_or(0)
        } else {
            0
        };
        out.push((a << 2) | (b >> 4));
        if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            out.push((b << 4) | (c >> 2));
        }
        if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
            out.push((c << 6) | d);
        }
        i += 4;
    }
    Ok(out)
}

pub fn load_jwt(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("jwt: {e}"))?;
    let bytes = hex::decode(text.trim())?;
    if bytes.len() != 32 {
        return Err(String::from("jwt secret must be 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
