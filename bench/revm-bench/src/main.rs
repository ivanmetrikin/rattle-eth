use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use revm::bytecode::Bytecode;
use revm::context::{BlockEnv, CfgEnv, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::{address, keccak256, Bytes, TxKind, B256, U256};
use revm::primitives::hardfork::SpecId;
use revm::state::AccountInfo;
use revm::{Context, ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("noop") {
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("kzg") {
        let iters = args.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(200);
        bench_kzg(iters);
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("block")
        || args.get(1).map(|s| s.as_str()) == Some("block-amsterdam")
    {
        let amsterdam = args.get(1).map(|s| s.as_str()) == Some("block-amsterdam");
        let path = args.get(2).map(|s| s.as_str()).unwrap_or("bench/block.json");
        let iters = args.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(20);
        bench_block(path, iters, amsterdam);
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("features") {
        bench_features("bench/features.json");
        return;
    }
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("bench/workloads.json");
    let override_iters = args.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    bench_keccak();
    bench_ecrecover();
    let text = std::fs::read_to_string(path).expect("workloads");
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    for item in json["evm"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let code = hex::decode(item["code"].as_str().unwrap()).unwrap();
        let gas = item["gas"].as_u64().unwrap();
        let mut iters = item["iters"].as_u64().unwrap();
        if override_iters > 0 {
            iters = override_iters;
        }
        bench_evm(name, item, code, gas, iters, SpecId::CANCUN);
    }
}

fn bench_features(path: &str) {
    let text = std::fs::read_to_string(path).expect("features");
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    for item in json["evm"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let code = hex::decode(item["code"].as_str().unwrap()).unwrap();
        let gas = item["gas"].as_u64().unwrap();
        let iters = item["iters"].as_u64().unwrap();
        bench_evm(name, item, code, gas, iters, SpecId::AMSTERDAM);
    }
}

fn bench_keccak() {
    let data = vec![0x5au8; 1024];
    let iters = 20000u64;
    let start = Instant::now();
    let mut acc = 0u8;
    for _ in 0..iters {
        let h = keccak256(&data);
        acc ^= h[0];
    }
    let ns = start.elapsed().as_nanos();
    let mb = (iters as f64) * 1024.0 / (ns as f64 / 1e9) / 1e6;
    println!("keccak-256-1k iters={iters} total_ns={ns} MB_s={mb:.2} acc={acc}");
}

fn bench_ecrecover() {
    // Fixed signature over keccak256("rattle-eth-bench") produced once and
    // checked by recovering the address on every iteration.
    let hash = keccak256(b"rattle-eth-bench");
    let sig_hex = std::env::var("REVM_BENCH_SIG").unwrap_or_default();
    if sig_hex.len() != 130 {
        println!("ecrecover skipped=missing-signature");
        return;
    }
    let raw = hex::decode(&sig_hex).expect("sig");
    let iters = 200u64;
    let start = Instant::now();
    let mut acc = 0u8;
    for _ in 0..iters {
        let addr = recover_address(&hash.0, raw[64], &raw[0..32], &raw[32..64]).expect("recover");
        acc ^= addr[0];
    }
    let ns = start.elapsed().as_nanos();
    let ops = (iters as f64) / (ns as f64 / 1e9);
    println!("ecrecover iters={iters} total_ns={ns} ops_s={ops:.2} acc={acc}");
}

fn bench_evm(
    name: &str,
    item: &serde_json::Value,
    code: Vec<u8>,
    gas: u64,
    iters: u64,
    spec: SpecId,
) {
    let caller = address!("2222222222222222222222222222222222222222");
    let target = address!("4444444444444444444444444444444444444444");
    let callee = address!("5555555555555555555555555555555555555555");
    let mut base = CacheDB::new(EmptyDB::default());
    deploy(&mut base, target, code, item);
    base.insert_account_info(
        caller,
        AccountInfo::from_balance(U256::from(1_000_000_000_000_000_000u64)),
    );
    if let Some(callee_hex) = item.get("callee").and_then(|v| v.as_str()) {
        let callee_code = hex::decode(callee_hex).unwrap();
        deploy(&mut base, callee, callee_code, &serde_json::json!({}));
    }
    let mut gas_total = 0u64;
    let mut nanos = 0u128;
    for _ in 0..iters {
        let mut db = base.clone();
        let start = Instant::now();
        let mut block = BlockEnv::default();
        block.basefee = 1;
        block.gas_limit = 30_000_000;
        let mut evm = Context::mainnet()
            .with_db(&mut db)
            .with_cfg(CfgEnv::new().with_spec_and_mainnet_gas_params(spec))
            .with_block(block)
            .build_mainnet();
        let data = item
            .get("data")
            .and_then(|v| v.as_str())
            .map(|s| hex::decode(s).unwrap())
            .unwrap_or_default();
        let tx = TxEnv::builder()
            .caller(caller)
            .kind(TxKind::Call(target))
            .gas_limit(gas)
            .gas_price(1)
            .data(Bytes::from(data))
            .build()
            .expect("tx");
        let result = evm.transact(tx).expect("transact");
        nanos += start.elapsed().as_nanos();
        let used = result.result.tx_gas_used();
        if spec == SpecId::AMSTERDAM {
            gas_total += used;
        } else {
            gas_total += used.saturating_sub(21_000);
        }
    }
    let secs = nanos as f64 / 1e9;
    let mgas = (gas_total as f64) / secs / 1e6;
    println!("evm-{name} iters={iters} total_ns={nanos} Mgas_s={mgas:.3} gas={gas_total}");
}

fn deploy(db: &mut CacheDB<EmptyDB>, addr: revm::primitives::Address, code: Vec<u8>, item: &serde_json::Value) {
    let bytecode = Bytecode::new_raw(Bytes::from(code));
    let balance = item
        .get("balance")
        .and_then(|v| v.as_str())
        .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(U256::from(1_000_000_000_000u64));
    let mut info = AccountInfo::from_balance(balance);
    info.nonce = 1;
    info.code_hash = bytecode.hash_slow();
    info.code = Some(bytecode);
    db.insert_account_info(addr, info);
    if let Some(storage) = item.get("storage").and_then(|v| v.as_object()) {
        for (slot, val) in storage {
            let key = B256::from_slice(&hex32(slot));
            let value = U256::from_be_slice(&hex32(val.as_str().unwrap()));
            db.insert_account_storage(addr, key.into(), value).unwrap();
        }
    }
}

fn bench_block(path: &str, iters: u64, amsterdam: bool) {
    let text = std::fs::read_to_string(path).expect("block");
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    let mut base = CacheDB::new(EmptyDB::default());
    for (addr, acc) in json["pre"].as_object().unwrap() {
        let balance = U256::from_str_radix(acc["balance"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let nonce = u64::from_str_radix(acc["nonce"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap_or(0);
        let mut info = AccountInfo::from_balance(balance);
        info.nonce = nonce;
        base.insert_account_info(hex_addr(addr), info);
    }
    let mut raws = Vec::new();
    for tx in json["txs"].as_array().unwrap() {
        raws.push(hex::decode(tx.as_str().unwrap().trim_start_matches("0x")).unwrap());
    }
    let mut nanos = 0u128;
    let mut gas_total = 0u64;
    let mut sender_nonce = 0u64;
    for _ in 0..iters {
        let mut db = base.clone();
        let start = Instant::now();
        let mut used = 0u64;
        for raw in &raws {
            let tx = decode_legacy(raw);
            let sighash = keccak256(&tx.unsigned);
            let sender = recover_address(&sighash.0, tx.v, &tx.r, &tx.s).expect("recover");
            let mut block = BlockEnv::default();
            block.basefee = 1;
            block.gas_limit = 30_000_000;
            block.beneficiary = address!("0xcececececececececececececececececececece");
            block.number = U256::from(1);
            block.timestamp = U256::from(1);
            let mut evm = Context::mainnet()
                .with_db(&mut db)
                .with_cfg(
                    CfgEnv::new()
                        .with_spec_and_mainnet_gas_params(if amsterdam {
                            SpecId::AMSTERDAM
                        } else {
                            SpecId::CANCUN
                        })
                        .disable_tx_chain_id_check(),
                )
                .with_block(block)
                .build_mainnet();
            let tx_env = TxEnv::builder()
                .caller(sender.into())
                .kind(TxKind::Call(tx.to.into()))
                .gas_limit(tx.gas_limit)
                .gas_price(tx.gas_price.as_limbs()[0] as u128)
                .value(tx.value)
                .nonce(tx.nonce)
                .data(Bytes::from(tx.data.clone()))
                .build()
                .expect("tx");
            let result = evm.transact_commit(tx_env).expect("commit");
            used += result.tx_gas_used();
        }
        nanos += start.elapsed().as_nanos();
        gas_total += used;
        let sender = hex_addr(json["sender"].as_str().unwrap());
        sender_nonce = db
            .cache
            .accounts
            .get(&sender)
            .map(|a| a.info.nonce)
            .unwrap_or(0);
    }
    let secs = nanos as f64 / 1e9;
    let mgas = (gas_total as f64) / secs / 1e6;
    println!(
        "{} iters={iters} total_ns={nanos} Mgas_s={mgas:.3} gas={gas_total} sender_nonce={sender_nonce}",
        if amsterdam {
            "block-8-amsterdam"
        } else if raws.len() == 50 {
            "block-50-transfers"
        } else {
            "block-8-transfers"
        }
    );
}

struct LegacyTx {
    nonce: u64,
    gas_price: U256,
    gas_limit: u64,
    to: [u8; 20],
    value: U256,
    data: Vec<u8>,
    v: u8,
    r: [u8; 32],
    s: [u8; 32],
    unsigned: Vec<u8>,
}

fn decode_legacy(raw: &[u8]) -> LegacyTx {
    let items = rlp_list(raw);
    assert!(items.len() == 9, "legacy tx");
    let nonce = u64_of(&items[0]);
    let gas_price = U256::from_be_slice(&items[1]);
    let gas_limit = u64_of(&items[2]);
    let mut to = [0u8; 20];
    to.copy_from_slice(&items[3]);
    let value = U256::from_be_slice(&items[4]);
    let data = items[5].clone();
    let v = u64_of(&items[6]) as u8;
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r[32 - items[7].len()..].copy_from_slice(&items[7]);
    s[32 - items[8].len()..].copy_from_slice(&items[8]);
    let unsigned = rlp_encode_list(&[
        items[0].clone(),
        items[1].clone(),
        items[2].clone(),
        items[3].clone(),
        items[4].clone(),
        items[5].clone(),
    ]);
    LegacyTx {
        nonce,
        gas_price,
        gas_limit,
        to,
        value,
        data,
        v,
        r,
        s,
        unsigned,
    }
}

fn recover_address(hash: &[u8; 32], v: u8, r: &[u8], s: &[u8]) -> Option<[u8; 20]> {
    let recid = RecoveryId::from_byte(v.checked_sub(27)?)?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(r);
    sig_bytes[32..].copy_from_slice(s);
    let sig = Signature::from_slice(&sig_bytes).ok()?;
    let key = VerifyingKey::recover_from_prehash(hash, &sig, recid).ok()?;
    let encoded = key.to_encoded_point(false);
    let hash = keccak256(&encoded.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    Some(addr)
}

fn u64_of(bytes: &[u8]) -> u64 {
    let mut n = 0u64;
    for b in bytes {
        n = (n << 8) | (*b as u64);
    }
    n
}

fn rlp_list(raw: &[u8]) -> Vec<Vec<u8>> {
    let (payload, _) = rlp_payload(raw);
    let mut out = Vec::new();
    let mut i = 0;
    while i < payload.len() {
        let (item, n) = rlp_payload(&payload[i..]);
        out.push(item);
        i += n;
    }
    out
}

fn rlp_payload(raw: &[u8]) -> (Vec<u8>, usize) {
    let b = raw[0];
    if b < 0x80 {
        return (vec![b], 1);
    }
    if b <= 0xb7 {
        let n = (b - 0x80) as usize;
        return (raw[1..1 + n].to_vec(), 1 + n);
    }
    if b <= 0xbf {
        let lenlen = (b - 0xb7) as usize;
        let n = u64_of(&raw[1..1 + lenlen]) as usize;
        return (raw[1 + lenlen..1 + lenlen + n].to_vec(), 1 + lenlen + n);
    }
    if b <= 0xf7 {
        let n = (b - 0xc0) as usize;
        return (raw[1..1 + n].to_vec(), 1 + n);
    }
    let lenlen = (b - 0xf7) as usize;
    let n = u64_of(&raw[1..1 + lenlen]) as usize;
    (raw[1 + lenlen..1 + lenlen + n].to_vec(), 1 + lenlen + n)
}

fn rlp_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut out = Vec::new();
    if bytes.len() < 56 {
        out.push(0x80 + bytes.len() as u8);
    } else {
        let len = bytes.len().to_be_bytes();
        let start = len.iter().position(|b| *b != 0).unwrap_or(7);
        out.push(0xb7 + (8 - start) as u8);
        out.extend_from_slice(&len[start..]);
    }
    out.extend_from_slice(bytes);
    out
}

fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for item in items {
        payload.extend(rlp_encode_bytes(item));
    }
    let mut out = Vec::new();
    if payload.len() < 56 {
        out.push(0xc0 + payload.len() as u8);
    } else {
        let len = payload.len().to_be_bytes();
        let start = len.iter().position(|b| *b != 0).unwrap_or(7);
        out.push(0xf7 + (8 - start) as u8);
        out.extend_from_slice(&len[start..]);
    }
    out.extend(payload);
    out
}

fn bench_kzg(iters: u64) {
    let commitment = hex::decode("a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e").unwrap();
    let z = hex::decode("564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306").unwrap();
    let y = hex::decode("0000000000000000000000000000000000000000000000000000000000000002").unwrap();
    let proof = hex::decode("c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
    let mut input = Vec::new();
    input.extend_from_slice(&revm_precompile::kzg_point_evaluation::kzg_to_versioned_hash(&commitment));
    input.extend_from_slice(&z);
    input.extend_from_slice(&y);
    input.extend_from_slice(&commitment);
    input.extend_from_slice(&proof);
    revm_precompile::kzg_point_evaluation::run(&input, 50_000).expect("kzg fixture");
    let start = Instant::now();
    let mut ok = 0u64;
    for _ in 0..iters {
        if revm_precompile::kzg_point_evaluation::run(&input, 50_000).is_ok() {
            ok += 1;
        }
    }
    let nanos = start.elapsed().as_nanos();
    let per = if iters == 0 { 0 } else { nanos / iters as u128 };
    println!("kzg: iters={iters} total_ns={nanos} ns_per_op={per} ok={ok}");
}

fn hex_addr(s: &str) -> revm::primitives::Address {
    let raw = hex::decode(s.trim_start_matches("0x")).unwrap();
    let mut out = [0u8; 20];
    out[20 - raw.len()..].copy_from_slice(&raw);
    out.into()
}

fn hex32(s: &str) -> [u8; 32] {
    let raw = hex::decode(s.trim_start_matches("0x")).unwrap();
    let mut out = [0u8; 32];
    out[32 - raw.len()..].copy_from_slice(&raw);
    out
}
