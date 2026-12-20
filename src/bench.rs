use crate::keccak::keccak256;
use crate::mpt::Trie;
use crate::rlp::{self, Rlp};
use crate::u256::U256;
use std::time::Instant;

pub fn run(name: &str, iters: u64) {
    match name {
        "keccak" => bench_keccak(iters),
        "rlp" => bench_rlp(iters),
        "mpt" => bench_mpt(iters),
        "u256" => bench_u256(iters),
        "evm-add" => bench_evm_add(iters),
        "evm-keccak" => bench_evm_keccak(iters),
        "ecrecover" => bench_ecrecover(iters),
        "kzg" => bench_kzg(iters),
        "block" => bench_block(iters),
        "block-large" => bench_block_path("bench/block-large.json", iters, "block-50-transfers"),
        "block-amsterdam" => bench_block_amsterdam(iters),
        "features" => bench_workloads_on("bench/features.json", iters, crate::fork::Fork::Amsterdam),
        "workloads" => bench_workloads("bench/workloads.json", iters),
        "primitives" => {
            bench_keccak(20_000);
            bench_rlp(20_000);
            bench_mpt(1_000);
            bench_ecrecover(200);
        }
        "all" => {
            bench_keccak(iters);
            bench_rlp(iters);
            bench_mpt(iters);
            bench_u256(iters);
            bench_ecrecover(iters.min(200).max(1));
            bench_evm_add(iters);
            bench_evm_keccak(iters);
            bench_workloads("bench/workloads.json", 0);
            bench_block(iters.min(20).max(1));
        }
        other => println!("unknown bench {other}"),
    }
}

fn report(name: &str, iters: u64, nanos: u128, extra: &str) {
    let per = if iters == 0 { 0 } else { nanos / iters as u128 };
    println!("{name}: iters={iters} total_ns={nanos} ns_per_op={per} {extra}");
}

fn bench_kzg(iters: u64) {
    let commitment = hex_bytes("a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e");
    let z = hex_bytes("564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306");
    let y = hex_bytes("0000000000000000000000000000000000000000000000000000000000000002");
    let proof = hex_bytes("c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
    let mut input = Vec::new();
    let mut versioned = crate::sha256::sha256(&commitment);
    versioned[0] = 0x01;
    input.extend_from_slice(&versioned);
    input.extend_from_slice(&z);
    input.extend_from_slice(&y);
    input.extend_from_slice(&commitment);
    input.extend_from_slice(&proof);
    if crate::bls12::kzg_point_evaluation(&input).is_err() {
        println!("kzg: invalid fixture");
        return;
    }
    let start = Instant::now();
    let mut ok = 0u64;
    for _ in 0..iters {
        if crate::bls12::kzg_point_evaluation(&input).is_ok() {
            ok += 1;
        }
    }
    let nanos = start.elapsed().as_nanos();
    report("kzg", iters, nanos, &format!("ok={ok}"));
}

fn hex_bytes(text: &str) -> Vec<u8> {
    crate::hex::decode(text).unwrap()
}

fn bench_keccak(iters: u64) {
    let data = vec![0x5au8; 1024];
    let start = Instant::now();
    let mut acc = 0u8;
    for _ in 0..iters {
        let h = keccak256(&data);
        acc ^= h[0];
    }
    let nanos = start.elapsed().as_nanos();
    let mb = (iters as f64) * 1024.0 / (nanos as f64 / 1e9) / 1e6;
    report("keccak-256-1k", iters, nanos, &format!("MB_s={mb:.2} acc={acc}"));
}

fn bench_rlp(iters: u64) {
    let item = Rlp::List(vec![
        Rlp::from_u64(1),
        Rlp::Bytes(vec![0x11; 32]),
        Rlp::Bytes(vec![0x22; 64]),
        Rlp::from_u256(U256::from_u64(123456789)),
    ]);
    let encoded = rlp::encode(&item);
    let start = Instant::now();
    let mut acc = 0usize;
    for _ in 0..iters {
        let e = rlp::encode(&item);
        let d = rlp::decode(&e).unwrap();
        acc ^= e.len();
        let _ = d;
    }
    let nanos = start.elapsed().as_nanos();
    let mb = (iters as f64) * encoded.len() as f64 / (nanos as f64 / 1e9) / 1e6;
    report("rlp-encode-decode", iters, nanos, &format!("MB_s={mb:.2} acc={acc}"));
}

fn bench_mpt(n: u64) {
    let start = Instant::now();
    let mut trie = Trie::new();
    for i in 0..n {
        let key = U256::from_u64(i).to_be_bytes();
        let val = rlp::encode(&Rlp::from_u64(i + 1));
        trie.insert(&key, &val);
    }
    let root = trie.root_hash();
    let nanos = start.elapsed().as_nanos();
    report(
        "mpt-insert-root",
        n,
        nanos,
        &format!("root={}", crate::hex::encode(&root)),
    );
}

fn bench_u256(iters: u64) {
    let mut a = U256::from_u64(0x123456789);
    let b = U256::from_u64(0x11111111);
    let start = Instant::now();
    for _ in 0..iters {
        a = a.wrapping_mul(b).wrapping_add(U256::ONE);
    }
    let nanos = start.elapsed().as_nanos();
    report("u256-mul-add", iters, nanos, &format!("acc={}", a.low_u64()));
}

fn bench_evm_add(iters: u64) {
    // loop: PUSH1 1 PUSH1 1 ADD POP ... approximated by repeated CALL of add program
    let mut state = crate::state::State::new();
    let mut code = Vec::new();
    for _ in 0..100 {
        code.extend_from_slice(&[0x60, 0x01, 0x60, 0x01, 0x01, 0x50]);
    }
    code.push(0x00);
    let addr = [0x44u8; 20];
    state.get_mut_or_create(addr).code = code;
    let start = Instant::now();
    let mut gas_total = 0u64;
    for _ in 0..iters {
        let mut interp = crate::evm::Interpreter::new(
            &mut state,
            crate::tests_block(),
            crate::evm::TxEnv {
                origin: [0x22u8; 20],
                gas_price: U256::ONE,
                blob_hashes: Vec::new(),
                authorizations: Vec::new(),
            },
        );
        interp.begin();
        let result = interp.call_message([0x22u8; 20], Some(addr), U256::ZERO, Vec::new(), 1_000_000, false, None);
        gas_total += result.gas_used;
    }
    let nanos = start.elapsed().as_nanos();
    let secs = nanos as f64 / 1e9;
    let mgas = (gas_total as f64) / secs / 1e6;
    report("evm-add-loop", iters, nanos, &format!("Mgas_s={mgas:.3} gas={gas_total}"));
}

fn bench_evm_keccak(iters: u64) {
    let mut state = crate::state::State::new();
    // KECCAK of 32 zero bytes, repeated
    let mut code = Vec::new();
    for _ in 0..20 {
        code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0x20, 0x50]);
    }
    code.push(0x00);
    let addr = [0x55u8; 20];
    state.get_mut_or_create(addr).code = code;
    let start = Instant::now();
    let mut gas_total = 0u64;
    for _ in 0..iters {
        let mut interp = crate::evm::Interpreter::new(
            &mut state,
            crate::tests_block(),
            crate::evm::TxEnv {
                origin: [0x22u8; 20],
                gas_price: U256::ONE,
                blob_hashes: Vec::new(),
                authorizations: Vec::new(),
            },
        );
        interp.begin();
        let result = interp.call_message([0x22u8; 20], Some(addr), U256::ZERO, Vec::new(), 1_000_000, false, None);
        gas_total += result.gas_used;
    }
    let nanos = start.elapsed().as_nanos();
    let secs = nanos as f64 / 1e9;
    let mgas = (gas_total as f64) / secs / 1e6;
    report("evm-keccak-loop", iters, nanos, &format!("Mgas_s={mgas:.3} gas={gas_total}"));
}

fn bench_ecrecover(iters: u64) {
    let secret = U256::from_u64(0x1234_5678_9abc_def0);
    let msg = keccak256(b"rattle-eth-bench");
    let (recid, r, s) = crate::secp256k1::sign(&msg, secret);
    let start = Instant::now();
    let mut acc = 0u8;
    for _ in 0..iters {
        let addr = crate::secp256k1::ecrecover(&msg, recid, r, s).expect("recover");
        acc ^= addr[0];
    }
    let nanos = start.elapsed().as_nanos();
    let ops = (iters as f64) / (nanos as f64 / 1e9);
    report("ecrecover", iters, nanos, &format!("ops_s={ops:.2} acc={acc}"));
}

fn bench_workloads(path: &str, override_iters: u64) {
    bench_workloads_on(path, override_iters, crate::fork::Fork::Cancun);
}

fn bench_workloads_on(path: &str, override_iters: u64, fork: crate::fork::Fork) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| String::from("{\"evm\":[]}"));
    let json = crate::json::parse(&text).expect("workloads json");
    let Some(items) = json.get("evm").and_then(|v| v.as_array()) else {
        println!("workloads missing evm array");
        return;
    };
    for item in items {
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("unnamed");
        let code = crate::hex::decode(item.get("code").and_then(|v| v.as_str()).unwrap_or("")).unwrap_or_default();
        let gas = item
            .get("gas")
            .and_then(|v| match v {
                crate::json::Json::Number(n) => n.parse::<u64>().ok(),
                _ => None,
            })
            .unwrap_or(1_000_000);
        let mut iters = item
            .get("iters")
            .and_then(|v| match v {
                crate::json::Json::Number(n) => n.parse::<u64>().ok(),
                _ => None,
            })
            .unwrap_or(100);
        if override_iters > 0 {
            iters = override_iters;
        }
        bench_one_workload(name, item, &code, gas, iters, fork);
    }
}

fn bench_one_workload(
    name: &str,
    item: &crate::json::Json,
    code: &[u8],
    gas: u64,
    iters: u64,
    fork: crate::fork::Fork,
) {
    let caller = [0x22u8; 20];
    let target = [0x44u8; 20];
    let start = Instant::now();
    let mut nanos_exec = 0u128;
    let mut gas_total = 0u64;
    for _ in 0..iters {
        let mut state = crate::state::State::new();
        {
            let acc = state.get_mut_or_create(caller);
            acc.balance = U256::from_u64(1_000_000_000);
            acc.nonce = 1;
        }
        {
            let acc = state.get_mut_or_create(target);
            acc.code = code.to_vec();
            acc.nonce = 1;
            acc.balance = U256::from_u64(1_000_000_000_000);
            if let Some(bal) = item.get("balance").and_then(|v| v.as_str()) {
                acc.balance = parse_hex_u256(bal);
            }
            if let Some(storage) = item.get("storage").and_then(|v| v.as_object()) {
                for (slot, val) in storage {
                    let key = parse_hex_u256(slot).to_be_bytes();
                    let value = parse_hex_u256(val.as_str().unwrap_or("0"));
                    acc.storage.insert(key, value);
                }
            }
        }
        if let Some(callee_hex) = item.get("callee").and_then(|v| v.as_str()) {
            let callee = [0x55u8; 20];
            let acc = state.get_mut_or_create(callee);
            acc.code = crate::hex::decode(callee_hex).unwrap_or_default();
            acc.nonce = 1;
        }
        let call_start = Instant::now();
        let mut block = crate::tests_block();
        block.fork = fork;
        let data = item
            .get("data")
            .and_then(|v| v.as_str())
            .map(|s| crate::hex::decode(s).unwrap_or_default())
            .unwrap_or_default();
        let mut interp = crate::evm::Interpreter::new(
            &mut state,
            block,
            crate::evm::TxEnv {
                origin: caller,
                gas_price: U256::ONE,
                blob_hashes: Vec::new(),
                authorizations: Vec::new(),
            },
        );
        interp.begin();
        let mut intrinsic = 0u64;
        let mut floor = 0u64;
        if fork.is_amsterdam() {
            // Match the transaction gas the reference clients report: the
            // Amsterdam call intrinsic plus the execution gas of the call,
            // raised to the EIP-7976 calldata floor when that floor is higher.
            let mut zeros = 0u64;
            for &b in &data {
                if b == 0 {
                    zeros += 1;
                }
            }
            let tokens = zeros + 4 * (data.len() as u64 - zeros);
            intrinsic = 15_000 + tokens * 4;
            floor = 15_000 + (data.len() as u64) * 64;
        }
        let result = interp.call_message(caller, Some(target), U256::ZERO, data, gas, false, None);
        nanos_exec += call_start.elapsed().as_nanos();
        let mut charged = result.gas_used + intrinsic;
        if charged < floor {
            charged = floor;
        }
        gas_total += charged;
    }
    let nanos = nanos_exec;
    let _ = start;
    let secs = nanos as f64 / 1e9;
    let mgas = (gas_total as f64) / secs / 1e6;
    report(
        &format!("evm-{name}"),
        iters,
        nanos,
        &format!("Mgas_s={mgas:.3} gas={gas_total}"),
    );
}

fn bench_block(blocks: u64) {
    bench_block_path("bench/block.json", blocks, "block-8-transfers");
}

fn bench_block_amsterdam(blocks: u64) {
    if std::fs::read_to_string("bench/block-amsterdam.json").is_err() {
        write_amsterdam_block_fixture("bench/block-amsterdam.json").expect("amsterdam block fixture");
    }
    bench_block_path_fork(
        "bench/block-amsterdam.json",
        blocks,
        "block-8-amsterdam",
        crate::fork::Fork::Amsterdam,
    );
}

fn bench_block_path(path: &str, blocks: u64, label: &str) {
    bench_block_path_fork(path, blocks, label, crate::fork::Fork::Cancun);
}

fn bench_block_path_fork(path: &str, blocks: u64, label: &str, fork: crate::fork::Fork) {
    if std::fs::read_to_string(path).is_err() {
        if path.ends_with("block-large.json") {
            write_large_block_fixture(path).expect("large block fixture");
        } else {
            write_block_fixture(path).expect("block fixture");
        }
    }
    let text = std::fs::read_to_string(path).expect("block fixture");
    let json = crate::json::parse(&text).expect("block json");
    let pre = json.get("pre").expect("pre");
    let header_j = json.get("header").expect("header");
    let mut raws = Vec::new();
    if let Some(txs) = json.get("txs").and_then(|v| v.as_array()) {
        for tx in txs {
            raws.push(crate::hex::decode(tx.as_str().unwrap_or("")).expect("tx"));
        }
    }
    let mut header = header_from_fixture(header_j);
    header.fork = fork;
    if fork.is_amsterdam() {
        header.blob_max = 21;
        header.blob_target = 14;
        header.blob_fraction = 11_684_671;
        header.requests_hash = Some([0u8; 32]);
        header.block_access_list_hash = Some([0u8; 32]);
        header.slot_number = Some(0);
    }
    let mut nanos = 0u128;
    let mut last = [0u8; 32];
    let mut gas_total = 0u64;
    let mut block_gas_total = 0u64;
    for _ in 0..blocks {
        let mut state = load_pre_fixture(pre);
        if fork.is_amsterdam() {
            load_amsterdam_system(&mut state);
        }
        let start = Instant::now();
        let result = crate::stf::execute_block(&mut state, &header, &raws, [0u8; 32]).expect("block");
        nanos += start.elapsed().as_nanos();
        last = result.state_root;
        // Receipt gas is the quantity Geth and revm report for the same block.
        // Amsterdam header gas is max(execution, state) and is printed separately.
        let receipt_gas = result
            .receipts
            .last()
            .map(|receipt| receipt.cumulative_gas_used)
            .unwrap_or(result.gas_used);
        gas_total += receipt_gas;
        block_gas_total += result.gas_used;
    }
    let secs = nanos as f64 / 1e9;
    let mgas = (gas_total as f64) / secs / 1e6;
    report(
        label,
        blocks,
        nanos,
        &format!(
            "Mgas_s={mgas:.3} gas={gas_total} block_gas={block_gas_total} root={}",
            crate::hex::encode(&last)
        ),
    );
}

pub fn write_large_block_fixture(path: &str) -> Result<(), String> {
    let secret = U256::from_u64(0x1111_2222_3333_4444);
    let hash = keccak256(b"sender");
    let (recid, r, s) = crate::secp256k1::sign(&hash, secret);
    let sender = crate::secp256k1::ecrecover(&hash, recid, r, s).ok_or_else(|| String::from("sender"))?;
    let mut txs = String::new();
    for nonce in 0..50u64 {
        let to = if nonce % 2 == 0 { [0x66u8; 20] } else { [0x77u8; 20] };
        let raw = crate::sign_legacy(
            nonce,
            U256::from_u64(2),
            21_000,
            Some(to),
            U256::from_u64(1),
            &[],
            secret,
        );
        if nonce > 0 {
            txs.push(',');
        }
        txs.push_str(&format!("\"0x{}\"", crate::hex::encode(&raw)));
    }
    let body = format!(
        "{{\n  \"sender\": \"0x{}\",\n  \"pre\": {{\n    \"0x{}\": {{ \"nonce\": \"0x0\", \"balance\": \"0x3b9aca00\", \"code\": \"0x\", \"storage\": {{}} }}\n  }},\n  \"header\": {{\n    \"coinbase\": \"0xcececececececececececececececececececece\",\n    \"number\": \"0x1\",\n    \"gasLimit\": \"0x1c9c380\",\n    \"timestamp\": \"0x1\",\n    \"baseFee\": \"0x1\",\n    \"currentCoinbase\": \"0xcececececececececececececececececececece\",\n    \"currentNumber\": \"0x1\",\n    \"currentGasLimit\": \"0x1c9c380\",\n    \"currentTimestamp\": \"0x1\",\n    \"currentBaseFee\": \"0x1\"\n  }},\n  \"txs\": [{}]\n}}\n",
        crate::hex::encode(&sender),
        crate::hex::encode(&sender),
        txs
    );
    std::fs::write(path, body).map_err(|e| format!("{e}"))
}

pub fn write_amsterdam_block_fixture(path: &str) -> Result<(), String> {
    // A transfer to a new account pays NEW_ACCOUNT state gas, so the Cancun
    // 21,000 gas limit cannot fund the Amsterdam transfer.
    write_transfer_fixture(path, 250_000)
}

pub fn write_block_fixture(path: &str) -> Result<(), String> {
    write_transfer_fixture(path, 21_000)
}

fn write_transfer_fixture(path: &str, gas_limit: u64) -> Result<(), String> {
    let secret = U256::from_u64(0x1111_2222_3333_4444);
    let hash = keccak256(b"sender");
    let (recid, r, s) = crate::secp256k1::sign(&hash, secret);
    let sender = crate::secp256k1::ecrecover(&hash, recid, r, s).ok_or_else(|| String::from("sender"))?;
    let mut txs = String::new();
    for nonce in 0..8u64 {
        let raw = crate::sign_legacy(
            nonce,
            U256::from_u64(2),
            gas_limit,
            Some([0x66u8; 20]),
            U256::from_u64(1),
            &[],
            secret,
        );
        if nonce > 0 {
            txs.push(',');
        }
        txs.push_str(&format!("\"0x{}\"", crate::hex::encode(&raw)));
    }
    let body = format!(
        "{{\n  \"sender\": \"0x{}\",\n  \"pre\": {{\n    \"0x{}\": {{ \"nonce\": \"0x0\", \"balance\": \"0x3b9aca00\", \"code\": \"0x\", \"storage\": {{}} }}\n  }},\n  \"header\": {{\n    \"coinbase\": \"0xcececececececececececececececececececece\",\n    \"number\": \"0x1\",\n    \"gasLimit\": \"0x1c9c380\",\n    \"timestamp\": \"0x1\",\n    \"baseFee\": \"0x1\",\n    \"currentCoinbase\": \"0xcececececececececececececececececececece\",\n    \"currentNumber\": \"0x1\",\n    \"currentGasLimit\": \"0x1c9c380\",\n    \"currentTimestamp\": \"0x1\",\n    \"currentBaseFee\": \"0x1\"\n  }},\n  \"txs\": [{}]\n}}\n",
        crate::hex::encode(&sender),
        crate::hex::encode(&sender),
        txs
    );
    std::fs::write(path, body).map_err(|e| format!("{e}"))
}

fn header_from_fixture(env: &crate::json::Json) -> crate::block::Header {
    let coinbase = env
        .get("coinbase")
        .and_then(|v| v.as_str())
        .unwrap_or("0xcececececececececececececececececececece");
    crate::block::Header {
        parent_hash: [0u8; 32],
        ommers_hash: crate::mpt::EMPTY_ROOT,
        beneficiary: crate::hex::decode_fixed::<20>(coinbase).unwrap_or([0xce; 20]),
        state_root: [0u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [0u8; 32],
        logs_bloom: [0u8; 256],
        difficulty: U256::ZERO,
        number: 1,
        gas_limit: 30_000_000,
        gas_used: 0,
        timestamp: 1,
        extra_data: Vec::new(),
        mix_hash: [0u8; 32],
        nonce: [0u8; 8],
        base_fee: Some(U256::ONE),
        withdrawals_root: None,
        blob_gas_used: None,
        excess_blob_gas: None,
        parent_beacon_block_root: None,
        requests_hash: None,
        block_access_list_hash: None,
        slot_number: None,
        block_hashes: Vec::new(),
        fork: crate::fork::Fork::Cancun,
        chain_id: 1,
        blob_max: 6,
        blob_target: 3,
        blob_fraction: 3_338_477,
    }
}

fn load_amsterdam_system(state: &mut crate::state::State) {
    let text = std::fs::read_to_string("bench/amsterdam-system.json").expect("amsterdam system contracts");
    let json = crate::json::parse(&text).expect("amsterdam system json");
    let Some(fields) = json.as_object() else {
        return;
    };
    for (addr_s, acc) in fields {
        let addr = crate::hex::decode_fixed::<20>(addr_s).expect("system addr");
        let account = state.get_mut_or_create(addr);
        account.nonce = 1;
        if let Some(code) = acc.get("code").and_then(|v| v.as_str()) {
            account.code = crate::hex::decode(code).unwrap_or_default();
        }
    }
}

fn load_pre_fixture(pre: &crate::json::Json) -> crate::state::State {
    let mut state = crate::state::State::new();
    if let Some(fields) = pre.as_object() {
        for (addr_s, acc) in fields {
            let addr = crate::hex::decode_fixed::<20>(addr_s).expect("addr");
            let account = state.get_mut_or_create(addr);
            if let Some(b) = acc.get("balance").and_then(|v| v.as_str()) {
                account.balance = parse_hex_u256(b);
            }
            if let Some(n) = acc.get("nonce").and_then(|v| v.as_str()) {
                let t = n.strip_prefix("0x").unwrap_or(n);
                account.nonce = u64::from_str_radix(t, 16).unwrap_or(0);
            }
        }
    }
    state
}

fn parse_hex_u256(s: &str) -> U256 {
    crate::u256::u256_from_hex(s).unwrap_or(U256::ZERO)
}
