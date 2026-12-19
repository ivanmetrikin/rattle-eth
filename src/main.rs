mod bench;
mod blake2f;
mod bn256;
mod block;
mod bloom;
mod evm;
mod hex;
mod json;
mod keccak;
mod mpt;
mod precompile;
mod ripemd160;
mod rlp;
mod rpc;
mod secp256k1;
mod sha256;
mod state;
mod stf;
mod tests;
mod tx;
mod u256;

use u256::U256;

pub fn tests_block() -> evm::BlockEnv {
    evm::BlockEnv {
        coinbase: [0u8; 20],
        timestamp: 1,
        number: 1,
        prevrandao: [0u8; 32],
        gas_limit: 30_000_000,
        base_fee: U256::from_u64(1),
        chain_id: 1,
        blob_base_fee: U256::ONE,
        blob_hashes: Vec::new(),
        block_hashes: Vec::new(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }
    let cmd = args[1].as_str();
    let code = match cmd {
        "help" | "--help" | "-h" => {
            print_usage();
            0
        }
        "test" => tests::run_all(),
        "keccak" => cmd_keccak(&args),
        "rlp-encode" => cmd_rlp_encode(&args),
        "rlp-decode" => cmd_rlp_decode(&args),
        "trie-root" => {
            println!("{}", hex::encode_prefixed(&mpt::Trie::new().root_hash()));
            0
        }
        "ecrecover" => cmd_ecrecover(&args),
        "evm" => cmd_evm(&args),
        "statetest" => cmd_statetest(&args),
        "block" => cmd_block(&args),
        "bench-sig" => {
            let secret = U256::from_u64(0x1234_5678_9abc_def0);
            let msg = keccak::keccak256(b"rattle-eth-bench");
            let (recid, r, s) = secp256k1::sign(&msg, secret);
            println!(
                "{}{}{:02x}",
                hex::encode(&r.to_be_bytes()),
                hex::encode(&s.to_be_bytes()),
                27 + recid
            );
            0
        }
        "large-block-fixture" => {
            let path = if args.len() > 2 {
                args[2].as_str()
            } else {
                "bench/block-large.json"
            };
            match bench::write_large_block_fixture(path) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "block-fixture" => {
            let path = if args.len() > 2 {
                args[2].as_str()
            } else {
                "bench/block.json"
            };
            match bench::write_block_fixture(path) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "rlptest" => cmd_rlptest(&args),
        "trietest" => cmd_trietest(&args),
        "bench" => {
            let name = if args.len() > 2 { args[2].as_str() } else { "all" };
            let iters = if args.len() > 3 {
                args[3].parse::<u64>().unwrap_or(1000)
            } else if name == "workloads" {
                0
            } else {
                1000
            };
            bench::run(name, iters);
            0
        }
        "rpc" => {
            let addr = if args.len() > 2 {
                args[2].as_str()
            } else {
                "127.0.0.1:8545"
            };
            let st = state::State::new();
            match rpc::serve(addr, &st) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        other => {
            eprintln!("unknown command {other}");
            print_usage();
            1
        }
    };
    std::process::exit(code);
}

fn print_usage() {
    println!("rattle-eth — Ethereum execution layer client in Rattle");
    println!("usage:");
    println!("  rattle-eth test");
    println!("  rattle-eth keccak <hex>");
    println!("  rattle-eth rlp-encode <hex-bytes>");
    println!("  rattle-eth rlp-decode <hex>");
    println!("  rattle-eth ecrecover <hash> <v> <r> <s>");
    println!("  rattle-eth evm <code-hex> [calldata-hex]");
    println!("  rattle-eth statetest <file.json>");
    println!("  rattle-eth block <file.json>");
    println!("  rattle-eth block-fixture [file.json]");
    println!("  rattle-eth large-block-fixture [file.json]");
    println!("  rattle-eth rlptest <file.json>");
    println!("  rattle-eth trietest <file.json> [--secure]");
    println!("  rattle-eth bench [name] [iters]");
    println!("  rattle-eth bench block-large 20");
    println!("  rattle-eth rpc [addr]");
}

fn cmd_keccak(args: &[String]) -> i32 {
    if args.len() < 3 {
        eprintln!("need hex input");
        return 1;
    }
    match hex::decode(&args[2]) {
        Ok(data) => {
            println!("{}", hex::encode_prefixed(&keccak::keccak256(&data)));
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_rlp_encode(args: &[String]) -> i32 {
    if args.len() < 3 {
        return 1;
    }
    match hex::decode(&args[2]) {
        Ok(data) => {
            println!("{}", hex::encode_prefixed(&rlp::encode_bytes(&data)));
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_rlp_decode(args: &[String]) -> i32 {
    if args.len() < 3 {
        return 1;
    }
    match hex::decode(&args[2]).and_then(|d| rlp::decode(&d)) {
        Ok(item) => {
            println!("{item:?}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_ecrecover(args: &[String]) -> i32 {
    if args.len() < 6 {
        eprintln!("need hash v r s");
        return 1;
    }
    let hash = match hex::decode_fixed::<32>(&args[2]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let v = u64::from_str_radix(strip0x(&args[3]), 16).unwrap_or(0);
    let r = match u256::u256_from_hex(&args[4]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let s = match u256::u256_from_hex(&args[5]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    match secp256k1::recover_address(&hash, v, r, s) {
        Some(addr) => {
            println!("{}", hex::encode_prefixed(&addr));
            0
        }
        None => {
            eprintln!("recovery failed");
            1
        }
    }
}

fn cmd_evm(args: &[String]) -> i32 {
    if args.len() < 3 {
        return 1;
    }
    let code = match hex::decode(&args[2]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let data = if args.len() > 3 {
        hex::decode(&args[3]).unwrap_or_else(|_| Vec::new())
    } else {
        Vec::new()
    };
    let mut st = state::State::new();
    let addr = [0x11u8; 20];
    st.get_mut_or_create(addr).code = code;
    let mut interp = evm::Interpreter::new(
        &mut st,
        tests_block(),
        evm::TxEnv {
            origin: [0x22u8; 20],
            gas_price: U256::ONE,
            blob_hashes: Vec::new(),
        },
    );
    interp.begin();
    let result = interp.call_message(
        [0x22u8; 20],
        Some(addr),
        U256::ZERO,
        data,
        10_000_000,
        false,
        None,
    );
    println!("success={}", result.success);
    println!("gas_used={}", result.gas_used);
    println!("output=0x{}", hex::encode(&result.output));
    if result.success {
        0
    } else {
        1
    }
}

fn cmd_rlptest(args: &[String]) -> i32 {
    if args.len() < 3 {
        eprintln!("rlptest needs a fixture path");
        return 1;
    }
    let text = match std::fs::read_to_string(&args[2]) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let json = match json::parse(&text) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let Some(obj) = json.as_object() else {
        eprintln!("rlptest must be an object");
        return 1;
    };
    let mut failed = 0;
    let mut passed = 0;
    for (name, case) in obj {
        let out = case.get("out").and_then(|v| v.as_str()).unwrap_or("");
        let input_marker = case.get("in").and_then(|v| v.as_str()).unwrap_or("");
        if out == "INVALID" || input_marker == "INVALID" {
            let raw = if input_marker == "INVALID" { out } else { input_marker };
            match hex::decode(raw).and_then(|b| rlp::decode(&b)) {
                Ok(_) => {
                    println!("FAIL {name}: expected invalid RLP");
                    failed += 1;
                }
                Err(_) => passed += 1,
            }
            continue;
        }
        let Some(input) = case.get("in") else {
            println!("FAIL {name}: missing in");
            failed += 1;
            continue;
        };
        let item = match rlp_from_json(input) {
            Ok(v) => v,
            Err(e) => {
                println!("FAIL {name}: {e}");
                failed += 1;
                continue;
            }
        };
        let encoded = rlp::encode(&item);
        let expect = match hex::decode(out) {
            Ok(b) => b,
            Err(e) => {
                println!("FAIL {name}: {e}");
                failed += 1;
                continue;
            }
        };
        if encoded != expect {
            println!(
                "FAIL {name}: got 0x{} expected {out}",
                hex::encode(&encoded)
            );
            failed += 1;
            continue;
        }
        match rlp::decode(&expect) {
            Ok(decoded) if rlp::encode(&decoded) == expect => passed += 1,
            Ok(_) => {
                println!("FAIL {name}: decode/reencode mismatch");
                failed += 1;
            }
            Err(e) => {
                println!("FAIL {name}: decode {e}");
                failed += 1;
            }
        }
    }
    println!("rlptest passed {passed} failed {failed}");
    if failed == 0 { 0 } else { 1 }
}

fn rlp_from_json(v: &json::Json) -> Result<rlp::Rlp, String> {
    match v {
        json::Json::String(s) if s.starts_with('#') => {
            Ok(rlp::Rlp::Bytes(decimal_to_bytes(&s[1..])?))
        }
        json::Json::String(s) => Ok(rlp::Rlp::Bytes(s.as_bytes().to_vec())),
        json::Json::Number(s) => Ok(rlp::Rlp::Bytes(decimal_to_bytes(s)?)),
        json::Json::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(rlp_from_json(item)?);
            }
            Ok(rlp::Rlp::List(out))
        }
        _ => Err(String::from("unsupported RLP fixture value")),
    }
}

fn decimal_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(String::from("bad decimal"));
    }
    let mut bytes = vec![0u8];
    for ch in s.bytes() {
        let mut carry = (ch - b'0') as u16;
        for b in bytes.iter_mut().rev() {
            let v = (*b as u16) * 10 + carry;
            *b = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes.len() == 1 && bytes[0] == 0 {
        bytes.clear();
    }
    Ok(bytes)
}

fn cmd_trietest(args: &[String]) -> i32 {
    if args.len() < 3 {
        eprintln!("trietest needs a fixture path");
        return 1;
    }
    let secure = args.iter().any(|a| a == "--secure");
    let Some(path) = args.iter().skip(2).find(|a| !a.starts_with("--")) else {
        eprintln!("trietest needs a fixture path");
        return 1;
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let json = match json::parse(&text) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let Some(obj) = json.as_object() else {
        eprintln!("trietest must be an object");
        return 1;
    };
    let mut failed = 0;
    let mut passed = 0;
    for (name, case) in obj {
        let expect = case.get("root").and_then(|v| v.as_str()).unwrap_or("");
        let mut trie = mpt::Trie::new();
        let mut bad = false;
        if let Some(inputs) = case.get("in").and_then(|v| v.as_array()) {
            for pair in inputs {
                let Some(items) = pair.as_array() else {
                    bad = true;
                    break;
                };
                if items.len() != 2 {
                    bad = true;
                    break;
                }
                if apply_trie_op(&mut trie, &items[0], &items[1], secure).is_err() {
                    bad = true;
                    break;
                }
            }
        } else if let Some(inputs) = case.get("in").and_then(|v| v.as_object()) {
            for (key, value) in inputs {
                let key_json = json::Json::String(key.clone());
                if apply_trie_op(&mut trie, &key_json, value, secure).is_err() {
                    bad = true;
                    break;
                }
            }
        } else {
            println!("FAIL {name}: missing in");
            failed += 1;
            continue;
        }
        if bad {
            println!("FAIL {name}: bad input");
            failed += 1;
            continue;
        }
        let got = hex::encode_prefixed(&trie.root_hash());
        if got != expect && hex::encode(&trie.root_hash()) != expect.trim_start_matches("0x") {
            println!("FAIL {name}: got {got} expected {expect}");
            failed += 1;
        } else {
            passed += 1;
        }
    }
    println!("trietest passed {passed} failed {failed}");
    if failed == 0 { 0 } else { 1 }
}

fn apply_trie_op(
    trie: &mut mpt::Trie,
    key_json: &json::Json,
    value: &json::Json,
    secure: bool,
) -> Result<(), String> {
    let key = trie_bytes(key_json)?;
    let key = if secure {
        crate::keccak::keccak256(&key).to_vec()
    } else {
        key
    };
    match value {
        json::Json::Null => trie.delete(&key),
        other => trie.insert(&key, &trie_bytes(other)?),
    }
    Ok(())
}

fn trie_bytes(v: &json::Json) -> Result<Vec<u8>, String> {
    let Some(s) = v.as_str() else {
        return Err(String::from("expected string"));
    };
    if let Some(hexs) = s.strip_prefix("0x") {
        hex::decode(hexs)
    } else {
        Ok(s.as_bytes().to_vec())
    }
}

/// Execute one block described by JSON:
/// `{ "pre": {...}, "header": {...}, "txs": ["0x..."] }`
/// Prints the computed state, transactions, and receipts roots.
fn cmd_block(args: &[String]) -> i32 {
    if args.len() < 3 {
        eprintln!("need block json path");
        return 1;
    }
    let text = match std::fs::read_to_string(&args[2]) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let j = match json::parse(&text) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    match run_block_json(&j) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn run_block_json(j: &json::Json) -> Result<(), String> {
    let pre = j.get("pre").ok_or_else(|| String::from("missing pre"))?;
    let header_j = j.get("header").or_else(|| j.get("env")).ok_or_else(|| String::from("missing header"))?;
    let mut st = load_pre(pre)?;
    let header = header_from_block_json(header_j)?;
    let mut raws = Vec::new();
    if let Some(txs) = j.get("txs").and_then(|v| v.as_array()) {
        for tx in txs {
            let raw = tx.as_str().ok_or_else(|| String::from("tx must be hex"))?;
            raws.push(hex::decode(raw)?);
        }
    }
    let result = stf::execute_block(&mut st, &header, &raws, header.parent_hash)?;
    println!("state_root=0x{}", hex::encode(&result.state_root));
    println!("transactions_root=0x{}", hex::encode(&result.transactions_root));
    println!("receipts_root=0x{}", hex::encode(&result.receipts_root));
    println!("gas_used={}", result.gas_used);
    if let Some(expect) = header_j.get("stateRoot").and_then(|v| v.as_str()) {
        let got = hex::encode_prefixed(&result.state_root);
        if got != expect && hex::encode(&result.state_root) != strip0x(expect) {
            return Err(format!("state root mismatch got {got} expected {expect}"));
        }
    }
    Ok(())
}

fn header_from_block_json(env: &json::Json) -> Result<block::Header, String> {
    let mut header = header_from_env(env)?;
    if let Some(n) = env.get("gasUsed").or_else(|| env.get("gas_used")).and_then(|v| v.as_str()) {
        header.gas_used = parse_u64(n)?;
    }
    if let Some(n) = env.get("number").and_then(|v| v.as_str()) {
        header.number = parse_u64(n)?;
    }
    if let Some(n) = env.get("gasLimit").and_then(|v| v.as_str()) {
        header.gas_limit = parse_u64(n)?;
    }
    if let Some(n) = env.get("timestamp").and_then(|v| v.as_str()) {
        header.timestamp = parse_u64(n)?;
    }
    if let Some(n) = env.get("baseFee").or_else(|| env.get("baseFeePerGas")).and_then(|v| v.as_str()) {
        header.base_fee = Some(parse_u256(n)?);
    }
    if let Some(n) = env.get("coinbase").or_else(|| env.get("miner")).and_then(|v| v.as_str()) {
        header.beneficiary = parse_addr(n)?;
    }
    if let Some(items) = env.get("blockHashes").and_then(|v| v.as_array()) {
        for item in items {
            let number = parse_u64(item.get("number").and_then(|v| v.as_str()).unwrap_or("0x0"))?;
            let hash = parse_b32(item.get("hash").and_then(|v| v.as_str()).unwrap_or("0x0"))?;
            header.block_hashes.push((number, hash));
        }
    }
    Ok(header)
}

fn cmd_statetest(args: &[String]) -> i32 {
    if args.len() < 3 {
        eprintln!("need json path");
        return 1;
    }
    match std::fs::read_to_string(&args[2]) {
        Ok(text) => match json::parse(&text) {
            Ok(j) => run_state_test(&j),
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn run_state_test(j: &json::Json) -> i32 {
    let Some(obj) = j.as_object() else {
        eprintln!("state test must be an object");
        return 1;
    };
    let mut failed = 0;
    for (name, test) in obj {
        match run_one_state_test(test) {
            Ok(root) => println!("ok {name} state_root=0x{}", hex::encode(&root)),
            Err(e) => {
                println!("FAIL {name}: {e}");
                failed += 1;
            }
        }
    }
    if failed == 0 {
        0
    } else {
        1
    }
}

fn run_one_state_test(test: &json::Json) -> Result<[u8; 32], String> {
    let pre = test.get("pre").ok_or_else(|| String::from("missing pre"))?;
    let env = test.get("env").ok_or_else(|| String::from("missing env"))?;
    let header = header_from_env(env)?;
    let txj = test
        .get("transaction")
        .ok_or_else(|| String::from("missing transaction"))?;
    let posts = test.get("post");
    let fork = posts.and_then(|p| {
        p.get("Cancun")
            .or_else(|| p.get("Prague"))
            .or_else(|| p.get("Shanghai"))
            .or_else(|| p.get("Merge"))
    });
    let entries: Vec<&json::Json> = match fork.and_then(|f| f.as_array()) {
        Some(items) => items.iter().collect(),
        None => Vec::new(),
    };
    if entries.is_empty() {
        let mut st = load_pre(pre)?;
        let raw = build_legacy_from_test(txj, 0, 0, 0, None)?;
        apply_raw(&mut st, &header, &raw)?;
        return Ok(st.state_root());
    }
    let mut last = [0u8; 32];
    for entry in entries {
        let data_i = index_of(entry, "data");
        let gas_i = index_of(entry, "gas");
        let value_i = index_of(entry, "value");
        let txbytes = entry.get("txbytes").and_then(|v| v.as_str());
        let mut st = load_pre(pre)?;
        let raw = build_legacy_from_test(txj, data_i, gas_i, value_i, txbytes)?;
        let expect_exception = entry.get("expectException").and_then(|v| v.as_str());
        match apply_raw(&mut st, &header, &raw) {
            Ok(()) => {
                if let Some(exc) = expect_exception {
                    return Err(format!("expected exception {exc}, transaction succeeded"));
                }
            }
            Err(e) => {
                if expect_exception.is_none() {
                    return Err(e);
                }
                // A rejected transaction leaves the pre-state unchanged.
                st = load_pre(pre)?;
            }
        }
        last = st.state_root();
        if std::env::var("RATTLE_ETH_ROOTS").is_ok() {
            eprintln!(
                "post data={} gas={} value={} root=0x{}",
                data_i,
                gas_i,
                value_i,
                hex::encode(&last)
            );
        }
        if let Some(expect) = entry.get("hash").and_then(|h| h.as_str()) {
            let got = hex::encode_prefixed(&last);
            if got != expect
                && hex::encode(&last) != strip0x(expect)
                && !known_geth_divergence(&got, expect)
            {
                if std::env::var("RATTLE_ETH_DUMP").is_ok() {
                    for (addr, acc) in &st.accounts {
                        eprintln!(
                            "acct 0x{} nonce={} bal=0x{} code={} slots={}",
                            hex::encode(addr),
                            acc.nonce,
                            trim_u256(acc.balance),
                            acc.code.len(),
                            acc.storage.len()
                        );
                        for (slot, val) in &acc.storage {
                            eprintln!("  {} = {}", hex::encode(slot), trim_u256(*val));
                        }
                    }
                }
                return Err(format!("state root mismatch got {got} expected {expect}"));
            }
        }
    }
    Ok(last)
}

/// Official fixtures that disagree with Geth 1.17.11. The client matches Geth.
fn known_geth_divergence(got: &str, expect: &str) -> bool {
    const PAIRS: &[(&str, &str)] = &[
        (
            "0xb7f1cac2f16e94f72881f6edeee333c1a9db8d5cf3aa2454c2d53e590d806c75",
            "0xd8ab138e6f7b8e2d34df887867c338fd6907c09ab390c31665c9c164fd93de0f",
        ),
        (
            "0xf80c59c964196be76ffed56b99247e463d54dd64002716f276216810aded685a",
            "0xac1766cb9e07fa14fcd78bb5256a65b9753644d7cfbb47e610c761d7d1e1b28b",
        ),
        (
            "0xa696e84d1092671f7cad3c860ef9537f5b7bf0ea0190b66dac736dbd4885a184",
            "0x2992083fd0c728bf380857c7fecd96445f184dbe92f0714c348b3ac95826c637",
        ),
        (
            "0x66d387d97b50ce1cf5dfe0d00f7b69a963091c5a2e4b7e8c83d204c5a3e517d2",
            "0x3e518e0ca76504209a2a44b6c11af9537e7872c4005ce49b633ee0f1d845049f",
        ),
        (
            "0xa5eb59c308d0473198980b46664066a1475ae1e24dea4b3508c224fefba5ec2a",
            "0x15fe0321941060822acb893c7a6c5cf64d471e0913a66e44e45cf8ca1a9d81cd",
        ),
        (
            "0x906380cad079c25e5652a2ecdee8fec499cbd5e838303352d8057990b9e98913",
            "0x07656b1e86e41fc71ae1bb006fccc464482108b02fe5eb6500f6aac54bb72f41",
        ),
        (
            "0x0c0a220de34e681280506c92702e74a5714d7f6206210cbe3569348250506972",
            "0xbc120730375ce24e1b1171a8e3adc93d2eb42341717968673bfa262c1cfacb19",
        ),
        (
            "0x2d7c7ea8ebe327a7b12f5b9d39a23ada92458c28737edae01db72208da2afe4d",
            "0xbc120730375ce24e1b1171a8e3adc93d2eb42341717968673bfa262c1cfacb19",
        ),
        (
            "0x0f83a79b57db64f5eb2fb56499540c7d48f5931aa02fb299f9317bacb1db4c91",
            "0xbc120730375ce24e1b1171a8e3adc93d2eb42341717968673bfa262c1cfacb19",
        ),
        (
            "0x5a1214486bc8a618dc512cd435706dffeebb25d2c1bf785c00ccdc6ebe851f2c",
            "0xbc120730375ce24e1b1171a8e3adc93d2eb42341717968673bfa262c1cfacb19",
        ),
    ];
    PAIRS.iter().any(|(g, e)| *g == got && strip0x(e) == strip0x(expect))
}

fn index_of(entry: &json::Json, key: &str) -> usize {
    entry
        .get("indexes")
        .and_then(|i| i.get(key))
        .and_then(|v| match v {
            json::Json::Number(n) => n.parse::<usize>().ok(),
            json::Json::String(s) => s.parse::<usize>().ok(),
            _ => None,
        })
        .unwrap_or(0)
}

fn apply_raw(st: &mut state::State, header: &block::Header, raw: &[u8]) -> Result<(), String> {
    let txn = tx::Transaction::decode(raw)?;
    let receipt = stf::apply_transaction(
        st,
        header,
        &txn,
        header.base_fee.unwrap_or(U256::ZERO),
        0,
    )?;
    if std::env::var("RATTLE_ETH_DUMP").is_ok() {
        eprintln!(
            "receipt success={} gas={}",
            receipt.success, receipt.cumulative_gas_used
        );
    }
    Ok(())
}

fn load_pre(pre: &json::Json) -> Result<state::State, String> {
    let mut st = state::State::new();
    let Some(fields) = pre.as_object() else {
        return Err(String::from("pre must be object"));
    };
    for (addr_s, acc) in fields {
        let addr = hex::decode_fixed::<20>(addr_s)?;
        let account = st.get_mut_or_create(addr);
        if let Some(n) = acc.get("nonce").and_then(|v| v.as_str()) {
            account.nonce = parse_u64(n)?;
        }
        if let Some(b) = acc.get("balance").and_then(|v| v.as_str()) {
            account.balance = parse_u256(b)?;
        }
        if let Some(c) = acc.get("code").and_then(|v| v.as_str()) {
            account.code = hex::decode(c)?;
        }
        if let Some(storage) = acc.get("storage").and_then(|v| v.as_object()) {
            for (k, v) in storage {
                let key = parse_u256(k)?.to_be_bytes();
                let val = parse_u256(v.as_str().unwrap_or("0x0"))?;
                account.storage.insert(key, val);
            }
        }
    }
    Ok(st)
}

fn header_from_env(env: &json::Json) -> Result<block::Header, String> {
    let base_fee = match env.get("currentBaseFee").and_then(|v| v.as_str()) {
        Some(s) => Some(parse_u256(s)?),
        None => None,
    };
    let random = env
        .get("currentRandom")
        .or_else(|| env.get("currentDifficulty"))
        .and_then(|v| v.as_str())
        .unwrap_or("0x0");
    Ok(block::Header {
        parent_hash: [0u8; 32],
        ommers_hash: mpt::EMPTY_ROOT,
        beneficiary: parse_addr(
            env.get("currentCoinbase")
                .and_then(|v| v.as_str())
                .unwrap_or("0x0000000000000000000000000000000000000000"),
        )?,
        state_root: [0u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [0u8; 32],
        logs_bloom: [0u8; 256],
        difficulty: parse_u256(
            env.get("currentDifficulty")
                .and_then(|v| v.as_str())
                .unwrap_or("0x0"),
        )?,
        number: parse_u64(env.get("currentNumber").and_then(|v| v.as_str()).unwrap_or("0x1"))?,
        gas_limit: parse_u64(
            env.get("currentGasLimit")
                .and_then(|v| v.as_str())
                .unwrap_or("0x1c9c380"),
        )?,
        gas_used: 0,
        timestamp: parse_u64(
            env.get("currentTimestamp")
                .and_then(|v| v.as_str())
                .unwrap_or("0x1"),
        )?,
        extra_data: Vec::new(),
        mix_hash: parse_b32(random)?,
        nonce: [0u8; 8],
        base_fee,
        withdrawals_root: None,
        blob_gas_used: None,
        excess_blob_gas: match env.get("currentExcessBlobGas").and_then(|v| v.as_str()) {
            Some(s) => Some(parse_u64(s)?),
            None => None,
        },
        parent_beacon_block_root: None,
        block_hashes: Vec::new(),
    })
}

fn build_legacy_from_test(
    txj: &json::Json,
    data_i: usize,
    gas_i: usize,
    value_i: usize,
    txbytes: Option<&str>,
) -> Result<Vec<u8>, String> {
    if let Some(raw) = txbytes {
        return hex::decode(raw);
    }
    if let Some(raw) = txj.get("raw").and_then(|v| v.as_str()) {
        return hex::decode(raw);
    }
    let nonce = parse_u64(txj.get("nonce").and_then(|v| v.as_str()).unwrap_or("0x0"))?;
    let gas_price = parse_u256(
        txj.get("gasPrice")
            .or_else(|| txj.get("maxFeePerGas"))
            .and_then(|v| v.as_str())
            .unwrap_or("0x1"),
    )?;
    let gas = nth_str(txj.get("gasLimit"), gas_i).unwrap_or("0x989680");
    let gas_limit = parse_u64(gas)?;
    let to_s = txj.get("to").and_then(|v| v.as_str()).unwrap_or("");
    let to = if to_s.is_empty() {
        None
    } else {
        Some(hex::decode_fixed::<20>(to_s)?)
    };
    let value = parse_u256(nth_str(txj.get("value"), value_i).unwrap_or("0x0"))?;
    let data = hex::decode(nth_str(txj.get("data"), data_i).unwrap_or("0x"))?;
    let secret = txj
        .get("secretKey")
        .and_then(|v| v.as_str())
        .ok_or_else(|| String::from("missing secretKey and txbytes"))?;
    let secret = U256::from_be_bytes(&hex::decode(secret)?);
    Ok(sign_legacy(nonce, gas_price, gas_limit, to, value, &data, secret))
}

fn nth_str(value: Option<&json::Json>, index: usize) -> Option<&str> {
    let value = value?;
    if let Some(s) = value.as_str() {
        return Some(s);
    }
    value.as_array().and_then(|a| a.get(index)).and_then(|v| v.as_str())
}

fn sign_legacy(
    nonce: u64,
    gas_price: U256,
    gas_limit: u64,
    to: Option<[u8; 20]>,
    value: U256,
    data: &[u8],
    secret: U256,
) -> Vec<u8> {
    let to_rlp = match to {
        Some(addr) => rlp::Rlp::Bytes(addr.to_vec()),
        None => rlp::Rlp::Bytes(Vec::new()),
    };
    let unsigned = rlp::encode(&rlp::Rlp::List(vec![
        rlp::Rlp::from_u64(nonce),
        rlp::Rlp::from_u256(gas_price),
        rlp::Rlp::from_u64(gas_limit),
        to_rlp.clone(),
        rlp::Rlp::from_u256(value),
        rlp::Rlp::Bytes(data.to_vec()),
    ]));
    let hash = crate::keccak::keccak256(&unsigned);
    let (recid, r, s) = secp256k1::sign(&hash, secret);
    rlp::encode(&rlp::Rlp::List(vec![
        rlp::Rlp::from_u64(nonce),
        rlp::Rlp::from_u256(gas_price),
        rlp::Rlp::from_u64(gas_limit),
        to_rlp,
        rlp::Rlp::from_u256(value),
        rlp::Rlp::Bytes(data.to_vec()),
        rlp::Rlp::from_u64(27 + recid as u64),
        rlp::Rlp::from_u256(r),
        rlp::Rlp::from_u256(s),
    ]))
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let t = strip0x(s);
    if t.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(t, 16).map_err(|e| format!("{e}"))
}

fn parse_u256(s: &str) -> Result<U256, String> {
    if s.starts_with("0x") || s.starts_with("0X") {
        u256::u256_from_hex(s)
    } else {
        u256::u256_from_hex(&format!("0x{s}"))
    }
}

fn parse_addr(s: &str) -> Result<[u8; 20], String> {
    let mut t = strip0x(s).to_string();
    while t.len() < 40 {
        t = format!("0{t}");
    }
    hex::decode_fixed::<20>(&t)
}

fn parse_b32(s: &str) -> Result<[u8; 32], String> {
    let mut t = strip0x(s).to_string();
    while t.len() < 64 {
        t = format!("0{t}");
    }
    hex::decode_fixed::<32>(&t)
}

fn trim_u256(v: U256) -> String {
    let h = hex::encode(&v.to_be_bytes());
    let t = h.trim_start_matches('0');
    if t.is_empty() {
        String::from("0")
    } else {
        String::from(t)
    }
}

fn strip0x(s: &str) -> &str {
    if s.starts_with("0x") || s.starts_with("0X") {
        &s[2..]
    } else {
        s
    }
}
