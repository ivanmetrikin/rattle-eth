use crate::hex;
use crate::keccak::keccak256;
use crate::mpt::{self, Trie};
use crate::ripemd160::ripemd160;
use crate::rlp::{self, Rlp};
use crate::sha256::sha256;
use crate::u256::U256;

pub fn run_all() -> i32 {
    let mut failed = 0;
    failed += check("keccak empty", &hex::encode(&keccak256(b"")), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    failed += check("keccak abc", &hex::encode(&keccak256(b"abc")), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    failed += check(
        "sha256 empty",
        &hex::encode(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    failed += check(
        "sha256 abc",
        &hex::encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    failed += check(
        "ripemd160 empty",
        &hex::encode(&ripemd160(b"")),
        "9c1185a5c5e9fc54612808977ee8f548b2258d31",
    );
    failed += check(
        "ripemd160 abc",
        &hex::encode(&ripemd160(b"abc")),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
    );

    // RLP
    failed += check_bytes("rlp empty string", &rlp::encode(&Rlp::Bytes(Vec::new())), &[0x80]);
    failed += check_bytes("rlp dog", &rlp::encode(&Rlp::Bytes(b"dog".to_vec())), &[0x83, b'd', b'o', b'g']);
    failed += check_bytes(
        "rlp list cat dog",
        &rlp::encode(&Rlp::List(vec![
            Rlp::Bytes(b"cat".to_vec()),
            Rlp::Bytes(b"dog".to_vec()),
        ])),
        &[0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g'],
    );
    match rlp::decode(&[0x83, b'd', b'o', b'g']) {
        Ok(Rlp::Bytes(b)) if b == b"dog" => println!("ok rlp decode dog"),
        other => {
            println!("FAIL rlp decode dog: {other:?}");
            failed += 1;
        }
    }

    // empty trie root
    let empty = Trie::new().root_hash();
    failed += check("empty trie", &hex::encode(&empty), &hex::encode(&mpt::EMPTY_ROOT));

    let mut trie = Trie::new();
    trie.insert(b"do", b"verb");
    trie.insert(b"dog", b"puppy");
    trie.insert(b"doge", b"coin");
    trie.insert(b"horse", b"stallion");
    let root = trie.root_hash();
    failed += check(
        "wiki trie",
        &hex::encode(&root),
        "5991bb8c6514148a29db676a14ac506cd2cd5775ace63c30a4fe457715e9ac84",
    );

    // U256 arithmetic
    let a = U256::from_u64(7);
    let b = U256::from_u64(3);
    if a.wrapping_add(b) != U256::from_u64(10) {
        println!("FAIL u256 add");
        failed += 1;
    } else {
        println!("ok u256 add");
    }
    if a.wrapping_mul(b) != U256::from_u64(21) {
        println!("FAIL u256 mul");
        failed += 1;
    } else {
        println!("ok u256 mul");
    }
    if a.wrapping_div(b) != U256::from_u64(2) {
        println!("FAIL u256 div");
        failed += 1;
    } else {
        println!("ok u256 div");
    }

    // EVM: PUSH1 2 PUSH1 3 ADD STOP => 5
    failed += run_evm_add();
    failed += run_evm_keccak();
    failed += run_create_address();
    failed += run_blockhash();
    failed += run_secp_edges();

    if failed == 0 {
        println!("all tests passed");
        0
    } else {
        println!("{failed} tests failed");
        1
    }
}

fn check(name: &str, got: &str, expect: &str) -> i32 {
    if got == expect {
        println!("ok {name}");
        0
    } else {
        println!("FAIL {name}: got {got} expected {expect}");
        1
    }
}

fn check_bytes(name: &str, got: &[u8], expect: &[u8]) -> i32 {
    if got == expect {
        println!("ok {name}");
        0
    } else {
        println!(
            "FAIL {name}: got {} expected {}",
            hex::encode(got),
            hex::encode(expect)
        );
        1
    }
}

fn run_evm_add() -> i32 {
    let mut state = crate::state::State::new();
    let code = vec![0x60, 0x02, 0x60, 0x03, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    let addr = [0x11u8; 20];
    state.get_mut_or_create(addr).code = code;
    let block = dummy_block();
    let tx = crate::evm::TxEnv {
        origin: [0x22u8; 20],
        gas_price: U256::ONE,
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
    };
    let mut interp = crate::evm::Interpreter::new(&mut state, block, tx);
    interp.begin();
    let result = interp.call_message([0x22u8; 20], Some(addr), U256::ZERO, Vec::new(), 100000, false, None);
    if result.success && result.output.len() == 32 && result.output[31] == 5 {
        println!("ok evm add");
        0
    } else {
        println!(
            "FAIL evm add success={} out={}",
            result.success,
            hex::encode(&result.output)
        );
        1
    }
}

fn run_evm_keccak() -> i32 {
    let mut state = crate::state::State::new();
    // PUSH1 0 PUSH1 0 KECCAK256 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let code = vec![0x60, 0x00, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    let addr = [0x33u8; 20];
    state.get_mut_or_create(addr).code = code;
    let mut interp = crate::evm::Interpreter::new(
        &mut state,
        dummy_block(),
        crate::evm::TxEnv {
            origin: [0x22u8; 20],
            gas_price: U256::ONE,
            blob_hashes: Vec::new(),
            authorizations: Vec::new(),
        },
    );
    interp.begin();
    let result = interp.call_message([0x22u8; 20], Some(addr), U256::ZERO, Vec::new(), 100000, false, None);
    let expect = hex::encode(&keccak256(b""));
    if result.success && hex::encode(&result.output) == expect {
        println!("ok evm keccak");
        0
    } else {
        println!(
            "FAIL evm keccak success={} out={}",
            result.success,
            hex::encode(&result.output)
        );
        1
    }
}

fn run_create_address() -> i32 {
    let sender = hex::decode_fixed::<20>("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0").unwrap();
    let addr = crate::evm::create_address(&sender, 0);
    check(
        "create address nonce 0",
        &hex::encode(&addr),
        "cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d",
    )
}

fn run_secp_edges() -> i32 {
    let mut failed = 0;
    let secret = U256::from_u64(0x1234_5678_9abc_def0);
    let msg = keccak256(b"rattle-eth-bench");
    let (recid, r, s) = crate::secp256k1::sign(&msg, secret);
    let Some(addr) = crate::secp256k1::ecrecover(&msg, recid, r, s) else {
        println!("FAIL secp recover signed message");
        return 1;
    };
    if recid > 1 {
        println!("FAIL secp recid {recid}");
        failed += 1;
    } else {
        println!("ok secp v={}", 27 + recid);
    }
    let mut saw27 = recid == 0;
    let mut saw28 = recid == 1;
    let mut probe = 1u64;
    while probe < 8 && !(saw27 && saw28) {
        let (rid, rr, ss) = crate::secp256k1::sign(&msg, U256::from_u64(probe));
        if rid == 0 {
            saw27 = crate::secp256k1::ecrecover(&msg, rid, rr, ss).is_some();
        }
        if rid == 1 {
            saw28 = crate::secp256k1::ecrecover(&msg, rid, rr, ss).is_some();
        }
        probe += 1;
    }
    if saw27 && saw28 {
        println!("ok secp v=27 and v=28");
    } else {
        println!("FAIL secp missing v=27 or v=28");
        failed += 1;
    }
    let v = 27 + recid as u64;
    match crate::secp256k1::recover_address(&msg, v, r, s) {
        Some(got) if got == addr => println!("ok secp recover v={v}"),
        _ => {
            println!("FAIL secp recover v={v}");
            failed += 1;
        }
    }
    // The other recovery id must not reproduce the same key for this signature.
    let other = recid ^ 1;
    if crate::secp256k1::ecrecover(&msg, other, r, s) == Some(addr) {
        println!("FAIL secp wrong recid recovered the signer");
        failed += 1;
    } else {
        println!("ok secp wrong recid");
    }

    let n = U256::from_be_bytes(
        &hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap(),
    );
    let high_s = n.wrapping_sub(s);
    let high_recid = recid ^ 1;
    match crate::secp256k1::ecrecover(&msg, high_recid, r, high_s) {
        Some(got) if got == addr => println!("ok secp high-s"),
        _ => {
            println!("FAIL secp high-s");
            failed += 1;
        }
    }

    if crate::secp256k1::ecrecover(&msg, recid, U256::ZERO, s).is_some()
        || crate::secp256k1::ecrecover(&msg, recid, r, U256::ZERO).is_some()
    {
        println!("FAIL secp zero r/s");
        failed += 1;
    } else {
        println!("ok secp zero r/s");
    }
    if crate::secp256k1::ecrecover(&msg, recid, n, s).is_some()
        || crate::secp256k1::ecrecover(&msg, 4, r, s).is_some()
    {
        println!("FAIL secp out-of-range signature");
        failed += 1;
    } else {
        println!("ok secp out-of-range signature");
    }

    // x = 5 is not a secp256k1 x-coordinate, so recovery must fail.
    if crate::secp256k1::ecrecover(&msg, 0, U256::from_u64(5), s).is_some() {
        println!("FAIL secp point at infinity / invalid x");
        failed += 1;
    } else {
        println!("ok secp invalid curve x");
    }

    let secret_fixture = U256::from_u64(0x1111_2222_3333_4444);
    if let Some((x, y)) = crate::secp256k1::public_key(secret_fixture) {
        let mut pk = [0u8; 64];
        pk[..32].copy_from_slice(&x);
        pk[32..].copy_from_slice(&y);
        let hash = keccak256(&pk);
        let got = hex::encode(&hash[12..]);
        if got == "4408ceda6af180f0e19bb0953b8cf498c302bd13" {
            println!("ok secp public key");
        } else {
            println!("FAIL secp public key {got}");
            failed += 1;
        }
    } else {
        println!("FAIL secp public key missing");
        failed += 1;
    }
    let mut sign_fail = 0;
    for n in 1..12u64 {
        let m = keccak256(&[n as u8; 32]);
        let (rid, rr, ss) = crate::secp256k1::sign(&m, secret_fixture);
        match crate::secp256k1::ecrecover(&m, rid, rr, ss) {
            Some(got) if hex::encode(&got) == "4408ceda6af180f0e19bb0953b8cf498c302bd13" => {}
            _ => {
                sign_fail += 1;
            }
        }
    }
    if sign_fail == 0 {
        println!("ok secp sign roundtrip");
    } else {
        println!("FAIL secp sign roundtrip {sign_fail}");
        failed += 1;
    }

    let fixture = std::fs::read_to_string("bench/block.json").unwrap_or_default();
    if let Ok(json) = crate::json::parse(&fixture) {
        let expect = json
            .get("sender")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_start_matches("0x")
            .to_string();
        let mut recovered = 0;
        if let Some(txs) = json.get("txs").and_then(|v| v.as_array()) {
            for tx in txs {
                let raw = hex::decode(tx.as_str().unwrap_or("")).unwrap_or_default();
                match crate::tx::Transaction::decode(&raw).and_then(|t| t.sender()) {
                    Ok(sender) if hex::encode(&sender) == expect => recovered += 1,
                    _ => {}
                }
            }
        }
        if recovered == 8 {
            println!("ok secp block recoveries");
        } else {
            println!("FAIL secp block recoveries {recovered}");
            failed += 1;
        }
    } else {
        println!("FAIL secp block fixture");
        failed += 1;
    }
    failed
}

fn run_blockhash() -> i32 {
    let mut state = crate::state::State::new();
    // PUSH1 0 BLOCKHASH PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let code = vec![0x60, 0x00, 0x40, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    let addr = [0x33u8; 20];
    state.get_mut_or_create(addr).code = code;
    let mut block = dummy_block();
    block.block_hashes = vec![(0, [0xabu8; 32])];
    let mut interp = crate::evm::Interpreter::new(
        &mut state,
        block,
        crate::evm::TxEnv {
            origin: [0x22u8; 20],
            gas_price: U256::ONE,
            blob_hashes: Vec::new(),
            authorizations: Vec::new(),
        },
    );
    interp.begin();
    let result = interp.call_message([0x22u8; 20], Some(addr), U256::ZERO, Vec::new(), 100000, false, None);
    let expect = "ab".repeat(32);
    if result.success && hex::encode(&result.output) == expect {
        println!("ok blockhash");
        0
    } else {
        println!(
            "FAIL blockhash success={} out={}",
            result.success,
            hex::encode(&result.output)
        );
        1
    }
}

fn dummy_block() -> crate::evm::BlockEnv {
    crate::evm::BlockEnv {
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
        fork: crate::fork::Fork::Cancun,
        slot_number: 0,
    }
}
