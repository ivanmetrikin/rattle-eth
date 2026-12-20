//! Hoodi, Sepolia, and custom genesis chain configuration.

use crate::block::Header;
use crate::fork::Fork;
use crate::hex;
use crate::json::{self, Json};
use crate::nodecrypto;
use crate::state::State;
use crate::u256::U256;

#[derive(Clone)]
pub struct ChainSpec {
    pub name: String,
    pub chain_id: u64,
    pub genesis_time: u64,
    pub shanghai_time: Option<u64>,
    pub cancun_time: Option<u64>,
    pub prague_time: Option<u64>,
    pub osaka_time: Option<u64>,
    pub bpo1_time: Option<u64>,
    pub bpo2_time: Option<u64>,
    pub amsterdam_time: Option<u64>,
    pub merge_block: Option<u64>,
    pub genesis: Header,
    pub genesis_hash: [u8; 32],
    pub state: State,
    pub bootnodes: Vec<Bootnode>,
}

#[derive(Clone)]
pub struct Bootnode {
    pub ip: [u8; 4],
    pub port: u16,
    pub pubkey: [u8; 64],
}

impl ChainSpec {
    pub fn fork_at(&self, timestamp: u64) -> Fork {
        if let Some(t) = self.amsterdam_time {
            if timestamp >= t {
                return Fork::Amsterdam;
            }
        }
        if let Some(t) = self.osaka_time {
            if timestamp >= t {
                return Fork::Osaka;
            }
        }
        if let Some(t) = self.prague_time {
            if timestamp >= t {
                return Fork::Prague;
            }
        }
        Fork::Cancun
    }

    pub fn blob_params(&self, timestamp: u64) -> (u64, u64, u64) {
        if let Some(t) = self.bpo2_time {
            if timestamp >= t {
                return (14, 21, 11_684_671);
            }
        }
        if let Some(t) = self.bpo1_time {
            if timestamp >= t {
                return (10, 15, 8_346_193);
            }
        }
        let fork = self.fork_at(timestamp);
        (fork.blob_target(), fork.blob_max(), fork.blob_fraction())
    }

    pub fn shanghai_at(&self, timestamp: u64) -> bool {
        self.shanghai_time.map(|t| timestamp >= t).unwrap_or(false)
    }

    pub fn cancun_at(&self, timestamp: u64) -> bool {
        self.cancun_time.map(|t| timestamp >= t).unwrap_or(false)
    }

    pub fn prague_at(&self, timestamp: u64) -> bool {
        self.prague_time.map(|t| timestamp >= t).unwrap_or(false)
    }

    pub fn amsterdam_at(&self, timestamp: u64) -> bool {
        self.amsterdam_time.map(|t| timestamp >= t).unwrap_or(false)
    }

    /// EIP-2124 fork identifier for a head number and timestamp.
    pub fn fork_id(&self, head: u64, time: u64) -> ([u8; 4], u64) {
        let mut crc = nodecrypto::crc32(&self.genesis_hash);
        let mut forks = Vec::new();
        if let Some(b) = self.merge_block {
            if b != 0 {
                forks.push(b);
            }
        }
        forks.sort();
        let mut times = Vec::new();
        push_time(&mut times, self.shanghai_time, self.genesis_time);
        push_time(&mut times, self.cancun_time, self.genesis_time);
        push_time(&mut times, self.prague_time, self.genesis_time);
        push_time(&mut times, self.osaka_time, self.genesis_time);
        push_time(&mut times, self.bpo1_time, self.genesis_time);
        push_time(&mut times, self.bpo2_time, self.genesis_time);
        push_time(&mut times, self.amsterdam_time, self.genesis_time);
        times.sort();
        times.dedup();
        for fork in forks {
            if fork <= head {
                crc = nodecrypto::crc32_update(crc, &fork.to_be_bytes());
            } else {
                return (crc.to_be_bytes(), fork);
            }
        }
        for fork in times {
            if fork <= time {
                crc = nodecrypto::crc32_update(crc, &fork.to_be_bytes());
            } else {
                return (crc.to_be_bytes(), fork);
            }
        }
        (crc.to_be_bytes(), 0)
    }
}

fn push_time(out: &mut Vec<u64>, value: Option<u64>, genesis: u64) {
    if let Some(t) = value {
        if t > genesis {
            out.push(t);
        }
    }
}

pub fn load_network(name: &str) -> Result<ChainSpec, String> {
    let path = genesis_path(name)?;
    let mut spec = load_genesis_file(&path, name)?;
    spec.bootnodes = bootnodes_for(name);
    Ok(spec)
}

pub fn genesis_path(name: &str) -> Result<String, String> {
    let candidates = [
        format!("chains/{name}.json"),
        format!("/agent/chains/{name}.json"),
    ];
    for path in candidates {
        if std::fs::exists(&path).unwrap_or(false) {
            return Ok(path);
        }
    }
    Err(format!("genesis file for {name} not found"))
}

pub fn load_genesis_file(path: &str, name: &str) -> Result<ChainSpec, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read genesis: {e}"))?;
    let json = json::parse(&text)?;
    from_genesis_json(&json, name)
}

pub fn from_genesis_json(json: &Json, name: &str) -> Result<ChainSpec, String> {
    let config = json.get("config").ok_or_else(|| String::from("missing config"))?;
    let chain_id = json_u64(config.get("chainId").ok_or_else(|| String::from("chainId"))?)?;
    let timestamp = json_u64(json.get("timestamp").ok_or_else(|| String::from("timestamp"))?)?;
    let gas_limit = json_u64(json.get("gasLimit").ok_or_else(|| String::from("gasLimit"))?)?;
    let difficulty = json_u256(json.get("difficulty").unwrap_or(&Json::String(String::from("0x0"))))?;
    let extra = match json.get("extraData").and_then(|v| v.as_str()) {
        Some(s) => hex::decode(s)?,
        None => Vec::new(),
    };
    let coinbase = match json.get("coinbase").and_then(|v| v.as_str()) {
        Some(s) => parse_addr(s)?,
        None => [0u8; 20],
    };
    let nonce = parse_nonce(json.get("nonce").and_then(|v| v.as_str()).unwrap_or("0x0"))?;
    let mix = match json.get("mixHash").and_then(|v| v.as_str()) {
        Some(s) => parse32(s)?,
        None => [0u8; 32],
    };
    let mut state = State::new();
    if let Some(alloc) = json.get("alloc").and_then(|v| v.as_object()) {
        for (addr_hex, acc) in alloc {
            let addr = parse_addr(addr_hex)?;
            if let Some(bal) = acc.get("balance") {
                state.set_balance(addr, json_u256(bal)?);
            }
            if let Some(nonce_j) = acc.get("nonce") {
                state.set_nonce(addr, json_u64(nonce_j)?);
            }
            if let Some(code) = acc.get("code").and_then(|v| v.as_str()) {
                state.set_code(addr, hex::decode(code)?);
            }
            if let Some(storage) = acc.get("storage").and_then(|v| v.as_object()) {
                for (slot, value) in storage {
                    state.set_storage(addr, parse32(slot)?, json_u256(value)?);
                }
            }
        }
    }
    let shanghai = opt_u64(config.get("shanghaiTime"))?;
    let cancun = opt_u64(config.get("cancunTime"))?;
    let prague = opt_u64(config.get("pragueTime"))?;
    let osaka = opt_u64(config.get("osakaTime"))?;
    let amsterdam = opt_u64(config.get("amsterdamTime"))?;
    let london = config.get("londonBlock").is_some() || shanghai.is_some() || cancun.is_some();
    let state_root = state.state_root();
    let empty = crate::mpt::EMPTY_ROOT;
    let mut header = Header {
        parent_hash: [0u8; 32],
        ommers_hash: empty_ommers(),
        beneficiary: coinbase,
        state_root,
        transactions_root: empty,
        receipts_root: empty,
        logs_bloom: [0u8; 256],
        difficulty,
        number: 0,
        gas_limit,
        gas_used: 0,
        timestamp,
        extra_data: extra,
        mix_hash: mix,
        nonce,
        base_fee: if london {
            Some(U256::from_u64(1_000_000_000))
        } else {
            None
        },
        withdrawals_root: None,
        blob_gas_used: None,
        excess_blob_gas: None,
        parent_beacon_block_root: None,
        requests_hash: None,
        block_access_list_hash: None,
        slot_number: None,
        block_hashes: Vec::new(),
        fork: Fork::Cancun,
        chain_id,
        blob_max: 6,
        blob_target: 3,
        blob_fraction: 3_338_477,
    };
    if shanghai.map(|t| timestamp >= t).unwrap_or(false) {
        header.withdrawals_root = Some(empty);
    }
    if cancun.map(|t| timestamp >= t).unwrap_or(false) {
        header.blob_gas_used = Some(0);
        header.excess_blob_gas = Some(0);
        header.parent_beacon_block_root = Some([0u8; 32]);
    }
    if prague.map(|t| timestamp >= t).unwrap_or(false) {
        header.requests_hash = Some(requests_empty());
    }
    if amsterdam.map(|t| timestamp >= t).unwrap_or(false) {
        header.block_access_list_hash = Some(crate::keccak::keccak256(&crate::rlp::encode(
            &crate::rlp::Rlp::List(Vec::new()),
        )));
        header.slot_number = Some(0);
    }
    let genesis_hash = header.hash();
    Ok(ChainSpec {
        name: String::from(name),
        chain_id,
        genesis_time: timestamp,
        shanghai_time: shanghai,
        cancun_time: cancun,
        prague_time: prague,
        osaka_time: osaka,
        bpo1_time: opt_u64(config.get("bpo1Time"))?,
        bpo2_time: opt_u64(config.get("bpo2Time"))?,
        amsterdam_time: amsterdam,
        merge_block: opt_u64(config.get("mergeNetsplitBlock"))?,
        genesis: header,
        genesis_hash,
        state,
        bootnodes: Vec::new(),
    })
}

fn requests_empty() -> [u8; 32] {
    crate::sha256::sha256(&[])
}

fn empty_ommers() -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = hex::decode("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347").unwrap();
    out.copy_from_slice(&bytes);
    out
}

pub fn bootnodes_for(name: &str) -> Vec<Bootnode> {
    let urls: &[&str] = if name == "hoodi" {
        &[
            "enode://2112dd3839dd752813d4df7f40936f06829fc54c0e051a93967c26e5f5d27d99d886b57b4ffcc3c475e930ec9e79c56ef1dbb7d86ca5ee83a9d2ccf36e5c240c@134.209.138.84:30303",
            "enode://60203fcb3524e07c5df60a14ae1c9c5b24023ea5d47463dfae051d2c9f3219f309657537576090ca0ae641f73d419f53d8e8000d7a464319d4784acd7d2abc41@209.38.124.160:30303",
            "enode://8ae4a48101b2299597341263da0deb47cc38aa4d3ef4b7430b897d49bfa10eb1ccfe1655679b1ed46928ef177fbf21b86837bd724400196c508427a6f41602cd@134.199.184.23:30303",
        ]
    } else if name == "sepolia" {
        &[
            "enode://4e5e92199ee224a01932a377160aa432f31d0b351f84ab413a8e0a42f4f36476f8fb1cbe914af0d9aef0d51665c214cf653c651c4bbd9d5550a934f241f1682b@138.197.51.181:30303",
            "enode://143e11fb766781d22d92a2e33f8f104cddae4411a122295ed1fdb6638de96a6ce65f5b7c964ba3763bba27961738fef7d3ecc739268f3e5e771fb4c87b6234ba@146.190.1.103:30303",
            "enode://8b61dc2d06c3f96fddcbebb0efb29d60d3598650275dc469c22229d3e5620369b0d3dedafd929835fe7f489618f19f456fe7c0df572bf2d914a9f4e006f783a9@170.64.250.88:30303",
            "enode://10d62eff032205fcef19497f35ca8477bea0eadfff6d769a147e895d8b2b8f8ae6341630c645c30f5df6e67547c03494ced3d9c5764e8622a26587b083b028e8@139.59.49.206:30303",
            "enode://9e9492e2e8836114cc75f5b929784f4f46c324ad01daf87d956f98b3b6c5fcba95524d6e5cf9861dc96a2c8a171ea7105bb554a197455058de185fa870970c7c@138.68.123.152:30303",
            "enode://9246d00bc8fd1742e5ad2428b80fc4dc45d786283e05ef6edbd9002cbc335d40998444732fbe921cb88e1d2c73d1b1de53bae6a2237996e9bfe14f871baf7066@18.168.182.86:30303",
            "enode://ec66ddcf1a974950bd4c782789a7e04f8aa7110a72569b6e65fcd51e937e74eed303b1ea734e4d19cfaec9fbff9b6ee65bf31dcb50ba79acce9dd63a6aca61c7@52.14.151.177:30303",
        ]
    } else {
        &[]
    };
    let mut out = Vec::new();
    for url in urls {
        if let Some(node) = parse_enode(url) {
            out.push(node);
        }
    }
    out
}

pub fn parse_enode(url: &str) -> Option<Bootnode> {
    let rest = url.strip_prefix("enode://")?;
    let (id, host) = rest.split_once('@')?;
    if id.len() != 128 {
        return None;
    }
    let bytes = hex::decode(id).ok()?;
    if bytes.len() != 64 {
        return None;
    }
    let mut pubkey = [0u8; 64];
    pubkey.copy_from_slice(&bytes);
    let (ip_s, port_s) = host.split_once(':')?;
    let port = port_s.parse::<u16>().ok()?;
    let mut ip = [0u8; 4];
    let mut i = 0;
    for part in ip_s.split('.') {
        if i >= 4 {
            return None;
        }
        ip[i] = part.parse::<u8>().ok()?;
        i += 1;
    }
    if i != 4 {
        return None;
    }
    Some(Bootnode { ip, port, pubkey })
}

pub fn json_u64(value: &Json) -> Result<u64, String> {
    match value {
        Json::Number(n) => n.parse::<u64>().map_err(|_| String::from("bad number")),
        Json::String(s) => parse_u64_text(s),
        _ => Err(String::from("expected quantity")),
    }
}

pub fn json_u256(value: &Json) -> Result<U256, String> {
    match value {
        Json::Number(n) => Ok(U256::from_u64(
            n.parse::<u64>().map_err(|_| String::from("bad number"))?,
        )),
        Json::String(s) => parse_u256_text(s),
        _ => Err(String::from("expected quantity")),
    }
}

fn opt_u64(value: Option<&Json>) -> Result<Option<u64>, String> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(v) => Ok(Some(json_u64(v)?)),
    }
}

pub fn parse_u64_text(text: &str) -> Result<u64, String> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("bad hex {text}"))
    } else {
        text.parse::<u64>().map_err(|_| format!("bad int {text}"))
    }
}

pub fn parse_u256_text(text: &str) -> Result<U256, String> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        let bytes = if hex.len() % 2 == 1 {
            hex::decode(&format!("0{hex}"))?
        } else if hex.is_empty() {
            Vec::new()
        } else {
            hex::decode(hex)?
        };
        Ok(U256::from_be_bytes(&bytes))
    } else {
        let n = text.parse::<u64>().map_err(|_| format!("bad int {text}"))?;
        Ok(U256::from_u64(n))
    }
}

pub fn parse_addr(text: &str) -> Result<[u8; 20], String> {
    let bytes = hex::decode(text)?;
    if bytes.len() != 20 {
        return Err(format!("bad address {text}"));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse32(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text)?;
    if bytes.len() != 32 {
        return Err(format!("bad hash {text}"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_nonce(text: &str) -> Result<[u8; 8], String> {
    let n = parse_u64_text(text)?;
    Ok(n.to_be_bytes())
}

pub fn hex_qty(v: u64) -> String {
    format!("0x{v:x}")
}

pub fn hex_u256(v: U256) -> String {
    let bytes = v.to_be_bytes();
    let mut i = 0;
    while i < 31 && bytes[i] == 0 {
        i += 1;
    }
    format!("0x{}", hex::encode(&bytes[i..]))
}
