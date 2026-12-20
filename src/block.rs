use crate::fork::Fork;
use crate::keccak::keccak256;
use crate::mpt;
use crate::rlp::{self, Rlp};
use crate::tx::Transaction;
use crate::u256::U256;

#[derive(Clone)]
pub struct Header {
    pub parent_hash: [u8; 32],
    pub ommers_hash: [u8; 32],
    pub beneficiary: [u8; 20],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub logs_bloom: [u8; 256],
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub mix_hash: [u8; 32],
    pub nonce: [u8; 8],
    pub base_fee: Option<U256>,
    pub withdrawals_root: Option<[u8; 32]>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub requests_hash: Option<[u8; 32]>,
    pub block_access_list_hash: Option<[u8; 32]>,
    pub slot_number: Option<u64>,
    /// Ancestor hashes available to `BLOCKHASH`, as `(number, hash)`.
    pub block_hashes: Vec<(u64, [u8; 32])>,
    pub fork: Fork,
    pub chain_id: u64,
    pub blob_max: u64,
    pub blob_target: u64,
    pub blob_fraction: u64,
}

#[derive(Clone)]
pub struct Receipt {
    pub tx_type: u8,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs_bloom: [u8; 256],
    pub logs: Vec<crate::evm::Log>,
    /// Gas counted toward the block. Amsterdam counts pre-refund execution gas.
    pub block_gas_used: u64,
    /// Amsterdam state gas contributed by this transaction.
    pub state_gas_used: u64,
}

impl Header {
    pub fn decode(item: &Rlp) -> Result<Header, String> {
        let f = item.as_list()?;
        if f.len() < 15 {
            return Err(String::from("header too short"));
        }
        Ok(Header {
            parent_hash: bytes32(&f[0])?,
            ommers_hash: bytes32(&f[1])?,
            beneficiary: bytes20(&f[2])?,
            state_root: bytes32(&f[3])?,
            transactions_root: bytes32(&f[4])?,
            receipts_root: bytes32(&f[5])?,
            logs_bloom: bytes256(&f[6])?,
            difficulty: f[7].to_u256()?,
            number: f[8].to_u64()?,
            gas_limit: f[9].to_u64()?,
            gas_used: f[10].to_u64()?,
            timestamp: f[11].to_u64()?,
            extra_data: f[12].as_bytes()?.to_vec(),
            mix_hash: bytes32(&f[13])?,
            nonce: bytes8(&f[14])?,
            base_fee: if f.len() > 15 {
                Some(f[15].to_u256()?)
            } else {
                None
            },
            withdrawals_root: if f.len() > 16 {
                Some(bytes32(&f[16])?)
            } else {
                None
            },
            blob_gas_used: if f.len() > 17 {
                Some(f[17].to_u64()?)
            } else {
                None
            },
            excess_blob_gas: if f.len() > 18 {
                Some(f[18].to_u64()?)
            } else {
                None
            },
            parent_beacon_block_root: if f.len() > 19 {
                Some(bytes32(&f[19])?)
            } else {
                None
            },
            requests_hash: if f.len() > 20 {
                Some(bytes32(&f[20])?)
            } else {
                None
            },
            block_access_list_hash: if f.len() > 21 {
                Some(bytes32(&f[21])?)
            } else {
                None
            },
            slot_number: if f.len() > 22 {
                Some(f[22].to_u64()?)
            } else {
                None
            },
            block_hashes: Vec::new(),
            fork: if f.len() > 22 {
                Fork::Amsterdam
            } else if f.len() > 20 {
                Fork::Prague
            } else {
                Fork::Cancun
            },
            chain_id: 1,
            blob_max: 6,
            blob_target: 3,
            blob_fraction: 3_338_477,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        rlp::encode(&self.to_rlp())
    }

    pub fn hash(&self) -> [u8; 32] {
        keccak256(&self.encode())
    }

    pub fn to_rlp(&self) -> Rlp {
        let mut fields = vec![
            Rlp::Bytes(self.parent_hash.to_vec()),
            Rlp::Bytes(self.ommers_hash.to_vec()),
            Rlp::Bytes(self.beneficiary.to_vec()),
            Rlp::Bytes(self.state_root.to_vec()),
            Rlp::Bytes(self.transactions_root.to_vec()),
            Rlp::Bytes(self.receipts_root.to_vec()),
            Rlp::Bytes(self.logs_bloom.to_vec()),
            Rlp::from_u256(self.difficulty),
            Rlp::from_u64(self.number),
            Rlp::from_u64(self.gas_limit),
            Rlp::from_u64(self.gas_used),
            Rlp::from_u64(self.timestamp),
            Rlp::Bytes(self.extra_data.clone()),
            Rlp::Bytes(self.mix_hash.to_vec()),
            Rlp::Bytes(self.nonce.to_vec()),
        ];
        if let Some(fee) = self.base_fee {
            fields.push(Rlp::from_u256(fee));
        }
        if let Some(root) = self.withdrawals_root {
            fields.push(Rlp::Bytes(root.to_vec()));
        }
        if let Some(v) = self.blob_gas_used {
            fields.push(Rlp::from_u64(v));
        }
        if let Some(v) = self.excess_blob_gas {
            fields.push(Rlp::from_u64(v));
        }
        if let Some(root) = self.parent_beacon_block_root {
            fields.push(Rlp::Bytes(root.to_vec()));
        }
        if let Some(root) = self.requests_hash {
            fields.push(Rlp::Bytes(root.to_vec()));
        }
        if let Some(root) = self.block_access_list_hash {
            fields.push(Rlp::Bytes(root.to_vec()));
        }
        if let Some(slot) = self.slot_number {
            fields.push(Rlp::from_u64(slot));
        }
        Rlp::List(fields)
    }
}

impl Receipt {
    pub fn encode(&self) -> Vec<u8> {
        let status = if self.success {
            Rlp::from_u64(1)
        } else {
            Rlp::Bytes(Vec::new())
        };
        let mut logs = Vec::new();
        for log in &self.logs {
            let mut topics = Vec::new();
            for t in &log.topics {
                topics.push(Rlp::Bytes(t.to_vec()));
            }
            logs.push(Rlp::List(vec![
                Rlp::Bytes(log.address.to_vec()),
                Rlp::List(topics),
                Rlp::Bytes(log.data.clone()),
            ]));
        }
        let payload = rlp::encode(&Rlp::List(vec![
            status,
            Rlp::from_u64(self.cumulative_gas_used),
            Rlp::Bytes(self.logs_bloom.to_vec()),
            Rlp::List(logs),
        ]));
        if self.tx_type == 0 {
            payload
        } else {
            let mut out = vec![self.tx_type];
            out.extend_from_slice(&payload);
            out
        }
    }
}

pub fn decode_block(raw: &[u8]) -> Result<(Header, Vec<Vec<u8>>), String> {
    let (header, txs, _) = decode_block_full(raw)?;
    Ok((header, txs))
}

pub fn decode_block_full(
    raw: &[u8],
) -> Result<(Header, Vec<Vec<u8>>, Vec<crate::stf::Withdrawal>), String> {
    let item = rlp::decode(raw)?;
    let f = item.as_list()?;
    if f.len() < 2 {
        return Err(String::from("block needs header and txs"));
    }
    let header = Header::decode(&f[0])?;
    let mut txs = Vec::new();
    for tx in f[1].as_list()? {
        match tx {
            Rlp::Bytes(b) => {
                // typed tx encoded as bytes
                txs.push(b.clone());
            }
            Rlp::List(_) => txs.push(rlp::encode(tx)),
        }
    }
    let mut withdrawals = Vec::new();
    if f.len() > 3 {
        for item in f[3].as_list()? {
            let fields = item.as_list()?;
            if fields.len() < 4 {
                return Err(String::from("withdrawal needs 4 fields"));
            }
            let address = fields[2].as_bytes()?;
            if address.len() != 20 {
                return Err(String::from("withdrawal address"));
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(address);
            withdrawals.push(crate::stf::Withdrawal {
                index: fields[0].to_u64()?,
                validator_index: fields[1].to_u64()?,
                address: addr,
                amount_gwei: fields[3].to_u64()?,
            });
        }
    }
    Ok((header, txs, withdrawals))
}

pub fn withdrawals_root(withdrawals: &[crate::stf::Withdrawal]) -> [u8; 32] {
    let mut encoded = Vec::new();
    for wd in withdrawals {
        encoded.push(rlp::encode(&Rlp::List(vec![
            Rlp::from_u64(wd.index),
            Rlp::from_u64(wd.validator_index),
            Rlp::Bytes(wd.address.to_vec()),
            Rlp::from_u64(wd.amount_gwei),
        ])));
    }
    mpt::ordered_trie_root(&encoded)
}

pub fn transactions_root(raw_txs: &[Vec<u8>]) -> [u8; 32] {
    mpt::ordered_trie_root(raw_txs)
}

pub fn receipts_root(receipts: &[Receipt]) -> [u8; 32] {
    let mut encoded = Vec::new();
    for r in receipts {
        encoded.push(r.encode());
    }
    mpt::ordered_trie_root(&encoded)
}

pub fn calc_base_fee(parent_gas_limit: u64, parent_gas_used: u64, parent_base_fee: U256) -> U256 {
    let target = parent_gas_limit / 2;
    if parent_gas_used == target {
        return parent_base_fee;
    }
    if parent_gas_used > target {
        let delta = parent_gas_used - target;
        let change = parent_base_fee
            .wrapping_mul(U256::from_u64(delta))
            .wrapping_div(U256::from_u64(target))
            .wrapping_div(U256::from_u64(8));
        let change = if change.is_zero() { U256::ONE } else { change };
        parent_base_fee.wrapping_add(change)
    } else {
        let delta = target - parent_gas_used;
        let change = parent_base_fee
            .wrapping_mul(U256::from_u64(delta))
            .wrapping_div(U256::from_u64(target))
            .wrapping_div(U256::from_u64(8));
        parent_base_fee.wrapping_sub(change)
    }
}

fn bytes32(item: &Rlp) -> Result<[u8; 32], String> {
    let b = item.as_bytes()?;
    if b.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", b.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}
fn bytes20(item: &Rlp) -> Result<[u8; 20], String> {
    let b = item.as_bytes()?;
    if b.len() != 20 {
        return Err(format!("expected 20 bytes, got {}", b.len()));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(b);
    Ok(out)
}
fn bytes8(item: &Rlp) -> Result<[u8; 8], String> {
    let b = item.as_bytes()?;
    if b.len() != 8 {
        return Err(format!("expected 8 bytes, got {}", b.len()));
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(b);
    Ok(out)
}
fn bytes256(item: &Rlp) -> Result<[u8; 256], String> {
    let b = item.as_bytes()?;
    if b.len() != 256 {
        return Err(format!("expected 256 bytes, got {}", b.len()));
    }
    let mut out = [0u8; 256];
    out.copy_from_slice(b);
    Ok(out)
}

pub fn parse_tx(raw: &[u8]) -> Result<Transaction, String> {
    Transaction::decode(raw)
}
