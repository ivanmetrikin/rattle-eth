use crate::keccak::keccak256;
use crate::rlp::{self, Rlp};
use crate::secp256k1;
use crate::u256::U256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TxType {
    Legacy,
    AccessList,
    FeeMarket,
    Blob,
    SetCode,
}

#[derive(Clone)]
pub struct Authorization {
    pub chain_id: U256,
    pub address: [u8; 20],
    pub nonce: u64,
    pub y_parity: u64,
    pub r: U256,
    pub s: U256,
}

#[derive(Clone)]
pub struct AccessListItem {
    pub address: [u8; 20],
    pub keys: Vec<[u8; 32]>,
}

#[derive(Clone)]
pub struct Transaction {
    pub tx_type: TxType,
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: U256,
    pub max_priority_fee: U256,
    pub max_fee: U256,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub data: Vec<u8>,
    pub access_list: Vec<AccessListItem>,
    pub max_fee_per_blob_gas: U256,
    pub blob_hashes: Vec<[u8; 32]>,
    pub authorizations: Vec<Authorization>,
    pub v: u64,
    pub r: U256,
    pub s: U256,
    pub hash: [u8; 32],
}

impl Transaction {
    pub fn decode(raw: &[u8]) -> Result<Transaction, String> {
        if raw.is_empty() {
            return Err(String::from("empty transaction"));
        }
        if raw[0] < 0x7f {
            let (tx_type, payload) = match raw[0] {
                0x01 => (TxType::AccessList, &raw[1..]),
                0x02 => (TxType::FeeMarket, &raw[1..]),
                0x03 => (TxType::Blob, &raw[1..]),
                0x04 => (TxType::SetCode, &raw[1..]),
                other => return Err(format!("unsupported tx type {other}")),
            };
            let item = rlp::decode(payload)?;
            decode_typed(tx_type, &item, raw)
        } else {
            let item = rlp::decode(raw)?;
            decode_legacy(&item, raw)
        }
    }

    pub fn sender(&self) -> Result<[u8; 20], String> {
        let sighash = self.sighash();
        let v = self.recovery_id();
        secp256k1::recover_address(&sighash, v, self.r, self.s)
            .ok_or_else(|| String::from("invalid signature"))
    }

    fn recovery_id(&self) -> u64 {
        match self.tx_type {
            TxType::Legacy => self.v,
            _ => self.v, // 0 or 1
        }
    }

    pub fn sighash(&self) -> [u8; 32] {
        keccak256(&self.unsigned_encoding())
    }

    fn unsigned_encoding(&self) -> Vec<u8> {
        match self.tx_type {
            TxType::Legacy => {
                let mut fields = vec![
                    Rlp::from_u64(self.nonce),
                    Rlp::from_u256(self.gas_price),
                    Rlp::from_u64(self.gas_limit),
                    encode_to(self.to),
                    Rlp::from_u256(self.value),
                    Rlp::Bytes(self.data.clone()),
                ];
                if let Some(chain) = self.chain_id {
                    fields.push(Rlp::from_u64(chain));
                    fields.push(Rlp::from_u64(0));
                    fields.push(Rlp::from_u64(0));
                }
                rlp::encode(&Rlp::List(fields))
            }
            TxType::AccessList => {
                let mut out = vec![0x01];
                out.extend_from_slice(&rlp::encode(&Rlp::List(vec![
                    Rlp::from_u64(self.chain_id.unwrap_or(0)),
                    Rlp::from_u64(self.nonce),
                    Rlp::from_u256(self.gas_price),
                    Rlp::from_u64(self.gas_limit),
                    encode_to(self.to),
                    Rlp::from_u256(self.value),
                    Rlp::Bytes(self.data.clone()),
                    encode_access_list(&self.access_list),
                ])));
                out
            }
            TxType::FeeMarket => {
                let mut out = vec![0x02];
                out.extend_from_slice(&rlp::encode(&Rlp::List(vec![
                    Rlp::from_u64(self.chain_id.unwrap_or(0)),
                    Rlp::from_u64(self.nonce),
                    Rlp::from_u256(self.max_priority_fee),
                    Rlp::from_u256(self.max_fee),
                    Rlp::from_u64(self.gas_limit),
                    encode_to(self.to),
                    Rlp::from_u256(self.value),
                    Rlp::Bytes(self.data.clone()),
                    encode_access_list(&self.access_list),
                ])));
                out
            }
            TxType::Blob => {
                let mut hashes = Vec::new();
                for h in &self.blob_hashes {
                    hashes.push(Rlp::Bytes(h.to_vec()));
                }
                let mut out = vec![0x03];
                out.extend_from_slice(&rlp::encode(&Rlp::List(vec![
                    Rlp::from_u64(self.chain_id.unwrap_or(0)),
                    Rlp::from_u64(self.nonce),
                    Rlp::from_u256(self.max_priority_fee),
                    Rlp::from_u256(self.max_fee),
                    Rlp::from_u64(self.gas_limit),
                    encode_to(self.to),
                    Rlp::from_u256(self.value),
                    Rlp::Bytes(self.data.clone()),
                    encode_access_list(&self.access_list),
                    Rlp::from_u256(self.max_fee_per_blob_gas),
                    Rlp::List(hashes),
                ])));
                out
            }
            TxType::SetCode => {
                let mut out = vec![0x04];
                out.extend_from_slice(&rlp::encode(&Rlp::List(vec![
                    Rlp::from_u64(self.chain_id.unwrap_or(0)),
                    Rlp::from_u64(self.nonce),
                    Rlp::from_u256(self.max_priority_fee),
                    Rlp::from_u256(self.max_fee),
                    Rlp::from_u64(self.gas_limit),
                    encode_to(self.to),
                    Rlp::from_u256(self.value),
                    Rlp::Bytes(self.data.clone()),
                    encode_access_list(&self.access_list),
                    encode_authorizations(&self.authorizations),
                ])));
                out
            }
        }
    }

    pub fn effective_gas_price(&self, base_fee: U256) -> Result<U256, String> {
        match self.tx_type {
            TxType::Legacy | TxType::AccessList => Ok(self.gas_price),
            TxType::FeeMarket | TxType::Blob | TxType::SetCode => {
                if self.max_fee.lt(base_fee) {
                    return Err(String::from("max fee below base fee"));
                }
                let tip_cap = self.max_fee.wrapping_sub(base_fee);
                let tip = if self.max_priority_fee.lt(tip_cap) {
                    self.max_priority_fee
                } else {
                    tip_cap
                };
                Ok(base_fee.wrapping_add(tip))
            }
        }
    }

    pub fn max_fee_for_balance(&self) -> U256 {
        match self.tx_type {
            TxType::Legacy | TxType::AccessList => self.gas_price,
            TxType::FeeMarket | TxType::Blob | TxType::SetCode => self.max_fee,
        }
    }
}

fn encode_authorizations(list: &[Authorization]) -> Rlp {
    let mut items = Vec::new();
    for auth in list {
        items.push(Rlp::List(vec![
            Rlp::from_u256(auth.chain_id),
            Rlp::Bytes(auth.address.to_vec()),
            Rlp::from_u64(auth.nonce),
            Rlp::from_u64(auth.y_parity),
            Rlp::from_u256(auth.r),
            Rlp::from_u256(auth.s),
        ]));
    }
    Rlp::List(items)
}

fn parse_authorizations(item: &Rlp) -> Result<Vec<Authorization>, String> {
    let mut out = Vec::new();
    for entry in item.as_list()? {
        let f = entry.as_list()?;
        if f.len() != 6 {
            return Err(String::from("authorization needs 6 fields"));
        }
        let addr_bytes = f[1].as_bytes()?;
        if addr_bytes.len() != 20 {
            return Err(String::from("bad authorization address"));
        }
        let mut address = [0u8; 20];
        address.copy_from_slice(addr_bytes);
        out.push(Authorization {
            chain_id: f[0].to_u256()?,
            address,
            nonce: f[2].to_u64()?,
            y_parity: f[3].to_u64()?,
            r: f[4].to_u256()?,
            s: f[5].to_u256()?,
        });
    }
    Ok(out)
}

fn encode_to(to: Option<[u8; 20]>) -> Rlp {
    match to {
        Some(addr) => Rlp::Bytes(addr.to_vec()),
        None => Rlp::Bytes(Vec::new()),
    }
}

fn encode_access_list(list: &[AccessListItem]) -> Rlp {
    let mut items = Vec::new();
    for entry in list {
        let mut keys = Vec::new();
        for k in &entry.keys {
            keys.push(Rlp::Bytes(k.to_vec()));
        }
        items.push(Rlp::List(vec![
            Rlp::Bytes(entry.address.to_vec()),
            Rlp::List(keys),
        ]));
    }
    Rlp::List(items)
}

fn parse_to(item: &Rlp) -> Result<Option<[u8; 20]>, String> {
    let b = item.as_bytes()?;
    if b.is_empty() {
        return Ok(None);
    }
    if b.len() != 20 {
        return Err(String::from("bad to address"));
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(b);
    Ok(Some(addr))
}

fn parse_access_list(item: &Rlp) -> Result<Vec<AccessListItem>, String> {
    let mut out = Vec::new();
    for entry in item.as_list()? {
        let fields = entry.as_list()?;
        if fields.len() != 2 {
            return Err(String::from("bad access list entry"));
        }
        let addr_bytes = fields[0].as_bytes()?;
        if addr_bytes.len() != 20 {
            return Err(String::from("bad access list address"));
        }
        let mut address = [0u8; 20];
        address.copy_from_slice(addr_bytes);
        let mut keys = Vec::new();
        for k in fields[1].as_list()? {
            let kb = k.as_bytes()?;
            if kb.len() != 32 {
                return Err(String::from("bad access list key"));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(kb);
            keys.push(key);
        }
        out.push(AccessListItem { address, keys });
    }
    Ok(out)
}

fn decode_legacy(item: &Rlp, raw: &[u8]) -> Result<Transaction, String> {
    let f = item.as_list()?;
    if f.len() != 9 {
        return Err(String::from("legacy tx needs 9 fields"));
    }
    let v = f[6].to_u64()?;
    let chain_id = if v >= 35 {
        Some((v - 35) / 2)
    } else {
        None
    };
    Ok(Transaction {
        tx_type: TxType::Legacy,
        chain_id,
        nonce: f[0].to_u64()?,
        gas_price: f[1].to_u256()?,
        max_priority_fee: f[1].to_u256()?,
        max_fee: f[1].to_u256()?,
        gas_limit: f[2].to_u64()?,
        to: parse_to(&f[3])?,
        value: f[4].to_u256()?,
        data: f[5].as_bytes()?.to_vec(),
        access_list: Vec::new(),
        max_fee_per_blob_gas: U256::ZERO,
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
        v,
        r: f[7].to_u256()?,
        s: f[8].to_u256()?,
        hash: keccak256(raw),
    })
}

fn decode_typed(tx_type: TxType, item: &Rlp, raw: &[u8]) -> Result<Transaction, String> {
    let f = item.as_list()?;
    match tx_type {
        TxType::AccessList => {
            if f.len() != 11 {
                return Err(String::from("eip2930 tx needs 11 fields"));
            }
            Ok(Transaction {
                tx_type,
                chain_id: Some(f[0].to_u64()?),
                nonce: f[1].to_u64()?,
                gas_price: f[2].to_u256()?,
                max_priority_fee: f[2].to_u256()?,
                max_fee: f[2].to_u256()?,
                gas_limit: f[3].to_u64()?,
                to: parse_to(&f[4])?,
                value: f[5].to_u256()?,
                data: f[6].as_bytes()?.to_vec(),
                access_list: parse_access_list(&f[7])?,
                max_fee_per_blob_gas: U256::ZERO,
                blob_hashes: Vec::new(),
                authorizations: Vec::new(),
                v: f[8].to_u64()?,
                r: f[9].to_u256()?,
                s: f[10].to_u256()?,
                hash: keccak256(raw),
            })
        }
        TxType::FeeMarket => {
            if f.len() != 12 {
                return Err(String::from("eip1559 tx needs 12 fields"));
            }
            Ok(Transaction {
                tx_type,
                chain_id: Some(f[0].to_u64()?),
                nonce: f[1].to_u64()?,
                gas_price: U256::ZERO,
                max_priority_fee: f[2].to_u256()?,
                max_fee: f[3].to_u256()?,
                gas_limit: f[4].to_u64()?,
                to: parse_to(&f[5])?,
                value: f[6].to_u256()?,
                data: f[7].as_bytes()?.to_vec(),
                access_list: parse_access_list(&f[8])?,
                max_fee_per_blob_gas: U256::ZERO,
                blob_hashes: Vec::new(),
                authorizations: Vec::new(),
                v: f[9].to_u64()?,
                r: f[10].to_u256()?,
                s: f[11].to_u256()?,
                hash: keccak256(raw),
            })
        }
        TxType::Blob => {
            if f.len() != 14 {
                return Err(String::from("eip4844 tx needs 14 fields"));
            }
            let mut hashes = Vec::new();
            for h in f[10].as_list()? {
                let b = h.as_bytes()?;
                if b.len() != 32 {
                    return Err(String::from("bad blob hash"));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(b);
                hashes.push(hash);
            }
            Ok(Transaction {
                tx_type,
                chain_id: Some(f[0].to_u64()?),
                nonce: f[1].to_u64()?,
                gas_price: U256::ZERO,
                max_priority_fee: f[2].to_u256()?,
                max_fee: f[3].to_u256()?,
                gas_limit: f[4].to_u64()?,
                to: parse_to(&f[5])?,
                value: f[6].to_u256()?,
                data: f[7].as_bytes()?.to_vec(),
                access_list: parse_access_list(&f[8])?,
                max_fee_per_blob_gas: f[9].to_u256()?,
                blob_hashes: hashes,
                authorizations: Vec::new(),
                v: f[11].to_u64()?,
                r: f[12].to_u256()?,
                s: f[13].to_u256()?,
                hash: keccak256(raw),
            })
        }
        TxType::SetCode => {
            if f.len() != 13 {
                return Err(String::from("eip7702 tx needs 13 fields"));
            }
            let to = parse_to(&f[5])?;
            if to.is_none() {
                return Err(String::from("set-code transaction cannot create a contract"));
            }
            Ok(Transaction {
                tx_type,
                chain_id: Some(f[0].to_u64()?),
                nonce: f[1].to_u64()?,
                gas_price: U256::ZERO,
                max_priority_fee: f[2].to_u256()?,
                max_fee: f[3].to_u256()?,
                gas_limit: f[4].to_u64()?,
                to,
                value: f[6].to_u256()?,
                data: f[7].as_bytes()?.to_vec(),
                access_list: parse_access_list(&f[8])?,
                max_fee_per_blob_gas: U256::ZERO,
                blob_hashes: Vec::new(),
                authorizations: parse_authorizations(&f[9])?,
                v: f[10].to_u64()?,
                r: f[11].to_u256()?,
                s: f[12].to_u256()?,
                hash: keccak256(raw),
            })
        }
        TxType::Legacy => Err(String::from("typed decoder got legacy")),
    }
}

pub struct IntrinsicGas {
    pub regular: u64,
    pub floor: u64,
}

pub fn intrinsic_gas(tx: &Transaction) -> u64 {
    intrinsic_for(tx, crate::fork::Fork::Cancun, [0u8; 20]).regular
}

pub fn intrinsic_for(tx: &Transaction, fork: crate::fork::Fork, sender: [u8; 20]) -> IntrinsicGas {
    let mut tokens = 0u64;
    let mut zeros = 0u64;
    for &b in &tx.data {
        if b == 0 {
            zeros += 1;
        }
    }
    tokens = zeros + 4 * (tx.data.len() as u64 - zeros);
    if fork.is_amsterdam() {
        return amsterdam_intrinsic(tx, sender, tokens);
    }
    let mut gas = if tx.to.is_none() { 53000 } else { 21000 };
    gas += tokens * 4;
    if tx.to.is_none() {
        let words = (tx.data.len() as u64 + 31) / 32;
        gas += 2 * words;
    }
    for item in &tx.access_list {
        gas += 2400;
        gas += 1900 * item.keys.len() as u64;
    }
    if tx.tx_type == TxType::SetCode {
        gas += 25_000 * tx.authorizations.len() as u64;
    }
    let floor = if fork.at_least_prague() {
        21_000 + tokens * 10
    } else {
        0
    };
    IntrinsicGas { regular: gas, floor }
}

fn amsterdam_intrinsic(tx: &Transaction, sender: [u8; 20], tokens: u64) -> IntrinsicGas {
    let is_create = tx.to.is_none();
    let self_transfer = tx.to == Some(sender);
    let mut recipient = 0u64;
    let mut init_code = 0u64;
    if is_create {
        recipient = 12_000;
        init_code = 2 * ((tx.data.len() as u64 + 31) / 32);
    } else if !self_transfer {
        recipient = 3000;
        if !tx.value.is_zero() {
            recipient += 6000;
        }
    }
    let mut access = 0u64;
    let mut access_tokens = 0u64;
    for item in &tx.access_list {
        access += 2900;
        access += 2000 * item.keys.len() as u64;
        access_tokens += 80;
        access_tokens += 128 * item.keys.len() as u64;
    }
    let access_data = access_tokens * 16;
    let mut auth = 0u64;
    if tx.tx_type == TxType::SetCode {
        // 101 * 16 + 3000 + 3000 + 200
        auth = 7_816 * tx.authorizations.len() as u64;
    }
    let base = 12_000 + recipient;
    let regular = base + init_code + tokens * 4 + access + access_data + auth;
    let floor = base + (tx.data.len() as u64) * 4 * 16 + access_data;
    IntrinsicGas { regular, floor }
}
