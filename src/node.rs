//! Canonical chain, payload import, and persistent head.

use crate::block::{self, Header, Receipt};
use crate::chainspec::{self, ChainSpec};
use crate::db::ChainDb;
use crate::evm::{BlockEnv, Interpreter, TxEnv};
use crate::fork::Fork;
use crate::hex;
use crate::keccak::keccak256;
use crate::rlp::{self, Rlp};
use crate::state::State;
use crate::stf::{self, Withdrawal};
use crate::tx::Transaction;
use crate::u256::U256;
use std::collections::HashMap;

#[derive(Clone)]
pub struct StoredBlock {
    pub header: Header,
    pub hash: [u8; 32],
    pub raw_header: Vec<u8>,
    pub raw_body: Vec<u8>,
    pub txs: Vec<Vec<u8>>,
    pub withdrawals: Vec<Withdrawal>,
    pub receipts: Vec<Receipt>,
    pub requests: Vec<Vec<u8>>,
    pub block_access_list: Vec<u8>,
}

#[derive(Clone)]
pub struct BuiltPayload {
    pub id: [u8; 8],
    pub block: StoredBlock,
    pub block_value: U256,
}

pub struct Node {
    pub spec: ChainSpec,
    pub db: ChainDb,
    pub state: State,
    pub blocks: Vec<StoredBlock>,
    pub by_hash: HashMap<[u8; 32], u64>,
    pub tx_index: HashMap<[u8; 32], (u64, u64)>,
    pub payloads: HashMap<[u8; 8], BuiltPayload>,
    pub safe: [u8; 32],
    pub finalized: [u8; 32],
    pub latest_json: Option<String>,
    pub latest_json_full: Option<String>,
}

impl Node {
    pub fn open(spec: ChainSpec, datadir: &str) -> Result<Node, String> {
        let db = ChainDb::open(datadir)?;
        let mut node = Node {
            spec,
            db,
            state: State::new(),
            blocks: Vec::new(),
            by_hash: HashMap::new(),
            tx_index: HashMap::new(),
            payloads: HashMap::new(),
            safe: [0u8; 32],
            finalized: [0u8; 32],
            latest_json: None,
            latest_json_full: None,
        };
        if node.db.has_head() {
            node.reload()?;
        } else {
            node.init_genesis()?;
        }
        Ok(node)
    }

    fn init_genesis(&mut self) -> Result<(), String> {
        let header = self.spec.genesis.clone();
        let hash = header.hash();
        let raw_header = header.encode();
        let raw_body = encode_body(&[], &[], self.spec.shanghai_at(header.timestamp));
        let stored = StoredBlock {
            header,
            hash,
            raw_header: raw_header.clone(),
            raw_body: raw_body.clone(),
            txs: Vec::new(),
            withdrawals: Vec::new(),
            receipts: Vec::new(),
            requests: Vec::new(),
            block_access_list: Vec::new(),
        };
        self.state = self.spec.state.clone();
        self.db
            .append_commit(0, &hash, &raw_header, &raw_body, &[], &self.state)?;
        self.state.clear_dirty();
        self.by_hash.insert(hash, 0);
        self.safe = hash;
        self.finalized = hash;
        self.blocks.push(stored);
        self.refresh_latest_json();
        Ok(())
    }

    fn reload(&mut self) -> Result<(), String> {
        let wal = self.db.load_wal()?;
        let last = wal.last().ok_or_else(|| String::from("empty wal"))?;
        let head = last.number;
        let hash = last.hash;
        for record in wal {
            let mut header = db_header(&record.header)?;
            self.decorate(&mut header);
            let got = header.hash();
            let (txs, withdrawals) = decode_body(&record.body)?;
            let receipt_raw = split_receipts(&record.receipts)?;
            let receipts = decode_receipts(&receipt_raw, &txs)?;
            if record.number == head && got != hash {
                return Err(String::from("head hash mismatch"));
            }
            self.index_txs(record.number, &txs);
            self.by_hash.insert(got, record.number);
            if record.number == head {
                self.state = record.state;
            }
            self.blocks.push(StoredBlock {
                header,
                hash: got,
                raw_header: record.header,
                raw_body: record.body,
                txs,
                withdrawals,
                receipts,
                requests: Vec::new(),
                block_access_list: Vec::new(),
            });
        }
        if self.blocks.last().map(|b| b.header.number) != Some(head) {
            return Err(String::from("head number"));
        }
        self.state.clear_dirty();
        self.safe = hash;
        self.finalized = self.blocks[0].hash;
        self.refresh_latest_json();
        Ok(())
    }

    fn decorate(&self, header: &mut Header) {
        let (target, max, fraction) = self.spec.blob_params(header.timestamp);
        header.fork = self.spec.fork_at(header.timestamp);
        header.chain_id = self.spec.chain_id;
        header.blob_target = target;
        header.blob_max = max;
        header.blob_fraction = fraction;
    }

    pub fn head(&self) -> &StoredBlock {
        self.blocks.last().unwrap()
    }

    pub fn block_by_number(&self, number: u64) -> Option<&StoredBlock> {
        self.blocks.get(number as usize)
    }

    pub fn block_by_hash(&self, hash: &[u8; 32]) -> Option<&StoredBlock> {
        let number = *self.by_hash.get(hash)?;
        self.block_by_number(number)
    }

    pub fn ancestor_hashes(&self, parent_number: u64) -> Vec<(u64, [u8; 32])> {
        let mut out = Vec::new();
        let start = parent_number.saturating_sub(255);
        for number in start..=parent_number {
            if let Some(block) = self.block_by_number(number) {
                out.push((number, block.hash));
            }
        }
        out
    }

    pub fn import_payload(
        &mut self,
        mut header: Header,
        txs: Vec<Vec<u8>>,
        withdrawals: Vec<Withdrawal>,
        expected_hash: Option<[u8; 32]>,
    ) -> Result<[u8; 32], String> {
        self.decorate(&mut header);
        let parent_hash = header.parent_hash;
        let parent_header = self
            .block_by_hash(&parent_hash)
            .ok_or_else(|| String::from("unknown parent"))?
            .header
            .clone();
        header.block_hashes = self.ancestor_hashes(parent_header.number);
        validate_against_parent(&header, &parent_header, header.fork)?;
        let hash = header.hash();
        if let Some(expect) = expected_hash {
            if expect != hash {
                return Err(String::from("block hash mismatch"));
            }
        }
        if self.by_hash.contains_key(&hash) {
            return Ok(hash);
        }
        if header.transactions_root != block::transactions_root(&txs) {
            return Err(String::from("transactions root"));
        }
        if let Some(root) = header.withdrawals_root {
            if root != block::withdrawals_root(&withdrawals) {
                return Err(String::from("withdrawals root"));
            }
        }
        // Parent state is the live state only when importing on the head.
        if parent_hash != self.head().hash {
            return Err(String::from("parent is not head"));
        }
        self.state.begin_block_undo();
        let result = match stf::execute_block_with(&mut self.state, &header, &txs, parent_hash, &withdrawals) {
            Ok(result) => result,
            Err(err) => {
                self.state.revert_block_undo();
                return Err(err);
            }
        };
        if header.state_root != result.state_root
            || header.receipts_root != result.receipts_root
            || header.logs_bloom != result.logs_bloom
            || header.gas_used != result.gas_used
        {
            self.state.revert_block_undo();
            return Err(String::from("post-state mismatch"));
        }
        if let Some(blob) = header.blob_gas_used {
            if blob != result.blob_gas_used {
                self.state.revert_block_undo();
                return Err(String::from("blob gas used"));
            }
        }
        if let Some(expect) = header.requests_hash {
            if expect != result.requests_hash {
                self.state.revert_block_undo();
                return Err(String::from("requests hash"));
            }
        }
        if let Some(expect) = header.block_access_list_hash {
            if expect != result.block_access_list_hash {
                self.state.revert_block_undo();
                return Err(String::from("block access list hash"));
            }
        }
        let raw_header = header.encode();
        let raw_body = encode_body(&txs, &withdrawals, header.withdrawals_root.is_some());
        if let Err(err) = self.db.append_commit(
            header.number,
            &hash,
            &raw_header,
            &raw_body,
            &result.receipts,
            &self.state,
        ) {
            self.state.revert_block_undo();
            return Err(err);
        }
        self.state.clear_dirty();
        self.state.commit_block_undo();
        self.index_txs(header.number, &txs);
        self.by_hash.insert(hash, header.number);
        self.blocks.push(StoredBlock {
            header,
            hash,
            raw_header,
            raw_body,
            txs,
            withdrawals,
            receipts: result.receipts,
            requests: result.requests,
            block_access_list: result.block_access_list,
        });
        self.refresh_latest_json();
        Ok(hash)
    }

    pub fn refresh_latest_json(&mut self) {
        if let Some(block) = self.blocks.last() {
            self.latest_json = Some(block_json(block, false));
            self.latest_json_full = Some(block_json(block, true));
        }
    }

    pub fn set_head(&mut self, hash: [u8; 32]) -> Result<(), String> {
        if !self.by_hash.contains_key(&hash) {
            return Err(String::from("unknown head"));
        }
        if self.head().hash == hash {
            return Ok(());
        }
        Err(String::from("reorg not supported"))
    }

    pub fn build_payload(
        &mut self,
        timestamp: u64,
        prev_randao: [u8; 32],
        fee_recipient: [u8; 20],
        withdrawals: Vec<Withdrawal>,
        beacon_root: [u8; 32],
        slot: u64,
    ) -> Result<BuiltPayload, String> {
        let parent = self.head().clone();
        if timestamp <= parent.header.timestamp {
            return Err(String::from("timestamp"));
        }
        let fork = self.spec.fork_at(timestamp);
        let (target, max, fraction) = self.spec.blob_params(timestamp);
        let base_fee = block::calc_base_fee(
            parent.header.gas_limit,
            parent.header.gas_used,
            parent.header.base_fee.unwrap_or(U256::ZERO),
        );
        let excess = next_excess(&parent.header, target, max, fraction, fork);
        let mut header = Header {
            parent_hash: parent.hash,
            ommers_hash: parent.header.ommers_hash,
            beneficiary: fee_recipient,
            state_root: [0u8; 32],
            transactions_root: block::transactions_root(&[]),
            receipts_root: [0u8; 32],
            logs_bloom: [0u8; 256],
            difficulty: U256::ZERO,
            number: parent.header.number + 1,
            gas_limit: parent.header.gas_limit,
            gas_used: 0,
            timestamp,
            extra_data: Vec::new(),
            mix_hash: prev_randao,
            nonce: [0u8; 8],
            base_fee: Some(base_fee),
            withdrawals_root: if self.spec.shanghai_at(timestamp) {
                Some(block::withdrawals_root(&withdrawals))
            } else {
                None
            },
            blob_gas_used: if self.spec.cancun_at(timestamp) {
                Some(0)
            } else {
                None
            },
            excess_blob_gas: if self.spec.cancun_at(timestamp) {
                Some(excess)
            } else {
                None
            },
            parent_beacon_block_root: if self.spec.cancun_at(timestamp) {
                Some(beacon_root)
            } else {
                None
            },
            requests_hash: None,
            block_access_list_hash: None,
            slot_number: if fork.is_amsterdam() { Some(slot) } else { None },
            block_hashes: self.ancestor_hashes(parent.header.number),
            fork,
            chain_id: self.spec.chain_id,
            blob_max: max,
            blob_target: target,
            blob_fraction: fraction,
        };
        let mut state = self.state.clone();
        let result = stf::execute_block_with(&mut state, &header, &[], parent.hash, &withdrawals)?;
        header.state_root = result.state_root;
        header.receipts_root = result.receipts_root;
        header.logs_bloom = result.logs_bloom;
        header.gas_used = result.gas_used;
        if self.spec.prague_at(timestamp) {
            header.requests_hash = Some(result.requests_hash);
        }
        if fork.is_amsterdam() {
            header.block_access_list_hash = Some(result.block_access_list_hash);
        }
        let hash = header.hash();
        let raw_header = header.encode();
        let raw_body = encode_body(&[], &withdrawals, header.withdrawals_root.is_some());
        let mut id = [0u8; 8];
        let id_src = keccak256(&raw_header);
        id.copy_from_slice(&id_src[..8]);
        id[0] = if fork.is_amsterdam() {
            5
        } else if self.spec.prague_at(timestamp) {
            4
        } else if self.spec.cancun_at(timestamp) {
            3
        } else {
            2
        };
        let built = BuiltPayload {
            id,
            block: StoredBlock {
                header,
                hash,
                raw_header,
                raw_body,
                txs: Vec::new(),
                withdrawals,
                receipts: result.receipts,
                requests: result.requests,
                block_access_list: result.block_access_list,
            },
            block_value: U256::ZERO,
        };
        self.payloads.insert(id, built.clone());
        Ok(built)
    }

    pub fn call(
        &mut self,
        from: [u8; 20],
        to: Option<[u8; 20]>,
        data: Vec<u8>,
        value: U256,
        gas: u64,
    ) -> Result<Vec<u8>, String> {
        let head = self.head();
        let (target, max, fraction) = self.spec.blob_params(head.header.timestamp);
        let blob_base = stf::blob_base_fee_for(head.header.excess_blob_gas.unwrap_or(0), fraction);
        let env = BlockEnv {
            coinbase: head.header.beneficiary,
            timestamp: head.header.timestamp,
            number: head.header.number,
            prevrandao: head.header.mix_hash,
            gas_limit: head.header.gas_limit,
            base_fee: head.header.base_fee.unwrap_or(U256::ZERO),
            chain_id: self.spec.chain_id,
            blob_base_fee: blob_base,
            blob_hashes: Vec::new(),
            block_hashes: self.ancestor_hashes(head.header.number),
            fork: head.header.fork,
            slot_number: head.header.slot_number.unwrap_or(0),
        };
        let _ = (target, max);
        let mut interp = Interpreter::new(
            &mut self.state,
            env,
            TxEnv {
                origin: from,
                gas_price: U256::ZERO,
                blob_hashes: Vec::new(),
                authorizations: Vec::new(),
            },
        );
        interp.begin();
        let result = interp.call_message(from, to, value, data, gas, to.is_none(), None);
        interp.revert_all();
        drop(interp);
        if result.success {
            Ok(result.output)
        } else {
            Err(String::from("execution reverted"))
        }
    }

    fn index_txs(&mut self, number: u64, txs: &[Vec<u8>]) {
        for (i, raw) in txs.iter().enumerate() {
            let hash = keccak256(raw);
            self.tx_index.insert(hash, (number, i as u64));
        }
    }
}

fn validate_against_parent(header: &Header, parent: &Header, fork: Fork) -> Result<(), String> {
    if header.number != parent.number + 1 {
        return Err(String::from("block number"));
    }
    if header.timestamp <= parent.timestamp {
        return Err(String::from("timestamp"));
    }
    if header.gas_used > header.gas_limit {
        return Err(String::from("gas used"));
    }
    let delta = parent.gas_limit / 1024;
    if header.gas_limit >= parent.gas_limit + delta || header.gas_limit <= parent.gas_limit - delta {
        return Err(String::from("gas limit"));
    }
    if header.extra_data.len() > 32 {
        return Err(String::from("extra data"));
    }
    if !header.difficulty.is_zero() || header.nonce != [0u8; 8] {
        return Err(String::from("difficulty or nonce"));
    }
    let expected_base = block::calc_base_fee(
        parent.gas_limit,
        parent.gas_used,
        parent.base_fee.unwrap_or(U256::from_u64(1_000_000_000)),
    );
    if header.base_fee != Some(expected_base) {
        return Err(String::from("base fee"));
    }
    let expected_excess = next_excess(
        parent,
        header.blob_target,
        header.blob_max,
        header.blob_fraction,
        fork,
    );
    if header.excess_blob_gas.unwrap_or(0) != expected_excess && header.excess_blob_gas.is_some() {
        return Err(String::from("excess blob gas"));
    }
    Ok(())
}

fn next_excess(parent: &Header, target: u64, max: u64, fraction: u64, fork: Fork) -> u64 {
    let parent_excess = parent.excess_blob_gas.unwrap_or(0);
    let parent_used = parent.blob_gas_used.unwrap_or(0);
    let target_gas = target.saturating_mul(131_072);
    let parent_blob_gas = parent_excess.saturating_add(parent_used);
    if parent_blob_gas < target_gas {
        return 0;
    }
    if fork.at_least_osaka() {
        let parent_fraction = parent.blob_fraction;
        let blob_price = stf::blob_base_fee_for(parent_excess, parent_fraction);
        let target_price = blob_price.wrapping_mul(U256::from_u64(131_072));
        let reserve = parent
            .base_fee
            .unwrap_or(U256::ZERO)
            .wrapping_mul(U256::from_u64(8192));
        if reserve.gt(target_price) {
            let delta = max.saturating_sub(target);
            return parent_excess.saturating_add(parent_used.saturating_mul(delta) / max.max(1));
        }
    }
    let _ = fraction;
    parent_blob_gas - target_gas
}

pub fn encode_body(txs: &[Vec<u8>], withdrawals: &[Withdrawal], shanghai: bool) -> Vec<u8> {
    let mut tx_items = Vec::new();
    for raw in txs {
        if raw.first() == Some(&0x02) || raw.first() == Some(&0x01) || raw.first() == Some(&0x03) || raw.first() == Some(&0x04) {
            tx_items.push(Rlp::Bytes(raw.clone()));
        } else if let Ok(item) = rlp::decode(raw) {
            tx_items.push(item);
        } else {
            tx_items.push(Rlp::Bytes(raw.clone()));
        }
    }
    let mut fields = vec![Rlp::List(tx_items), Rlp::List(Vec::new())];
    if shanghai {
        let mut wd = Vec::new();
        for item in withdrawals {
            wd.push(Rlp::List(vec![
                Rlp::from_u64(item.index),
                Rlp::from_u64(item.validator_index),
                Rlp::Bytes(item.address.to_vec()),
                Rlp::from_u64(item.amount_gwei),
            ]));
        }
        fields.push(Rlp::List(wd));
    }
    rlp::encode(&Rlp::List(fields))
}

pub fn decode_body(raw: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<Withdrawal>), String> {
    let item = rlp::decode(raw)?;
    let fields = item.as_list()?;
    if fields.len() < 2 {
        return Err(String::from("short body"));
    }
    let mut txs = Vec::new();
    for tx in fields[0].as_list()? {
        match tx {
            Rlp::Bytes(b) => txs.push(b.clone()),
            Rlp::List(_) => txs.push(rlp::encode(tx)),
        }
    }
    let mut withdrawals = Vec::new();
    if fields.len() > 2 {
        for item in fields[2].as_list()? {
            let f = item.as_list()?;
            if f.len() < 4 {
                return Err(String::from("withdrawal"));
            }
            let addr = f[2].as_bytes()?;
            if addr.len() != 20 {
                return Err(String::from("withdrawal address"));
            }
            let mut address = [0u8; 20];
            address.copy_from_slice(addr);
            withdrawals.push(Withdrawal {
                index: f[0].to_u64()?,
                validator_index: f[1].to_u64()?,
                address,
                amount_gwei: f[3].to_u64()?,
            });
        }
    }
    Ok((txs, withdrawals))
}

fn db_header(raw: &[u8]) -> Result<Header, String> {
    let item = rlp::decode(raw)?;
    Header::decode(&item)
}

fn split_receipts(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if raw.len() < 4 {
        return Err(String::from("short receipts"));
    }
    let count = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let mut off = 4;
    let mut out = Vec::new();
    for _ in 0..count {
        if off + 4 > raw.len() {
            return Err(String::from("short receipt len"));
        }
        let n = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + n > raw.len() {
            return Err(String::from("short receipt"));
        }
        out.push(raw[off..off + n].to_vec());
        off += n;
    }
    Ok(out)
}

fn decode_receipts(raws: &[Vec<u8>], txs: &[Vec<u8>]) -> Result<Vec<Receipt>, String> {
    let mut out = Vec::new();
    for (i, raw) in raws.iter().enumerate() {
        let tx_type = txs.get(i).and_then(|t| t.first().copied()).unwrap_or(0);
        let payload = if tx_type == 0 || tx_type >= 0x7f {
            raw.as_slice()
        } else if raw.first() == Some(&tx_type) {
            &raw[1..]
        } else {
            raw.as_slice()
        };
        let item = rlp::decode(payload)?;
        let f = item.as_list()?;
        if f.len() < 4 {
            return Err(String::from("receipt"));
        }
        let success = match &f[0] {
            Rlp::Bytes(b) if b.is_empty() => false,
            Rlp::Bytes(b) if b.len() == 1 && b[0] == 1 => true,
            _ => true,
        };
        let bloom_bytes = f[2].as_bytes()?;
        let mut bloom = [0u8; 256];
        if bloom_bytes.len() == 256 {
            bloom.copy_from_slice(bloom_bytes);
        }
        out.push(Receipt {
            tx_type: if tx_type >= 0x7f { 0 } else { tx_type },
            success,
            cumulative_gas_used: f[1].to_u64()?,
            logs_bloom: bloom,
            logs: Vec::new(),
            block_gas_used: 0,
            state_gas_used: 0,
        });
    }
    Ok(out)
}

pub fn receipt_json(receipt: &Receipt, tx_hash: &[u8; 32], block: &StoredBlock, index: u64) -> String {
    let status = if receipt.success { "0x1" } else { "0x0" };
    let previous = if index == 0 {
        0
    } else {
        block
            .receipts
            .get(index as usize - 1)
            .map(|prev| prev.cumulative_gas_used)
            .unwrap_or(0)
    };
    let gas_used = receipt.cumulative_gas_used.saturating_sub(previous);
    let mut from = [0u8; 20];
    let mut to = String::from("null");
    if let Some(raw) = block.txs.get(index as usize) {
        if let Ok(tx) = Transaction::decode(raw) {
            if let Ok(sender) = tx.sender() {
                from = sender;
            }
            if let Some(addr) = tx.to {
                to = format!("\"{}\"", hex::encode_prefixed(&addr));
            }
        }
    }
    let mut logs = String::from("[");
    for (i, log) in receipt.logs.iter().enumerate() {
        if i > 0 {
            logs.push(',');
        }
        let mut topics = String::from("[");
        for (j, topic) in log.topics.iter().enumerate() {
            if j > 0 {
                topics.push(',');
            }
            topics.push_str(&format!("\"{}\"", hex::encode_prefixed(topic)));
        }
        topics.push(']');
        logs.push_str(&format!(
            "{{\"address\":\"{}\",\"topics\":{topics},\"data\":\"{}\",\"blockNumber\":\"{}\",\"transactionHash\":\"{}\",\"transactionIndex\":\"{}\",\"blockHash\":\"{}\",\"logIndex\":\"{}\",\"removed\":false}}",
            hex::encode_prefixed(&log.address),
            hex::encode_prefixed(&log.data),
            chainspec::hex_qty(block.header.number),
            hex::encode_prefixed(tx_hash),
            chainspec::hex_qty(index),
            hex::encode_prefixed(&block.hash),
            chainspec::hex_qty(i as u64),
        ));
    }
    logs.push(']');
    format!(
        "{{\"transactionHash\":\"{}\",\"transactionIndex\":\"{}\",\"blockHash\":\"{}\",\"blockNumber\":\"{}\",\"from\":\"{}\",\"to\":{to},\"cumulativeGasUsed\":\"{}\",\"gasUsed\":\"{}\",\"contractAddress\":null,\"logs\":{logs},\"logsBloom\":\"{}\",\"status\":\"{}\",\"effectiveGasPrice\":\"0x0\",\"type\":\"0x{:x}\"}}",
        hex::encode_prefixed(tx_hash),
        chainspec::hex_qty(index),
        hex::encode_prefixed(&block.hash),
        chainspec::hex_qty(block.header.number),
        hex::encode_prefixed(&from),
        chainspec::hex_qty(receipt.cumulative_gas_used),
        chainspec::hex_qty(gas_used),
        hex::encode_prefixed(&receipt.logs_bloom),
        status,
        receipt.tx_type
    )
}

pub fn block_json(block: &StoredBlock, full_txs: bool) -> String {
    let h = &block.header;
    let mut txs = String::from("[");
    for (i, raw) in block.txs.iter().enumerate() {
        if i > 0 {
            txs.push(',');
        }
        if full_txs {
            txs.push_str(&format!("\"{}\"", hex::encode_prefixed(raw)));
        } else {
            txs.push_str(&format!("\"{}\"", hex::encode_prefixed(&keccak256(raw))));
        }
    }
    txs.push(']');
    let mut extra = String::new();
    if let Some(fee) = h.base_fee {
        extra.push_str(&format!(",\"baseFeePerGas\":\"{}\"", chainspec::hex_u256(fee)));
    }
    if let Some(root) = h.withdrawals_root {
        extra.push_str(&format!(",\"withdrawalsRoot\":\"{}\"", hex::encode_prefixed(&root)));
    }
    if let Some(v) = h.blob_gas_used {
        extra.push_str(&format!(",\"blobGasUsed\":\"{}\"", chainspec::hex_qty(v)));
    }
    if let Some(v) = h.excess_blob_gas {
        extra.push_str(&format!(",\"excessBlobGas\":\"{}\"", chainspec::hex_qty(v)));
    }
    format!(
        "{{\"number\":\"{}\",\"hash\":\"{}\",\"parentHash\":\"{}\",\"nonce\":\"{}\",\"sha3Uncles\":\"{}\",\"logsBloom\":\"{}\",\"transactionsRoot\":\"{}\",\"stateRoot\":\"{}\",\"receiptsRoot\":\"{}\",\"miner\":\"{}\",\"difficulty\":\"{}\",\"totalDifficulty\":\"0x0\",\"extraData\":\"{}\",\"size\":\"0x0\",\"gasLimit\":\"{}\",\"gasUsed\":\"{}\",\"timestamp\":\"{}\",\"transactions\":{},\"uncles\":[],\"mixHash\":\"{}\"{}}}",
        chainspec::hex_qty(h.number),
        hex::encode_prefixed(&block.hash),
        hex::encode_prefixed(&h.parent_hash),
        hex::encode_prefixed(&h.nonce),
        hex::encode_prefixed(&h.ommers_hash),
        hex::encode_prefixed(&h.logs_bloom),
        hex::encode_prefixed(&h.transactions_root),
        hex::encode_prefixed(&h.state_root),
        hex::encode_prefixed(&h.receipts_root),
        hex::encode_prefixed(&h.beneficiary),
        chainspec::hex_u256(h.difficulty),
        hex::encode_prefixed(&h.extra_data),
        chainspec::hex_qty(h.gas_limit),
        chainspec::hex_qty(h.gas_used),
        chainspec::hex_qty(h.timestamp),
        txs,
        hex::encode_prefixed(&h.mix_hash),
        extra
    )
}

pub fn header_from_payload_fields(
    parent: [u8; 32],
    fee: [u8; 20],
    state_root: [u8; 32],
    receipts_root: [u8; 32],
    bloom: [u8; 256],
    random: [u8; 32],
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra: Vec<u8>,
    base_fee: U256,
    withdrawals_root: Option<[u8; 32]>,
    blob_gas: Option<u64>,
    excess: Option<u64>,
    beacon: Option<[u8; 32]>,
    requests_hash: Option<[u8; 32]>,
    bal_hash: Option<[u8; 32]>,
    slot: Option<u64>,
) -> Header {
    Header {
        parent_hash: parent,
        ommers_hash: {
            let mut h = [0u8; 32];
            let b = hex::decode("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347").unwrap();
            h.copy_from_slice(&b);
            h
        },
        beneficiary: fee,
        state_root,
        transactions_root: [0u8; 32],
        receipts_root,
        logs_bloom: bloom,
        difficulty: U256::ZERO,
        number,
        gas_limit,
        gas_used,
        timestamp,
        extra_data: extra,
        mix_hash: random,
        nonce: [0u8; 8],
        base_fee: Some(base_fee),
        withdrawals_root,
        blob_gas_used: blob_gas,
        excess_blob_gas: excess,
        parent_beacon_block_root: beacon,
        requests_hash,
        block_access_list_hash: bal_hash,
        slot_number: slot,
        block_hashes: Vec::new(),
        fork: Fork::Cancun,
        chain_id: 1,
        blob_max: 6,
        blob_target: 3,
        blob_fraction: 3_338_477,
    }
}

pub fn tx_sender(raw: &[u8], chain_id: u64) -> Option<[u8; 20]> {
    let tx = Transaction::decode(raw).ok()?;
    let _ = chain_id;
    tx.sender().ok()
}
