//! Crash-safe on-disk chain and state database.

use crate::block::{Header, Receipt};
use crate::hex;
use crate::state::{Account, State};
use crate::u256::U256;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;

pub struct ChainDb {
    pub dir: String,
    wal: RefCell<Option<File>>,
}

pub struct WalBlock {
    pub number: u64,
    pub hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub receipts: Vec<u8>,
    pub state: State,
}

impl ChainDb {
    pub fn open(dir: &str) -> Result<ChainDb, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("datadir: {e}"))?;
        std::fs::create_dir_all(format!("{dir}/headers")).map_err(|e| format!("headers: {e}"))?;
        std::fs::create_dir_all(format!("{dir}/bodies")).map_err(|e| format!("bodies: {e}"))?;
        std::fs::create_dir_all(format!("{dir}/receipts")).map_err(|e| format!("receipts: {e}"))?;
        Ok(ChainDb {
            dir: String::from(dir),
            wal: RefCell::new(None),
        })
    }

    pub fn has_head(&self) -> bool {
        std::fs::exists(format!("{}/chain.wal", self.dir)).unwrap_or(false)
            || std::fs::exists(format!("{}/HEAD", self.dir)).unwrap_or(false)
    }

    pub fn append_commit(
        &self,
        number: u64,
        hash: &[u8; 32],
        header: &[u8],
        body: &[u8],
        receipts: &[Receipt],
        state: &State,
    ) -> Result<(), String> {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"RBLK");
        raw.extend_from_slice(&number.to_le_bytes());
        raw.extend_from_slice(hash);
        push_bytes(&mut raw, header);
        push_bytes(&mut raw, body);
        let receipt_raw = encode_receipts(receipts);
        push_bytes(&mut raw, &receipt_raw);
        let state_raw = if number == 0 {
            encode_state(state)
        } else {
            encode_delta(state)
        };
        raw.push(if number == 0 { 0 } else { 1 });
        push_bytes(&mut raw, &state_raw);
        let path = format!("{}/chain.wal", self.dir);
        let mut slot = self.wal.borrow_mut();
        if slot.is_none() {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| format!("wal: {e}"))?;
            *slot = Some(file);
        }
        let file = slot.as_mut().unwrap();
        file.write_all(&raw).map_err(|e| format!("wal write: {e}"))?;
        file.sync_all().map_err(|e| format!("wal sync: {e}"))?;
        drop(slot);
        // HEAD is a convenience pointer. Recovery trusts the fsynced WAL.
        let text = format!("{number} {}\n", hex::encode(hash));
        std::fs::write(format!("{}/HEAD", self.dir), text.as_bytes()).map_err(|e| format!("HEAD: {e}"))
    }

    pub fn load_wal(&self) -> Result<Vec<WalBlock>, String> {
        let path = format!("{}/chain.wal", self.dir);
        let raw = std::fs::read(&path).map_err(|e| format!("wal: {e}"))?;
        let mut off = 0usize;
        let mut out = Vec::new();
        let mut running = State::new();
        while off + 4 + 8 + 32 <= raw.len() {
            if &raw[off..off + 4] != b"RBLK" {
                break;
            }
            off += 4;
            let number = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
            off += 8;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&raw[off..off + 32]);
            off += 32;
            let Some(header) = take_bytes(&raw, &mut off) else { break };
            let Some(body) = take_bytes(&raw, &mut off) else { break };
            let Some(receipts) = take_bytes(&raw, &mut off) else { break };
            if off >= raw.len() {
                break;
            }
            let kind = raw[off];
            off += 1;
            let Some(state_raw) = take_bytes(&raw, &mut off) else { break };
            if kind == 0 {
                running = decode_state(&state_raw)?;
            } else {
                if out.is_empty() {
                    return Err(String::from("delta before snapshot"));
                }
                apply_delta(&mut running, &state_raw)?;
            }
            out.push(WalBlock {
                number,
                hash,
                header,
                body,
                receipts,
                state: State::new(),
            });
        }
        if out.is_empty() {
            return Err(String::from("empty wal"));
        }
        let last = out.len() - 1;
        out[last].state = running;
        Ok(out)
    }

    pub fn write_head(&self, number: u64, hash: &[u8; 32]) -> Result<(), String> {
        let text = format!("{number} {}\n", hex::encode(hash));
        atomic_write(&format!("{}/HEAD", self.dir), text.as_bytes())
    }

    pub fn read_head(&self) -> Result<(u64, [u8; 32]), String> {
        let text = std::fs::read_to_string(format!("{}/HEAD", self.dir))
            .map_err(|e| format!("HEAD: {e}"))?;
        let mut parts = text.split_whitespace();
        let number = parts
            .next()
            .ok_or_else(|| String::from("HEAD number"))?
            .parse::<u64>()
            .map_err(|_| String::from("HEAD number"))?;
        let hash = parse32(parts.next().ok_or_else(|| String::from("HEAD hash"))?)?;
        Ok((number, hash))
    }

    pub fn put_header(&self, number: u64, raw: &[u8]) -> Result<(), String> {
        atomic_write(&format!("{}/headers/{number}", self.dir), raw)
    }

    pub fn get_header(&self, number: u64) -> Result<Vec<u8>, String> {
        std::fs::read(format!("{}/headers/{number}", self.dir)).map_err(|e| format!("header {number}: {e}"))
    }

    pub fn put_body(&self, number: u64, raw: &[u8]) -> Result<(), String> {
        atomic_write(&format!("{}/bodies/{number}", self.dir), raw)
    }

    pub fn get_body(&self, number: u64) -> Result<Vec<u8>, String> {
        std::fs::read(format!("{}/bodies/{number}", self.dir)).map_err(|e| format!("body {number}: {e}"))
    }

    pub fn put_receipts(&self, number: u64, receipts: &[Receipt]) -> Result<(), String> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(receipts.len() as u32).to_le_bytes());
        for receipt in receipts {
            let enc = receipt.encode();
            raw.extend_from_slice(&(enc.len() as u32).to_le_bytes());
            raw.extend_from_slice(&enc);
        }
        atomic_write(&format!("{}/receipts/{number}", self.dir), &raw)
    }

    pub fn get_receipts(&self, number: u64) -> Result<Vec<Vec<u8>>, String> {
        let raw = std::fs::read(format!("{}/receipts/{number}", self.dir))
            .map_err(|e| format!("receipts {number}: {e}"))?;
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

    pub fn put_state(&self, state: &State) -> Result<(), String> {
        atomic_write(&format!("{}/state.bin", self.dir), &encode_state(state))
    }

    pub fn get_state(&self) -> Result<State, String> {
        let raw = std::fs::read(format!("{}/state.bin", self.dir)).map_err(|e| format!("state: {e}"))?;
        decode_state(&raw)
    }

    pub fn put_hash_index(&self, hash: &[u8; 32], number: u64) -> Result<(), String> {
        atomic_write(
            &format!("{}/headers/h-{}", self.dir, hex::encode(hash)),
            &number.to_le_bytes(),
        )
    }

    pub fn number_of(&self, hash: &[u8; 32]) -> Option<u64> {
        let raw = std::fs::read(format!("{}/headers/h-{}", self.dir, hex::encode(hash))).ok()?;
        if raw.len() != 8 {
            return None;
        }
        Some(u64::from_le_bytes(raw.try_into().ok()?))
    }
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn take_bytes(raw: &[u8], off: &mut usize) -> Option<Vec<u8>> {
    if *off + 4 > raw.len() {
        return None;
    }
    let n = u32::from_le_bytes(raw[*off..*off + 4].try_into().ok()?) as usize;
    *off += 4;
    if *off + n > raw.len() {
        return None;
    }
    let out = raw[*off..*off + n].to_vec();
    *off += n;
    Some(out)
}

fn encode_account(acc: &Account) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&acc.nonce.to_le_bytes());
    out.extend_from_slice(&acc.balance.to_be_bytes());
    out.extend_from_slice(&(acc.code.len() as u32).to_le_bytes());
    out.extend_from_slice(&acc.code);
    out.extend_from_slice(&(acc.storage.len() as u32).to_le_bytes());
    for (slot, value) in &acc.storage {
        out.extend_from_slice(slot);
        out.extend_from_slice(&value.to_be_bytes());
    }
    out
}

fn encode_delta(state: &State) -> Vec<u8> {
    let dirty = state.take_dirty();
    let mut out = Vec::new();
    out.extend_from_slice(&(dirty.len() as u32).to_le_bytes());
    for addr in dirty {
        out.extend_from_slice(&addr);
        match state.accounts.get(&addr) {
            Some(acc) => {
                out.push(1);
                let enc = encode_account(acc);
                out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
                out.extend_from_slice(&enc);
            }
            None => out.push(0),
        }
    }
    out
}

fn apply_delta(state: &mut State, raw: &[u8]) -> Result<(), String> {
    if raw.len() < 4 {
        return Err(String::from("short delta"));
    }
    let count = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let mut off = 4;
    for _ in 0..count {
        if off + 21 > raw.len() {
            return Err(String::from("short delta account"));
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&raw[off..off + 20]);
        off += 20;
        let present = raw[off];
        off += 1;
        if present == 0 {
            state.accounts.remove(&addr);
            continue;
        }
        if off + 4 > raw.len() {
            return Err(String::from("short delta len"));
        }
        let n = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + n > raw.len() || n < 8 + 32 + 4 + 4 {
            return Err(String::from("short delta body"));
        }
        let body = &raw[off..off + n];
        off += n;
        let mut p = 0;
        let nonce = u64::from_le_bytes(body[p..p + 8].try_into().unwrap());
        p += 8;
        let balance = U256::from_be_bytes(&body[p..p + 32]);
        p += 32;
        let code_len = u32::from_le_bytes(body[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        if p + code_len + 4 > body.len() {
            return Err(String::from("short delta code"));
        }
        let code = body[p..p + code_len].to_vec();
        p += code_len;
        let slots = u32::from_le_bytes(body[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        let mut storage = HashMap::new();
        for _ in 0..slots {
            if p + 64 > body.len() {
                return Err(String::from("short delta slot"));
            }
            let mut slot = [0u8; 32];
            slot.copy_from_slice(&body[p..p + 32]);
            let value = U256::from_be_bytes(&body[p + 32..p + 64]);
            p += 64;
            storage.insert(slot, value);
        }
        state.accounts.insert(addr, Account::from_parts(nonce, balance, storage, code));
    }
    state.invalidate_trie();
    Ok(())
}

fn encode_receipts(receipts: &[Receipt]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&(receipts.len() as u32).to_le_bytes());
    for receipt in receipts {
        let enc = receipt.encode();
        raw.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        raw.extend_from_slice(&enc);
    }
    raw
}

fn atomic_write(path: &str, data: &[u8]) -> Result<(), String> {
    let tmp = format!("{path}.tmp");
    {
        let mut file = std::fs::File::create(&tmp).map_err(|e| format!("create {tmp}: {e}"))?;
        file.write_all(data).map_err(|e| format!("write {tmp}: {e}"))?;
        file.sync_all().map_err(|e| format!("sync {tmp}: {e}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {path}: {e}"))?;
    Ok(())
}

fn encode_state(state: &State) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"RSTATE1\n");
    out.extend_from_slice(&(state.accounts.len() as u32).to_le_bytes());
    for (addr, acc) in &state.accounts {
        out.extend_from_slice(addr);
        out.extend_from_slice(&acc.nonce.to_le_bytes());
        out.extend_from_slice(&acc.balance.to_be_bytes());
        out.extend_from_slice(&(acc.code.len() as u32).to_le_bytes());
        out.extend_from_slice(&acc.code);
        out.extend_from_slice(&(acc.storage.len() as u32).to_le_bytes());
        for (slot, value) in &acc.storage {
            out.extend_from_slice(slot);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
    out
}

fn decode_state(raw: &[u8]) -> Result<State, String> {
    if raw.len() < 12 || &raw[..8] != b"RSTATE1\n" {
        return Err(String::from("bad state file"));
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut off = 12;
    let mut state = State::new();
    for _ in 0..count {
        if off + 20 + 8 + 32 + 4 > raw.len() {
            return Err(String::from("short account"));
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&raw[off..off + 20]);
        off += 20;
        let nonce = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        off += 8;
        let balance = U256::from_be_bytes(&raw[off..off + 32]);
        off += 32;
        let code_len = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + code_len + 4 > raw.len() {
            return Err(String::from("short code"));
        }
        let code = raw[off..off + code_len].to_vec();
        off += code_len;
        let slots = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let mut storage = HashMap::new();
        for _ in 0..slots {
            if off + 64 > raw.len() {
                return Err(String::from("short storage"));
            }
            let mut slot = [0u8; 32];
            slot.copy_from_slice(&raw[off..off + 32]);
            let value = U256::from_be_bytes(&raw[off + 32..off + 64]);
            off += 64;
            storage.insert(slot, value);
        }
        state.accounts.insert(addr, Account::from_parts(nonce, balance, storage, code));
    }
    Ok(state)
}

fn parse32(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text)?;
    if bytes.len() != 32 {
        return Err(String::from("hash length"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_header(raw: &[u8]) -> Result<Header, String> {
    let item = crate::rlp::decode(raw)?;
    Header::decode(&item)
}
