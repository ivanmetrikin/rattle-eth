//! Crash-safe on-disk chain and state database.

use crate::block::{Header, Receipt};
use crate::hex;
use crate::state::{Account, State};
use crate::u256::U256;
use std::collections::HashMap;
use std::io::Write;

pub struct ChainDb {
    pub dir: String,
}

impl ChainDb {
    pub fn open(dir: &str) -> Result<ChainDb, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("datadir: {e}"))?;
        std::fs::create_dir_all(format!("{dir}/headers")).map_err(|e| format!("headers: {e}"))?;
        std::fs::create_dir_all(format!("{dir}/bodies")).map_err(|e| format!("bodies: {e}"))?;
        std::fs::create_dir_all(format!("{dir}/receipts")).map_err(|e| format!("receipts: {e}"))?;
        Ok(ChainDb {
            dir: String::from(dir),
        })
    }

    pub fn has_head(&self) -> bool {
        std::fs::exists(format!("{}/HEAD", self.dir)).unwrap_or(false)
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
        state.accounts.insert(
            addr,
            Account {
                nonce,
                balance,
                storage,
                code,
            },
        );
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
