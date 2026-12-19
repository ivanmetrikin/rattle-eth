use crate::keccak::keccak256;
use crate::mpt::{self, Trie};
use crate::rlp::{self, Rlp};
use crate::u256::U256;
use std::collections::HashMap;

#[derive(Clone)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub storage: HashMap<[u8; 32], U256>,
    pub code: Vec<u8>,
}

impl Account {
    pub fn new() -> Account {
        Account {
            nonce: 0,
            balance: U256::ZERO,
            storage: HashMap::new(),
            code: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code.is_empty()
    }

    pub fn code_hash(&self) -> [u8; 32] {
        if self.code.is_empty() {
            mpt::EMPTY_CODE_HASH
        } else {
            keccak256(&self.code)
        }
    }

    pub fn storage_root(&self) -> [u8; 32] {
        let mut trie = Trie::new();
        for (k, v) in &self.storage {
            if v.is_zero() {
                continue;
            }
            let encoded = rlp::encode(&Rlp::from_u256(*v));
            trie.insert(&keccak256(k), &encoded);
        }
        trie.root_hash()
    }

    pub fn encode(&self) -> Vec<u8> {
        let item = Rlp::List(vec![
            Rlp::from_u64(self.nonce),
            Rlp::from_u256(self.balance),
            Rlp::Bytes(self.storage_root().to_vec()),
            Rlp::Bytes(self.code_hash().to_vec()),
        ]);
        rlp::encode(&item)
    }
}

#[derive(Clone)]
pub struct State {
    pub accounts: HashMap<[u8; 20], Account>,
}

impl State {
    pub fn new() -> State {
        State {
            accounts: HashMap::new(),
        }
    }

    pub fn get(&self, addr: &[u8; 20]) -> Option<&Account> {
        self.accounts.get(addr)
    }

    pub fn get_mut_or_create(&mut self, addr: [u8; 20]) -> &mut Account {
        self.accounts.entry(addr).or_insert_with(Account::new)
    }

    pub fn exists(&self, addr: &[u8; 20]) -> bool {
        match self.accounts.get(addr) {
            Some(a) => !a.is_empty() || !a.storage.is_empty(),
            None => false,
        }
    }

    pub fn balance(&self, addr: &[u8; 20]) -> U256 {
        self.accounts
            .get(addr)
            .map(|a| a.balance)
            .unwrap_or(U256::ZERO)
    }

    pub fn nonce(&self, addr: &[u8; 20]) -> u64 {
        self.accounts.get(addr).map(|a| a.nonce).unwrap_or(0)
    }

    pub fn code(&self, addr: &[u8; 20]) -> Vec<u8> {
        self.accounts
            .get(addr)
            .map(|a| a.code.clone())
            .unwrap_or_else(Vec::new)
    }

    pub fn storage(&self, addr: &[u8; 20], slot: &[u8; 32]) -> U256 {
        self.accounts
            .get(addr)
            .and_then(|a| a.storage.get(slot).copied())
            .unwrap_or(U256::ZERO)
    }

    pub fn set_storage(&mut self, addr: [u8; 20], slot: [u8; 32], value: U256) {
        let acc = self.get_mut_or_create(addr);
        if value.is_zero() {
            acc.storage.remove(&slot);
        } else {
            acc.storage.insert(slot, value);
        }
    }

    pub fn transfer(&mut self, from: [u8; 20], to: [u8; 20], value: U256) -> Result<(), String> {
        if value.is_zero() {
            self.get_mut_or_create(to);
            return Ok(());
        }
        {
            let src = self.get_mut_or_create(from);
            if src.balance.lt(value) {
                return Err(String::from("insufficient balance"));
            }
            src.balance = src.balance.wrapping_sub(value);
        }
        let dst = self.get_mut_or_create(to);
        dst.balance = dst.balance.wrapping_add(value);
        Ok(())
    }

    pub fn state_root(&self) -> [u8; 32] {
        let mut trie = Trie::new();
        for (addr, acc) in &self.accounts {
            if acc.is_empty() && acc.storage.is_empty() {
                continue;
            }
            trie.insert(&keccak256(addr), &acc.encode());
        }
        trie.root_hash()
    }
}
