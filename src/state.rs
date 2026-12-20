use crate::keccak::keccak256;
use crate::mpt::{self, Trie};
use crate::rlp::{self, Rlp};
use crate::u256::U256;
use std::collections::{HashMap, HashSet};

#[derive(Clone)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub storage: HashMap<[u8; 32], U256>,
    pub code: Vec<u8>,
    code_hash: [u8; 32],
    code_hash_ready: bool,
}

impl Account {
    pub fn new() -> Account {
        Account {
            nonce: 0,
            balance: U256::ZERO,
            storage: HashMap::new(),
            code: Vec::new(),
            code_hash: mpt::EMPTY_CODE_HASH,
            code_hash_ready: false,
        }
    }

    pub fn from_parts(nonce: u64, balance: U256, storage: HashMap<[u8; 32], U256>, code: Vec<u8>) -> Account {
        let mut acc = Account {
            nonce,
            balance,
            storage,
            code,
            code_hash: mpt::EMPTY_CODE_HASH,
            code_hash_ready: false,
        };
        acc.refresh_code_hash();
        acc
    }

    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code.is_empty()
    }

    pub fn refresh_code_hash(&mut self) {
        if self.code.is_empty() {
            self.code_hash = mpt::EMPTY_CODE_HASH;
        } else {
            self.code_hash = keccak256(&self.code);
        }
        self.code_hash_ready = true;
    }

    pub fn code_hash(&self) -> [u8; 32] {
        if self.code_hash_ready {
            self.code_hash
        } else if self.code.is_empty() {
            mpt::EMPTY_CODE_HASH
        } else {
            keccak256(&self.code)
        }
    }

    pub fn set_code_bytes(&mut self, code: Vec<u8>) {
        self.code = code;
        self.refresh_code_hash();
    }

    pub fn clear_code(&mut self) {
        self.code.clear();
        self.code_hash = mpt::EMPTY_CODE_HASH;
        self.code_hash_ready = true;
    }

    pub fn storage_root(&self) -> [u8; 32] {
        storage_root_of(&self.storage)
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

fn storage_root_of(storage: &HashMap<[u8; 32], U256>) -> [u8; 32] {
    if storage.is_empty() {
        return mpt::EMPTY_ROOT;
    }
    let mut trie = Trie::new();
    let mut any = false;
    for (k, v) in storage {
        if v.is_zero() {
            continue;
        }
        any = true;
        let encoded = rlp::encode(&Rlp::from_u256(*v));
        trie.insert(&keccak256(k), &encoded);
    }
    if any {
        trie.root_hash()
    } else {
        mpt::EMPTY_ROOT
    }
}

#[derive(Clone)]
pub struct State {
    pub accounts: HashMap<[u8; 20], Account>,
    cache_valid: std::cell::Cell<bool>,
    cache_addr: std::cell::Cell<[u8; 20]>,
    cache_slot: std::cell::Cell<[u8; 32]>,
    cache_value: std::cell::Cell<U256>,
    trie: std::cell::RefCell<Trie>,
    trie_ready: std::cell::Cell<bool>,
    trie_built: std::cell::Cell<bool>,
    dirty: std::cell::RefCell<HashSet<[u8; 20]>>,
    undo: std::cell::RefCell<Option<HashMap<[u8; 20], Option<Account>>>>,
    last_dirty: std::cell::Cell<[u8; 20]>,
    last_dirty_valid: std::cell::Cell<bool>,
    undo_active: std::cell::Cell<bool>,
}

impl State {
    pub fn new() -> State {
        State {
            accounts: HashMap::new(),
            cache_valid: std::cell::Cell::new(false),
            cache_addr: std::cell::Cell::new([0u8; 20]),
            cache_slot: std::cell::Cell::new([0u8; 32]),
            cache_value: std::cell::Cell::new(U256::ZERO),
            trie: std::cell::RefCell::new(Trie::new()),
            trie_ready: std::cell::Cell::new(false),
            trie_built: std::cell::Cell::new(false),
            dirty: std::cell::RefCell::new(HashSet::new()),
            undo: std::cell::RefCell::new(None),
            last_dirty: std::cell::Cell::new([0u8; 20]),
            last_dirty_valid: std::cell::Cell::new(false),
            undo_active: std::cell::Cell::new(false),
        }
    }

    fn note_undo(&self, addr: [u8; 20]) {
        if !self.undo_active.get() {
            return;
        }
        let mut undo = self.undo.borrow_mut();
        if let Some(map) = undo.as_mut() {
            if !map.contains_key(&addr) {
                map.insert(addr, self.accounts.get(&addr).cloned());
            }
        }
    }

    pub fn begin_block_undo(&self) {
        *self.undo.borrow_mut() = Some(HashMap::new());
        self.undo_active.set(true);
    }

    pub fn commit_block_undo(&self) {
        *self.undo.borrow_mut() = None;
        self.undo_active.set(false);
    }

    pub fn revert_block_undo(&mut self) {
        self.undo_active.set(false);
        let saved = self.undo.borrow_mut().take();
        if let Some(map) = saved {
            for (addr, prev) in map {
                match prev {
                    Some(account) => {
                        self.accounts.insert(addr, account);
                    }
                    None => {
                        self.accounts.remove(&addr);
                    }
                }
            }
        }
        self.cache_valid.set(false);
        self.invalidate_trie();
    }

    pub fn mark_dirty(&self, addr: [u8; 20]) {
        if !self.trie_ready.get() && self.last_dirty_valid.get() && self.last_dirty.get() == addr {
            return;
        }
        if self.trie_ready.get() || !self.dirty.borrow().contains(&addr) {
            self.dirty.borrow_mut().insert(addr);
        }
        self.trie_ready.set(false);
        self.last_dirty.set(addr);
        self.last_dirty_valid.set(true);
    }

    pub fn take_dirty(&self) -> Vec<[u8; 20]> {
        let mut out = Vec::new();
        for addr in self.dirty.borrow().iter() {
            out.push(*addr);
        }
        out
    }

    pub fn clear_dirty(&self) {
        self.dirty.borrow_mut().clear();
        self.last_dirty_valid.set(false);
    }

    pub fn invalidate_trie(&self) {
        self.trie_built.set(false);
        self.trie_ready.set(false);
        self.dirty.borrow_mut().clear();
        self.last_dirty_valid.set(false);
    }

    pub fn get(&self, addr: &[u8; 20]) -> Option<&Account> {
        crate::bal::note_account(*addr);
        self.accounts.get(addr)
    }

    pub fn get_mut_or_create(&mut self, addr: [u8; 20]) -> &mut Account {
        self.note_undo(addr);
        self.mark_dirty(addr);
        self.accounts.entry(addr).or_insert_with(Account::new)
    }

    pub fn set_balance(&mut self, addr: [u8; 20], balance: U256) {
        self.get_mut_or_create(addr).balance = balance;
    }

    pub fn set_nonce(&mut self, addr: [u8; 20], nonce: u64) {
        self.get_mut_or_create(addr).nonce = nonce;
    }

    pub fn set_code(&mut self, addr: [u8; 20], code: Vec<u8>) {
        self.get_mut_or_create(addr).set_code_bytes(code);
    }

    pub fn code_len(&self, addr: &[u8; 20]) -> usize {
        crate::bal::note_account(*addr);
        self.accounts.get(addr).map(|a| a.code.len()).unwrap_or(0)
    }

    pub fn delegation(&self, addr: &[u8; 20]) -> Option<[u8; 20]> {
        crate::bal::note_account(*addr);
        match self.accounts.get(addr) {
            Some(a) => crate::fork::delegation_target(&a.code),
            None => None,
        }
    }

    pub fn exists(&self, addr: &[u8; 20]) -> bool {
        crate::bal::note_account(*addr);
        match self.accounts.get(addr) {
            Some(a) => !a.is_empty() || !a.storage.is_empty(),
            None => false,
        }
    }

    pub fn balance(&self, addr: &[u8; 20]) -> U256 {
        crate::bal::note_account(*addr);
        self.accounts
            .get(addr)
            .map(|a| a.balance)
            .unwrap_or(U256::ZERO)
    }

    pub fn nonce(&self, addr: &[u8; 20]) -> u64 {
        crate::bal::note_account(*addr);
        self.accounts.get(addr).map(|a| a.nonce).unwrap_or(0)
    }

    pub fn code(&self, addr: &[u8; 20]) -> Vec<u8> {
        crate::bal::note_account(*addr);
        self.accounts
            .get(addr)
            .map(|a| a.code.clone())
            .unwrap_or_else(Vec::new)
    }

    pub fn code_hash(&self, addr: &[u8; 20]) -> [u8; 32] {
        match self.accounts.get(addr) {
            Some(a) if !a.code.is_empty() => a.code_hash(),
            Some(_) => mpt::EMPTY_CODE_HASH,
            None => [0u8; 32],
        }
    }

    pub fn code_is_empty(&self, addr: &[u8; 20]) -> bool {
        match self.accounts.get(addr) {
            Some(a) => a.code.is_empty(),
            None => true,
        }
    }

    pub fn storage(&self, addr: &[u8; 20], slot: &[u8; 32]) -> U256 {
        crate::bal::note_storage(*addr, *slot);
        if self.cache_valid.get() && self.cache_addr.get() == *addr && self.cache_slot.get() == *slot {
            return self.cache_value.get();
        }
        let value = self
            .accounts
            .get(addr)
            .and_then(|a| a.storage.get(slot).copied())
            .unwrap_or(U256::ZERO);
        self.cache_valid.set(true);
        self.cache_addr.set(*addr);
        self.cache_slot.set(*slot);
        self.cache_value.set(value);
        value
    }

    pub fn storage_for_sstore(&self, addr: &[u8; 20], slot: &[u8; 32]) -> U256 {
        if self.cache_valid.get() && self.cache_addr.get() == *addr && self.cache_slot.get() == *slot {
            crate::bal::note_storage(*addr, *slot);
            return self.cache_value.get();
        }
        crate::bal::note_storage(*addr, *slot);
        self.accounts
            .get(addr)
            .and_then(|a| a.storage.get(slot).copied())
            .unwrap_or(U256::ZERO)
    }

    pub fn set_storage(&mut self, addr: [u8; 20], slot: [u8; 32], value: U256) {
        self.note_undo(addr);
        let acc = self.accounts.entry(addr).or_insert_with(Account::new);
        if value.is_zero() {
            acc.storage.remove(&slot);
        } else {
            acc.storage.insert(slot, value);
        }
        self.mark_dirty(addr);
        self.cache_valid.set(true);
        self.cache_addr.set(addr);
        self.cache_slot.set(slot);
        self.cache_value.set(value);
    }

    pub fn remove_account(&mut self, addr: [u8; 20]) {
        self.note_undo(addr);
        self.accounts.remove(&addr);
        self.mark_dirty(addr);
    }

    pub fn restore_account(&mut self, addr: [u8; 20], account: Option<Account>) {
        self.note_undo(addr);
        match account {
            Some(account) => {
                self.accounts.insert(addr, account);
            }
            None => {
                self.accounts.remove(&addr);
            }
        }
        self.mark_dirty(addr);
        self.cache_valid.set(false);
    }

    pub fn touch_account(&mut self, addr: [u8; 20]) -> Option<&mut Account> {
        self.note_undo(addr);
        self.mark_dirty(addr);
        self.accounts.get_mut(&addr)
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
        if !self.trie_built.get() {
            let mut fresh = Trie::new();
            for (addr, acc) in &self.accounts {
                if acc.is_empty() && acc.storage.is_empty() {
                    continue;
                }
                fresh.insert(&keccak256(addr), &acc.encode());
            }
            let root = fresh.root_hash();
            *self.trie.borrow_mut() = fresh;
            self.trie_built.set(true);
            self.trie_ready.set(true);
            return root;
        }
        if !self.trie_ready.get() {
            let dirty = self.take_dirty();
            let mut trie = self.trie.borrow_mut();
            for addr in dirty {
                match self.accounts.get(&addr) {
                    Some(acc) if !(acc.is_empty() && acc.storage.is_empty()) => {
                        trie.insert(&keccak256(&addr), &acc.encode());
                    }
                    _ => {
                        trie.delete(&keccak256(&addr));
                    }
                }
            }
            let root = trie.root_hash();
            self.trie_ready.set(true);
            return root;
        }
        self.trie.borrow_mut().root_hash()
    }
}
