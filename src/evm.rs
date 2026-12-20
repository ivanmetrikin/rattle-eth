use crate::keccak::keccak256;
use crate::precompile;
use crate::rlp::{self, Rlp};
use crate::state::{Account, State};
use crate::u256::U256;
use std::collections::HashMap;

#[derive(Clone, Copy)]
enum Undo {
    Account(u32),
    Storage([u8; 20], [u8; 32], U256),
    Transient(([u8; 20], [u8; 32]), Option<U256>),
    WarmAccount([u8; 20]),
    Slot(u32),
    Created([u8; 20]),
    Selfdestruct([u8; 20]),
}

#[derive(Clone)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Clone)]
pub struct BlockEnv {
    pub coinbase: [u8; 20],
    pub timestamp: u64,
    pub number: u64,
    pub prevrandao: [u8; 32],
    pub gas_limit: u64,
    pub base_fee: U256,
    pub chain_id: u64,
    pub blob_base_fee: U256,
    pub blob_hashes: Vec<[u8; 32]>,
    /// Recent block hashes as `(number, hash)`. `BLOCKHASH` returns zero when
    /// the requested number is outside the 256-block window or absent here.
    pub block_hashes: Vec<(u64, [u8; 32])>,
    pub fork: crate::fork::Fork,
    pub slot_number: u64,
}

#[derive(Clone)]
pub struct TxEnv {
    pub origin: [u8; 20],
    pub gas_price: U256,
    pub blob_hashes: Vec<[u8; 32]>,
    pub authorizations: Vec<crate::tx::Authorization>,
}

#[derive(Clone)]
pub struct ExecResult {
    pub success: bool,
    pub gas_used: u64,
    pub gas_refund: u64,
    pub output: Vec<u8>,
    pub logs: Vec<Log>,
    pub created: Option<[u8; 20]>,
    pub state_gas_left: u64,
    pub state_gas_used: u64,
    pub reverted: bool,
    /// Execution gas left in the frame. State-gas credits can raise this
    /// above the gas the frame started with.
    pub gas_left: u64,
}

struct Frame {
    code: Vec<u8>,
    jumpdests: Vec<bool>,
    pc: usize,
    stack: Vec<U256>,
    memory: Vec<u8>,
    gas: u64,
    address: [u8; 20],
    caller: [u8; 20],
    value: U256,
    data: Vec<u8>,
    static_call: bool,
    is_create: bool,
    return_data: Vec<u8>,
}

#[derive(Clone, Copy)]
struct SlotRec {
    original: U256,
    known: bool,
    warm: bool,
}

pub struct Interpreter<'a> {
    pub state: &'a mut State,
    pub block: BlockEnv,
    pub tx: TxEnv,
    pub logs: Vec<Log>,
    pub refund: i64,
    pub auth_refund: i64,
    pub slot_rec: HashMap<([u8; 20], [u8; 32]), SlotRec>,
    pub transient: HashMap<([u8; 20], [u8; 32]), U256>,
    pub warm_accounts: HashMap<[u8; 20], bool>,
    pub created: HashMap<[u8; 20], bool>,
    pub selfdestructed: Vec<[u8; 20]>,
    pub snapshot: Option<State>,
    orig_valid: bool,
    orig_addr: [u8; 20],
    orig_slot: [u8; 32],
    orig_value: U256,
    warm_valid: bool,
    warm_addr: [u8; 20],
    warm_slot: [u8; 32],
    undo: Vec<Undo>,
    account_undo: Vec<([u8; 20], Option<Account>)>,
    slot_undo: Vec<(([u8; 20], [u8; 32]), Option<SlotRec>)>,
    journal: u32,
    depth: u32,
    pub state_gas_left: u64,
    state_gas_baseline: u64,
    state_gas_spilled: u64,
    pub state_gas_used: u64,
}

impl<'a> Interpreter<'a> {
    pub fn new(state: &'a mut State, block: BlockEnv, tx: TxEnv) -> Interpreter<'a> {
        Interpreter {
            state,
            block,
            tx,
            logs: Vec::new(),
            refund: 0,
            auth_refund: 0,
            slot_rec: HashMap::new(),
            transient: HashMap::new(),
            warm_accounts: HashMap::new(),
            created: HashMap::new(),
            selfdestructed: Vec::new(),
            snapshot: None,
            orig_valid: false,
            orig_addr: [0u8; 20],
            orig_slot: [0u8; 32],
            orig_value: U256::ZERO,
            warm_valid: false,
            warm_addr: [0u8; 20],
            warm_slot: [0u8; 32],
            undo: Vec::new(),
            account_undo: Vec::new(),
            slot_undo: Vec::new(),
            journal: 0,
            depth: 0,
            state_gas_left: 0,
            state_gas_baseline: 0,
            state_gas_spilled: 0,
            state_gas_used: 0,
        }
    }

    pub fn state_gas_spilled(&self) -> u64 {
        self.state_gas_spilled
    }

    pub fn restore_state_gas(&mut self, left: u64, used: u64, spilled: u64) {
        self.state_gas_left = left;
        self.state_gas_used = used;
        self.state_gas_spilled = spilled;
    }

    fn restore_failed_frame_gas(
        &mut self,
        result: &mut ExecResult,
        budget: u64,
        left: u64,
        used: u64,
        spilled: u64,
    ) {
        if !self.block.fork.is_amsterdam() {
            return;
        }
        let spill = self.state_gas_spilled.saturating_sub(spilled);
        self.restore_state_gas(left, used, spilled);
        // A revert returns the execution gas that state charges borrowed.
        // An exceptional halt forfeits that gas with the rest of the frame.
        // Nested frames refill only their own spill, which the caller adds.
        if result.reverted && self.depth <= 1 {
            result.gas_used = result.gas_used.saturating_sub(spill);
            result.gas_left = result.gas_left.saturating_add(spill);
        }
    }

    fn absorb_child_spill(&mut self, parent_spill: u64, result: &mut ExecResult) {
        if !self.block.fork.is_amsterdam() {
            return;
        }
        self.state_gas_spilled = self.state_gas_spilled.saturating_add(parent_spill);
        let repay = core::cmp::min(self.state_gas_left, self.state_gas_spilled);
        self.state_gas_left -= repay;
        self.state_gas_spilled -= repay;
        result.gas_left = result.gas_left.saturating_add(repay);
    }

    pub fn set_state_gas(&mut self, reservoir: u64) {
        self.state_gas_left = reservoir;
        self.state_gas_baseline = reservoir;
        self.state_gas_spilled = 0;
        self.state_gas_used = 0;
    }

    pub fn begin(&mut self) {
        self.undo.clear();
        self.account_undo.clear();
        self.slot_undo.clear();
        if self.undo.capacity() < 256 {
            self.undo.reserve(256);
        }
        self.journal = 1;
        self.snapshot = None;
        self.warm_accounts.insert(self.tx.origin, true);
        self.warm_accounts.insert(self.block.coinbase, true);
        let last = if self.block.fork.at_least_prague() { 0x11 } else { 10 };
        for i in 1..=last {
            let mut addr = [0u8; 20];
            addr[19] = i;
            self.warm_accounts.insert(addr, true);
        }
        if self.block.fork.at_least_osaka() {
            let mut addr = [0u8; 20];
            addr[18] = 0x01;
            self.warm_accounts.insert(addr, true);
        }
    }

    pub fn finalize_selfdestructs(&mut self) {
        for addr in self.selfdestructed.drain(..) {
            if self.block.fork.is_amsterdam() {
                if let Some(acc) = self.state.touch_account(addr) {
                    acc.nonce = 0;
                    acc.clear_code();
                    acc.storage.clear();
                }
            } else {
                self.state.remove_account(addr);
            }
        }
    }

    pub fn is_warm(&self, addr: [u8; 20]) -> bool {
        self.warm_accounts.contains_key(&addr)
    }

    pub fn warm(&mut self, addr: [u8; 20]) {
        self.warm_account(addr);
    }

    pub fn commit_snapshot(&mut self) {
        self.undo.clear();
        self.snapshot = None;
    }

    pub fn revert_all(&mut self) {
        self.selfdestructed.clear();
        self.rewind(0);
        self.undo.clear();
        self.snapshot = None;
    }

    pub fn call_message(
        &mut self,
        caller: [u8; 20],
        to: Option<[u8; 20]>,
        value: U256,
        data: Vec<u8>,
        gas: u64,
        is_create: bool,
        create2_salt: Option<[u8; 32]>,
    ) -> ExecResult {
        self.warm_account(caller);
        if let Some(dest) = to {
            self.warm_account(dest);
        }
        let mut result = if is_create {
            // The transaction already incremented the sender nonce. CREATE uses that nonce.
            let nonce = self.state.nonce(&caller);
            if nonce > 0 {
                self.journal_account(caller);
                self.state.set_nonce(caller, nonce - 1);
            }
            self.create(caller, value, data, gas, create2_salt, false)
        } else {
            let dest = to.unwrap();
            self.call(caller, dest, dest, value, data, gas, false, true)
        };
        result.state_gas_left = self.state_gas_left;
        result.state_gas_used = self.state_gas_used;
        result
    }

    fn journal_account(&mut self, addr: [u8; 20]) {
        if self.journal == 0 {
            return;
        }
        let prev = self.state.accounts.get(&addr).cloned();
        let index = self.account_undo.len() as u32;
        self.account_undo.push((addr, prev));
        self.undo.push(Undo::Account(index));
    }

    fn journal_storage(&mut self, addr: [u8; 20], slot: [u8; 32]) {
        if self.journal == 0 {
            return;
        }
        let prev = self.state.storage_for_sstore(&addr, &slot);
        self.undo.push(Undo::Storage(addr, slot, prev));
    }

    fn journal_storage_prev(&mut self, addr: [u8; 20], slot: [u8; 32], prev: U256) {
        if self.journal == 0 {
            return;
        }
        self.undo.push(Undo::Storage(addr, slot, prev));
    }

    fn rewind(&mut self, mark: usize) {
        while self.undo.len() > mark {
            match self.undo.pop().unwrap() {
                Undo::Account(index) => {
                    let (addr, prev) = self.account_undo[index as usize].clone();
                    self.state.restore_account(addr, prev);
                }
                Undo::Storage(addr, slot, prev) => {
                    self.state.set_storage(addr, slot, prev);
                }
                Undo::Transient(key, prev) => match prev {
                    Some(value) => {
                        self.transient.insert(key, value);
                    }
                    None => {
                        self.transient.remove(&key);
                    }
                },
                Undo::WarmAccount(addr) => {
                    self.warm_accounts.remove(&addr);
                }
                Undo::Slot(index) => {
                    let (key, prev) = self.slot_undo[index as usize];
                    match prev {
                        Some(rec) => {
                            self.slot_rec.insert(key, rec);
                        }
                        None => {
                            self.slot_rec.remove(&key);
                        }
                    }
                }
                Undo::Created(addr) => {
                    self.created.remove(&addr);
                }
                Undo::Selfdestruct(addr) => {
                    let n = self.selfdestructed.len();
                    if n > 0 && self.selfdestructed[n - 1] == addr {
                        self.selfdestructed.pop();
                    }
                }
            }
        }
        self.warm_valid = false;
        self.orig_valid = false;
    }

    fn original(&mut self, addr: [u8; 20], slot: [u8; 32]) -> U256 {
        if self.orig_valid && self.orig_addr == addr && self.orig_slot == slot {
            return self.orig_value;
        }
        let v = if let Some(rec) = self.slot_rec.get(&(addr, slot)) {
            if rec.known {
                rec.original
            } else {
                let v = self.state.storage(&addr, &slot);
                let warm = rec.warm;
                self.remember_slot(
                    (addr, slot),
                    SlotRec {
                        original: v,
                        known: true,
                        warm,
                    },
                );
                v
            }
        } else {
            let v = self.state.storage(&addr, &slot);
            self.remember_slot(
                (addr, slot),
                SlotRec {
                    original: v,
                    known: true,
                    warm: false,
                },
            );
            v
        };
        self.orig_valid = true;
        self.orig_addr = addr;
        self.orig_slot = slot;
        self.orig_value = v;
        v
    }

    fn warm_account(&mut self, addr: [u8; 20]) -> bool {
        if self.warm_accounts.contains_key(&addr) {
            true
        } else {
            if self.journal > 0 {
                self.undo.push(Undo::WarmAccount(addr));
            }
            self.warm_accounts.insert(addr, true);
            false
        }
    }

    fn remember_slot(&mut self, key: ([u8; 20], [u8; 32]), rec: SlotRec) {
        // Top-level failure restores the slot_rec snapshot taken by the call.
        // Nested frames rewind slot records from the journal.
        if self.journal > 1 {
            let prev = self.slot_rec.get(&key).copied();
            let index = self.slot_undo.len() as u32;
            self.slot_undo.push((key, prev));
            self.undo.push(Undo::Slot(index));
        }
        self.slot_rec.insert(key, rec);
    }

    fn note_created(&mut self, addr: [u8; 20]) {
        if !self.created.contains_key(&addr) {
            if self.journal > 0 {
                self.undo.push(Undo::Created(addr));
            }
            self.created.insert(addr, true);
        }
    }

    fn cold_account_extra(&self) -> u64 {
        if self.block.fork.is_amsterdam() {
            2900
        } else {
            2500
        }
    }

    fn emit_transfer(&mut self, from: [u8; 20], to: [u8; 20], value: U256) {
        if value.is_zero() {
            return;
        }
        let mut topic_from = [0u8; 32];
        topic_from[12..].copy_from_slice(&from);
        let mut topic_to = [0u8; 32];
        topic_to[12..].copy_from_slice(&to);
        let topic = crate::keccak::keccak256(b"Transfer(address,address,uint256)");
        self.logs.push(Log {
            address: crate::fork::SYSTEM_ADDRESS,
            topics: vec![topic, topic_from, topic_to],
            data: value.to_be_bytes().to_vec(),
        });
    }

    fn charge_state_gas(&mut self, frame: &mut Frame, amount: u64) -> bool {
        if amount == 0 || !self.block.fork.is_amsterdam() {
            return true;
        }
        if self.state_gas_left >= amount {
            self.state_gas_left -= amount;
            self.state_gas_used = self.state_gas_used.saturating_add(amount);
            return true;
        }
        let remainder = amount - self.state_gas_left;
        if frame.gas < remainder {
            return false;
        }
        self.state_gas_used = self.state_gas_used.saturating_add(amount);
        self.state_gas_left = 0;
        frame.gas -= remainder;
        self.state_gas_spilled = self.state_gas_spilled.saturating_add(remainder);
        true
    }

    pub fn charge_prep_state_gas(&mut self, gas_left: &mut u64, amount: u64) -> bool {
        self.charge_auth_state_gas(gas_left, amount)
    }

    fn charge_auth_state_gas(&mut self, gas_left: &mut u64, amount: u64) -> bool {
        if self.state_gas_left >= amount {
            self.state_gas_left -= amount;
            self.state_gas_used = self.state_gas_used.saturating_add(amount);
            return true;
        }
        let remainder = amount - self.state_gas_left;
        if *gas_left < remainder {
            return false;
        }
        self.state_gas_used = self.state_gas_used.saturating_add(amount);
        self.state_gas_left = 0;
        *gas_left -= remainder;
        self.state_gas_spilled = self.state_gas_spilled.saturating_add(remainder);
        true
    }

    fn charge_state_gas_raw(&mut self, amount: u64) -> bool {
        if self.state_gas_left >= amount {
            self.state_gas_left -= amount;
            self.state_gas_used = self.state_gas_used.saturating_add(amount);
            true
        } else {
            false
        }
    }

    fn credit_state_gas(&mut self, frame: &mut Frame, amount: u64) {
        let from_spill = core::cmp::min(amount, self.state_gas_spilled);
        frame.gas = frame.gas.saturating_add(from_spill);
        self.state_gas_spilled -= from_spill;
        self.state_gas_left = self.state_gas_left.saturating_add(amount - from_spill);
        self.state_gas_used = self.state_gas_used.saturating_sub(amount);
    }

    pub fn apply_authorizations(
        &mut self,
        chain_id: u64,
        gas_left: &mut u64,
        sender: [u8; 20],
        recipient: Option<[u8; 20]>,
        value: U256,
    ) -> Result<(), String> {
        let mut paid_writes = std::collections::HashSet::new();
        paid_writes.insert(sender);
        if let Some(to) = recipient {
            if !value.is_zero() {
                paid_writes.insert(to);
            }
        }
        let mut delegation_set_for = std::collections::HashSet::new();
        let auths = self.tx.authorizations.clone();
        let mut refund = 0i64;
        for auth in auths {
            if auth.y_parity > 1 {
                continue;
            }
            if !auth.chain_id.is_zero() && auth.chain_id != U256::from_u64(chain_id) {
                continue;
            }
            if auth.nonce == u64::MAX {
                continue;
            }
            let half = crate::secp256k1::half_n();
            if auth.s.is_zero() || auth.s.gt(half) || auth.r.is_zero() {
                continue;
            }
            let mut payload = Vec::new();
            payload.push(0x05);
            payload.extend_from_slice(&crate::rlp::encode(&crate::rlp::Rlp::List(vec![
                crate::rlp::Rlp::from_u256(auth.chain_id),
                crate::rlp::Rlp::Bytes(auth.address.to_vec()),
                crate::rlp::Rlp::from_u64(auth.nonce),
            ])));
            let hash = crate::keccak::keccak256(&payload);
            let Some(authority) = crate::secp256k1::recover_address(&hash, auth.y_parity, auth.r, auth.s) else {
                continue;
            };
            self.warm_account(authority);
            let code = self.state.code(&authority);
            if !code.is_empty() && !crate::fork::is_delegation(&code) {
                continue;
            }
            if self.state.nonce(&authority) != auth.nonce {
                continue;
            }
            if self.block.fork.is_amsterdam() {
                // Access-list handling inserts empty placeholders. Those are
                // not account leaves, so a new authority still pays NEW_ACCOUNT.
                let mut leaf_exists = self.state.exists(&authority);
                if let Some(pre) = self.snapshot.as_ref() {
                    if pre.exists(&authority) {
                        leaf_exists = true;
                    }
                }
                if !leaf_exists {
                    if !self.charge_auth_state_gas(gas_left, crate::fork::NEW_ACCOUNT_STATE_GAS) {
                        return Err(String::from("authorization out of gas"));
                    }
                }
                if !paid_writes.contains(&authority) {
                    if *gas_left < crate::fork::ACCOUNT_WRITE {
                        return Err(String::from("authorization out of gas"));
                    }
                    *gas_left -= crate::fork::ACCOUNT_WRITE;
                    paid_writes.insert(authority);
                }
                let clears = auth.address == [0u8; 20];
                // AUTH_BASE is charged from the pre-transaction code, so a
                // delegation cleared and reset in this transaction is not net-new.
                let pre_code = self
                    .snapshot
                    .as_ref()
                    .map(|state| state.code(&authority))
                    .unwrap_or_else(|| code.clone());
                let delegated_before = crate::fork::is_delegation(&pre_code);
                if !clears && !delegated_before && !delegation_set_for.contains(&authority) {
                    if !self.charge_auth_state_gas(gas_left, crate::fork::AUTH_BASE_STATE_GAS) {
                        return Err(String::from("authorization out of gas"));
                    }
                }
                if !clears {
                    delegation_set_for.insert(authority);
                }
            } else if self.state.exists(&authority) {
                refund += 12_500;
            }
            if auth.address == [0u8; 20] {
                self.journal_account(authority);
                self.state.set_code(authority, Vec::new());
            } else {
                let mut delegated = vec![0xef, 0x01, 0x00];
                delegated.extend_from_slice(&auth.address);
                self.journal_account(authority);
                self.state.set_code(authority, delegated);
            }
            let next = self.state.nonce(&authority).saturating_add(1);
            self.journal_account(authority);
            self.state.set_nonce(authority, next);
        }
        self.refund += refund;
        self.auth_refund += refund;
        Ok(())
    }

    pub fn warm_access_slot(&mut self, addr: [u8; 20], slot: [u8; 32]) {
        if let Some(rec) = self.slot_rec.get(&(addr, slot)).copied() {
            if !rec.warm {
                self.remember_slot(
                    (addr, slot),
                    SlotRec {
                        original: rec.original,
                        known: rec.known,
                        warm: true,
                    },
                );
            }
        } else {
            self.remember_slot(
                (addr, slot),
                SlotRec {
                    original: U256::ZERO,
                    known: false,
                    warm: true,
                },
            );
        }
    }

    fn warm_slot(&mut self, addr: [u8; 20], slot: [u8; 32]) -> bool {
        if self.warm_valid && self.warm_addr == addr && self.warm_slot == slot {
            return true;
        }
        let warm = if self.journal == 0 {
            if let Some(rec) = self.slot_rec.get_mut(&(addr, slot)) {
                if rec.warm {
                    true
                } else {
                    rec.warm = true;
                    false
                }
            } else {
                self.slot_rec.insert(
                    (addr, slot),
                    SlotRec {
                        original: U256::ZERO,
                        known: false,
                        warm: true,
                    },
                );
                false
            }
        } else if let Some(rec) = self.slot_rec.get(&(addr, slot)).copied() {
            if rec.warm {
                true
            } else {
                self.remember_slot(
                    (addr, slot),
                    SlotRec {
                        original: rec.original,
                        known: rec.known,
                        warm: true,
                    },
                );
                false
            }
        } else {
            self.remember_slot(
                (addr, slot),
                SlotRec {
                    original: U256::ZERO,
                    known: false,
                    warm: true,
                },
            );
            false
        };
        self.warm_valid = true;
        self.warm_addr = addr;
        self.warm_slot = slot;
        warm
    }

    fn create(
        &mut self,
        caller: [u8; 20],
        value: U256,
        init: Vec<u8>,
        mut gas: u64,
        salt: Option<[u8; 32]>,
        static_call: bool,
    ) -> ExecResult {
        if static_call {
            return fail_result(gas);
        }
        // Geth rejects a child only once the current depth is already above 1024,
        // and it returns the forwarded gas.
        if self.depth > 1024 {
            return refund_result();
        }
        self.depth += 1;
        let result = self.create_inner(caller, value, init, gas, salt);
        self.depth -= 1;
        result
    }

    fn create_inner(
        &mut self,
        caller: [u8; 20],
        value: U256,
        init: Vec<u8>,
        mut gas: u64,
        salt: Option<[u8; 32]>,
    ) -> ExecResult {
        // Geth checks balance and nonce overflow before incrementing the creator nonce.
        // A failed precheck refunds the forwarded gas and leaves the nonce unchanged.
        if self.state.balance(&caller).lt(value) {
            return refund_result();
        }
        let nonce = self.state.nonce(&caller);
        if nonce == u64::MAX {
            return refund_result();
        }
        let addr = if let Some(s) = salt {
            create2_address(&caller, &s, &init)
        } else {
            create_address(&caller, nonce)
        };
        // The created address is warmed in the caller before the child runs,
        // and that access stays warm even if the create later fails.
        self.warm_account(addr);
        {
            self.journal_account(caller);
            let acc = self.state.get_mut_or_create(caller);
            acc.nonce += 1;
            self.state.mark_dirty(caller);
        }
        if let Some(existing) = self.state.get(&addr) {
            if existing.nonce != 0 || !existing.code.is_empty() {
                return fail_result(gas);
            }
        }
        let nested_create = self.depth > 1;
        let undo_mark = self.undo.len();
        if nested_create {
            self.journal += 1;
        }
        let snapshot: Option<crate::state::State> = None;
        let transient_before = if nested_create {
            None
        } else {
            Some(self.transient.clone())
        };
        let warm_accounts_before = if nested_create {
            None
        } else {
            Some(self.warm_accounts.clone())
        };
        let warm_slots_before = if nested_create {
            None
        } else {
            Some(self.slot_rec.clone())
        };
        let created_before = if nested_create {
            None
        } else {
            Some(self.created.clone())
        };
        let selfdestructed_before = if nested_create {
            None
        } else {
            Some(self.selfdestructed.clone())
        };
        let logs_len = self.logs.len();
        self.note_created(addr);
        self.journal_account(caller);
        self.journal_account(addr);
        let _ = self.state.transfer(caller, addr, value);
        if self.block.fork.is_amsterdam() && caller != addr {
            self.emit_transfer(caller, addr, value);
        }
        {
            self.journal_account(addr);
            let acc = self.state.get_mut_or_create(addr);
            if acc.nonce == 0 {
                acc.nonce = 1;
            }
        }
        let refund_before = self.refund;
        let state_gas_before = (
            self.state_gas_left,
            self.state_gas_used,
            self.state_gas_spilled,
        );
        let nested = self.depth > 1;
        let parent_spill = self.state_gas_spilled;
        if nested {
            self.state_gas_spilled = 0;
        }
        let mut result = if init.is_empty() {
            // Empty initcode returns immediately with the supplied gas and no output.
            ExecResult {
                success: true,
                gas_used: 0,
                gas_refund: 0,
                output: Vec::new(),
                logs: Vec::new(),
                created: None,
                state_gas_left: 0,
                state_gas_used: 0,
                reverted: false,
                gas_left: gas,
            }
        } else {
            self.run_frame(Frame {
                code: init.clone(),
                jumpdests: jumpdest_map(&init),
                pc: 0,
                stack: Vec::new(),
                memory: Vec::new(),
                gas,
                address: addr,
                caller,
                value,
                data: Vec::new(),
                static_call: false,
                is_create: true,
                return_data: Vec::new(),
            })
        };
        if result.success {
            let max_code = self.block.fork.max_code_size();
            if result.output.len() > max_code || (!result.output.is_empty() && result.output[0] == 0xef) {
                // EIP-170 / EIP-3541: the create fails and consumes the gas
                // supplied to it. The returned init code is not kept.
                result.success = false;
                result.gas_used = gas;
                result.gas_left = 0;
                result.output = Vec::new();
            } else {
                let code_len = result.output.len() as u64;
                let deploy_cost = if self.block.fork.is_amsterdam() {
                    // Amsterdam prices the code hash in execution gas and the
                    // deployed bytes in state gas.
                    6 * ((code_len + 31) / 32)
                } else {
                    200 * code_len
                };
                if result.gas_left < deploy_cost {
                    // Code-deposit OOG consumes the create gas and clears returndata.
                    result.success = false;
                    result.gas_used = gas;
                    result.gas_left = 0;
                    result.output = Vec::new();
                } else {
                    result.gas_used += deploy_cost;
                    result.gas_left -= deploy_cost;
                    let state_cost = if self.block.fork.is_amsterdam() {
                        code_len * crate::fork::STATE_BYTE_COST
                    } else {
                        0
                    };
                    let leftover = result.gas_left;
                    if state_cost > 0 && self.state_gas_left < state_cost {
                        let remainder = state_cost - self.state_gas_left;
                        if leftover < remainder {
                            result.success = false;
                            result.gas_used = gas;
                            result.gas_left = 0;
                            result.output = Vec::new();
                        } else {
                            self.state_gas_used = self.state_gas_used.saturating_add(state_cost);
                            self.state_gas_left = 0;
                            self.state_gas_spilled =
                                self.state_gas_spilled.saturating_add(remainder);
                            result.gas_used += remainder;
                            result.gas_left -= remainder;
                        }
                    } else if state_cost > 0 {
                        self.state_gas_left -= state_cost;
                        self.state_gas_used = self.state_gas_used.saturating_add(state_cost);
                    }
                    if result.success {
                        self.journal_account(addr);
                        self.state.set_code(addr, result.output.clone());
                        result.created = Some(addr);
                        result.output = Vec::new();
                    }
                }
            }
        }
        if nested_create {
            self.journal -= 1;
        }
        if !result.success {
            let _ = snapshot;
            self.rewind(undo_mark);
            self.logs.truncate(logs_len);
            self.refund = refund_before;
            if !nested_create {
                if let Some(saved) = transient_before {
                    self.transient = saved;
                }
                if let Some(saved) = warm_accounts_before {
                    self.warm_accounts = saved;
                }
                if let Some(saved) = warm_slots_before {
                    self.slot_rec = saved;
                }
                if let Some(saved) = created_before {
                    self.created = saved;
                }
                if let Some(saved) = selfdestructed_before {
                    self.selfdestructed = saved;
                }
            }
            self.warm_valid = false;
            result.created = None;
            let child_spill = self.state_gas_spilled;
            self.restore_failed_frame_gas(
                &mut result,
                gas,
                state_gas_before.0,
                state_gas_before.1,
                state_gas_before.2,
            );
            if nested && result.reverted {
                result.gas_left = result.gas_left.saturating_add(child_spill);
            }
        } else if nested {
            self.absorb_child_spill(parent_spill, &mut result);
        }
        result
    }

    fn call(
        &mut self,
        caller: [u8; 20],
        target: [u8; 20],
        code_addr: [u8; 20],
        value: U256,
        data: Vec<u8>,
        gas: u64,
        static_call: bool,
        transfer: bool,
    ) -> ExecResult {
        // Match Geth: a call is rejected only when the current depth is above 1024,
        // and the forwarded gas is returned to the caller.
        if self.depth > 1024 {
            return refund_result();
        }
        self.depth += 1;
        let result = self.call_inner(
            caller,
            target,
            code_addr,
            value,
            data,
            gas,
            static_call,
            transfer,
        );
        self.depth -= 1;
        result
    }

    fn call_inner(
        &mut self,
        caller: [u8; 20],
        target: [u8; 20],
        code_addr: [u8; 20],
        value: U256,
        data: Vec<u8>,
        gas: u64,
        static_call: bool,
        transfer: bool,
    ) -> ExecResult {
        // A zero-value call to a precompile cannot change state, logs, or
        // refunds, so the snapshot copies are unnecessary.
        if value.is_zero()
            && self.state.code_is_empty(&code_addr)
            && precompile::is_precompile_for(&code_addr, self.block.fork)
        {
            crate::bal::note_account(code_addr);
            let nested = self.depth > 1;
            let parent_spill = self.state_gas_spilled;
            let state_gas_before = (
                self.state_gas_left,
                self.state_gas_used,
                self.state_gas_spilled,
            );
            if nested {
                self.state_gas_spilled = 0;
            }
            let pre = precompile::run_for(&code_addr, &data, gas, self.block.fork);
            let mut result = ExecResult {
                success: pre.success,
                gas_used: pre.gas_used,
                gas_refund: 0,
                output: pre.output,
                logs: Vec::new(),
                created: None,
                state_gas_left: 0,
                state_gas_used: 0,
                reverted: false,
                gas_left: gas.saturating_sub(pre.gas_used),
            };
            if !result.success {
                let child_spill = self.state_gas_spilled;
                self.restore_failed_frame_gas(
                    &mut result,
                    gas,
                    state_gas_before.0,
                    state_gas_before.1,
                    state_gas_before.2,
                );
                if nested && result.reverted {
                    result.gas_left = result.gas_left.saturating_add(child_spill);
                }
            } else if nested {
                self.absorb_child_spill(parent_spill, &mut result);
            }
            return result;
        }
        // Snapshot before the value transfer so a failed call restores balances.
        // Nested frames journal mutations instead of cloning the whole state.
        let undo_mark = self.undo.len();
        let nested_call = self.depth > 1;
        if nested_call {
            self.journal += 1;
        }
        let snapshot: Option<crate::state::State> = None;
        let logs_len = self.logs.len();
        let refund_before = self.refund;
        let transient_before = if nested_call {
            None
        } else {
            Some(self.transient.clone())
        };
        let warm_accounts_before = if nested_call {
            None
        } else {
            Some(self.warm_accounts.clone())
        };
        let warm_slots_before = if nested_call {
            None
        } else {
            Some(self.slot_rec.clone())
        };
        let selfdestructed_before = if nested_call {
            None
        } else {
            Some(self.selfdestructed.clone())
        };
        let state_gas_before = (
            self.state_gas_left,
            self.state_gas_used,
            self.state_gas_spilled,
        );
        // A child frame starts with no spill of its own, so its refunds
        // cannot repay execution gas that the parent spent on state charges.
        let nested = self.depth > 1;
        let parent_spill = self.state_gas_spilled;
        if nested {
            self.state_gas_spilled = 0;
        }
        let mut exec_addr = code_addr;
        let mut delegated = false;
        if self.block.fork.at_least_prague() {
            if let Some(dest) = self.state.delegation(&code_addr) {
                // Top-level calls warm the delegate and do not charge it.
                // CALL-family opcodes charge the access before entering here.
                self.warm_account(dest);
                exec_addr = dest;
                delegated = true;
            }
        }
        // Delegation is resolved before the balance check, so an
        // insufficient-balance call still records the target and delegate.
        if delegated {
            let _ = self.state.code(&exec_addr);
        }
        if transfer && !value.is_zero() {
            self.journal_account(caller);
            self.journal_account(target);
            if self.state.transfer(caller, target, value).is_err() {
                // Insufficient balance aborts the call but refunds the forwarded gas.
                // A nested frame cleared the parent's spill on entry, so put the
                // caller's state-gas meter back before the opcode refills a
                // creation charge that never landed.
                if nested_call {
                    self.journal -= 1;
                }
                self.rewind(undo_mark);
                if nested {
                    self.restore_state_gas(
                        state_gas_before.0,
                        state_gas_before.1,
                        state_gas_before.2,
                    );
                }
                return refund_result();
            }
            if self.block.fork.is_amsterdam() && caller != target {
                self.emit_transfer(caller, target, value);
            }
        }
        let mut result = if !delegated && precompile::is_precompile_for(&exec_addr, self.block.fork) {
            let pre = precompile::run_for(&exec_addr, &data, gas, self.block.fork);
            ExecResult {
                success: pre.success,
                gas_used: pre.gas_used,
                gas_refund: 0,
                output: pre.output,
                logs: Vec::new(),
                created: None,
                state_gas_left: 0,
                state_gas_used: 0,
                reverted: false,
                gas_left: gas.saturating_sub(pre.gas_used),
            }
        } else {
            let code = self.state.code(&exec_addr);
            if code.is_empty() {
                ExecResult {
                    success: true,
                    gas_used: 0,
                    gas_refund: 0,
                    output: Vec::new(),
                    logs: Vec::new(),
                    created: None,
                    state_gas_left: 0,
                    state_gas_used: 0,
                    reverted: false,
                    gas_left: gas,
                }
            } else {
                let jumpdests = jumpdest_map(&code);
                self.run_frame(Frame {
                    code,
                    jumpdests,
                    pc: 0,
                    stack: Vec::new(),
                    memory: Vec::new(),
                    gas,
                    address: target,
                    caller,
                    value,
                    data,
                    static_call,
                    is_create: false,
                    return_data: Vec::new(),
                })
            }
        };
        if nested_call {
            self.journal -= 1;
        }
        if !result.success {
            let _ = snapshot;
            self.rewind(undo_mark);
            self.logs.truncate(logs_len);
            self.refund = refund_before;
            if !nested_call {
                if let Some(saved) = transient_before {
                    self.transient = saved;
                }
                if let Some(saved) = warm_accounts_before {
                    self.warm_accounts = saved;
                }
                if let Some(saved) = warm_slots_before {
                    self.slot_rec = saved;
                }
                if let Some(saved) = selfdestructed_before {
                    self.selfdestructed = saved;
                }
            }
            self.warm_valid = false;
            result.created = None;
            let child_spill = self.state_gas_spilled;
            self.restore_failed_frame_gas(
                &mut result,
                gas,
                state_gas_before.0,
                state_gas_before.1,
                state_gas_before.2,
            );
            if nested && result.reverted {
                result.gas_left = result.gas_left.saturating_add(child_spill);
            }
        } else if nested {
            self.absorb_child_spill(parent_spill, &mut result);
        }
        result
    }

    fn run_frame(&mut self, mut frame: Frame) -> ExecResult {
        let start_gas = frame.gas;
        loop {
            if frame.pc >= frame.code.len() {
                return ExecResult {
                    success: true,
                    gas_used: start_gas.saturating_sub(frame.gas),
                    gas_refund: 0,
                    output: Vec::new(),
                    logs: Vec::new(),
                    created: None,
                    state_gas_left: 0,
                    state_gas_used: 0,
                    reverted: false,
                    gas_left: frame.gas,
                };
            }
            let op = frame.code[frame.pc];
            if op == 0x60 {
                if frame.gas < 3 {
                    return oog(start_gas);
                }
                frame.gas -= 3;
                frame.pc += 1;
                let imm = if frame.pc < frame.code.len() {
                    let b = frame.code[frame.pc];
                    frame.pc += 1;
                    b
                } else {
                    0
                };
                if frame.stack.len() >= 1024 {
                    return fail_used(start_gas, frame.gas);
                }
                frame.stack.push(U256::from_u64(imm as u64));
                continue;
            }
            if op == 0x50 {
                if frame.gas < 2 {
                    return oog(start_gas);
                }
                frame.gas -= 2;
                frame.pc += 1;
                if frame.stack.pop().is_none() {
                    return fail_used(start_gas, frame.gas);
                }
                continue;
            }
            if op == 0x20 {
                if frame.gas < 30 {
                    return oog(start_gas);
                }
                frame.gas -= 30;
                frame.pc += 1;
                let Some(offset) = frame.stack.pop() else {
                    return fail_used(start_gas, frame.gas);
                };
                let Some(len) = frame.stack.pop() else {
                    return fail_used(start_gas, frame.gas);
                };
                if !len.is_zero() && len.as_usize().is_none() {
                    return oog(start_gas);
                }
                let words = len.low_u64().saturating_add(31) / 32;
                let extra = 6u64.saturating_mul(words).saturating_add(mem_cost_delta(&frame, offset, len));
                if frame.gas < extra {
                    return oog(start_gas);
                }
                frame.gas -= extra;
                expand_mem(&mut frame, offset, len);
                let hash = match keccak_memory(&frame, offset, len) {
                    Ok(h) => h,
                    Err(_) => return oog(start_gas),
                };
                if frame.stack.len() >= 1024 {
                    return fail_used(start_gas, frame.gas);
                }
                frame.stack.push(U256::from_be_bytes(&hash));
                continue;
            }
            if op == 0x54 && frame.stack.len() >= 1 && frame.gas >= 100 {
                let slot = frame.stack[frame.stack.len() - 1].to_be_bytes();
                let warm = if self.warm_valid && self.warm_addr == frame.address && self.warm_slot == slot {
                    true
                } else {
                    match self.slot_rec.get(&(frame.address, slot)) {
                        Some(rec) => rec.warm,
                        None => false,
                    }
                };
                let extra = if warm { 0 } else { 2000 };
                if frame.gas >= 100 + extra {
                    frame.gas -= 100 + extra;
                    frame.pc += 1;
                    frame.stack.pop();
                    if !warm {
                        self.warm_slot(frame.address, slot);
                    }
                    frame.stack.push(self.state.storage(&frame.address, &slot));
                    continue;
                }
            }
            if op == 0x1e && self.block.fork.at_least_osaka() && frame.gas >= 5 && !frame.stack.is_empty()
            {
                frame.gas -= 5;
                frame.pc += 1;
                let x = frame.stack.pop().unwrap();
                frame.stack.push(U256::from_u64(clz_u256(x)));
                continue;
            }
            if op == 0x55
                && !self.block.fork.is_amsterdam()
                && !frame.static_call
                && frame.gas > 2300
                && frame.stack.len() >= 2
            {
                let slot = frame.stack[frame.stack.len() - 1].to_be_bytes();
                let val = frame.stack[frame.stack.len() - 2];
                let current = self.state.storage_for_sstore(&frame.address, &slot);
                let cached_slot = self.orig_valid
                    && self.warm_valid
                    && self.orig_addr == frame.address
                    && self.orig_slot == slot
                    && self.warm_addr == frame.address
                    && self.warm_slot == slot;
                let (original, warm) = if cached_slot {
                    (self.orig_value, true)
                } else if let Some(rec) = self.slot_rec.get(&(frame.address, slot)) {
                    let original = if rec.known { rec.original } else { current };
                    (original, rec.warm)
                } else {
                    (current, false)
                };
                self.orig_valid = true;
                self.orig_addr = frame.address;
                self.orig_slot = slot;
                self.orig_value = original;
                let cold = if warm { 0 } else { 2100 };
                let cost = if current == val {
                    cold + 100
                } else if current == original {
                    if original.is_zero() {
                        cold + 20000
                    } else {
                        cold + 2900
                    }
                } else {
                    cold + 100
                };
                if frame.gas >= cost {
                    frame.gas -= cost;
                    frame.pc += 1;
                    frame.stack.pop();
                    frame.stack.pop();
                    if current != val {
                        if original != current {
                            if !original.is_zero() && current.is_zero() {
                                self.refund -= 4800;
                            }
                            if !original.is_zero() && val.is_zero() {
                                self.refund += 4800;
                            }
                        } else if !original.is_zero() && val.is_zero() {
                            self.refund += 4800;
                        }
                        if original == val {
                            if original.is_zero() {
                                self.refund += 19900;
                            } else {
                                self.refund += 2800;
                            }
                        }
                    }
                    if !cached_slot {
                        let rec = SlotRec {
                            original,
                            known: true,
                            warm: true,
                        };
                        if self.journal <= 1 {
                            if self.slot_rec.capacity() < 64 {
                                self.slot_rec.reserve(64);
                            }
                            self.slot_rec.insert((frame.address, slot), rec);
                        } else {
                            self.remember_slot((frame.address, slot), rec);
                        }
                        if self.journal > 0 {
                            self.undo.push(Undo::Storage(frame.address, slot, current));
                        }
                    } else if self.journal > 0 && current != val {
                        self.undo.push(Undo::Storage(frame.address, slot, current));
                    }
                    self.warm_valid = true;
                    self.warm_addr = frame.address;
                    self.warm_slot = slot;
                    self.state.set_storage(frame.address, slot, val);
                    continue;
                }
            }
            if (op == 0xe6 || op == 0xe7 || op == 0xe8) && self.block.fork.is_amsterdam() && frame.gas >= 3
            {
                let imm = if frame.pc + 1 < frame.code.len() {
                    frame.code[frame.pc + 1]
                } else {
                    0
                };
                let ready = if op == 0xe8 {
                    match decode_exchange(imm) {
                        Some((n, m)) => frame.stack.len() >= core::cmp::max(n, m) + 1,
                        None => false,
                    }
                } else {
                    match decode_single(imm) {
                        Some(n) if op == 0xe6 => frame.stack.len() >= n && frame.stack.len() < 1024,
                        Some(n) => frame.stack.len() >= n + 1,
                        None => false,
                    }
                };
                if ready {
                    frame.gas -= 3;
                    frame.pc += 1;
                    if frame.pc < frame.code.len() {
                        frame.pc += 1;
                    }
                    if op == 0xe8 {
                        let (n, m) = decode_exchange(imm).unwrap();
                        let len = frame.stack.len();
                        frame.stack.swap(len - (n + 1), len - (m + 1));
                    } else if op == 0xe6 {
                        let n = decode_single(imm).unwrap();
                        let value = frame.stack[frame.stack.len() - n];
                        frame.stack.push(value);
                    } else {
                        let n = decode_single(imm).unwrap();
                        let len = frame.stack.len();
                        frame.stack.swap(len - 1, len - (n + 1));
                    }
                    continue;
                }
            }
            match self.step(&mut frame, op, start_gas) {
                Step::Continue => {}
                Step::Halt(result) => return result,
            }
        }
    }

    fn step(&mut self, frame: &mut Frame, op: u8, start_gas: u64) -> Step {
        let gas_cost = base_gas_for(op, self.block.fork);
        if frame.gas < gas_cost {
            return Step::Halt(oog(start_gas));
        }
        frame.gas -= gas_cost;
        frame.pc += 1;

        macro_rules! pop {
            () => {{
                match frame.stack.pop() {
                    Some(v) => v,
                    None => return Step::Halt(fail_used(start_gas, frame.gas)),
                }
            }};
        }
        macro_rules! push {
            ($v:expr) => {{
                if frame.stack.len() >= 1024 {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                frame.stack.push($v);
            }};
        }

        match op {
            0x00 => {
                return Step::Halt(ok_used(start_gas, frame.gas, Vec::new()));
            }
            0x01 => {
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_add(b));
            }
            0x02 => {
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_mul(b));
            }
            0x03 => {
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_sub(b));
            }
            0x04 => {
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_div(b));
            }
            0x05 => {
                let a = pop!();
                let b = pop!();
                push!(a.sdiv(b));
            }
            0x06 => {
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_rem(b));
            }
            0x07 => {
                let a = pop!();
                let b = pop!();
                push!(a.smod(b));
            }
            0x08 => {
                let a = pop!();
                let b = pop!();
                let m = pop!();
                push!(a.addmod(b, m));
            }
            0x09 => {
                let a = pop!();
                let b = pop!();
                let m = pop!();
                push!(a.mulmod(b, m));
            }
            0x0a => {
                let a = pop!();
                let e = pop!();
                let bytes = if e.is_zero() { 0 } else { (e.bits() + 7) / 8 };
                let extra = 50 * bytes as u64;
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                push!(a.exp(e));
            }
            0x0b => {
                let b = pop!();
                let x = pop!();
                push!(x.signextend(b));
            }
            0x10 => {
                let a = pop!();
                let b = pop!();
                push!(bool_u256(a.lt(b)));
            }
            0x11 => {
                let a = pop!();
                let b = pop!();
                push!(bool_u256(a.gt(b)));
            }
            0x12 => {
                let a = pop!();
                let b = pop!();
                push!(bool_u256(a.slt(b)));
            }
            0x13 => {
                let a = pop!();
                let b = pop!();
                push!(bool_u256(a.sgt(b)));
            }
            0x14 => {
                let a = pop!();
                let b = pop!();
                push!(bool_u256(a == b));
            }
            0x15 => {
                let a = pop!();
                push!(bool_u256(a.is_zero()));
            }
            0x16 => {
                let a = pop!();
                let b = pop!();
                push!(a.bitand(b));
            }
            0x17 => {
                let a = pop!();
                let b = pop!();
                push!(a.bitor(b));
            }
            0x18 => {
                let a = pop!();
                let b = pop!();
                push!(a.bitxor(b));
            }
            0x19 => {
                let a = pop!();
                push!(a.bitnot());
            }
            0x1a => {
                let i = pop!();
                let x = pop!();
                push!(x.byte_op(i));
            }
            0x1b => {
                let shift = pop!();
                let x = pop!();
                let s = shift.as_usize().unwrap_or(256);
                push!(x.shl(s));
            }
            0x1c => {
                let shift = pop!();
                let x = pop!();
                let s = shift.as_usize().unwrap_or(256);
                push!(x.shr(s));
            }
            0x1d => {
                let shift = pop!();
                let x = pop!();
                let s = shift.as_usize().unwrap_or(256);
                push!(x.sar(s));
            }
            0x1e if self.block.fork.at_least_osaka() => {
                let x = pop!();
                push!(U256::from_u64(clz_u256(x)));
            }
            0x4b if self.block.fork.is_amsterdam() => {
                push!(U256::from_u64(self.block.slot_number));
            }
            0xe6 | 0xe7 | 0xe8 if self.block.fork.is_amsterdam() => {
                // A missing immediate byte reads as zero.
                let imm = if frame.pc < frame.code.len() {
                    let b = frame.code[frame.pc];
                    frame.pc += 1;
                    b
                } else {
                    0
                };
                if op == 0xe8 {
                    let Some((n, m)) = decode_exchange(imm) else {
                        return Step::Halt(fail_used(start_gas, frame.gas));
                    };
                    let depth = core::cmp::max(n, m) + 1;
                    if frame.stack.len() < depth {
                        return Step::Halt(fail_used(start_gas, frame.gas));
                    }
                    let len = frame.stack.len();
                    frame.stack.swap(len - (n + 1), len - (m + 1));
                } else {
                    let Some(n) = decode_single(imm) else {
                        return Step::Halt(fail_used(start_gas, frame.gas));
                    };
                    if op == 0xe6 {
                        if frame.stack.len() < n {
                            return Step::Halt(fail_used(start_gas, frame.gas));
                        }
                        let value = frame.stack[frame.stack.len() - n];
                        push!(value);
                    } else {
                        if frame.stack.len() < n + 1 {
                            return Step::Halt(fail_used(start_gas, frame.gas));
                        }
                        let len = frame.stack.len();
                        frame.stack.swap(len - 1, len - (n + 1));
                    }
                }
            }
            0x20 => {
                let offset = pop!();
                let len = pop!();
                if !len.is_zero() && len.as_usize().is_none() {
                    return Step::Halt(oog(start_gas));
                }
                let words = len.low_u64().saturating_add(31) / 32;
                let extra = 6u64.saturating_mul(words).saturating_add(mem_cost_delta(frame, offset, len));
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                expand_mem(frame, offset, len);
                let hash = match keccak_memory(frame, offset, len) {
                    Ok(h) => h,
                    Err(_) => return Step::Halt(oog(start_gas)),
                };
                push!(U256::from_be_bytes(&hash));
            }
            0x30 => push!(addr_u256(&frame.address)),
            0x31 => {
                let addr = u256_addr(pop!());
                let warm = self.warm_account(addr);
                let extra = if warm { 0 } else { self.cold_account_extra() };
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                push!(self.state.balance(&addr));
            }
            0x32 => push!(U256::from_be_bytes(&self.tx.origin)),
            0x33 => push!(addr_u256(&frame.caller)),
            0x34 => push!(frame.value),
            0x35 => {
                let i = pop!();
                push!(calldata_word(&frame.data, i));
            }
            0x36 => push!(U256::from_usize(frame.data.len())),
            0x37 => {
                let mem_off = pop!();
                let data_off = pop!();
                let len = pop!();
                if !charge_copy(frame, mem_off, len, start_gas) {
                    return Step::Halt(oog(start_gas));
                }
                copy_calldata(frame, mem_off, data_off, len);
            }
            0x38 => push!(U256::from_usize(frame.code.len())),
            0x39 => {
                let mem_off = pop!();
                let code_off = pop!();
                let len = pop!();
                if !charge_copy(frame, mem_off, len, start_gas) {
                    return Step::Halt(oog(start_gas));
                }
                copy_code(frame, mem_off, code_off, len);
            }
            0x3a => push!(self.tx.gas_price),
            0x3b => {
                let addr = u256_addr(pop!());
                let warm = self.warm_account(addr);
                let mut extra = if warm { 0 } else { self.cold_account_extra() };
                if self.block.fork.is_amsterdam() {
                    extra += 100;
                }
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                push!(U256::from_usize(self.state.code_len(&addr)));
            }
            0x3c => {
                let addr = u256_addr(pop!());
                let mem_off = pop!();
                let code_off = pop!();
                let len = pop!();
                let warm = self.warm_account(addr);
                let mut cold = if warm { 0 } else { self.cold_account_extra() };
                if self.block.fork.is_amsterdam() {
                    cold += 100;
                }
                if frame.gas < cold {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= cold;
                if !charge_copy(frame, mem_off, len, start_gas) {
                    return Step::Halt(oog(start_gas));
                }
                let code = self.state.code(&addr);
                copy_to_mem(frame, mem_off, &code, code_off, len);
            }
            0x3d => push!(U256::from_usize(frame.return_data.len())),
            0x3e => {
                let mem_off = pop!();
                let data_off = pop!();
                let len = pop!();
                if !charge_copy(frame, mem_off, len, start_gas) {
                    return Step::Halt(oog(start_gas));
                }
                let rd = frame.return_data.clone();
                // RETURNDATACOPY fails when offset+length exceeds the return buffer,
                // including a zero-length copy whose offset is past the end.
                let in_bounds = match (data_off.as_usize(), len.as_usize()) {
                    (Some(off), Some(n)) => off.checked_add(n).map(|end| end <= rd.len()).unwrap_or(false),
                    _ => false,
                };
                if !in_bounds {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                copy_to_mem(frame, mem_off, &rd, data_off, len);
            }
            0x3f => {
                let addr = u256_addr(pop!());
                let warm = self.warm_account(addr);
                let extra = if warm { 0 } else { self.cold_account_extra() };
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                let hash = if self.state.exists(&addr) {
                    self.state.code_hash(&addr)
                } else {
                    [0u8; 32]
                };
                push!(U256::from_be_bytes(&hash));
            }
            0x40 => {
                let number = pop!();
                push!(U256::from_be_bytes(&self.block_hash(number)));
            }
            0x41 => push!(addr_u256(&self.block.coinbase)),
            0x42 => push!(U256::from_u64(self.block.timestamp)),
            0x43 => push!(U256::from_u64(self.block.number)),
            0x44 => push!(U256::from_be_bytes(&self.block.prevrandao)),
            0x45 => push!(U256::from_u64(self.block.gas_limit)),
            0x46 => push!(U256::from_u64(self.block.chain_id)),
            0x47 => push!(self.state.balance(&frame.address)),
            0x48 => push!(self.block.base_fee),
            0x49 => {
                let i = pop!();
                let hashes = if self.tx.blob_hashes.is_empty() {
                    &self.block.blob_hashes
                } else {
                    &self.tx.blob_hashes
                };
                if let Some(idx) = i.as_usize() {
                    if idx < hashes.len() {
                        push!(U256::from_be_bytes(&hashes[idx]));
                    } else {
                        push!(U256::ZERO);
                    }
                } else {
                    push!(U256::ZERO);
                }
            }
            0x4a => push!(self.block.blob_base_fee),
            0x50 => {
                pop!();
            }
            0x51 => {
                let off = pop!();
                let cost = mem_cost_delta(frame, off, U256::from_u64(32));
                if frame.gas < cost {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= cost;
                expand_mem(frame, off, U256::from_u64(32));
                push!(mem_word(frame, off));
            }
            0x52 => {
                let off = pop!();
                let val = pop!();
                let cost = mem_cost_delta(frame, off, U256::from_u64(32));
                if frame.gas < cost {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= cost;
                expand_mem(frame, off, U256::from_u64(32));
                mem_store_word(frame, off, val);
            }
            0x53 => {
                let off = pop!();
                let val = pop!();
                let cost = mem_cost_delta(frame, off, U256::from_u64(1));
                if frame.gas < cost {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= cost;
                expand_mem(frame, off, U256::from_u64(1));
                if let Some(i) = off.as_usize() {
                    if i < frame.memory.len() {
                        frame.memory[i] = val.byte(31);
                    }
                }
            }
            0x54 => {
                let slot_u = pop!();
                let slot = slot_u.to_be_bytes();
                let warm = self.warm_slot(frame.address, slot);
                let extra = if warm { 0 } else { 2000 };
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                push!(self.state.storage(&frame.address, &slot));
            }
            0x55 => {
                if frame.static_call {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                if frame.gas <= 2300 {
                    return Step::Halt(oog(start_gas));
                }
                let slot_u = pop!();
                let val = pop!();
                let slot = slot_u.to_be_bytes();
                let current = self.state.storage(&frame.address, &slot);
                // The first touch of a slot has original == current, so the
                // second storage lookup is unnecessary.
                let original = if self.orig_valid && self.orig_addr == frame.address && self.orig_slot == slot {
                    self.orig_value
                } else if let Some(rec) = self.slot_rec.get(&(frame.address, slot)) {
                    if rec.known {
                        let v = rec.original;
                        self.orig_valid = true;
                        self.orig_addr = frame.address;
                        self.orig_slot = slot;
                        self.orig_value = v;
                        v
                    } else {
                        self.remember_slot(
                            (frame.address, slot),
                            SlotRec {
                                original: current,
                                known: true,
                                warm: rec.warm,
                            },
                        );
                        self.orig_valid = true;
                        self.orig_addr = frame.address;
                        self.orig_slot = slot;
                        self.orig_value = current;
                        current
                    }
                } else {
                    self.remember_slot(
                        (frame.address, slot),
                        SlotRec {
                            original: current,
                            known: true,
                            warm: false,
                        },
                    );
                    self.orig_valid = true;
                    self.orig_addr = frame.address;
                    self.orig_slot = slot;
                    self.orig_value = current;
                    current
                };
                let warm = self.warm_slot(frame.address, slot);
                if self.block.fork.is_amsterdam() {
                    let mut cost = if warm { 100 } else { 2100 };
                    if original == current && current != val {
                        cost += 10_000;
                    }
                    if frame.gas < cost {
                        return Step::Halt(oog(start_gas));
                    }
                    frame.gas -= cost;
                    if current != val {
                        if !original.is_zero() && current != val && val.is_zero() && current != U256::ZERO {
                            self.refund += 11_616;
                        }
                        if !original.is_zero() && current.is_zero() {
                            self.refund -= 11_616;
                        }
                        if original == val {
                            self.refund += 10_000;
                        }
                    }
                    if original == current && current != val && original.is_zero() {
                        if !self.charge_state_gas(frame, crate::fork::STORAGE_SET_STATE_GAS) {
                            return Step::Halt(oog(start_gas));
                        }
                    }
                    if current != val && original == val && original.is_zero() {
                        self.credit_state_gas(frame, crate::fork::STORAGE_SET_STATE_GAS);
                    }
                    if self.state.accounts.get(&frame.address).is_none() {
                        self.journal_account(frame.address);
                    }
                    self.journal_storage(frame.address, slot);
                    self.state.set_storage(frame.address, slot, val);
                } else {
                let cold = if warm { 0 } else { 2100 };
                let cost = if current == val {
                    cold + 100
                } else if current == original {
                    if original.is_zero() {
                        cold + 20000
                    } else {
                        cold + 2900
                    }
                } else {
                    cold + 100
                };
                if frame.gas < cost {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= cost;
                if current != val {
                    if original != current {
                        if !original.is_zero() && current.is_zero() {
                            self.refund -= 4800;
                        }
                        if !original.is_zero() && val.is_zero() {
                            self.refund += 4800;
                        }
                    } else if !original.is_zero() && val.is_zero() {
                        self.refund += 4800;
                    }
                    if original == val {
                        if original.is_zero() {
                            self.refund += 19900;
                        } else {
                            self.refund += 2800;
                        }
                    }
                }
                if self.state.accounts.get(&frame.address).is_none() {
                    self.journal_account(frame.address);
                }
                self.journal_storage(frame.address, slot);
                self.state.set_storage(frame.address, slot, val);
                }
            }
            0x56 => {
                let dest = pop!();
                if !jump_ok(frame, dest) {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                frame.pc = dest.as_usize().unwrap();
            }
            0x57 => {
                let dest = pop!();
                let cond = pop!();
                if !cond.is_zero() {
                    if !jump_ok(frame, dest) {
                        return Step::Halt(fail_used(start_gas, frame.gas));
                    }
                    frame.pc = dest.as_usize().unwrap();
                }
            }
            0x58 => push!(U256::from_usize(frame.pc - 1)),
            0x59 => push!(U256::from_usize(frame.memory.len())),
            0x5a => push!(U256::from_u64(frame.gas)),
            0x5b => {}
            0x5c => {
                let slot = pop!().to_be_bytes();
                let v = self
                    .transient
                    .get(&(frame.address, slot))
                    .copied()
                    .unwrap_or(U256::ZERO);
                push!(v);
            }
            0x5d => {
                if frame.static_call {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let slot = pop!().to_be_bytes();
                let val = pop!();
                if self.journal > 0 {
                    let key = (frame.address, slot);
                    let prev = self.transient.get(&key).copied();
                    self.undo.push(Undo::Transient(key, prev));
                }
                self.transient.insert((frame.address, slot), val);
            }
            0x5e => {
                let dest = pop!();
                let src = pop!();
                let len = pop!();
                if !charge_copy(frame, dest, len, start_gas) {
                    return Step::Halt(oog(start_gas));
                }
                let src_cost = mem_cost_delta(frame, src, len);
                if frame.gas < src_cost {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= src_cost;
                expand_mem(frame, src, len);
                let data = match mem_load(frame, src, len) {
                    Ok(d) => d,
                    Err(_) => return Step::Halt(oog(start_gas)),
                };
                copy_to_mem(frame, dest, &data, U256::ZERO, len);
            }
            0x5f => push!(U256::ZERO),
            0x60..=0x7f => {
                let n = (op - 0x5f) as usize;
                let mut bytes = [0u8; 32];
                for i in 0..n {
                    if frame.pc < frame.code.len() {
                        bytes[32 - n + i] = frame.code[frame.pc];
                        frame.pc += 1;
                    }
                }
                push!(U256::from_be_bytes(&bytes));
            }
            0x80..=0x8f => {
                let n = (op - 0x7f) as usize;
                if frame.stack.len() < n {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let v = frame.stack[frame.stack.len() - n];
                push!(v);
            }
            0x90..=0x9f => {
                let n = (op - 0x8f) as usize;
                if frame.stack.len() < n + 1 {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let last = frame.stack.len() - 1;
                let other = last - n;
                let tmp = frame.stack[last];
                frame.stack[last] = frame.stack[other];
                frame.stack[other] = tmp;
            }
            0xa0..=0xa4 => {
                if frame.static_call {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let offset = pop!();
                let len = pop!();
                let topics_n = (op - 0xa0) as usize;
                let mut topics = Vec::new();
                for _ in 0..topics_n {
                    topics.push(pop!().to_be_bytes());
                }
                if !len.is_zero() && len.as_usize().is_none() {
                    return Step::Halt(oog(start_gas));
                }
                let Some(log_bytes) = len.low_u64().checked_mul(8) else {
                    return Step::Halt(oog(start_gas));
                };
                let extra = 375 * topics_n as u64 + log_bytes + mem_cost_delta(frame, offset, len);
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                expand_mem(frame, offset, len);
                let data = mem_load(frame, offset, len).unwrap_or_else(|_| Vec::new());
                self.logs.push(Log {
                    address: frame.address,
                    topics,
                    data,
                });
            }
            0xf0 | 0xf5 => {
                // CREATE and CREATE2 are writes. Inside a static call they abort
                // the current frame and consume all of its gas.
                if frame.static_call {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let value = pop!();
                let offset = pop!();
                let len = pop!();
                let salt = if op == 0xf5 { Some(pop!().to_be_bytes()) } else { None };
                let Some(init_len) = len.as_usize() else {
                    return Step::Halt(oog(start_gas));
                };
                if init_len > self.block.fork.max_initcode_size() {
                    return Step::Halt(oog(start_gas));
                }
                let init_words = ((init_len as u64) + 31) / 32;
                let extra = mem_cost_delta(frame, offset, len)
                    + 2 * init_words
                    + if op == 0xf5 { 6 * init_words } else { 0 };
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                expand_mem(frame, offset, len);
                let init = mem_load(frame, offset, len).unwrap_or_else(|_| Vec::new());
                // Cancun CREATE charges do not need the new address. Amsterdam
                // uses it to decide whether the create allocates an account.
                let created = if self.block.fork.is_amsterdam() {
                    if let Some(s) = salt {
                        create2_address(&frame.address, &s, &init)
                    } else {
                        create_address(&frame.address, self.state.nonce(&frame.address))
                    }
                } else {
                    [0u8; 20]
                };
                // Balance, nonce, and depth failures abort before the
                // account-creation charge.
                let create_aborts = self.state.balance(&frame.address).lt(value)
                    || self.state.nonce(&frame.address) == u64::MAX
                    || self.depth > 1024;
                let new_account = !create_aborts
                    && self.block.fork.is_amsterdam()
                    && !self.state.exists(&created);
                if new_account
                    && !self.charge_state_gas(frame, crate::fork::NEW_ACCOUNT_STATE_GAS)
                {
                    return Step::Halt(oog(start_gas));
                }
                let stipend_gas = all_but_one_64(frame.gas);
                frame.gas -= stipend_gas;
                let result = self.create(frame.address, value, init, stipend_gas, salt, frame.static_call);
                if !result.success && new_account {
                    self.credit_state_gas(frame, crate::fork::NEW_ACCOUNT_STATE_GAS);
                }
                let returned = if result.gas_left == u64::MAX {
                    stipend_gas
                } else if result.success || result.reverted {
                    result.gas_left
                } else {
                    0
                };
                frame.gas += returned;
                frame.return_data = result.output.clone();
                if result.success {
                    if let Some(addr) = result.created {
                        push!(addr_u256(&addr));
                    } else {
                        push!(U256::ZERO);
                    }
                } else {
                    push!(U256::ZERO);
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let gas_req = pop!();
                let addr = u256_addr(pop!());
                let value = if op == 0xf1 || op == 0xf2 {
                    pop!()
                } else {
                    U256::ZERO
                };
                let args_off = pop!();
                let args_len = pop!();
                let ret_off = pop!();
                let ret_len = pop!();
                // A value-bearing CALL inside a static frame fails before the
                // target is accessed, so the target stays out of the access list.
                if frame.static_call && op == 0xf1 && !value.is_zero() {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let warm = self.warm_accounts.contains_key(&addr);
                let mut extra = if warm { 0 } else { self.cold_account_extra() };
                extra += mem_cost_delta_pair(frame, args_off, args_len, ret_off, ret_len);
                let value_nonzero = !value.is_zero();
                if value_nonzero {
                    extra += if self.block.fork.is_amsterdam() { 11_300 } else { 9_000 };
                }
                // Access, value, and memory costs are checked before the target
                // is read, so an out-of-gas call does not record that access.
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                self.warm_account(addr);
                // New-account cost applies to CALL only. CALLCODE pays the
                // transfer stipend check but does not create the code address.
                let creates_account = value_nonzero && op == 0xf1 && !self.state.exists(&addr);
                if creates_account && !self.block.fork.is_amsterdam() {
                    extra += 25000;
                }
                if self.block.fork.at_least_prague() {
                    if let Some(dest) = self.state.delegation(&addr) {
                        let dest_warm = self.warm_accounts.contains_key(&dest);
                        extra += 100;
                        if !dest_warm {
                            extra += self.cold_account_extra();
                        }
                        if frame.gas < extra {
                            return Step::Halt(oog(start_gas));
                        }
                        self.warm_account(dest);
                    }
                }
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                if creates_account
                    && self.block.fork.is_amsterdam()
                    && !self.charge_state_gas(frame, crate::fork::NEW_ACCOUNT_STATE_GAS)
                {
                    return Step::Halt(oog(start_gas));
                }
                expand_mem(frame, args_off, args_len);
                expand_mem(frame, ret_off, ret_len);
                let input = mem_load(frame, args_off, args_len).unwrap_or_else(|_| Vec::new());
                let mut call_gas = gas_req.as_usize().map(|g| g as u64).unwrap_or(u64::MAX);
                let cap = all_but_one_64(frame.gas);
                if call_gas > cap {
                    call_gas = cap;
                }
                let passed_gas = call_gas;
                if value_nonzero {
                    call_gas = call_gas.saturating_add(2300);
                }
                frame.gas -= core::cmp::min(passed_gas, frame.gas);
                let static_call = frame.static_call || op == 0xfa;
                let (caller, target, code_addr, call_value, transfer) = if op == 0xf4 {
                    (frame.caller, frame.address, addr, frame.value, false)
                } else if op == 0xf2 {
                    (frame.address, frame.address, addr, value, true)
                } else {
                    (frame.address, addr, addr, value, true)
                };
                let new_account = op == 0xf1
                    && value_nonzero
                    && self.block.fork.is_amsterdam()
                    && !self.state.exists(&addr);
                let result = self.call(
                    caller,
                    target,
                    code_addr,
                    call_value,
                    input,
                    call_gas,
                    static_call,
                    transfer,
                );
                if !result.success && new_account {
                    self.credit_state_gas(frame, crate::fork::NEW_ACCOUNT_STATE_GAS);
                }
                // Value-transfer cost includes the 2300 stipend. The child budget is
                // forwarded gas plus stipend, and the child's leftover (including any
                // unused stipend) returns to the caller.
                let unused = if result.gas_left == u64::MAX {
                    call_gas
                } else if result.success || result.reverted {
                    result.gas_left
                } else {
                    0
                };
                frame.gas += unused;
                frame.return_data = result.output.clone();
                let copy_len = core::cmp::min(
                    ret_len.as_usize().unwrap_or(0),
                    result.output.len(),
                );
                if copy_len > 0 {
                    copy_to_mem(
                        frame,
                        ret_off,
                        &result.output,
                        U256::ZERO,
                        U256::from_usize(copy_len),
                    );
                }
                push!(bool_u256(result.success));
            }
            0xf3 | 0xfd => {
                let offset = pop!();
                let len = pop!();
                let cost = mem_cost_delta(frame, offset, len);
                if frame.gas < cost {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= cost;
                expand_mem(frame, offset, len);
                let output = mem_load(frame, offset, len).unwrap_or_else(|_| Vec::new());
                let success = op == 0xf3;
                return Step::Halt(ExecResult {
                    success,
                    gas_used: start_gas.saturating_sub(frame.gas),
                    gas_refund: 0,
                    output,
                    logs: Vec::new(),
                    created: None,
                    state_gas_left: 0,
                    state_gas_used: 0,
                    reverted: op == 0xfd,
                    gas_left: frame.gas,
                });
            }
            0xfe => {
                return Step::Halt(fail_used(start_gas, 0));
            }
            0xff => {
                if frame.static_call {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
                let dest = u256_addr(pop!());
                let warm = self.warm_account(dest);
                // SELFDESTRUCT base gas does not include the warm access cost,
                // so a cold beneficiary pays the full cold-account charge.
                let mut extra = if warm { 0 } else { self.cold_account_extra() + 100 };
                // The cold-account charge is checked before the beneficiary is
                // read, so an out-of-gas selfdestruct does not record that access.
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                if !self.state.exists(&dest) && !self.state.balance(&frame.address).is_zero() {
                    if self.block.fork.is_amsterdam() {
                        extra += 9000;
                    } else {
                        extra += 25000;
                    }
                }
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                // Execution gas is charged before the state-gas spill, so a
                // beneficiary creation that is one gas short fails.
                frame.gas -= extra;
                if extra > (if warm { 0 } else { self.cold_account_extra() + 100 })
                    && self.block.fork.is_amsterdam()
                    && !self.charge_state_gas(frame, crate::fork::NEW_ACCOUNT_STATE_GAS)
                {
                    return Step::Halt(oog(start_gas));
                }
                let bal = self.state.balance(&frame.address);
                let created_here = self.created.contains_key(&frame.address);
                if dest != frame.address {
                    self.journal_account(frame.address);
                    self.journal_account(dest);
                    let _ = self.state.transfer(frame.address, dest, bal);
                } else if created_here && !self.block.fork.is_amsterdam() {
                    // Cancun through Osaka burn the balance when a contract
                    // created in this transaction selfdestructs to itself.
                    // Amsterdam (EIP-8246) leaves that balance in place.
                    self.journal_account(frame.address);
                    self.state.set_balance(frame.address, U256::ZERO);
                }
                if self.block.fork.is_amsterdam() && dest != frame.address {
                    self.emit_transfer(frame.address, dest, bal);
                }
                // EIP-6780: a contract created in this transaction is deleted only
                // at the end of the transaction. Code, nonce, and storage stay
                // visible to EXTCODEHASH and later calls until then.
                if self.created.contains_key(&frame.address)
                    && !self.selfdestructed.iter().any(|a| a == &frame.address)
                {
                    if self.journal > 0 {
                        self.undo.push(Undo::Selfdestruct(frame.address));
                    }
                    self.selfdestructed.push(frame.address);
                }
                return Step::Halt(ok_used(start_gas, frame.gas, Vec::new()));
            }
            _ => return Step::Halt(fail_used(start_gas, 0)),
        }
        Step::Continue
    }

    fn block_hash(&self, number: U256) -> [u8; 32] {
        let Some(n) = number.as_usize() else {
            return [0u8; 32];
        };
        let n = n as u64;
        let current = self.block.number;
        if n >= current || current - n > 256 {
            return [0u8; 32];
        }
        for (height, hash) in &self.block.block_hashes {
            if *height == n {
                return *hash;
            }
        }
        [0u8; 32]
    }
}

enum Step {
    Continue,
    Halt(ExecResult),
}

fn bool_u256(v: bool) -> U256 {
    if v {
        U256::ONE
    } else {
        U256::ZERO
    }
}

fn addr_u256(addr: &[u8; 20]) -> U256 {
    U256::from_be_bytes(addr)
}

fn u256_addr(v: U256) -> [u8; 20] {
    let be = v.to_be_bytes();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&be[12..]);
    addr
}

fn oog(start: u64) -> ExecResult {
    ExecResult {
        success: false,
        gas_used: start,
        gas_refund: 0,
        output: Vec::new(),
        logs: Vec::new(),
        created: None,
        state_gas_left: 0,
        state_gas_used: 0,
        reverted: false,
        gas_left: 0,
    }
}

fn fail_used(start: u64, left: u64) -> ExecResult {
    let _ = left;
    oog(start)
}

fn fail_result(gas: u64) -> ExecResult {
    oog(gas)
}

fn refund_result() -> ExecResult {
    ExecResult {
        success: false,
        gas_used: 0,
        gas_refund: 0,
        output: Vec::new(),
        logs: Vec::new(),
        created: None,
        state_gas_left: 0,
        state_gas_used: 0,
        reverted: false,
        gas_left: u64::MAX,
    }
}

fn ok_used(start: u64, left: u64, output: Vec<u8>) -> ExecResult {
    ExecResult {
        success: true,
        gas_used: start.saturating_sub(left),
        gas_refund: 0,
        output,
        logs: Vec::new(),
        created: None,
        state_gas_left: 0,
        state_gas_used: 0,
        reverted: false,
        gas_left: left,
    }
}

fn all_but_one_64(gas: u64) -> u64 {
    gas - gas / 64
}

fn clz_u256(value: U256) -> u64 {
    if value.is_zero() {
        return 256;
    }
    (256 - value.bits()) as u64
}

fn decode_single(x: u8) -> Option<usize> {
    if x <= 90 || x >= 128 {
        Some(((x as u16 + 145) % 256) as usize)
    } else {
        None
    }
}

fn decode_exchange(x: u8) -> Option<(usize, usize)> {
    if !(x <= 81 || x >= 128) {
        return None;
    }
    let k = x ^ 143;
    let q = (k / 16) as usize;
    let r = (k % 16) as usize;
    if q < r {
        Some((q + 1, r + 1))
    } else {
        Some((r + 1, 29 - q))
    }
}

fn base_gas(op: u8) -> u64 {
    base_gas_for(op, crate::fork::Fork::Cancun)
}

fn base_gas_for(op: u8, fork: crate::fork::Fork) -> u64 {
    match op {
        0x00 | 0xf3 | 0xfd | 0xfe => 0,
        0x5b => 1,
        0x01 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x15 | 0x16 | 0x17 | 0x18 | 0x19 | 0x1a
        | 0x1b | 0x1c | 0x1d | 0x35 | 0x49 | 0x51 | 0x52 | 0x53 | 0x60..=0x9f => 3,
        0x02 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0b | 0x47 => 5,
        0x08 | 0x09 | 0x56 => 8,
        0x0a | 0x57 => 10,
        0x20 => 30,
        0x40 => 20,
        0x30 | 0x32 | 0x33 | 0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x41 | 0x42 | 0x43 | 0x44 | 0x45
        | 0x46 | 0x48 | 0x4a | 0x50 | 0x58 | 0x59 | 0x5a | 0x5f => 2,
        0x55 => 0,
        0x31 | 0x3b | 0x3c | 0x3f | 0x54 | 0x5c | 0x5d | 0xf1 | 0xf2 | 0xf4 | 0xfa => 100,
        0x37 | 0x39 | 0x3e | 0x5e => 3,
        0xa0..=0xa4 => 375,
        0xf0 | 0xf5 => {
            if fork.is_amsterdam() {
                12000
            } else {
                32000
            }
        }
        0xff => 5000,
        0x1e if fork.at_least_osaka() => 5,
        0x4b if fork.is_amsterdam() => 2,
        0xe6 | 0xe7 | 0xe8 if fork.is_amsterdam() => 3,
        _ => 0,
    }
}

fn memory_cost(words: u64) -> u64 {
    let square = match words.checked_mul(words) {
        Some(v) => v / 512,
        None => return u64::MAX / 4,
    };
    square.saturating_add(words.saturating_mul(3))
}

fn mem_cost_delta(frame: &Frame, offset: U256, len: U256) -> u64 {
    if len.is_zero() {
        return 0;
    }
    let off = match offset.as_usize() {
        Some(v) => v,
        None => return u64::MAX / 4,
    };
    let l = match len.as_usize() {
        Some(v) => v,
        None => return u64::MAX / 4,
    };
    let end = off.saturating_add(l);
    let new_words = (end as u64).saturating_add(31) / 32;
    let old_words = ((frame.memory.len() as u64) + 31) / 32;
    if new_words <= old_words {
        0
    } else {
        memory_cost(new_words) - memory_cost(old_words)
    }
}

fn mem_cost_delta_pair(
    frame: &Frame,
    off_a: U256,
    len_a: U256,
    off_b: U256,
    len_b: U256,
) -> u64 {
    let end = |off: U256, len: U256| -> Option<u64> {
        if len.is_zero() {
            return Some(0);
        }
        let o = off.as_usize()? as u64;
        let l = len.as_usize()? as u64;
        Some(o.saturating_add(l))
    };
    let (Some(a), Some(b)) = (end(off_a, len_a), end(off_b, len_b)) else {
        return u64::MAX / 4;
    };
    let needed = core::cmp::max(a, b);
    if needed == 0 {
        return 0;
    }
    let new_words = needed.saturating_add(31) / 32;
    let old_words = ((frame.memory.len() as u64) + 31) / 32;
    if new_words <= old_words {
        0
    } else {
        memory_cost(new_words) - memory_cost(old_words)
    }
}

fn expand_mem(frame: &mut Frame, offset: U256, len: U256) {
    if len.is_zero() {
        return;
    }
    let Some(off) = offset.as_usize() else {
        return;
    };
    let Some(l) = len.as_usize() else {
        return;
    };
    let end = off.saturating_add(l);
    let words = (end + 31) / 32;
    let new_len = words * 32;
    if new_len > frame.memory.len() {
        frame.memory.resize(new_len, 0);
    }
}

fn keccak_memory(frame: &Frame, offset: U256, len: U256) -> Result<[u8; 32], ()> {
    if len.is_zero() {
        return Ok(keccak256(&[]));
    }
    let off = offset.as_usize().ok_or(())?;
    let l = len.as_usize().ok_or(())?;
    let end = off.checked_add(l).ok_or(())?;
    if end <= frame.memory.len() {
        if l == 32 {
            Ok(crate::keccak::keccak256_32_slice(&frame.memory[off..end]))
        } else {
            Ok(keccak256(&frame.memory[off..end]))
        }
    } else {
        Err(())
    }
}

fn mem_load(frame: &Frame, offset: U256, len: U256) -> Result<Vec<u8>, ()> {
    if len.is_zero() {
        return Ok(Vec::new());
    }
    let off = offset.as_usize().ok_or(())?;
    let l = len.as_usize().ok_or(())?;
    let mut out = vec![0u8; l];
    if off < frame.memory.len() {
        let avail = frame.memory.len() - off;
        let n = if avail < l { avail } else { l };
        out[..n].copy_from_slice(&frame.memory[off..off + n]);
    }
    Ok(out)
}

fn mem_word(frame: &Frame, offset: U256) -> U256 {
    let mut bytes = [0u8; 32];
    if let Some(off) = offset.as_usize() {
        for i in 0..32 {
            let idx = off + i;
            if idx < frame.memory.len() {
                bytes[i] = frame.memory[idx];
            }
        }
    }
    U256::from_be_bytes(&bytes)
}

fn mem_store_word(frame: &mut Frame, offset: U256, val: U256) {
    if let Some(off) = offset.as_usize() {
        let bytes = val.to_be_bytes();
        for i in 0..32 {
            let idx = off + i;
            if idx < frame.memory.len() {
                frame.memory[idx] = bytes[i];
            }
        }
    }
}

fn copy_bytes(dst: &mut [u8], src: &[u8], src_off: usize) {
    let mut n = 0;
    if src_off < src.len() {
        let avail = src.len() - src_off;
        n = if avail < dst.len() { avail } else { dst.len() };
        dst[..n].copy_from_slice(&src[src_off..src_off + n]);
    }
    let mut j = n;
    while j < dst.len() {
        dst[j] = 0;
        j += 1;
    }
}

fn copy_calldata(frame: &mut Frame, mem_off: U256, data_off: U256, len: U256) {
    expand_mem(frame, mem_off, len);
    let Some(mo) = mem_off.as_usize() else {
        return;
    };
    let Some(l) = len.as_usize() else {
        return;
    };
    if l == 0 || mo >= frame.memory.len() {
        return;
    }
    let end = if mo + l < frame.memory.len() {
        mo + l
    } else {
        frame.memory.len()
    };
    let doff = data_off.as_usize().unwrap_or(usize::MAX);
    copy_bytes(&mut frame.memory[mo..end], &frame.data, doff);
}

fn copy_code(frame: &mut Frame, mem_off: U256, code_off: U256, len: U256) {
    expand_mem(frame, mem_off, len);
    let Some(mo) = mem_off.as_usize() else {
        return;
    };
    let Some(l) = len.as_usize() else {
        return;
    };
    if l == 0 || mo >= frame.memory.len() {
        return;
    }
    let end = if mo + l < frame.memory.len() {
        mo + l
    } else {
        frame.memory.len()
    };
    let doff = code_off.as_usize().unwrap_or(usize::MAX);
    copy_bytes(&mut frame.memory[mo..end], &frame.code, doff);
}

fn copy_to_mem(frame: &mut Frame, mem_off: U256, data: &[u8], data_off: U256, len: U256) {
    expand_mem(frame, mem_off, len);
    let Some(mo) = mem_off.as_usize() else {
        return;
    };
    let Some(l) = len.as_usize() else {
        return;
    };
    if l == 0 || mo >= frame.memory.len() {
        return;
    }
    let end = if mo + l < frame.memory.len() {
        mo + l
    } else {
        frame.memory.len()
    };
    let doff = data_off.as_usize().unwrap_or(usize::MAX);
    copy_bytes(&mut frame.memory[mo..end], data, doff);
}

fn charge_copy(frame: &mut Frame, mem_off: U256, len: U256, _start: u64) -> bool {
    let words = len.low_u64().saturating_add(31) / 32;
    let extra = 3u64.saturating_mul(words).saturating_add(mem_cost_delta(frame, mem_off, len));
    if len.as_usize().is_none() && !len.is_zero() {
        return false;
    }
    if frame.gas < extra {
        return false;
    }
    frame.gas -= extra;
    expand_mem(frame, mem_off, len);
    true
}

fn calldata_word(data: &[u8], index: U256) -> U256 {
    let mut bytes = [0u8; 32];
    if let Some(i) = index.as_usize() {
        for k in 0..32 {
            let idx = i + k;
            if idx < data.len() {
                bytes[k] = data[idx];
            }
        }
    }
    U256::from_be_bytes(&bytes)
}

fn jump_ok(frame: &Frame, dest: U256) -> bool {
    let Some(d) = dest.as_usize() else {
        return false;
    };
    d < frame.jumpdests.len() && frame.jumpdests[d]
}

fn jumpdest_map(code: &[u8]) -> Vec<bool> {
    let mut map = vec![false; code.len()];
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if op == 0x5b {
            map[i] = true;
        }
        if op >= 0x60 && op <= 0x7f {
            i += (op - 0x5f) as usize;
        }
        i += 1;
    }
    map
}

pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    // RLP([sender, nonce]) is at most 31 bytes, so the encoding stays on the stack.
    let mut buf = [0u8; 32];
    buf[1] = 0x94;
    buf[2..22].copy_from_slice(sender);
    let mut n = 22usize;
    if nonce == 0 {
        buf[n] = 0x80;
        n += 1;
    } else if nonce < 128 {
        buf[n] = nonce as u8;
        n += 1;
    } else {
        let mut raw = [0u8; 8];
        let mut len = 0usize;
        let mut x = nonce;
        while x > 0 {
            raw[7 - len] = (x & 0xff) as u8;
            x >>= 8;
            len += 1;
        }
        buf[n] = 0x80 + len as u8;
        n += 1;
        buf[n..n + len].copy_from_slice(&raw[8 - len..]);
        n += len;
    }
    buf[0] = 0xc0 + (n as u8 - 1);
    let hash = keccak256(&buf[..n]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

pub fn create2_address(sender: &[u8; 20], salt: &[u8; 32], init: &[u8]) -> [u8; 20] {
    let mut buf = Vec::with_capacity(85);
    buf.push(0xff);
    buf.extend_from_slice(sender);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&keccak256(init));
    let hash = keccak256(&buf);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}
