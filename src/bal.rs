//! EIP-7928 block-level access lists.

use crate::keccak::keccak256;
use crate::rlp::{self, Rlp};
use crate::state::State;
use crate::u256::U256;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static ITEMS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LAST_LIST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[derive(Clone)]
struct ChangeU64 {
    index: u64,
    value: u64,
}

#[derive(Clone)]
struct ChangeBal {
    index: u64,
    value: U256,
}

#[derive(Clone)]
struct ChangeCode {
    index: u64,
    value: Vec<u8>,
}

#[derive(Clone)]
struct SlotWrite {
    index: u64,
    value: U256,
}

struct AccountBal {
    reads: HashSet<[u8; 32]>,
    writes: HashMap<[u8; 32], Vec<SlotWrite>>,
    balance: Vec<ChangeBal>,
    nonce: Vec<ChangeU64>,
    code: Vec<ChangeCode>,
}

struct Trace {
    index: u64,
    start: State,
    accounts: HashMap<[u8; 20], AccountBal>,
    account_reads: HashSet<[u8; 20]>,
    storage_reads: HashSet<([u8; 20], [u8; 32])>,
}

static TRACE: Mutex<Option<Trace>> = Mutex::new(None);

fn account_mut<'a>(trace: &'a mut Trace, addr: [u8; 20]) -> &'a mut AccountBal {
    trace.accounts.entry(addr).or_insert_with(|| AccountBal {
        reads: HashSet::new(),
        writes: HashMap::new(),
        balance: Vec::new(),
        nonce: Vec::new(),
        code: Vec::new(),
    })
}

pub fn begin(state: &State) {
    let mut guard = TRACE.lock().unwrap();
    ACTIVE.store(true, Ordering::Relaxed);
    *guard = Some(Trace {
        index: 0,
        start: state.clone(),
        accounts: HashMap::new(),
        account_reads: HashSet::new(),
        storage_reads: HashSet::new(),
    });
}

pub fn set_index(index: u64, state: &State) {
    let mut guard = TRACE.lock().unwrap();
    if let Some(trace) = guard.as_mut() {
        trace.index = index;
        trace.start = state.clone();
    }
}

pub fn note_account(addr: [u8; 20]) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let mut guard = TRACE.lock().unwrap();
    if let Some(trace) = guard.as_mut() {
        trace.account_reads.insert(addr);
        account_mut(trace, addr);
    }
}

pub fn note_storage(addr: [u8; 20], slot: [u8; 32]) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let mut guard = TRACE.lock().unwrap();
    if let Some(trace) = guard.as_mut() {
        trace.storage_reads.insert((addr, slot));
        let account = account_mut(trace, addr);
        account.reads.insert(slot);
    }
}

fn upsert_u64(changes: &mut Vec<ChangeU64>, index: u64, value: u64) {
    for change in changes.iter_mut() {
        if change.index == index {
            change.value = value;
            return;
        }
    }
    changes.push(ChangeU64 { index, value });
}

fn upsert_bal(changes: &mut Vec<ChangeBal>, index: u64, value: U256) {
    for change in changes.iter_mut() {
        if change.index == index {
            change.value = value;
            return;
        }
    }
    changes.push(ChangeBal { index, value });
}

fn upsert_code(changes: &mut Vec<ChangeCode>, index: u64, value: Vec<u8>) {
    for change in changes.iter_mut() {
        if change.index == index {
            change.value = value;
            return;
        }
    }
    changes.push(ChangeCode { index, value });
}

fn drop_u64(changes: &mut Vec<ChangeU64>, index: u64) {
    changes.retain(|change| change.index != index);
}

fn drop_bal(changes: &mut Vec<ChangeBal>, index: u64) {
    changes.retain(|change| change.index != index);
}

fn drop_code(changes: &mut Vec<ChangeCode>, index: u64) {
    changes.retain(|change| change.index != index);
}

pub fn commit(state: &State) {
    let mut guard = TRACE.lock().unwrap();
    let Some(trace) = guard.as_mut() else {
        return;
    };
    let index = trace.index;
    let mut addresses: HashSet<[u8; 20]> = HashSet::new();
    for addr in trace.start.accounts.keys() {
        addresses.insert(*addr);
    }
    for addr in state.accounts.keys() {
        addresses.insert(*addr);
    }
    for addr in addresses {
        let pre_balance = trace
            .start
            .accounts
            .get(&addr)
            .map(|a| a.balance)
            .unwrap_or(U256::ZERO);
        let post_balance = state
            .accounts
            .get(&addr)
            .map(|a| a.balance)
            .unwrap_or(U256::ZERO);
        let pre_nonce = trace.start.accounts.get(&addr).map(|a| a.nonce).unwrap_or(0);
        let post_nonce = state.accounts.get(&addr).map(|a| a.nonce).unwrap_or(0);
        let pre_code = trace
            .start
            .accounts
            .get(&addr)
            .map(|a| a.code.clone())
            .unwrap_or_else(Vec::new);
        let post_code = state
            .accounts
            .get(&addr)
            .map(|a| a.code.clone())
            .unwrap_or_else(Vec::new);
        if pre_balance != post_balance || pre_nonce != post_nonce || pre_code != post_code {
            let account = account_mut(trace, addr);
            if pre_balance != post_balance {
                upsert_bal(&mut account.balance, index, post_balance);
            } else {
                drop_bal(&mut account.balance, index);
            }
            if pre_nonce != post_nonce {
                upsert_u64(&mut account.nonce, index, post_nonce);
            } else {
                drop_u64(&mut account.nonce, index);
            }
            if pre_code != post_code {
                upsert_code(&mut account.code, index, post_code);
            } else {
                drop_code(&mut account.code, index);
            }
        }
        let mut slots: HashSet<[u8; 32]> = HashSet::new();
        if let Some(acc) = trace.start.accounts.get(&addr) {
            for slot in acc.storage.keys() {
                slots.insert(*slot);
            }
        }
        if let Some(acc) = state.accounts.get(&addr) {
            for slot in acc.storage.keys() {
                slots.insert(*slot);
            }
        }
        for slot in slots {
            let pre_value = trace
                .start
                .accounts
                .get(&addr)
                .and_then(|a| a.storage.get(&slot).copied())
                .unwrap_or(U256::ZERO);
            let post_value = state
                .accounts
                .get(&addr)
                .and_then(|a| a.storage.get(&slot).copied())
                .unwrap_or(U256::ZERO);
            if pre_value != post_value {
                let account = account_mut(trace, addr);
                let writes = account.writes.entry(slot).or_insert_with(Vec::new);
                let mut found = false;
                for write in writes.iter_mut() {
                    if write.index == index {
                        write.value = post_value;
                        found = true;
                        break;
                    }
                }
                if !found {
                    writes.push(SlotWrite {
                        index,
                        value: post_value,
                    });
                }
            }
        }
    }
}

fn slot_u256(slot: &[u8; 32]) -> U256 {
    U256::from_be_bytes(slot)
}

pub fn finish() -> [u8; 32] {
    let mut guard = TRACE.lock().unwrap();
    ACTIVE.store(false, Ordering::Relaxed);
    let Some(mut trace) = guard.take() else {
        return [0u8; 32];
    };
    let account_reads: Vec<[u8; 20]> = trace.account_reads.iter().copied().collect();
    for addr in account_reads {
        account_mut(&mut trace, addr);
    }
    let storage_reads: Vec<([u8; 20], [u8; 32])> = trace.storage_reads.iter().copied().collect();
    for (addr, slot) in storage_reads {
        let account = account_mut(&mut trace, addr);
        account.reads.insert(slot);
    }
    let mut addresses: Vec<[u8; 20]> = trace.accounts.keys().copied().collect();
    addresses.sort();
    let mut list = Vec::new();
    let mut items = 0u64;
    for addr in addresses {
        let account = trace.accounts.get(&addr).unwrap();
        let mut slots: Vec<[u8; 32]> = account.writes.keys().copied().collect();
        slots.sort();
        let mut storage_changes = Vec::new();
        for slot in slots {
            let mut writes = account.writes.get(&slot).unwrap().clone();
            writes.sort_by_key(|write| write.index);
            let mut encoded = Vec::new();
            for write in writes {
                encoded.push(Rlp::List(vec![
                    Rlp::from_u64(write.index),
                    Rlp::from_u256(write.value),
                ]));
            }
            storage_changes.push(Rlp::List(vec![
                Rlp::from_u256(slot_u256(&slot)),
                Rlp::List(encoded),
            ]));
        }
        let mut reads: Vec<[u8; 32]> = account
            .reads
            .iter()
            .copied()
            .filter(|slot| !account.writes.contains_key(slot))
            .collect();
        reads.sort();
        let storage_reads = reads
            .iter()
            .map(|slot| Rlp::from_u256(slot_u256(slot)))
            .collect();
        let mut balance = account.balance.clone();
        balance.sort_by_key(|change| change.index);
        let balance_changes = balance
            .iter()
            .map(|change| {
                Rlp::List(vec![
                    Rlp::from_u64(change.index),
                    Rlp::from_u256(change.value),
                ])
            })
            .collect();
        let mut nonce = account.nonce.clone();
        nonce.sort_by_key(|change| change.index);
        let nonce_changes = nonce
            .iter()
            .map(|change| {
                Rlp::List(vec![
                    Rlp::from_u64(change.index),
                    Rlp::from_u64(change.value),
                ])
            })
            .collect();
        let mut code = account.code.clone();
        code.sort_by_key(|change| change.index);
        let code_changes = code
            .iter()
            .map(|change| {
                Rlp::List(vec![
                    Rlp::from_u64(change.index),
                    Rlp::Bytes(change.value.clone()),
                ])
            })
            .collect();
        items += 1;
        let mut unique = reads.len() as u64;
        for slot in account.writes.keys() {
            if !reads.contains(slot) {
                unique += 1;
            }
        }
        items += unique;
        list.push(Rlp::List(vec![
            Rlp::Bytes(addr.to_vec()),
            Rlp::List(storage_changes),
            Rlp::List(storage_reads),
            Rlp::List(balance_changes),
            Rlp::List(nonce_changes),
            Rlp::List(code_changes),
        ]));
    }
    ITEMS.store(items, Ordering::Relaxed);
    let encoded = rlp::encode(&Rlp::List(list));
    {
        let mut slot = LAST_LIST.lock().unwrap();
        *slot = encoded.clone();
    }
    keccak256(&encoded)
}

/// RLP encoding of the access list produced by the most recent `finish`.
pub fn last_encoded() -> Vec<u8> {
    LAST_LIST.lock().unwrap().clone()
}

pub fn item_count() -> u64 {
    ITEMS.load(Ordering::Relaxed)
}

pub fn active() -> bool {
    TRACE.lock().unwrap().is_some()
}
