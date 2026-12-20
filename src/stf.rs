use crate::block::{self, Header, Receipt};
use crate::bloom::{self, LogRef};
use crate::evm::{BlockEnv, ExecResult, Interpreter, TxEnv};
use crate::fork::{self, Fork};
use crate::sha256::sha256;
use crate::state::State;
use crate::tx::{self, Transaction, TxType};
use crate::u256::U256;

#[derive(Clone)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount_gwei: u64,
}

pub struct BlockResult {
    pub state_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub logs_bloom: [u8; 256],
    pub gas_used: u64,
    pub blob_gas_used: u64,
    pub requests_hash: [u8; 32],
    pub block_access_list_hash: [u8; 32],
    pub receipts: Vec<Receipt>,
    pub requests: Vec<Vec<u8>>,
    pub block_access_list: Vec<u8>,
}

pub fn execute_block(
    state: &mut State,
    header: &Header,
    raw_txs: &[Vec<u8>],
    parent_hash: [u8; 32],
) -> Result<BlockResult, String> {
    execute_block_with(state, header, raw_txs, parent_hash, &[])
}

pub fn execute_block_with(
    state: &mut State,
    header: &Header,
    raw_txs: &[Vec<u8>],
    parent_hash: [u8; 32],
    withdrawals: &[Withdrawal],
) -> Result<BlockResult, String> {
    let fork = header.fork;
    if fork.is_amsterdam() {
        crate::bal::begin(state);
    }
    // EIP-4788 applies from Cancun. EIP-2935 history storage applies from Prague.
    let beacon = header.parent_beacon_block_root.unwrap_or([0u8; 32]);
    system_call(state, header, fork::BEACON_ROOTS, beacon.to_vec(), false)?;
    if fork.at_least_prague() {
        system_call(state, header, fork::HISTORY_STORAGE, parent_hash.to_vec(), false)?;
    }
    if fork.is_amsterdam() {
        crate::bal::commit(state);
    }
    let mut gas_used = 0u64;
    let mut block_gas = 0u64;
    let mut block_state_gas = 0u64;
    let mut blob_gas_used = 0u64;
    let mut receipts = Vec::new();
    let mut bloom = [0u8; 256];
    let base_fee = header.base_fee.unwrap_or(U256::ZERO);
    let mut decoded = Vec::with_capacity(raw_txs.len());
    let mut recover_items = Vec::with_capacity(raw_txs.len());
    for raw in raw_txs {
        let tx = Transaction::decode(raw)?;
        recover_items.push((tx.sighash(), tx.v, tx.r, tx.s));
        decoded.push(tx);
    }
    let senders = crate::secp256k1::recover_addresses_batch(&recover_items);
    for (tx_index, tx) in decoded.iter().enumerate() {
        if fork.is_amsterdam() {
            crate::bal::set_index(tx_index as u64 + 1, state);
        }
        let sender = senders[tx_index].ok_or_else(|| String::from("invalid signature"))?;
        let receipt = apply_transaction_sender(state, header, tx, sender, base_fee, gas_used)?;
        if fork.is_amsterdam() {
            crate::bal::commit(state);
        }
        gas_used = receipt.cumulative_gas_used;
        block_gas = block_gas.saturating_add(receipt.block_gas_used);
        if fork.is_amsterdam() {
            block_state_gas = block_state_gas.saturating_add(receipt.state_gas_used);
        }
        blob_gas_used = blob_gas_used.saturating_add((tx.blob_hashes.len() as u64).saturating_mul(131_072));
        bloom::or_bloom(&mut bloom, &receipt.logs_bloom);
        receipts.push(receipt);
    }
    if fork.is_amsterdam() {
        crate::bal::set_index(raw_txs.len() as u64 + 1, state);
    }
    for wd in withdrawals {
        if fork.is_amsterdam() {
            crate::bal::note_account(wd.address);
        }
        let amount = U256::from_u64(wd.amount_gwei).wrapping_mul(U256::from_u64(1_000_000_000));
        let acc = state.get_mut_or_create(wd.address);
        acc.balance = acc.balance.wrapping_add(amount);
        state.mark_dirty(wd.address);
    }
    let mut requests = Vec::new();
    if fork.at_least_prague() {
        let deposits = deposit_requests(&receipts)?;
        if !deposits.is_empty() {
            let mut item = vec![0x00];
            item.extend_from_slice(&deposits);
            requests.push(item);
        }
        let withdrawal = system_call(state, header, fork::WITHDRAWAL_REQUEST, Vec::new(), true)?;
        if !withdrawal.is_empty() {
            let mut item = vec![0x01];
            item.extend_from_slice(&withdrawal);
            requests.push(item);
        }
        let consolidation = system_call(state, header, fork::CONSOLIDATION_REQUEST, Vec::new(), true)?;
        if !consolidation.is_empty() {
            let mut item = vec![0x02];
            item.extend_from_slice(&consolidation);
            requests.push(item);
        }
        if fork.is_amsterdam() {
            let deposit = system_call(state, header, fork::BUILDER_DEPOSIT, Vec::new(), true)?;
            if !deposit.is_empty() {
                let mut item = vec![0x03];
                item.extend_from_slice(&deposit);
                requests.push(item);
            }
            let exit = system_call(state, header, fork::BUILDER_EXIT, Vec::new(), true)?;
            if !exit.is_empty() {
                let mut item = vec![0x04];
                item.extend_from_slice(&exit);
                requests.push(item);
            }
        }
    }
    if fork.is_amsterdam() {
        crate::bal::commit(state);
    }
    let requests_hash = requests_hash(&requests);
    let mut block_access_list = Vec::new();
    let block_access_list_hash = if fork.is_amsterdam() {
        let hash = crate::bal::finish();
        block_access_list = crate::bal::last_encoded();
        // EIP-7928: each address and each unique storage key costs 2000 gas
        // against the block gas limit.
        if crate::bal::item_count() > header.gas_limit / 2000 {
            return Err(String::from("block access list exceeds gas limit"));
        }
        hash
    } else {
        [0u8; 32]
    };
    let reported_gas = if fork.is_amsterdam() {
        core::cmp::max(block_gas, block_state_gas)
    } else {
        gas_used
    };
    let state_root = state.state_root();
    let receipts_root = block::receipts_root(&receipts);
    let transactions_root = block::transactions_root(raw_txs);
    Ok(BlockResult {
        state_root,
        receipts_root,
        transactions_root,
        logs_bloom: bloom,
        gas_used: reported_gas,
        blob_gas_used,
        requests_hash,
        block_access_list_hash,
        receipts,
        requests,
        block_access_list,
    })
}

fn system_call(
    state: &mut State,
    header: &Header,
    target: [u8; 20],
    data: Vec<u8>,
    checked: bool,
) -> Result<Vec<u8>, String> {
    if checked && state.code(&target).is_empty() {
        return Err(String::from("system contract has no code"));
    }
    let block_env = block_env(header, header.base_fee.unwrap_or(U256::ZERO), U256::ZERO, Vec::new());
    let tx_env = TxEnv {
        origin: fork::SYSTEM_ADDRESS,
        gas_price: header.base_fee.unwrap_or(U256::ZERO),
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
    };
    let mut interp = Interpreter::new(state, block_env, tx_env);
    interp.begin();
    if header.fork.is_amsterdam() {
        // System calls receive the execution grant plus a reservoir sized for
        // SYSTEM_MAX_SSTORES_PER_CALL storage writes.
        interp.set_state_gas(fork::STORAGE_SET_STATE_GAS * 16);
    }
    let result = interp.call_message(
        fork::SYSTEM_ADDRESS,
        Some(target),
        U256::ZERO,
        data,
        fork::SYSTEM_TX_GAS,
        false,
        None,
    );
    if !result.success {
        interp.revert_all();
        if checked {
            return Err(String::from("system call failed"));
        }
        return Ok(Vec::new());
    }
    interp.finalize_selfdestructs();
    if checked && !result.success {
        return Err(String::from("system call failed"));
    }
    Ok(result.output)
}

fn block_env(header: &Header, base_fee: U256, blob_base_fee: U256, blob_hashes: Vec<[u8; 32]>) -> BlockEnv {
    BlockEnv {
        coinbase: header.beneficiary,
        timestamp: header.timestamp,
        number: header.number,
        prevrandao: header.mix_hash,
        gas_limit: header.gas_limit,
        base_fee,
        chain_id: header.chain_id,
        blob_base_fee,
        blob_hashes,
        block_hashes: header.block_hashes.clone(),
        fork: header.fork,
        slot_number: header.slot_number.unwrap_or(0),
    }
}

fn deposit_requests(receipts: &[Receipt]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let topic = crate::hex::decode("649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5")?;
    for receipt in receipts {
        if !receipt.success {
            continue;
        }
        for log in &receipt.logs {
            if log.address != fork::DEPOSIT_CONTRACT || log.topics.is_empty() || log.topics[0].as_slice() != topic.as_slice() {
                continue;
            }
            out.extend_from_slice(&extract_deposit(&log.data)?);
        }
    }
    Ok(out)
}

fn extract_deposit(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() != 576 {
        return Err(String::from("invalid deposit event length"));
    }
    let field = |offset: usize, expect_off: u64, expect_size: u64, size: usize| -> Result<Vec<u8>, String> {
        let off = read_u64_word(data, offset)?;
        if off != expect_off {
            return Err(String::from("invalid deposit offset"));
        }
        let start = expect_off as usize;
        let len = read_u64_word(data, start)?;
        if len != expect_size || start + 32 + size > data.len() {
            return Err(String::from("invalid deposit field"));
        }
        Ok(data[start + 32..start + 32 + size].to_vec())
    };
    let mut out = Vec::new();
    out.extend_from_slice(&field(0, 160, 48, 48)?);
    out.extend_from_slice(&field(32, 256, 32, 32)?);
    out.extend_from_slice(&field(64, 320, 8, 8)?);
    out.extend_from_slice(&field(96, 384, 96, 96)?);
    out.extend_from_slice(&field(128, 512, 8, 8)?);
    Ok(out)
}

fn read_u64_word(data: &[u8], offset: usize) -> Result<u64, String> {
    if offset + 32 > data.len() {
        return Err(String::from("deposit field out of range"));
    }
    if data[offset..offset + 24].iter().any(|&b| b != 0) {
        return Err(String::from("deposit offset overflow"));
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[offset + 24..offset + 32]);
    Ok(u64::from_be_bytes(buf))
}

fn requests_hash(requests: &[Vec<u8>]) -> [u8; 32] {
    let mut concat = Vec::new();
    for request in requests {
        concat.extend_from_slice(&sha256(request));
    }
    sha256(&concat)
}

pub fn apply_transaction(
    state: &mut State,
    header: &Header,
    tx: &Transaction,
    base_fee: U256,
    cumulative_before: u64,
) -> Result<Receipt, String> {
    let sender = tx.sender()?;
    apply_transaction_sender(state, header, tx, sender, base_fee, cumulative_before)
}

fn apply_transaction_sender(
    state: &mut State,
    header: &Header,
    tx: &Transaction,
    sender: [u8; 20],
    base_fee: U256,
    cumulative_before: u64,
) -> Result<Receipt, String> {
    if tx.nonce == u64::MAX {
        return Err(String::from("nonce is max"));
    }
    if tx.gas_limit > header.gas_limit {
        return Err(String::from("gas allowance exceeded"));
    }
    let fork = header.fork;
    if matches!(fork, Fork::Osaka) && tx.gas_limit > fork::TX_MAX_GAS {
        return Err(String::from("transaction gas limit exceeded"));
    }
    if fork.is_amsterdam() && tx.gas_limit > fork::TX_MAX_TOTAL_GAS {
        return Err(String::from("transaction gas limit exceeded"));
    }
    if matches!(tx.tx_type, TxType::FeeMarket | TxType::Blob | TxType::SetCode)
        && tx.max_priority_fee.gt(tx.max_fee)
    {
        return Err(String::from("priority fee above max fee"));
    }
    if tx.tx_type == TxType::SetCode {
        if !fork.at_least_prague() {
            return Err(String::from("set-code transaction before Prague"));
        }
        if tx.authorizations.is_empty() {
            return Err(String::from("empty authorization list"));
        }
        if tx.to.is_none() {
            return Err(String::from("set-code transaction cannot create a contract"));
        }
    }
    if tx.tx_type == TxType::Blob {
        if tx.to.is_none() {
            return Err(String::from("blob transaction cannot create a contract"));
        }
        if tx.blob_hashes.is_empty() {
            return Err(String::from("blob transaction has no blobs"));
        }
        let blob_cap = if matches!(fork, Fork::Prague) {
            header.blob_max as usize
        } else {
            6
        };
        if tx.blob_hashes.len() > blob_cap {
            return Err(String::from("blob count exceeded"));
        }
        for hash in &tx.blob_hashes {
            if hash[0] != 0x01 {
                return Err(String::from("invalid blob versioned hash"));
            }
        }
    }
    if tx.to.is_none() && tx.data.len() > fork.max_initcode_size() {
        return Err(String::from("initcode size exceeded"));
    }
    if let Some(chain) = tx.chain_id {
        if chain != header.chain_id {
            return Err(String::from("wrong chain id"));
        }
    }
    let sender_code = state.code(&sender);
    if !sender_code.is_empty() && !(fork.at_least_prague() && fork::is_delegation(&sender_code)) {
        return Err(String::from("sender is not an eoa"));
    }
    let nonce = state.nonce(&sender);
    if nonce != tx.nonce {
        return Err(format!("bad nonce: have {nonce}, tx {}", tx.nonce));
    }
    if matches!(tx.tx_type, TxType::Legacy | TxType::AccessList) && tx.gas_price.lt(base_fee) {
        return Err(String::from("gas price below base fee"));
    }
    let gas_price = tx.effective_gas_price(base_fee)?;
    let intrinsic = tx::intrinsic_for(tx, fork, sender);
    if tx.gas_limit < intrinsic.regular || (fork.at_least_prague() && tx.gas_limit < intrinsic.floor) {
        return Err(String::from("intrinsic gas too low"));
    }
    if fork.is_amsterdam()
        && (intrinsic.regular > fork::TX_MAX_GAS || intrinsic.floor > fork::TX_MAX_GAS)
    {
        return Err(String::from("intrinsic gas exceeds transaction cap"));
    }
    let blob_gas = (tx.blob_hashes.len() as u64).saturating_mul(131_072);
    let blob_base_fee = blob_base_fee_for(header.excess_blob_gas.unwrap_or(0), header.blob_fraction);
    if blob_gas > 0 && tx.max_fee_per_blob_gas.lt(blob_base_fee) {
        return Err(String::from("blob fee cap too low"));
    }
    let blob_fee = blob_base_fee.wrapping_mul(U256::from_u64(blob_gas));
    let max_blob_fee = tx
        .max_fee_per_blob_gas
        .wrapping_mul(U256::from_u64(blob_gas));
    let max_fee = tx.max_fee_for_balance();
    let (gas_cost, gas_overflow) = max_fee.overflowing_mul(U256::from_u64(tx.gas_limit));
    if gas_overflow {
        return Err(String::from("gas limit price product overflow"));
    }
    let (with_value, value_overflow) = gas_cost.overflowing_add(tx.value);
    let (balance_needed, blob_overflow) = with_value.overflowing_add(max_blob_fee);
    if value_overflow || blob_overflow {
        return Err(String::from("insufficient funds"));
    }
    if state.balance(&sender).lt(balance_needed) {
        return Err(String::from("insufficient funds"));
    }
    let upfront = gas_price
        .wrapping_mul(U256::from_u64(tx.gas_limit))
        .wrapping_add(blob_fee);
    {
        let acc = state.get_mut_or_create(sender);
        acc.balance = acc.balance.wrapping_sub(upfront);
        acc.nonce += 1;
        state.mark_dirty(sender);
    }
    for item in &tx.access_list {
        let _ = state.get_mut_or_create(item.address);
    }

    let block_env = block_env(header, base_fee, blob_base_fee, tx.blob_hashes.clone());
    let tx_env = TxEnv {
        origin: sender,
        gas_price,
        blob_hashes: tx.blob_hashes.clone(),
        authorizations: tx.authorizations.clone(),
    };
    let mut interp = Interpreter::new(state, block_env, tx_env);
    interp.begin();
    if fork.is_amsterdam() {
        crate::bal::note_account(sender);
        crate::bal::note_account(header.beneficiary);
    }
    for item in &tx.access_list {
        interp.warm_accounts.insert(item.address, true);
        for key in &item.keys {
            interp.warm_access_slot(item.address, *key);
        }
    }
    let (mut gas_left, reservoir) = if fork.is_amsterdam() {
        let evm_gas = tx.gas_limit - intrinsic.regular;
        let budget = fork::TX_MAX_GAS - intrinsic.regular;
        let execution = core::cmp::min(budget, evm_gas);
        (execution, evm_gas - execution)
    } else {
        (tx.gas_limit - intrinsic.regular, 0)
    };
    interp.set_state_gas(reservoir);
    let execution_grant = gas_left;
    let mut prep_failed = false;
    if tx.tx_type == TxType::SetCode {
        interp.snapshot = Some(interp.state.clone());
        if interp
            .apply_authorizations(header.chain_id, &mut gas_left, sender, tx.to, tx.value)
            .is_err()
        {
            prep_failed = true;
        }
        interp.snapshot = None;
    }
    // Dispatch charges are refunded when the top-level frame halts.
    // Authorization charges stay, because those writes survive the call.
    let state_gas_before_call = (
        interp.state_gas_left,
        interp.state_gas_used,
        interp.state_gas_spilled(),
    );
    if !prep_failed && fork.is_amsterdam() && tx.to.is_none() {
        let created = create_address_of(sender, tx.nonce);
        if !account_alive(&interp.state, &created)
            && !interp.charge_prep_state_gas(&mut gas_left, fork::NEW_ACCOUNT_STATE_GAS)
        {
            prep_failed = true;
        }
    }
    if !prep_failed && fork.is_amsterdam() {
        if let Some(dest) = tx.to {
            if !tx.value.is_zero() && !account_alive(&interp.state, &dest) {
                if !interp.charge_prep_state_gas(&mut gas_left, fork::NEW_ACCOUNT_STATE_GAS) {
                    prep_failed = true;
                }
            }
        }
        if !prep_failed {
            if let Some(dest) = tx.to {
                if let Some(code_addr) = fork::delegation_target(&interp.state.code(&dest)) {
                    let warm = interp.is_warm(code_addr);
                    let cost = if warm { 100 } else { 3000 };
                    if gas_left < cost {
                        prep_failed = true;
                    } else {
                        gas_left -= cost;
                        interp.warm(code_addr);
                    }
                }
            }
        }
    }
    // Authorizations persist when the call itself fails, but a preparation
    // failure rolls them back and forfeits the execution grant.
    if !prep_failed {
        interp.commit_snapshot();
    }
    let mut result = if prep_failed {
        interp.revert_all();
        interp.restore_state_gas(reservoir, 0, 0);
        interp.refund = 0;
        interp.auth_refund = 0;
        ExecResult {
            success: false,
            gas_used: execution_grant,
            gas_refund: 0,
            output: Vec::new(),
            logs: Vec::new(),
            created: None,
            state_gas_left: reservoir,
            state_gas_used: 0,
            reverted: false,
            gas_left: 0,
        }
    } else if tx.to.is_none() {
        interp.call_message(sender, None, tx.value, tx.data.clone(), gas_left, true, None)
    } else {
        interp.call_message(
            sender,
            tx.to,
            tx.value,
            tx.data.clone(),
            gas_left,
            false,
            None,
        )
    };
    if !result.success {
        interp.revert_all();
        if !prep_failed {
            // A failed call rolls back its state-gas charges. Authorization
            // charges happened before the call and stay in place. A failed
            // top-level create also refunds the new-account charge.
            let spilled_now = interp.state_gas_spilled();
            let reverted = result.reverted;
            if fork.is_amsterdam() && tx.to.is_none() {
                interp.restore_state_gas(reservoir, 0, 0);
                result.state_gas_left = reservoir;
                result.state_gas_used = 0;
            } else {
                interp.restore_state_gas(
                    state_gas_before_call.0,
                    state_gas_before_call.1,
                    state_gas_before_call.2,
                );
                result.state_gas_left = state_gas_before_call.0;
                result.state_gas_used = state_gas_before_call.1;
            }
            // A revert returns execution gas borrowed by state charges.
            // A halt forfeits that gas with the rest of the grant.
            if fork.is_amsterdam() && reverted {
                gas_left = gas_left.saturating_add(spilled_now.saturating_sub(state_gas_before_call.2));
            }
        }
    } else {
        interp.finalize_selfdestructs();
    }

    let (gas_used, block_gas_used) = if fork.is_amsterdam() {
        let gas_left_exec = gas_left.saturating_sub(result.gas_used);
        let state_left = result.state_gas_left;
        let before = tx.gas_limit.saturating_sub(gas_left_exec).saturating_sub(state_left);
        let refund = {
            let raw = if result.success {
                interp.refund
            } else {
                interp.auth_refund
            };
            let r = if raw < 0 { 0 } else { raw as u64 };
            core::cmp::min(r, before / 5)
        };
        let after = before - refund;
        let used = core::cmp::max(after, intrinsic.floor);
        let state_used = result.state_gas_used;
        let execution_used = core::cmp::max(before.saturating_sub(state_used), intrinsic.floor);
        (used, execution_used)
    } else {
        let mut gas_used = intrinsic.regular + result.gas_used;
        let refund = {
            // Authorization refunds survive a failed call. Execution refunds do not.
            let raw = if result.success {
                interp.refund
            } else {
                interp.auth_refund
            };
            let max_refund = gas_used / 5;
            let r = if raw < 0 { 0 } else { raw as u64 };
            core::cmp::min(r, max_refund)
        };
        gas_used -= refund;
        if fork.at_least_prague() && gas_used < intrinsic.floor {
            gas_used = intrinsic.floor;
        }
        (gas_used, gas_used)
    };
    let logs = if result.success {
        interp.logs.clone()
    } else {
        Vec::new()
    };
    drop(interp);

    let refund_value = gas_price.wrapping_mul(U256::from_u64(tx.gas_limit - gas_used));
    {
        let acc = state.get_mut_or_create(sender);
        acc.balance = acc.balance.wrapping_add(refund_value);
        state.mark_dirty(sender);
    }
    let tip = gas_price.wrapping_sub(base_fee);
    let reward = tip.wrapping_mul(U256::from_u64(gas_used));
    {
        let coinbase = state.get_mut_or_create(header.beneficiary);
        coinbase.balance = coinbase.balance.wrapping_add(reward);
        state.mark_dirty(header.beneficiary);
    }
    let mut refs = Vec::new();
    for log in &logs {
        refs.push(LogRef {
            address: &log.address,
            topics: &log.topics,
        });
    }
    let logs_bloom = bloom::logs_bloom(&refs);
    let tx_type = match tx.tx_type {
        TxType::Legacy => 0,
        TxType::AccessList => 1,
        TxType::FeeMarket => 2,
        TxType::Blob => 3,
        TxType::SetCode => 4,
    };
    Ok(Receipt {
        tx_type,
        success: result.success,
        cumulative_gas_used: cumulative_before + gas_used,
        logs_bloom,
        logs,
        block_gas_used,
        state_gas_used: if fork.is_amsterdam() {
            result.state_gas_used
        } else {
            0
        },
    })
}

fn account_alive(state: &State, addr: &[u8; 20]) -> bool {
    match state.get(addr) {
        Some(acc) => !acc.is_empty(),
        None => false,
    }
}

fn create_address_of(sender: [u8; 20], nonce: u64) -> [u8; 20] {
    crate::evm::create_address(&sender, nonce)
}

/// EIP-4844 blob base fee from excess blob gas.
pub fn blob_base_fee(excess_blob_gas: u64) -> U256 {
    blob_base_fee_for(excess_blob_gas, 3_338_477)
}

pub fn blob_base_fee_for(excess_blob_gas: u64, fraction: u64) -> U256 {
    fake_exponential(1, excess_blob_gas, fraction)
}

fn fake_exponential(factor: u64, numerator: u64, denominator: u64) -> U256 {
    let mut i = 1u64;
    let mut output = U256::ZERO;
    let mut numerator_accum = U256::from_u64(factor).wrapping_mul(U256::from_u64(denominator));
    let denom = U256::from_u64(denominator);
    while !numerator_accum.is_zero() {
        output = output.wrapping_add(numerator_accum);
        numerator_accum = numerator_accum
            .wrapping_mul(U256::from_u64(numerator))
            .wrapping_div(denom.wrapping_mul(U256::from_u64(i)));
        i += 1;
        if i > 1_000_000 {
            break;
        }
    }
    output.wrapping_div(denom)
}

pub fn execute_raw_tx(state: &mut State, header: &Header, raw: &[u8]) -> Result<ExecResult, String> {
    let tx = Transaction::decode(raw)?;
    let receipt = apply_transaction(state, header, &tx, header.base_fee.unwrap_or(U256::ZERO), 0)?;
    Ok(ExecResult {
        success: receipt.success,
        gas_used: receipt.cumulative_gas_used,
        gas_refund: 0,
        output: Vec::new(),
        logs: receipt.logs,
        created: None,
        state_gas_left: 0,
        state_gas_used: 0,
        reverted: false,
        gas_left: 0,
    })
}
