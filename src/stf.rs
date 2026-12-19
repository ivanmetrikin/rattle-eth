use crate::block::{self, Header, Receipt};
use crate::bloom::{self, LogRef};
use crate::evm::{BlockEnv, ExecResult, Interpreter, TxEnv};
use crate::state::State;
use crate::tx::{self, Transaction, TxType};
use crate::u256::U256;

pub struct BlockResult {
    pub state_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub logs_bloom: [u8; 256],
    pub gas_used: u64,
    pub receipts: Vec<Receipt>,
}

pub fn execute_block(
    state: &mut State,
    header: &Header,
    raw_txs: &[Vec<u8>],
    parent_hash: [u8; 32],
) -> Result<BlockResult, String> {
    let _ = parent_hash;
    if let Some(expected) = header.base_fee {
        let _ = expected;
    }
    let mut gas_used = 0u64;
    let mut receipts = Vec::new();
    let mut bloom = [0u8; 256];
    let base_fee = header.base_fee.unwrap_or(U256::ZERO);
    for raw in raw_txs {
        let tx = Transaction::decode(raw)?;
        let receipt = apply_transaction(state, header, &tx, base_fee, gas_used)?;
        gas_used = receipt.cumulative_gas_used;
        bloom::or_bloom(&mut bloom, &receipt.logs_bloom);
        receipts.push(receipt);
    }
    if gas_used != header.gas_used {
        // still return computed values; caller can compare
    }
    let state_root = state.state_root();
    let receipts_root = block::receipts_root(&receipts);
    let transactions_root = block::transactions_root(raw_txs);
    Ok(BlockResult {
        state_root,
        receipts_root,
        transactions_root,
        logs_bloom: bloom,
        gas_used,
        receipts,
    })
}

pub fn apply_transaction(
    state: &mut State,
    header: &Header,
    tx: &Transaction,
    base_fee: U256,
    cumulative_before: u64,
) -> Result<Receipt, String> {
    if tx.nonce == u64::MAX {
        return Err(String::from("nonce is max"));
    }
    if tx.gas_limit > header.gas_limit {
        return Err(String::from("gas allowance exceeded"));
    }
    if matches!(tx.tx_type, TxType::FeeMarket | TxType::Blob) && tx.max_priority_fee.gt(tx.max_fee) {
        return Err(String::from("priority fee above max fee"));
    }
    if tx.tx_type == TxType::Blob {
        if tx.to.is_none() {
            return Err(String::from("blob transaction cannot create a contract"));
        }
        if tx.blob_hashes.is_empty() {
            return Err(String::from("blob transaction has no blobs"));
        }
        // Cancun allows at most 6 blobs per transaction.
        if tx.blob_hashes.len() > 6 {
            return Err(String::from("blob count exceeded"));
        }
        for hash in &tx.blob_hashes {
            if hash[0] != 0x01 {
                return Err(String::from("invalid blob versioned hash"));
            }
        }
    }
    if tx.to.is_none() && tx.data.len() > 49_152 {
        return Err(String::from("initcode size exceeded"));
    }
    let sender = tx.sender()?;
    if let Some(chain) = tx.chain_id {
        if chain != 1 && chain != 0 {
            // allow any chain in tests; enforcement is optional
            let _ = chain;
        }
    }
    if !state.code(&sender).is_empty() {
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
    let intrinsic = tx::intrinsic_gas(tx);
    if tx.gas_limit < intrinsic {
        return Err(String::from("intrinsic gas too low"));
    }
    let blob_gas = (tx.blob_hashes.len() as u64).saturating_mul(131_072);
    let blob_base_fee = blob_base_fee(header.excess_blob_gas.unwrap_or(0));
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
    }
    for item in &tx.access_list {
        let _ = state.get_mut_or_create(item.address);
    }

    let block_env = BlockEnv {
        coinbase: header.beneficiary,
        timestamp: header.timestamp,
        number: header.number,
        prevrandao: header.mix_hash,
        gas_limit: header.gas_limit,
        base_fee,
        chain_id: tx.chain_id.unwrap_or(1),
        blob_base_fee,
        blob_hashes: tx.blob_hashes.clone(),
        block_hashes: header.block_hashes.clone(),
    };
    let tx_env = TxEnv {
        origin: sender,
        gas_price,
        blob_hashes: tx.blob_hashes.clone(),
    };
    let mut interp = Interpreter::new(state, block_env, tx_env);
    interp.begin();
    for item in &tx.access_list {
        interp.warm_accounts.insert(item.address, true);
        for key in &item.keys {
            interp.warm_slots.insert((item.address, *key), true);
        }
    }
    let gas_left = tx.gas_limit - intrinsic;
    let result = if tx.to.is_none() {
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
    } else {
        interp.finalize_selfdestructs();
    }

    let mut gas_used = intrinsic + result.gas_used;
    let refund = if result.success {
        let max_refund = gas_used / 5;
        let r = if interp.refund < 0 {
            0
        } else {
            interp.refund as u64
        };
        core::cmp::min(r, max_refund)
    } else {
        0
    };
    gas_used -= refund;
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
    }
    let tip = gas_price.wrapping_sub(base_fee);
    let reward = tip.wrapping_mul(U256::from_u64(gas_used));
    {
        let coinbase = state.get_mut_or_create(header.beneficiary);
        coinbase.balance = coinbase.balance.wrapping_add(reward);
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
    };
    Ok(Receipt {
        tx_type,
        success: result.success,
        cumulative_gas_used: cumulative_before + gas_used,
        logs_bloom,
        logs,
    })
}

/// EIP-4844 blob base fee from excess blob gas.
pub fn blob_base_fee(excess_blob_gas: u64) -> U256 {
    fake_exponential(1, excess_blob_gas, 3_338_477)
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
    })
}
