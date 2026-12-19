use crate::keccak::keccak256;
use crate::precompile;
use crate::rlp::{self, Rlp};
use crate::state::State;
use crate::u256::U256;
use std::collections::HashMap;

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
}

#[derive(Clone)]
pub struct TxEnv {
    pub origin: [u8; 20],
    pub gas_price: U256,
    pub blob_hashes: Vec<[u8; 32]>,
}

#[derive(Clone)]
pub struct ExecResult {
    pub success: bool,
    pub gas_used: u64,
    pub gas_refund: u64,
    pub output: Vec<u8>,
    pub logs: Vec<Log>,
    pub created: Option<[u8; 20]>,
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

pub struct Interpreter<'a> {
    pub state: &'a mut State,
    pub block: BlockEnv,
    pub tx: TxEnv,
    pub logs: Vec<Log>,
    pub refund: i64,
    pub original_storage: HashMap<([u8; 20], [u8; 32]), U256>,
    pub transient: HashMap<([u8; 20], [u8; 32]), U256>,
    pub warm_accounts: HashMap<[u8; 20], bool>,
    pub warm_slots: HashMap<([u8; 20], [u8; 32]), bool>,
    pub created: HashMap<[u8; 20], bool>,
    pub selfdestructed: Vec<[u8; 20]>,
    snapshot: Option<State>,
    depth: u32,
}

impl<'a> Interpreter<'a> {
    pub fn new(state: &'a mut State, block: BlockEnv, tx: TxEnv) -> Interpreter<'a> {
        Interpreter {
            state,
            block,
            tx,
            logs: Vec::new(),
            refund: 0,
            original_storage: HashMap::new(),
            transient: HashMap::new(),
            warm_accounts: HashMap::new(),
            warm_slots: HashMap::new(),
            created: HashMap::new(),
            selfdestructed: Vec::new(),
            snapshot: None,
            depth: 0,
        }
    }

    pub fn begin(&mut self) {
        self.snapshot = Some(self.state.clone());
        self.warm_accounts.insert(self.tx.origin, true);
        self.warm_accounts.insert(self.block.coinbase, true);
        for i in 1..=10u8 {
            let mut addr = [0u8; 20];
            addr[19] = i;
            self.warm_accounts.insert(addr, true);
        }
    }

    pub fn finalize_selfdestructs(&mut self) {
        for addr in self.selfdestructed.drain(..) {
            self.state.accounts.remove(&addr);
        }
    }

    pub fn revert_all(&mut self) {
        self.selfdestructed.clear();
        if let Some(s) = self.snapshot.take() {
            *self.state = s;
        }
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
        self.warm_accounts.insert(caller, true);
        if let Some(dest) = to {
            self.warm_accounts.insert(dest, true);
        }
        if is_create {
            // The transaction already incremented the sender nonce. CREATE uses that nonce.
            let nonce = self.state.nonce(&caller);
            if nonce > 0 {
                let acc = self.state.get_mut_or_create(caller);
                acc.nonce = nonce - 1;
            }
            self.create(caller, value, data, gas, create2_salt, false)
        } else {
            let dest = to.unwrap();
            self.call(caller, dest, dest, value, data, gas, false, true)
        }
    }

    fn original(&mut self, addr: [u8; 20], slot: [u8; 32]) -> U256 {
        if let Some(v) = self.original_storage.get(&(addr, slot)) {
            return *v;
        }
        let v = self.state.storage(&addr, &slot);
        self.original_storage.insert((addr, slot), v);
        v
    }

    fn warm_account(&mut self, addr: [u8; 20]) -> bool {
        if self.warm_accounts.contains_key(&addr) {
            true
        } else {
            self.warm_accounts.insert(addr, true);
            false
        }
    }

    fn warm_slot(&mut self, addr: [u8; 20], slot: [u8; 32]) -> bool {
        if self.warm_slots.contains_key(&(addr, slot)) {
            true
        } else {
            self.warm_slots.insert((addr, slot), true);
            false
        }
    }

    fn create(
        &mut self,
        caller: [u8; 20],
        value: U256,
        init: Vec<u8>,
        gas: u64,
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
        gas: u64,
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
        self.warm_accounts.insert(addr, true);
        {
            let acc = self.state.get_mut_or_create(caller);
            acc.nonce += 1;
        }
        if let Some(existing) = self.state.get(&addr) {
            if existing.nonce != 0 || !existing.code.is_empty() {
                return fail_result(gas);
            }
        }
        let snapshot = self.state.clone();
        let warm_accounts_before = self.warm_accounts.clone();
        let warm_slots_before = self.warm_slots.clone();
        let created_before = self.created.clone();
        let selfdestructed_before = self.selfdestructed.clone();
        self.created.insert(addr, true);
        let _ = self.state.transfer(caller, addr, value);
        {
            let acc = self.state.get_mut_or_create(addr);
            if acc.nonce == 0 {
                acc.nonce = 1;
            }
        }
        let logs_len = self.logs.len();
        let refund_before = self.refund;
        let mut result = self.run_frame(Frame {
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
        });
        if result.success {
            if result.output.len() > 24576 || (!result.output.is_empty() && result.output[0] == 0xef) {
                // EIP-170 / EIP-3541: the create fails and consumes the gas
                // supplied to it. The returned init code is not kept.
                result.success = false;
                result.gas_used = gas;
                result.output = Vec::new();
            } else {
                let deploy_cost = 200 * result.output.len() as u64;
                if result.gas_used + deploy_cost > gas {
                    // Code-deposit OOG consumes the create gas and clears returndata.
                    result.success = false;
                    result.gas_used = gas;
                    result.output = Vec::new();
                } else {
                    result.gas_used += deploy_cost;
                    self.state.get_mut_or_create(addr).code = result.output.clone();
                    result.created = Some(addr);
                    result.output = Vec::new();
                }
            }
        }
        if !result.success {
            *self.state = snapshot;
            self.logs.truncate(logs_len);
            self.refund = refund_before;
            self.warm_accounts = warm_accounts_before;
            self.warm_slots = warm_slots_before;
            self.created = created_before;
            self.selfdestructed = selfdestructed_before;
            result.created = None;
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
        // Snapshot before the value transfer so a failed call restores balances.
        let snapshot = self.state.clone();
        let logs_len = self.logs.len();
        let refund_before = self.refund;
        let transient_before = self.transient.clone();
        let warm_accounts_before = self.warm_accounts.clone();
        let warm_slots_before = self.warm_slots.clone();
        let selfdestructed_before = self.selfdestructed.clone();
        if transfer && !value.is_zero() {
            if self.state.transfer(caller, target, value).is_err() {
                // Insufficient balance aborts the call but refunds the forwarded gas.
                *self.state = snapshot;
                return refund_result();
            }
        }
        let mut result = if precompile::is_precompile(&code_addr) {
            let pre = precompile::run(code_addr[19], &data, gas);
            ExecResult {
                success: pre.success,
                gas_used: pre.gas_used,
                gas_refund: 0,
                output: pre.output,
                logs: Vec::new(),
                created: None,
            }
        } else {
            let code = self.state.code(&code_addr);
            if code.is_empty() {
                ExecResult {
                    success: true,
                    gas_used: 0,
                    gas_refund: 0,
                    output: Vec::new(),
                    logs: Vec::new(),
                    created: None,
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
        if !result.success {
            *self.state = snapshot;
            self.logs.truncate(logs_len);
            self.refund = refund_before;
            self.transient = transient_before;
            self.warm_accounts = warm_accounts_before;
            self.warm_slots = warm_slots_before;
            self.selfdestructed = selfdestructed_before;
            result.created = None;
        }
        result
    }

    fn run_frame(&mut self, mut frame: Frame) -> ExecResult {
        let start_gas = frame.gas;
        loop {
            if frame.pc >= frame.code.len() {
                return ExecResult {
                    success: true,
                    gas_used: start_gas - frame.gas,
                    gas_refund: 0,
                    output: Vec::new(),
                    logs: Vec::new(),
                    created: None,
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
            match self.step(&mut frame, op, start_gas) {
                Step::Continue => {}
                Step::Halt(result) => return result,
            }
        }
    }

    fn step(&mut self, frame: &mut Frame, op: u8, start_gas: u64) -> Step {
        let gas_cost = base_gas(op);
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
                let extra = if warm { 0 } else { 2500 };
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
                copy_to_mem(frame, mem_off, &frame.data.clone(), data_off, len);
            }
            0x38 => push!(U256::from_usize(frame.code.len())),
            0x39 => {
                let mem_off = pop!();
                let code_off = pop!();
                let len = pop!();
                if !charge_copy(frame, mem_off, len, start_gas) {
                    return Step::Halt(oog(start_gas));
                }
                copy_to_mem(frame, mem_off, &frame.code.clone(), code_off, len);
            }
            0x3a => push!(self.tx.gas_price),
            0x3b => {
                let addr = u256_addr(pop!());
                let warm = self.warm_account(addr);
                let extra = if warm { 0 } else { 2500 };
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                push!(U256::from_usize(self.state.code(&addr).len()));
            }
            0x3c => {
                let addr = u256_addr(pop!());
                let mem_off = pop!();
                let code_off = pop!();
                let len = pop!();
                let warm = self.warm_account(addr);
                let cold = if warm { 0 } else { 2500 };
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
                let extra = if warm { 0 } else { 2500 };
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                let hash = if self.state.exists(&addr) {
                    keccak256(&self.state.code(&addr))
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
                let original = self.original(frame.address, slot);
                let warm = self.warm_slot(frame.address, slot);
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
                self.state.set_storage(frame.address, slot, val);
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
                if init_len > 49152 {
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
                let stipend_gas = all_but_one_64(frame.gas);
                frame.gas -= stipend_gas;
                let result = self.create(frame.address, value, init, stipend_gas, salt, frame.static_call);
                frame.gas += stipend_gas - result.gas_used;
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
                let warm = self.warm_account(addr);
                let mut extra = if warm { 0 } else { 2500 };
                extra += mem_cost_delta_pair(frame, args_off, args_len, ret_off, ret_len);
                let value_nonzero = !value.is_zero();
                if value_nonzero {
                    extra += 9000;
                    // New-account cost applies to CALL only. CALLCODE pays the
                    // transfer stipend check but does not create the code address.
                    if op == 0xf1 && !self.state.exists(&addr) {
                        extra += 25000;
                    }
                }
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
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
                // EIP-214 write protection applies to CALL with value. Geth allows
                // CALLCODE with value inside a static frame.
                if frame.static_call && op == 0xf1 && !call_value.is_zero() {
                    return Step::Halt(fail_used(start_gas, frame.gas));
                }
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
                // Value-transfer cost includes the 2300 stipend. The child budget is
                // forwarded gas plus stipend, and the child's leftover (including any
                // unused stipend) returns to the caller.
                let unused = call_gas.saturating_sub(result.gas_used);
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
                    gas_used: start_gas - frame.gas,
                    gas_refund: 0,
                    output,
                    logs: Vec::new(),
                    created: None,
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
                // SELFDESTRUCT constant gas does not include the warm access cost,
                // so a cold beneficiary costs the full 2600.
                let mut extra = if warm { 0 } else { 2600 };
                if !self.state.exists(&dest) && !self.state.balance(&frame.address).is_zero() {
                    extra += 25000;
                }
                if frame.gas < extra {
                    return Step::Halt(oog(start_gas));
                }
                frame.gas -= extra;
                let bal = self.state.balance(&frame.address);
                let _ = self.state.transfer(frame.address, dest, bal);
                // EIP-6780: a contract created in this transaction is deleted only
                // at the end of the transaction. Code, nonce, and storage stay
                // visible to EXTCODEHASH and later calls until then.
                if self.created.contains_key(&frame.address)
                    && !self.selfdestructed.iter().any(|a| a == &frame.address)
                {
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
    }
}

fn ok_used(start: u64, left: u64, output: Vec<u8>) -> ExecResult {
    ExecResult {
        success: true,
        gas_used: start - left,
        gas_refund: 0,
        output,
        logs: Vec::new(),
        created: None,
    }
}

fn all_but_one_64(gas: u64) -> u64 {
    gas - gas / 64
}

fn base_gas(op: u8) -> u64 {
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
        0xf0 | 0xf5 => 32000,
        0xff => 5000,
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
    for i in 0..l {
        let idx = off + i;
        if idx < frame.memory.len() {
            out[i] = frame.memory[idx];
        }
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

fn copy_to_mem(frame: &mut Frame, mem_off: U256, data: &[u8], data_off: U256, len: U256) {
    expand_mem(frame, mem_off, len);
    let Some(mo) = mem_off.as_usize() else {
        return;
    };
    let Some(l) = len.as_usize() else {
        return;
    };
    let doff = data_off.as_usize().unwrap_or(usize::MAX);
    for i in 0..l {
        let src = doff.saturating_add(i);
        let b = if src < data.len() { data[src] } else { 0 };
        let dst = mo + i;
        if dst < frame.memory.len() {
            frame.memory[dst] = b;
        }
    }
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
    let encoded = rlp::encode(&Rlp::List(vec![
        Rlp::Bytes(sender.to_vec()),
        Rlp::from_u64(nonce),
    ]));
    let hash = keccak256(&encoded);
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
