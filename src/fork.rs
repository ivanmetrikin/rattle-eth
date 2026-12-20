//! Execution-layer fork rules from Cancun through Amsterdam.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fork {
    Cancun,
    Prague,
    Osaka,
    Amsterdam,
}

impl Fork {
    pub fn from_name(name: &str) -> Option<Fork> {
        match name {
            "Cancun" => Some(Fork::Cancun),
            "Prague" => Some(Fork::Prague),
            "Osaka" => Some(Fork::Osaka),
            "Amsterdam" => Some(Fork::Amsterdam),
            _ => None,
        }
    }

    pub fn at_least_prague(self) -> bool {
        !matches!(self, Fork::Cancun)
    }

    pub fn at_least_osaka(self) -> bool {
        matches!(self, Fork::Osaka | Fork::Amsterdam)
    }

    pub fn is_amsterdam(self) -> bool {
        matches!(self, Fork::Amsterdam)
    }

    pub fn blob_target(self) -> u64 {
        match self {
            Fork::Cancun => 3,
            Fork::Prague | Fork::Osaka => 6,
            Fork::Amsterdam => 14,
        }
    }

    pub fn blob_max(self) -> u64 {
        match self {
            Fork::Cancun => 6,
            Fork::Prague | Fork::Osaka => 9,
            Fork::Amsterdam => 21,
        }
    }

    pub fn blob_fraction(self) -> u64 {
        match self {
            Fork::Cancun => 3_338_477,
            Fork::Prague | Fork::Osaka => 5_007_716,
            Fork::Amsterdam => 11_684_671,
        }
    }

    pub fn max_code_size(self) -> usize {
        if self.is_amsterdam() {
            65_536
        } else {
            24_576
        }
    }

    pub fn max_initcode_size(self) -> usize {
        self.max_code_size() * 2
    }

    /// Per-transaction blob cap used by the execution specs.
    pub fn max_blobs_per_tx(self) -> usize {
        match self {
            Fork::Cancun => 6,
            Fork::Prague | Fork::Osaka => 9,
            Fork::Amsterdam => 21,
        }
    }
}

pub const SYSTEM_ADDRESS: [u8; 20] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe,
];
pub const BEACON_ROOTS: [u8; 20] = [
    0x00, 0x0f, 0x3d, 0xf6, 0xd7, 0x32, 0x80, 0x7e, 0xf1, 0x31, 0x9f, 0xb7, 0xb8, 0xbb, 0x85, 0x22,
    0xd0, 0xbe, 0xac, 0x02,
];
pub const HISTORY_STORAGE: [u8; 20] = [
    0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17, 0x53,
    0x20, 0x00, 0x29, 0x35,
];
pub const WITHDRAWAL_REQUEST: [u8; 20] = [
    0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6,
    0x4c, 0x00, 0x70, 0x02,
];
pub const CONSOLIDATION_REQUEST: [u8; 20] = [
    0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5,
    0x90, 0x00, 0x72, 0x51,
];
pub const BUILDER_DEPOSIT: [u8; 20] = [
    0x00, 0x00, 0xbf, 0xf4, 0x69, 0x84, 0xe3, 0x72, 0x56, 0x91, 0xfa, 0x54, 0x0a, 0x8c, 0x75, 0x89,
    0x30, 0x0d, 0x82, 0x82,
];
pub const BUILDER_EXIT: [u8; 20] = [
    0x00, 0x00, 0x64, 0xd6, 0x78, 0x50, 0x5a, 0xd4, 0x8f, 0x8c, 0xcb, 0x09, 0x3b, 0xc6, 0x56, 0x13,
    0x80, 0x0e, 0x82, 0x82,
];
pub const DEPOSIT_CONTRACT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30,
    0x3d, 0x77, 0x05, 0xfa,
];
pub const SYSTEM_TX_GAS: u64 = 30_000_000;
pub const TX_MAX_GAS: u64 = 16_777_216;
pub const TX_MAX_TOTAL_GAS: u64 = 4_294_967_295;
pub const ACCOUNT_WRITE: u64 = 9_000;
pub const STATE_BYTE_COST: u64 = 1530;
pub const STORAGE_SET_STATE_GAS: u64 = 64 * STATE_BYTE_COST;
pub const NEW_ACCOUNT_STATE_GAS: u64 = 120 * STATE_BYTE_COST;
pub const AUTH_BASE_STATE_GAS: u64 = 23 * STATE_BYTE_COST;

pub fn is_delegation(code: &[u8]) -> bool {
    code.len() == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00
}

pub fn delegation_target(code: &[u8]) -> Option<[u8; 20]> {
    if !is_delegation(code) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&code[3..23]);
    Some(addr)
}
