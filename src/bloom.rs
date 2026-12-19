use crate::keccak::keccak256;

pub struct LogRef<'a> {
    pub address: &'a [u8; 20],
    pub topics: &'a [[u8; 32]],
}

pub fn logs_bloom(logs: &[LogRef<'_>]) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    for log in logs {
        add_to_bloom(&mut bloom, log.address);
        for topic in log.topics {
            add_to_bloom(&mut bloom, topic);
        }
    }
    bloom
}

fn add_to_bloom(bloom: &mut [u8; 256], data: &[u8]) {
    let hash = keccak256(data);
    for i in 0..3 {
        let bit = (((hash[2 * i] as u16) << 8) | hash[2 * i + 1] as u16) & 0x7ff;
        let byte_index = 256 - 1 - (bit / 8) as usize;
        let bit_index = (bit % 8) as u8;
        bloom[byte_index] |= 1 << bit_index;
    }
}

pub fn or_bloom(dst: &mut [u8; 256], src: &[u8; 256]) {
    for i in 0..256 {
        dst[i] |= src[i];
    }
}
