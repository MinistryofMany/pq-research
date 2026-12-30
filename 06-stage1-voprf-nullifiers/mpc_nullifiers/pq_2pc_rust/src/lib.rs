pub mod circuit;
pub mod garble;
pub mod pq_ot;
pub mod protocol;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use sha2::{Digest, Sha256};

/// Canonical Stage-1 Minister input framing:
/// `x = SHA-256(LP("minister/null/v1") || LP("dedup") || LP(sybil_id) || LP(badge_type))`
/// where `LP(s) = u32_be(len(s)) || s`.
pub fn encode_minister_input(sybil_id: &str, badge_type: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    for field in ["minister/null/v1", "dedup", sybil_id, badge_type] {
        let len = field.len() as u32;
        h.update(len.to_be_bytes());
        h.update(field.as_bytes());
    }
    h.finalize().into()
}

/// Fixed 256-bit key-pinning domain constant: `SHA-256("signet-key-pin-v1")`.
pub fn signet_key_pin_constant() -> [u8; 32] {
    Sha256::digest(b"signet-key-pin-v1").into()
}

/// Plaintext reference AES-256 Davies-Meyer 256-bit PRF + Key Pinning commitment.
///
/// - `N_dedup = (AES_K(x_0) ^ x_0) || (AES_K(x_1) ^ x_1)`
/// - `Com_K   = (AES_K(pin_0) ^ pin_0) || (AES_K(pin_1) ^ pin_1)`
pub fn reference_aes256_dm(key: &[u8; 32], x: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let cipher = Aes256::new(key.into());
    let pin = signet_key_pin_constant();

    let eval_2blocks = |inp: &[u8; 32]| -> [u8; 32] {
        let mut out = [0u8; 32];
        for half in 0..2 {
            let mut blk = aes::Block::clone_from_slice(&inp[half * 16..(half + 1) * 16]);
            cipher.encrypt_block(&mut blk);
            for i in 0..16 {
                out[half * 16 + i] = blk[i] ^ inp[half * 16 + i];
            }
        }
        out
    };

    (eval_2blocks(x), eval_2blocks(&pin))
}

/// Plaintext reference SHA-256 PRF + Key Pinning commitment.
///
/// - `N_dedup = SHA-256(K || x)`
/// - `Com_K   = SHA-256(K || pin)`
pub fn reference_sha256_prf(key: &[u8; 32], x: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let pin = signet_key_pin_constant();

    let mut h1 = Sha256::new();
    h1.update(key);
    h1.update(x);
    let n_dedup: [u8; 32] = h1.finalize().into();

    let mut h2 = Sha256::new();
    h2.update(key);
    h2.update(pin);
    let com_k: [u8; 32] = h2.finalize().into();

    (n_dedup, com_k)
}

/// Read current process peak resident set size (`VmHWM`) in KiB from Linux `/proc/self/status`.
pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}
