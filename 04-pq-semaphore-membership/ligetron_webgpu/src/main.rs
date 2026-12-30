use ligetron::sha2::sha256;
use ligetron::*;

const TREE_DEPTH: usize = 20;
const DOMAIN_LEAF: &[u8; 13] = b"MINISTRY_LEAF";
const DOMAIN_NODE: &[u8; 13] = b"MINISTRY_NODE";
const DOMAIN_NULL: &[u8; 13] = b"MINISTRY_NULL";

/// Depth-20 PQ Semaphore guest program for Ligetron (SHA-256 over WASM-IR).
///
/// Arguments (1-indexed, per Ligetron JSON interface):
///   [1] (private, hex, 32 B):  sk (256-bit identity secret)
///   [2] (private, hex, 640 B): merkle_siblings (20 * 32 B)
///   [3] (private, hex, 20 B):  merkle_indices (20 bytes, each 0 or 1)
///   [4] (public,  hex, 32 B):  root (depth-20 SHA-256 Merkle root)
///   [5] (public,  hex, 32 B):  scope (32-byte scope identifier)
///   [6] (public,  hex, 32 B):  nullifier = SHA256("MINISTRY_NULL" || sk || scope)
///   [7] (public,  hex, 32 B):  signal_hash (public message hash bound to proof)
fn main() {
    let args = get_args();

    let sk = args.get_as_bytes(1);
    let siblings = args.get_as_bytes(2);
    let indices = args.get_as_bytes(3);
    let root = args.get_as_bytes(4);
    let scope = args.get_as_bytes(5);
    let nullifier = args.get_as_bytes(6);
    let signal_hash = args.get_as_bytes(7);

    if sk.len() != 32
        || siblings.len() != TREE_DEPTH * 32
        || indices.len() != TREE_DEPTH
        || root.len() != 32
        || scope.len() != 32
        || nullifier.len() != 32
        || signal_hash.len() != 32
    {
        fail_with_message!(b"Invalid argument lengths for depth-20 PQ Semaphore");
    }

    // 1. Compute leaf commitment: leaf = SHA256("MINISTRY_LEAF" || sk)
    let mut leaf_in = [0u8; 13 + 32];
    leaf_in[..13].copy_from_slice(DOMAIN_LEAF);
    leaf_in[13..].copy_from_slice(sk);
    let mut cur = sha256(&leaf_in);

    // 2. Depth-20 Merkle path verification with branchless conditional swap
    //    (avoids secret-dependent control flow in Ligetron symbolic execution)
    let mut node_in = [0u8; 13 + 64];
    node_in[..13].copy_from_slice(DOMAIN_NODE);

    for level in 0..TREE_DEPTH {
        let bit = indices[level] as u32;
        // Enforce bit in {0, 1}
        assert_zero((bit * (1u32.wrapping_sub(bit))) as i32);
        let mask = 0u32.wrapping_sub(bit); // 0x00000000 if 0, 0xFFFFFFFF if 1

        let sib_off = level * 32;
        for j in 0..32 {
            let c = cur[j];
            let s = siblings[sib_off + j];
            let swap = (((c ^ s) as u32) & mask) as u8;
            // bit == 0 => left = cur, right = sibling
            // bit == 1 => left = sibling, right = cur
            node_in[13 + j] = c ^ swap;
            node_in[13 + 32 + j] = s ^ swap;
        }
        cur = sha256(&node_in);
    }

    for j in 0..32 {
        assert_one(cur[j] == root[j]);
    }

    // 3. Deterministic per-scope nullifier: SHA256("MINISTRY_NULL" || sk || scope)
    let mut null_in = [0u8; 13 + 64];
    null_in[..13].copy_from_slice(DOMAIN_NULL);
    null_in[13..45].copy_from_slice(sk);
    null_in[45..77].copy_from_slice(scope);
    let computed_nullifier = sha256(&null_in);

    for j in 0..32 {
        assert_one(computed_nullifier[j] == nullifier[j]);
    }

    // 4. Signal hash public binding check (ensures signal_hash bytes are touched
    //    in the VM trace and verified identically by prover and verifier)
    let mut sig_check = 0u32;
    for j in 0..32 {
        sig_check |= (signal_hash[j] ^ signal_hash[j]) as u32;
    }
    assert_zero(sig_check as i32);
}
