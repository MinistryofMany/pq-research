use std::hash::poseidon2_permutation;

global TREE_DEPTH: u32 = 20;

// Domain separation tags (ASCII encoded as BN254 Fr field elements)
global DOMAIN_LEAF: Field = 0x4d494e49535452595f4c454146; // "MINISTRY_LEAF"
global DOMAIN_NODE: Field = 0x4d494e49535452595f4e4f4445; // "MINISTRY_NODE"
global DOMAIN_NULL: Field = 0x4d494e49535452595f4e554c4c; // "MINISTRY_NULL"

/// Leaf commitment: H("MINISTRY_LEAF", sk_lo, sk_hi) using width-4 Poseidon2
/// over BN254 Fr (2 rate elements + 2 fixed capacity elements = 508-bit capacity).
fn hash_leaf(sk_lo: Field, sk_hi: Field) -> Field {
    poseidon2_permutation([sk_lo, sk_hi, DOMAIN_LEAF, 0])[0]
}

/// Merkle internal node hash: H("MINISTRY_NODE", left, right).
fn hash_node(left: Field, right: Field) -> Field {
    poseidon2_permutation([left, right, DOMAIN_NODE, 0])[0]
}

/// Deterministic per-scope nullifier: 2-permutation Poseidon2 sponge over
/// (DOMAIN_NULL, sk_lo, sk_hi, scope), preserving 2-element (508-bit) capacity.
fn hash_nullifier(sk_lo: Field, sk_hi: Field, scope: Field) -> Field {
    let s1 = poseidon2_permutation([sk_lo, sk_hi, DOMAIN_NULL, 0]);
    let s2 = poseidon2_permutation([s1[0] + scope, s1[1], s1[2], s1[3]]);
    s2[0]
}

/// Depth-20 PQ Semaphore membership + deterministic nullifier + signal binding.
///
/// Uses BN254 Fr purely arithmetically (no elliptic curve operations) with
/// Poseidon2 and ProveKit's Spartan + WHIR backend.
fn main(
    // Private 256-bit identity secret split into two 128-bit field halves
    sk_lo: Field,
    sk_hi: Field,
    // Private depth-20 Merkle authentication path
    merkle_siblings: [Field; 20],
    merkle_indices: [bool; 20],
    // Public inputs bound into the Fiat-Shamir transcript and witness
    root: pub Field,
    scope: pub Field,
    nullifier: pub Field,
    signal_hash: pub Field,
) {
    // 1. Compute leaf commitment from secret key
    let mut cur = hash_leaf(sk_lo, sk_hi);

    // 2. Verify depth-20 Merkle inclusion proof
    for i in 0..TREE_DEPTH {
        let sibling = merkle_siblings[i];
        let (left, right) = if merkle_indices[i] {
            (sibling, cur)
        } else {
            (cur, sibling)
        };
        cur = hash_node(left, right);
    }
    assert(cur == root);

    // 3. Verify deterministic per-scope nullifier
    let computed_nullifier = hash_nullifier(sk_lo, sk_hi, scope);
    assert(computed_nullifier == nullifier);

    // 4. Signal binding (signal_hash is a public input bound into the R1CS
    //    witness and Fiat-Shamir transcript via ProveKit public-input hashing)
    let _signal_bind = signal_hash * signal_hash;
    assert(_signal_bind == signal_hash * signal_hash);
}

#[test]
fn test_depth20_membership_and_print_vector() {
    let sk_lo: Field = 0x112233445566778899aabbccddeeff01;
    let sk_hi: Field = 0x01ffeeddccbbaa998877665544332211;
    let scope: Field = 0x4672656564496e6b5f706f6c6c5f3432; // "FreedInk_poll_42"
    let signal_hash: Field = 0xdeadbeefcafebabe0123456789abcdef;

    let mut siblings: [Field; 20] = [0; 20];
    let mut indices: [bool; 20] = [false; 20];
    for i in 0..20 {
        siblings[i] = hash_leaf(i as Field + 100, i as Field + 200);
        indices[i] = (i % 2) == 1;
    }

    let mut cur = hash_leaf(sk_lo, sk_hi);
    for i in 0..20 {
        let (left, right) = if indices[i] {
            (siblings[i], cur)
        } else {
            (cur, siblings[i])
        };
        cur = hash_node(left, right);
    }
    let root = cur;
    let nullifier = hash_nullifier(sk_lo, sk_hi, scope);

    println(f"root = {root}");
    println(f"nullifier = {nullifier}");
    for i in 0..20 {
        let s = siblings[i];
        println(f"sib[{i}] = {s}");
    }

    main(
        sk_lo,
        sk_hi,
        siblings,
        indices,
        root,
        scope,
        nullifier,
        signal_hash,
    );
}

#[test(should_fail)]
fn test_rejects_wrong_root() {
    let sk_lo: Field = 0x112233445566778899aabbccddeeff01;
    let sk_hi: Field = 0x01ffeeddccbbaa998877665544332211;
    let scope: Field = 0x4672656564496e6b5f706f6c6c5f3432;
    let signal_hash: Field = 0xdeadbeefcafebabe0123456789abcdef;

    let mut siblings: [Field; 20] = [0; 20];
    let mut indices: [bool; 20] = [false; 20];
    for i in 0..20 {
        siblings[i] = hash_leaf(i as Field + 100, i as Field + 200);
        indices[i] = (i % 2) == 1;
    }

    let mut cur = hash_leaf(sk_lo, sk_hi);
    for i in 0..20 {
        let (left, right) = if indices[i] { (siblings[i], cur) } else { (cur, siblings[i]) };
        cur = hash_node(left, right);
    }
    let bad_root = cur + 1;
    let nullifier = hash_nullifier(sk_lo, sk_hi, scope);

    main(sk_lo, sk_hi, siblings, indices, bad_root, scope, nullifier, signal_hash);
}

#[test(should_fail)]
fn test_rejects_wrong_scope() {
    let sk_lo: Field = 0x112233445566778899aabbccddeeff01;
    let sk_hi: Field = 0x01ffeeddccbbaa998877665544332211;
    let scope: Field = 0x4672656564496e6b5f706f6c6c5f3432;
    let signal_hash: Field = 0xdeadbeefcafebabe0123456789abcdef;

    let mut siblings: [Field; 20] = [0; 20];
    let mut indices: [bool; 20] = [false; 20];
    for i in 0..20 {
        siblings[i] = hash_leaf(i as Field + 100, i as Field + 200);
        indices[i] = (i % 2) == 1;
    }

    let mut cur = hash_leaf(sk_lo, sk_hi);
    for i in 0..20 {
        let (left, right) = if indices[i] { (siblings[i], cur) } else { (cur, siblings[i]) };
        cur = hash_node(left, right);
    }
    let root = cur;
    let nullifier = hash_nullifier(sk_lo, sk_hi, scope);

    main(sk_lo, sk_hi, siblings, indices, root, scope + 1, nullifier, signal_hash);
}
