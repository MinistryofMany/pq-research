use std::hash::poseidon2_permutation;

global TREE_DEPTH: u32 = 20;

// Domain separation tags (ASCII encoded as BN254 Fr field elements)
global DOMAIN_ID: Field = 0x524c4e5f4944; // "RLN_ID"
global DOMAIN_RATE: Field = 0x524c4e5f52415445; // "RLN_RATE"
global DOMAIN_NODE: Field = 0x524c4e5f4e4f4445; // "RLN_NODE"
global DOMAIN_A1: Field = 0x524c4e5f4131; // "RLN_A1"
global DOMAIN_NULL: Field = 0x524c4e5f4e554c4c; // "RLN_NULL"

/// Identity commitment: H("RLN_ID", s) using width-4 Poseidon2 over BN254 Fr
/// (2 rate elements + 2 fixed capacity elements = 507-bit capacity).
fn hash_identity_commitment(s: Field) -> Field {
    poseidon2_permutation([s, 0, DOMAIN_ID, 0])[0]
}

/// Rate commitment leaf: H("RLN_RATE", identity_commitment, user_message_limit).
fn hash_rate_commitment(id_comm: Field, user_message_limit: u32) -> Field {
    poseidon2_permutation([id_comm, user_message_limit as Field, DOMAIN_RATE, 0])[0]
}

/// Merkle internal node hash: H("RLN_NODE", left, right).
fn hash_node(left: Field, right: Field) -> Field {
    poseidon2_permutation([left, right, DOMAIN_NODE, 0])[0]
}

/// Shamir slope a1 = H("RLN_A1", s, external_nullifier, message_id)
/// via 2-permutation Poseidon2 sponge preserving 2-element (507-bit) capacity.
fn hash_slope_a1(s: Field, external_nullifier: Field, message_id: u32) -> Field {
    let s1 = poseidon2_permutation([s, external_nullifier, DOMAIN_A1, 0]);
    let s2 = poseidon2_permutation([s1[0] + (message_id as Field), s1[1], s1[2], s1[3]]);
    s2[0]
}

/// Internal nullifier: H("RLN_NULL", a1).
fn hash_nullifier(a1: Field) -> Field {
    poseidon2_permutation([a1, 0, DOMAIN_NULL, 0])[0]
}

/// Depth-20 PQ Rate-Limiting Nullifier (RLN) over Noir's native 254-bit prime field Fr.
///
/// Uses BN254 Fr purely arithmetically (zero elliptic-curve operations) with Poseidon2
/// and ProveKit's Spartan + WHIR backend.
fn main(
    // Private 254-bit identity secret s in Fr
    s: Field,
    // Private per-user message quota and slot index (0 <= message_id < user_message_limit)
    user_message_limit: u32,
    message_id: u32,
    // Private depth-20 Merkle authentication path for rateCommitment
    merkle_siblings: [Field; 20],
    merkle_indices: [bool; 20],
    // Public inputs bound into the R1CS witness and Fiat-Shamir transcript
    root: pub Field,
    external_nullifier: pub Field,
    nullifier: pub Field,
    x: pub Field,
    y: pub Field,
) {
    // 1. Multi-message quota enforcement: 0 <= message_id < user_message_limit
    assert(message_id < user_message_limit);

    // 2. Explicit non-zero signal check: x in Fr \ {0}
    assert(x != 0);

    // 3. Leaf commitment: rateCommitment = H(H(s), userMessageLimit)
    let id_comm = hash_identity_commitment(s);
    let mut cur = hash_rate_commitment(id_comm, user_message_limit);

    // 4. Depth-20 Merkle inclusion proof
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

    // 5. Shamir slope a1 and internal nullifier H(a1)
    let a1 = hash_slope_a1(s, external_nullifier, message_id);
    let computed_nullifier = hash_nullifier(a1);
    assert(computed_nullifier == nullifier);

    // 6. Shamir secret-sharing line over the 254-bit prime field Fr: y = s + a1 * x
    let computed_y = s + a1 * x;
    assert(computed_y == y);
}

fn build_fixture(
    s: Field,
    user_message_limit: u32,
    message_id: u32,
    external_nullifier: Field,
    x: Field,
) -> ([Field; 20], [bool; 20], Field, Field, Field, Field) {
    let mut siblings: [Field; 20] = [0; 20];
    let mut indices: [bool; 20] = [false; 20];
    for i in 0..20 {
        siblings[i] = hash_identity_commitment(i as Field + 1000);
        indices[i] = (i % 2) == 1;
    }

    let id_comm = hash_identity_commitment(s);
    let rate_comm = hash_rate_commitment(id_comm, user_message_limit);
    let mut cur = rate_comm;
    for i in 0..20 {
        let (left, right) = if indices[i] {
            (siblings[i], cur)
        } else {
            (cur, siblings[i])
        };
        cur = hash_node(left, right);
    }
    let root = cur;
    let a1 = hash_slope_a1(s, external_nullifier, message_id);
    let nullifier = hash_nullifier(a1);
    let y = s + a1 * x;
    (siblings, indices, root, nullifier, y, rate_comm)
}

#[test]
fn test_rln_depth20_slashing_and_print_vectors() {
    let s: Field = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe;
    let user_message_limit: u32 = 3;
    let message_id: u32 = 2;
    let external_nullifier: Field = 0x44697363726565746c795f726f6f6d34325f65706f6368313030;
    let x1: Field = 0xdeadbeefcafebabe0123456789abcdef112233445566778899aabbccddeeff;
    let x2: Field = 0xfeedface0102030405060708090a0b0c0d0e0f101112131415161718191a1b;

    let (siblings, indices, root, nullifier, y1, rate_comm) =
        build_fixture(s, user_message_limit, message_id, external_nullifier, x1);
    let (_, _, root2, nullifier2, y2, _) =
        build_fixture(s, user_message_limit, message_id, external_nullifier, x2);

    assert(root == root2);
    assert(nullifier == nullifier2);

    main(
        s,
        user_message_limit,
        message_id,
        siblings,
        indices,
        root,
        external_nullifier,
        nullifier,
        x1,
        y1,
    );
    main(
        s,
        user_message_limit,
        message_id,
        siblings,
        indices,
        root,
        external_nullifier,
        nullifier,
        x2,
        y2,
    );

    // Discreetly slashing recovery in Fr: s_rec = y1 - x1 * (y2 - y1) * (x2 - x1)^{-1}
    let slope = (y2 - y1) / (x2 - x1);
    let s_recovered = y1 - x1 * slope;
    assert(s_recovered == s);
    let rate_comm_rec =
        hash_rate_commitment(hash_identity_commitment(s_recovered), user_message_limit);
    assert(rate_comm_rec == rate_comm);

    println(f"root = {root}");
    println(f"nullifier = {nullifier}");
    println(f"y1 = {y1}");
    println(f"y2 = {y2}");
    println(f"rate_commitment = {rate_comm}");
    for i in 0..20 {
        let sib = siblings[i];
        println(f"sib[{i}] = {sib}");
    }
}

#[test(should_fail)]
fn test_rejects_wrong_root() {
    let s: Field = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe;
    let ext: Field = 0x44697363726565746c795f726f6f6d34325f65706f6368313030;
    let x: Field = 0xdeadbeefcafebabe0123456789abcdef112233445566778899aabbccddeeff;
    let (siblings, indices, root, nullifier, y, _) = build_fixture(s, 3, 2, ext, x);
    main(s, 3, 2, siblings, indices, root + 1, ext, nullifier, x, y);
}

#[test(should_fail)]
fn test_rejects_quota_exceeded() {
    let s: Field = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe;
    let ext: Field = 0x44697363726565746c795f726f6f6d34325f65706f6368313030;
    let x: Field = 0xdeadbeefcafebabe0123456789abcdef112233445566778899aabbccddeeff;
    let (siblings, indices, root, nullifier, y, _) = build_fixture(s, 3, 3, ext, x);
    main(s, 3, 3, siblings, indices, root, ext, nullifier, x, y);
}

#[test(should_fail)]
fn test_rejects_zero_limit() {
    let s: Field = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe;
    let ext: Field = 0x44697363726565746c795f726f6f6d34325f65706f6368313030;
    let x: Field = 0xdeadbeefcafebabe0123456789abcdef112233445566778899aabbccddeeff;
    let (siblings, indices, root, nullifier, y, _) = build_fixture(s, 0, 0, ext, x);
    main(s, 0, 0, siblings, indices, root, ext, nullifier, x, y);
}

#[test(should_fail)]
fn test_rejects_zero_signal_x() {
    let s: Field = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe;
    let ext: Field = 0x44697363726565746c795f726f6f6d34325f65706f6368313030;
    let (siblings, indices, root, nullifier, y, _) = build_fixture(s, 3, 0, ext, 0);
    main(s, 3, 0, siblings, indices, root, ext, nullifier, 0, y);
}

#[test(should_fail)]
fn test_rejects_tampered_y() {
    let s: Field = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe;
    let ext: Field = 0x44697363726565746c795f726f6f6d34325f65706f6368313030;
    let x: Field = 0xdeadbeefcafebabe0123456789abcdef112233445566778899aabbccddeeff;
    let (siblings, indices, root, nullifier, y, _) = build_fixture(s, 3, 2, ext, x);
    main(s, 3, 2, siblings, indices, root, ext, nullifier, x, y + 1);
}
