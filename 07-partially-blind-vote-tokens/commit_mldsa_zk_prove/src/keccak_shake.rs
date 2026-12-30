use p3_keccak_air::{KeccakAir, NUM_KECCAK_COLS, generate_trace_rows};
use p3_uni_stark::{Proof, prove, verify};

use crate::configs::{FRI_LOG_BLOWUP, GoldilocksZkConfig, Val, make_goldilocks_zk_config};

/// SHAKE256 rate in bytes (136 bytes = 17 u64 lanes, domain separator 0x1F, final bit 0x80).
pub const SHAKE256_RATE: usize = 136;

/// Keccak-f[1600] reference permutation (for recording exact intermediate sponge states).
fn keccak_f1600(state: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
        0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
        0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
        0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
        0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = state[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

/// Records every Keccak-f[1600] permutation input state for a SHAKE256 sponge call.
pub fn record_shake256_permutations(input: &[u8], out_len: usize) -> (Vec<[u64; 25]>, Vec<u8>) {
    let mut padded = input.to_vec();
    padded.push(0x1f);
    while padded.len() % SHAKE256_RATE != 0 {
        padded.push(0x00);
    }
    let last = padded.len() - 1;
    padded[last] ^= 0x80;

    let mut state = [0u64; 25];
    let mut perm_inputs = Vec::new();

    for block in padded.chunks_exact(SHAKE256_RATE) {
        for lane in 0..17 {
            let word = u64::from_le_bytes(block[lane * 8..(lane + 1) * 8].try_into().unwrap());
            state[lane] ^= word;
        }
        perm_inputs.push(state);
        keccak_f1600(&mut state);
    }

    let mut out = Vec::with_capacity(out_len);
    loop {
        for lane in 0..17 {
            out.extend_from_slice(&state[lane].to_le_bytes());
        }
        if out.len() >= out_len {
            out.truncate(out_len);
            break;
        }
        perm_inputs.push(state);
        keccak_f1600(&mut state);
    }

    (perm_inputs, out)
}

/// Collects the EXACT Keccak-f[1600] permutations needed for an ML-DSA-44/65
/// commit-then-sign anonymous vote verification:
///   1. Commitment: C = SHAKE256("freedink-vote-commit:" || version_id || nonce || H(pk_vote), 32)
///   2. Message rep: mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || C, 64)
///   3. Challenge hash: c_tilde = SHAKE256(mu || w1Encode(w1), lambda/4)  [7 permutations]
///   4. SampleInBall: SHAKE256(c_tilde, 136)                              [1 permutation]
///   5. Nullifier: J = SHAKE256("freedink-vote-null:" || version_id || nonce, 32)
/// Total = 11 Keccak-f[1600] permutations (trace height = next_pow2(11 * 24) = 512 rows).
pub fn collect_mldsa_vote_keccak_inputs(
    version_id: &str,
    nonce: &[u8; 32],
    pk_vote_hash: &[u8; 32],
    tr: &[u8; 64],
    ctx: &[u8],
    w1_encoded: &[u8],
    c_tilde: &[u8],
) -> Vec<[u64; 25]> {
    let mut all_perms = Vec::with_capacity(12);

    // 1. Commitment C
    let mut commit_in = Vec::with_capacity(128);
    commit_in.extend_from_slice(b"freedink-vote-commit:");
    commit_in.extend_from_slice(version_id.as_bytes());
    commit_in.extend_from_slice(nonce);
    commit_in.extend_from_slice(pk_vote_hash);
    let (p_commit, c_bytes) = record_shake256_permutations(&commit_in, 32);
    all_perms.extend(p_commit);

    // 2. mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || C, 64)
    let mut mu_in = Vec::with_capacity(64 + 2 + ctx.len() + 32);
    mu_in.extend_from_slice(tr);
    mu_in.push(0x00);
    mu_in.push(ctx.len() as u8);
    mu_in.extend_from_slice(ctx);
    mu_in.extend_from_slice(&c_bytes);
    let (p_mu, mu_bytes) = record_shake256_permutations(&mu_in, 64);
    all_perms.extend(p_mu);

    // 3. c_tilde = SHAKE256(mu || w1Encode(w1), lambda/4)
    let mut chal_in = Vec::with_capacity(64 + w1_encoded.len());
    chal_in.extend_from_slice(&mu_bytes);
    chal_in.extend_from_slice(w1_encoded);
    let (p_chal, c_tilde_out) = record_shake256_permutations(&chal_in, c_tilde.len());
    assert_eq!(c_tilde_out.as_slice(), c_tilde, "SHAKE256 c_tilde must match FIPS 204");
    all_perms.extend(p_chal);

    // 4. SampleInBall squeeze
    let (p_ball, _) = record_shake256_permutations(c_tilde, 136);
    all_perms.extend(p_ball);

    // 5. Nullifier J
    let mut null_in = Vec::with_capacity(96);
    null_in.extend_from_slice(b"freedink-vote-null:");
    null_in.extend_from_slice(version_id.as_bytes());
    null_in.extend_from_slice(nonce);
    let (p_null, _) = record_shake256_permutations(&null_in, 32);
    all_perms.extend(p_null);

    all_perms
}

pub struct KeccakProofSummary {
    pub num_permutations: usize,
    pub trace_rows: usize,
    pub trace_cols: usize,
    pub proof_bytes: Vec<u8>,
}

pub fn prove_keccak_shake_component(
    perm_inputs: Vec<[u64; 25]>,
    prover_seed: u64,
) -> KeccakProofSummary {
    let num_permutations = perm_inputs.len();
    let trace = generate_trace_rows::<Val>(perm_inputs, FRI_LOG_BLOWUP);
    let trace_rows = trace.values.len() / NUM_KECCAK_COLS;
    let config = make_goldilocks_zk_config(prover_seed);
    let proof = prove(&config, &KeccakAir {}, trace, &[]).expect("KeccakAir ZK prove");
    let proof_bytes = postcard::to_allocvec(&proof).expect("serialize Keccak proof");
    KeccakProofSummary {
        num_permutations,
        trace_rows,
        trace_cols: NUM_KECCAK_COLS,
        proof_bytes,
    }
}

pub fn verify_keccak_shake_component(proof_bytes: &[u8]) -> Result<(), &'static str> {
    let proof: Proof<GoldilocksZkConfig> =
        postcard::from_bytes(proof_bytes).map_err(|_| "deserialize Keccak proof")?;
    let v_config = make_goldilocks_zk_config(9999);
    verify(&v_config, &KeccakAir {}, &proof, &[]).map_err(|_| "KeccakAir ZK verify failed")
}
