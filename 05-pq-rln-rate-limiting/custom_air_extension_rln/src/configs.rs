use p3_baby_bear::{BabyBear, Poseidon2BabyBear, default_babybear_poseidon2_16};
use p3_blake3::Blake3;
use p3_challenger::{DuplexChallenger, HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher, TruncatedPermutation,
};
use p3_uni_stark::{ConjecturedSecurity, StarkConfig};
use rand::{SeedableRng, rngs::StdRng};

pub type Val = BabyBear;
/// Degree-5 binomial extension of BabyBear (~155 bits > 128-bit PQ soundness) for FRI challenges.
pub type Challenge = BinomialExtensionField<Val, 5>;
pub type Dft = Radix2DitParallel<Val>;

/// FRI parameters targeting 128-bit conjectured LDT soundness (verified via `ConjecturedSecurity`):
/// `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16` -> 128-bit conjectured LDT.
/// Hiding budget check for trace height N = 256:
///   2 * (num_queries + Challenge::DIMENSION * 2) = 2 * (57 + 10) = 134 <= 256.
pub const FRI_LOG_BLOWUP: usize = 2;
pub const FRI_NUM_QUERIES: usize = 57;
pub const FRI_QUERY_POW_BITS: usize = 16;
pub const FRI_COMMIT_POW_BITS: usize = 0;
pub const FRI_BATCH_POW_BITS: usize = 0;
pub const FRI_LOG_FINAL_POLY_LEN: usize = 2;
/// Leaf salt count for MerkleTreeHidingMmcs: 5 BabyBear elements = 155 bits > 128-bit hiding.
pub const MMCS_SALT_ELEMS: usize = 5;
/// Random codewords for HidingFriPcs: must be >= Challenge::DIMENSION (5).
pub const HIDING_RANDOM_CODEWORDS: usize = 5;

pub fn conjectured_ldt_security_bits() -> usize {
    ConjecturedSecurity::compute_ldt_only(
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        FRI_QUERY_POW_BITS,
        128,
        Challenge::bits(),
    )
    .security_bits
}

// ============================================================================
// Config 1: Poseidon2 Hiding MMCS + HidingFriPcs (Explicit ZK)
// ============================================================================

pub type P2Perm16 = Poseidon2BabyBear<16>;
pub type P2Hash = PaddingFreeSponge<P2Perm16, 16, 8, 8>;
pub type P2Compress = TruncatedPermutation<P2Perm16, 2, 8, 16>;
pub type P2HidingValMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    P2Hash,
    P2Compress,
    StdRng,
    2,
    8,
    MMCS_SALT_ELEMS,
>;
pub type P2HidingChallengeMmcs = ExtensionMmcs<Val, Challenge, P2HidingValMmcs>;
pub type P2Challenger = DuplexChallenger<Val, P2Perm16, 16, 8>;
pub type P2HidingPcs = HidingFriPcs<Val, Dft, P2HidingValMmcs, P2HidingChallengeMmcs, StdRng>;
pub type Poseidon2ZkConfig = StarkConfig<P2HidingPcs, Challenge, P2Challenger>;

pub fn make_poseidon2_zk_config(seed: u64) -> Poseidon2ZkConfig {
    let perm = default_babybear_poseidon2_16();
    let hash = P2Hash::new(perm.clone());
    let compress = P2Compress::new(perm.clone());
    let val_mmcs = P2HidingValMmcs::new(hash, compress, 0, StdRng::seed_from_u64(seed));
    let challenge_mmcs = P2HidingChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup: FRI_LOG_BLOWUP,
        log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: 1,
        num_queries: FRI_NUM_QUERIES,
        batch_proof_of_work_bits: FRI_BATCH_POW_BITS,
        commit_proof_of_work_bits: FRI_COMMIT_POW_BITS,
        query_proof_of_work_bits: FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = P2HidingPcs::new(
        dft,
        val_mmcs,
        fri_params,
        HIDING_RANDOM_CODEWORDS,
        StdRng::seed_from_u64(seed.wrapping_add(1)),
    );
    let challenger = P2Challenger::new(perm);
    Poseidon2ZkConfig::new(pcs, challenger)
}

// ============================================================================
// Config 2: BLAKE3 Hiding MMCS + HidingFriPcs (Explicit ZK, Non-Algebraic PCS)
// ============================================================================

pub type B3FieldHash = SerializingHasher<Blake3>;
pub type B3Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
pub type B3HidingValMmcs =
    MerkleTreeHidingMmcs<Val, u8, B3FieldHash, B3Compress, StdRng, 2, 32, MMCS_SALT_ELEMS>;
pub type B3HidingChallengeMmcs = ExtensionMmcs<Val, Challenge, B3HidingValMmcs>;
pub type B3Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;
pub type B3HidingPcs = HidingFriPcs<Val, Dft, B3HidingValMmcs, B3HidingChallengeMmcs, StdRng>;
pub type Blake3ZkConfig = StarkConfig<B3HidingPcs, Challenge, B3Challenger>;

pub fn make_blake3_zk_config(seed: u64) -> Blake3ZkConfig {
    let field_hash = B3FieldHash::new(Blake3);
    let compress = B3Compress::new(Blake3);
    let val_mmcs = B3HidingValMmcs::new(field_hash, compress, 0, StdRng::seed_from_u64(seed));
    let challenge_mmcs = B3HidingChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup: FRI_LOG_BLOWUP,
        log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: 1,
        num_queries: FRI_NUM_QUERIES,
        batch_proof_of_work_bits: FRI_BATCH_POW_BITS,
        commit_proof_of_work_bits: FRI_COMMIT_POW_BITS,
        query_proof_of_work_bits: FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = B3HidingPcs::new(
        dft,
        val_mmcs,
        fri_params,
        HIDING_RANDOM_CODEWORDS,
        StdRng::seed_from_u64(seed.wrapping_add(1)),
    );
    let challenger = B3Challenger::from_hasher(vec![], Blake3);
    Blake3ZkConfig::new(pcs, challenger)
}
