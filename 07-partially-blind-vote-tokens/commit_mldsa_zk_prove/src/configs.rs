use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{ConjecturedSecurity, StarkConfig};
use rand::{SeedableRng, rngs::StdRng};

pub type Val = Goldilocks;
/// Degree-2 binomial extension of Goldilocks (128 bits).
pub type Challenge = BinomialExtensionField<Val, 2>;
pub type Dft = Radix2DitParallel<Val>;

/// FRI parameters targeting 128-bit conjectured LDT soundness:
/// `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16` -> 128-bit LDT.
/// Hiding budget for trace height N >= 256:
///   2 * (num_queries + Challenge::DIMENSION * 2) = 2 * (57 + 4) = 122 <= 256.
pub const FRI_LOG_BLOWUP: usize = 2;
pub const FRI_NUM_QUERIES: usize = 57;
pub const FRI_QUERY_POW_BITS: usize = 16;
pub const FRI_COMMIT_POW_BITS: usize = 0;
pub const FRI_BATCH_POW_BITS: usize = 0;
pub const FRI_LOG_FINAL_POLY_LEN: usize = 2;
/// 3 Goldilocks elements = 192 bits > 128-bit leaf hiding salt.
pub const MMCS_SALT_ELEMS: usize = 3;
/// Must be >= Challenge::DIMENSION (2).
pub const HIDING_RANDOM_CODEWORDS: usize = 2;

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

pub type B3FieldHash = SerializingHasher<Blake3>;
pub type B3Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
pub type B3HidingValMmcs =
    MerkleTreeHidingMmcs<Val, u8, B3FieldHash, B3Compress, StdRng, 2, 32, MMCS_SALT_ELEMS>;
pub type B3HidingChallengeMmcs = ExtensionMmcs<Val, Challenge, B3HidingValMmcs>;
pub type B3Challenger = SerializingChallenger64<Val, HashChallenger<u8, Blake3, 32>>;
pub type B3HidingPcs = HidingFriPcs<Val, Dft, B3HidingValMmcs, B3HidingChallengeMmcs, StdRng>;
pub type GoldilocksZkConfig = StarkConfig<B3HidingPcs, Challenge, B3Challenger>;

pub fn make_goldilocks_zk_config(seed: u64) -> GoldilocksZkConfig {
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
    GoldilocksZkConfig::new(pcs, challenger)
}
