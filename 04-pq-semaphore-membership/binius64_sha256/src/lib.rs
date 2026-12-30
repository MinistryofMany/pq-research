use binius_circuits::sha256::sha256_fixed;
use binius_core::{constraint_system::ValueVec, word::Word};
use binius_frontend::{Circuit, CircuitBuilder, Wire};
use binius_hash::StdHashSuite;
use binius_prover::{OptimalPackedB128, Prover, zk_config::ZKProver};
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_verifier::{Verifier, config::StdChallenger, zk_config::ZKVerifier};
use rand::CryptoRng;
use sha2::{Digest, Sha256};

pub const MERKLE_DEPTH: usize = 20;

const DOMAIN_MEMBER_W0: u32 = u32::from_be_bytes(*b"memb");
const DOMAIN_MEMBER_W1: u32 = u32::from_be_bytes(*b"er\0\0");
const DOMAIN_NULL_W0: u32 = u32::from_be_bytes(*b"null");
const DOMAIN_NODE_W0: u32 = u32::from_be_bytes(*b"node");

pub fn hash_leaf(sk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"member\0\0");
    h.update(sk);
    h.finalize().into()
}

pub fn hash_nullifier(sk: &[u8; 32], scope: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"null");
    h.update(sk);
    h.update(scope);
    h.finalize().into()
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"node");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn bytes32_to_be_u32_words(bytes: &[u8; 32]) -> [Word; 8] {
    core::array::from_fn(|i| {
        let w = u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
        Word(w as u64)
    })
}

pub struct SemaphoreWitnessInput {
    pub sk: [u8; 32],
    pub siblings: [[u8; 32]; MERKLE_DEPTH],
    /// Bit `i` = 0 if current node is left child at level `i`, 1 if right child.
    pub leaf_index: u64,
    pub scope: [u8; 32],
    pub root: [u8; 32],
    pub nullifier: [u8; 32],
}

impl SemaphoreWitnessInput {
    pub fn build_valid(sk: [u8; 32], scope: [u8; 32], leaf_index: u64) -> Self {
        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            let mut h = Sha256::new();
            h.update(b"bench-sibling");
            h.update((lvl as u64).to_le_bytes());
            *sib = h.finalize().into();
        }
        let mut cur = hash_leaf(&sk);
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                hash_node(sib, &cur)
            } else {
                hash_node(&cur, sib)
            };
        }
        let nullifier = hash_nullifier(&sk, &scope);
        Self {
            sk,
            siblings,
            leaf_index,
            scope,
            root: cur,
            nullifier,
        }
    }

    pub fn public_inout_words(&self) -> Vec<Word> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.root));
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.scope));
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.nullifier));
        out
    }
}

pub struct SemaphoreSha256Circuit {
    pub circuit: Circuit,
    pub root: [Wire; 8],
    pub scope: [Wire; 8],
    pub nullifier: [Wire; 8],
    pub sk: [Wire; 8],
    pub siblings: [[Wire; 8]; MERKLE_DEPTH],
    pub path_bits: Wire,
}

impl SemaphoreSha256Circuit {
    pub fn build() -> Self {
        let builder = CircuitBuilder::new();
        let zero = builder.add_constant(Word::ZERO);

        // Public inputs (24 wires: 8 x 32-bit BE words each for root, scope, nullifier)
        let root: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());
        let scope: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());
        let nullifier: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());

        // Private witness
        let sk: [Wire; 8] = core::array::from_fn(|_| builder.add_witness());
        let siblings: [[Wire; 8]; MERKLE_DEPTH] =
            core::array::from_fn(|_| core::array::from_fn(|_| builder.add_witness()));
        let path_bits = builder.add_witness();

        // Enforce sha256_fixed precondition: every 32-bit word wire must have high 32 bits == 0.
        for (i, &w) in scope.iter().enumerate() {
            builder.assert_eq(format!("scope_u32[{i}]"), builder.shr(w, 32), zero);
        }
        for (i, &w) in sk.iter().enumerate() {
            builder.assert_eq(format!("sk_u32[{i}]"), builder.shr(w, 32), zero);
        }
        for (lvl, sib) in siblings.iter().enumerate() {
            for (i, &w) in sib.iter().enumerate() {
                builder.assert_eq(
                    format!("sib_u32[{lvl}][{i}]"),
                    builder.shr(w, 32),
                    zero,
                );
            }
        }

        // 1. Leaf commitment: SHA256("member\0\0" || sk) [40 bytes -> 1 compression block]
        let mut leaf_msg = Vec::with_capacity(10);
        leaf_msg.push(builder.add_constant(Word(DOMAIN_MEMBER_W0 as u64)));
        leaf_msg.push(builder.add_constant(Word(DOMAIN_MEMBER_W1 as u64)));
        leaf_msg.extend_from_slice(&sk);
        let mut cur = sha256_fixed(&builder.subcircuit("leaf_hash"), &leaf_msg, 40);

        // 2. Depth-20 Merkle path: SHA256("node" || left || right) [68 bytes -> 2 blocks each]
        let node_tag = builder.add_constant(Word(DOMAIN_NODE_W0 as u64));
        for (lvl, sib) in siblings.iter().enumerate() {
            // `select(cond, t, f)` branches on bit 63 (MSB) of `cond`.
            let is_right_msb = builder.shl(path_bits, (Word::BITS - 1 - lvl) as u32);
            let mut node_msg = Vec::with_capacity(17);
            node_msg.push(node_tag);
            for w in 0..8 {
                let left_w = builder.select(is_right_msb, sib[w], cur[w]);
                node_msg.push(left_w);
            }
            for w in 0..8 {
                let right_w = builder.select(is_right_msb, cur[w], sib[w]);
                node_msg.push(right_w);
            }
            cur = sha256_fixed(&builder.subcircuit(format!("merkle_lvl_{lvl}")), &node_msg, 68);
        }

        for w in 0..8 {
            builder.assert_eq(format!("root[{w}]"), cur[w], root[w]);
        }

        // 3. Deterministic nullifier: SHA256("null" || sk || scope) [68 bytes -> 2 blocks]
        let mut null_msg = Vec::with_capacity(17);
        null_msg.push(builder.add_constant(Word(DOMAIN_NULL_W0 as u64)));
        null_msg.extend_from_slice(&sk);
        null_msg.extend_from_slice(&scope);
        let computed_null = sha256_fixed(&builder.subcircuit("nullifier_hash"), &null_msg, 68);

        for w in 0..8 {
            builder.assert_eq(format!("nullifier[{w}]"), computed_null[w], nullifier[w]);
        }

        let circuit = builder.build();
        Self {
            circuit,
            root,
            scope,
            nullifier,
            sk,
            siblings,
            path_bits,
        }
    }

    pub fn populate_witness(&self, input: &SemaphoreWitnessInput) -> Result<ValueVec, String> {
        let mut filler = self.circuit.new_witness_filler();
        let root_w = bytes32_to_be_u32_words(&input.root);
        let scope_w = bytes32_to_be_u32_words(&input.scope);
        let null_w = bytes32_to_be_u32_words(&input.nullifier);
        let sk_w = bytes32_to_be_u32_words(&input.sk);

        for i in 0..8 {
            filler[self.root[i]] = root_w[i];
            filler[self.scope[i]] = scope_w[i];
            filler[self.nullifier[i]] = null_w[i];
            filler[self.sk[i]] = sk_w[i];
        }
        for (lvl, sib) in input.siblings.iter().enumerate() {
            let sib_w = bytes32_to_be_u32_words(sib);
            for i in 0..8 {
                filler[self.siblings[lvl][i]] = sib_w[i];
            }
        }
        filler[self.path_bits] = Word(input.leaf_index);

        self.circuit
            .populate_wire_witness(&mut filler)
            .map_err(|e| format!("populate_wire_witness: {e}"))?;
        let witness = filler.into_value_vec();
        self.circuit
            .constraint_system()
            .verify(&witness)
            .map_err(|e| format!("constraint_system verify: {e}"))?;
        Ok(witness)
    }
}

pub type StdZKVerifier = ZKVerifier<StdHashSuite>;
pub type StdZKProver = ZKProver<OptimalPackedB128, StdHashSuite>;
pub type StdNonZKVerifier = Verifier<StdHashSuite>;
pub type StdNonZKProver = Prover<OptimalPackedB128, StdHashSuite>;

pub fn setup_zk(
    circuit: &SemaphoreSha256Circuit,
    log_inv_rate: usize,
) -> (StdZKVerifier, StdZKProver) {
    let cs = circuit.circuit.constraint_system().clone();
    let verifier = StdZKVerifier::setup(cs, log_inv_rate).expect("ZKVerifier::setup");
    let prover = StdZKProver::setup(&verifier).expect("ZKProver::setup");
    (verifier, prover)
}

pub fn prove_zk(
    prover: &StdZKProver,
    witness: &ValueVec,
    signal: &[u8],
    rng: impl CryptoRng,
) -> Vec<u8> {
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover
        .prove_sig(witness, signal, rng, &mut transcript)
        .expect("ZKProver::prove_sig");
    transcript.finalize()
}

pub fn verify_zk(
    verifier: &StdZKVerifier,
    public_words: &[Word],
    signal: &[u8],
    proof_bytes: &[u8],
) -> Result<(), String> {
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof_bytes.to_vec());
    verifier
        .verify_sig(public_words, signal, &mut transcript)
        .map_err(|e| format!("verify_sig: {e}"))?;
    transcript
        .finalize()
        .map_err(|e| format!("transcript finalize: {e}"))?;
    Ok(())
}

pub fn setup_non_zk(
    circuit: &SemaphoreSha256Circuit,
    log_inv_rate: usize,
) -> (StdNonZKVerifier, StdNonZKProver) {
    let cs = circuit.circuit.constraint_system().clone();
    let verifier = StdNonZKVerifier::setup(cs, log_inv_rate).expect("Verifier::setup");
    let prover = StdNonZKProver::setup(verifier.clone()).expect("Prover::setup");
    (verifier, prover)
}

pub fn prove_non_zk(prover: &StdNonZKProver, witness: &ValueVec) -> Vec<u8> {
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover
        .prove(witness, &mut transcript)
        .expect("Prover::prove");
    transcript.finalize()
}

pub fn verify_non_zk(
    verifier: &StdNonZKVerifier,
    public_words: &[Word],
    proof_bytes: &[u8],
) -> Result<(), String> {
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof_bytes.to_vec());
    verifier
        .verify(public_words, &mut transcript)
        .map_err(|e| format!("verify: {e}"))?;
    transcript
        .finalize()
        .map_err(|e| format!("transcript finalize: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn zk_valid_and_negative_verification() {
        let sem = SemaphoreSha256Circuit::build();
        let sk = [0x42u8; 32];
        let scope = [0x19u8; 32];
        let leaf_index = 0b10101_11001_00110_10110u64;
        let input = SemaphoreWitnessInput::build_valid(sk, scope, leaf_index);
        let witness = sem.populate_witness(&input).expect("valid witness");
        let public_words = input.public_inout_words();
        assert_eq!(public_words.as_slice(), witness.inout());

        let (verifier, prover) = setup_zk(&sem, 1);
        let signal = b"ministry:freedink:article-42";
        let rng = StdRng::seed_from_u64(0xdead_beef_cafe_babe);
        let proof = prove_zk(&prover, &witness, signal, rng);

        // Positive case
        verify_zk(&verifier, &public_words, signal, &proof).expect("valid ZK proof must verify");

        // Negative 1: wrong root
        let mut bad_root = public_words.clone();
        bad_root[0] = Word(bad_root[0].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_root, signal, &proof).is_err());

        // Negative 2: wrong scope
        let mut bad_scope = public_words.clone();
        bad_scope[8] = Word(bad_scope[8].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_scope, signal, &proof).is_err());

        // Negative 3: wrong nullifier
        let mut bad_null = public_words.clone();
        bad_null[16] = Word(bad_null[16].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_null, signal, &proof).is_err());

        // Negative 4: wrong signal
        assert!(
            verify_zk(&verifier, &public_words, b"ministry:freedink:tampered", &proof).is_err()
        );

        // Negative 5: tampered proof bytes across beginning, middle, end
        for &offset in &[0usize, 32, proof.len() / 2, proof.len() - 1] {
            let mut tampered = proof.clone();
            tampered[offset] ^= 0x01;
            assert!(
                verify_zk(&verifier, &public_words, signal, &tampered).is_err(),
                "tampered proof at byte {offset} unexpectedly verified"
            );
        }

        // Negative 6: truncated proof
        assert!(
            verify_zk(&verifier, &public_words, signal, &proof[..proof.len() - 16]).is_err()
        );
    }

    #[test]
    fn non_zk_valid_and_negative_verification() {
        let sem = SemaphoreSha256Circuit::build();
        let input = SemaphoreWitnessInput::build_valid([0x77u8; 32], [0x88u8; 32], 12345);
        let witness = sem.populate_witness(&input).expect("valid witness");
        let public_words = input.public_inout_words();

        let (verifier, prover) = setup_non_zk(&sem, 1);
        let proof = prove_non_zk(&prover, &witness);

        verify_non_zk(&verifier, &public_words, &proof).expect("valid non-ZK proof must verify");

        let mut bad_root = public_words.clone();
        bad_root[0] = Word(bad_root[0].0 ^ 1);
        assert!(verify_non_zk(&verifier, &bad_root, &proof).is_err());

        let mut tampered = proof.clone();
        tampered[proof.len() / 2] ^= 0x80;
        assert!(verify_non_zk(&verifier, &public_words, &tampered).is_err());
    }
}
