#![feature(portable_simd)]

use std::ops::{Add, AddAssign, Mul, Sub};

use blake2::{Blake2s256, Digest as Blake2Digest};
use num_traits::{One, Zero};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::core::verifier::verify;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::m31::{LOG_N_LANES, PackedBaseField};
use stwo::prover::backend::simd::qm31::PackedSecureField;
use stwo::prover::backend::{Col, Column};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::{CommitmentSchemeProver, prove};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, LogupTraceGenerator, Relation, RelationEntry,
    TraceLocationAllocator, relation,
};

pub const MERKLE_DEPTH: usize = 20;
/// Wide Poseidon2 over Mersenne31 (2^31 - 1):
/// - WIDTH = 32, DIGEST_ELEMS = 9 (279 bits > 256 bits)
/// - 13-element capacity on Merkle/nullifier calls (403 bits -> ~2^134 quantum sponge bound)
/// - 22-element capacity on leaf calls (682 bits -> ~2^227 quantum sponge bound)
/// - RF = 8 (4+4 full rounds), RP = 30 partial rounds, S-box x^5 decomposed to degree <= 3.
pub const WIDTH: usize = 32;
pub const DIGEST_ELEMS: usize = 9;
pub const HALF_FULL_ROUNDS: usize = 4;
pub const PARTIAL_ROUNDS: usize = 30;
/// Degree <= 3 constraints -> quotient degree <= 2*N -> log_quotient = log_n_rows + 1.
/// Note: Stwo splits the composition polynomial in half (log_n_rows + 1 - 1 = log_n_rows),
/// matching the trace domain height directly with `min_lifting_log_size = 0`.
pub const LOG_EXPAND: u32 = 1;

pub const DOMAIN_MEMBER: u32 = 0x4d45_4d42;
pub const DOMAIN_NODE: u32 = 0x4e4f_4445;
pub const DOMAIN_NULL: u32 = 0x4e55_4c4c;

pub type Digest = [M31; DIGEST_ELEMS];

/// Deterministic nothing-up-my-sleeve round constants derived from BLAKE2s-256.
#[derive(Clone)]
pub struct RoundConstants {
    pub ext_init: [[M31; WIDTH]; HALF_FULL_ROUNDS],
    pub internal: [M31; PARTIAL_ROUNDS],
    pub ext_final: [[M31; WIDTH]; HALF_FULL_ROUNDS],
}

fn derive_m31(tag: &str, idx: usize) -> M31 {
    let mut h = Blake2s256::new();
    h.update(b"stwo-semaphore-poseidon2-m31-w32:");
    h.update(tag.as_bytes());
    h.update((idx as u64).to_le_bytes());
    let out = h.finalize();
    let v = u32::from_le_bytes(out[0..4].try_into().unwrap()) & 0x7fff_ffff;
    M31::reduce(v as u64)
}

pub fn round_constants() -> RoundConstants {
    let mut ext_init = [[M31::zero(); WIDTH]; HALF_FULL_ROUNDS];
    for r in 0..HALF_FULL_ROUNDS {
        for i in 0..WIDTH {
            ext_init[r][i] = derive_m31("ext_init", r * WIDTH + i);
        }
    }
    let mut internal = [M31::zero(); PARTIAL_ROUNDS];
    for r in 0..PARTIAL_ROUNDS {
        internal[r] = derive_m31("internal", r);
    }
    let mut ext_final = [[M31::zero(); WIDTH]; HALF_FULL_ROUNDS];
    for r in 0..HALF_FULL_ROUNDS {
        for i in 0..WIDTH {
            ext_final[r][i] = derive_m31("ext_final", r * WIDTH + i);
        }
    }
    RoundConstants {
        ext_init,
        internal,
        ext_final,
    }
}

/// M4 MDS matrix from Poseidon2 paper §5.1.
#[inline(always)]
fn apply_m4<F>(x: [F; 4]) -> [F; 4]
where
    F: Clone + AddAssign<F> + Add<F, Output = F> + Sub<F, Output = F>,
{
    let t0 = x[0].clone() + x[1].clone();
    let t02 = t0.clone() + t0.clone();
    let t1 = x[2].clone() + x[3].clone();
    let t12 = t1.clone() + t1.clone();
    let t2 = x[1].clone() + x[1].clone() + t1.clone();
    let t3 = x[3].clone() + x[3].clone() + t0.clone();
    let t4 = t12.clone() + t12.clone() + t3.clone();
    let t5 = t02.clone() + t02.clone() + t2.clone();
    let t6 = t3.clone() + t5.clone();
    let t7 = t2.clone() + t4.clone();
    [t6, t5, t7, t4]
}

/// External linear layer `circ(2*M4, M4, ..., M4)` for width 32 (8 blocks of 4).
fn apply_external_linear<F>(state: &mut [F; WIDTH])
where
    F: Clone + AddAssign<F> + Add<F, Output = F> + Sub<F, Output = F>,
{
    for b in 0..(WIDTH / 4) {
        [
            state[4 * b],
            state[4 * b + 1],
            state[4 * b + 2],
            state[4 * b + 3],
        ] = apply_m4([
            state[4 * b].clone(),
            state[4 * b + 1].clone(),
            state[4 * b + 2].clone(),
            state[4 * b + 3].clone(),
        ]);
    }
    for j in 0..4 {
        let mut s = state[j].clone();
        for b in 1..(WIDTH / 4) {
            s += state[4 * b + j].clone();
        }
        for b in 0..(WIDTH / 4) {
            state[4 * b + j] += s.clone();
        }
    }
}

/// Internal linear layer `(1 + Diag(V)) * state` over M31 width 32.
/// Diagonal V = [-2, 2^0, 2^1, ..., 2^30] (distinct nonzero elements in M31).
fn apply_internal_linear<F>(state: &mut [F; WIDTH])
where
    F: Clone + AddAssign<F> + Add<F, Output = F> + Sub<F, Output = F> + Mul<BaseField, Output = F>,
{
    let mut sum = state[0].clone();
    for s in &state[1..] {
        sum += s.clone();
    }
    // Lane 0: diag = -2
    let neg_two = -M31::from_u32_unchecked(2);
    state[0] = state[0].clone() * neg_two + sum.clone();
    for i in 1..WIDTH {
        let diag = M31::from_u32_unchecked(1u32 << (i - 1));
        state[i] = state[i].clone() * diag + sum.clone();
    }
}

fn pow5_m31(x: M31) -> (M31, M31) {
    let x2 = x * x;
    let x5 = x2 * x2 * x;
    (x2, x5)
}

pub fn poseidon2_permute(state: &mut [M31; WIDTH], rc: &RoundConstants) {
    apply_external_linear(state);
    for r in 0..HALF_FULL_ROUNDS {
        for i in 0..WIDTH {
            let (_, x5) = pow5_m31(state[i] + rc.ext_init[r][i]);
            state[i] = x5;
        }
        apply_external_linear(state);
    }
    for r in 0..PARTIAL_ROUNDS {
        let (_, x5) = pow5_m31(state[0] + rc.internal[r]);
        state[0] = x5;
        apply_internal_linear(state);
    }
    for r in 0..HALF_FULL_ROUNDS {
        for i in 0..WIDTH {
            let (_, x5) = pow5_m31(state[i] + rc.ext_final[r][i]);
            state[i] = x5;
        }
        apply_external_linear(state);
    }
}

pub fn hash_leaf(sk: &Digest, rc: &RoundConstants) -> Digest {
    let mut st = [M31::zero(); WIDTH];
    st[0] = M31::from_u32_unchecked(DOMAIN_MEMBER);
    st[1..1 + DIGEST_ELEMS].copy_from_slice(sk);
    poseidon2_permute(&mut st, rc);
    st[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_node(left: &Digest, right: &Digest, rc: &RoundConstants) -> Digest {
    let mut st = [M31::zero(); WIDTH];
    st[0] = M31::from_u32_unchecked(DOMAIN_NODE);
    st[1..1 + DIGEST_ELEMS].copy_from_slice(left);
    st[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(right);
    poseidon2_permute(&mut st, rc);
    st[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_nullifier(sk: &Digest, scope: &Digest, rc: &RoundConstants) -> Digest {
    let mut st = [M31::zero(); WIDTH];
    st[0] = M31::from_u32_unchecked(DOMAIN_NULL);
    st[1..1 + DIGEST_ELEMS].copy_from_slice(sk);
    st[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(scope);
    poseidon2_permute(&mut st, rc);
    st[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn bytes_to_digest(bytes: &[u8]) -> Digest {
    let mut h = Blake2s256::new();
    h.update(bytes);
    let b = h.finalize();
    core::array::from_fn(|i| {
        let mut acc = 0u32;
        for j in 0..4 {
            acc |= (b[(i * 3 + j) % 32] as u32) << (8 * j);
        }
        M31::from_u32_unchecked(acc & 0x0fff_ffff)
    })
}

/// Public statement for depth-20 Semaphore membership + nullifier + signal binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemaphorePublicInputs {
    pub root: Digest,
    pub scope: Digest,
    pub nullifier: Digest,
    pub signal: Digest,
}

impl SemaphorePublicInputs {
    pub fn mix_into(&self, channel: &mut impl Channel) {
        let mut buf = Vec::with_capacity(4 * DIGEST_ELEMS);
        buf.extend_from_slice(&self.root);
        buf.extend_from_slice(&self.scope);
        buf.extend_from_slice(&self.nullifier);
        buf.extend_from_slice(&self.signal);
        // Pack into SecureField elements (4 M31 per QM31)
        for chunk in buf.chunks(4) {
            let a = chunk[0];
            let b = *chunk.get(1).unwrap_or(&M31::zero());
            let c = *chunk.get(2).unwrap_or(&M31::zero());
            let d = *chunk.get(3).unwrap_or(&M31::zero());
            channel.mix_felts(&[SecureField::from_m31(a, b, c, d)]);
        }
    }
}

pub struct SemaphoreWitnessInput {
    pub sk: Digest,
    pub siblings: [Digest; MERKLE_DEPTH],
    pub leaf_index: u64,
    pub public: SemaphorePublicInputs,
}

impl SemaphoreWitnessInput {
    pub fn build_valid(
        sk: Digest,
        scope: Digest,
        signal: Digest,
        leaf_index: u64,
        rc: &RoundConstants,
    ) -> Self {
        let mut siblings = [[M31::zero(); DIGEST_ELEMS]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            *sib = bytes_to_digest(format!("stwo-sibling-{lvl}").as_bytes());
        }
        let mut cur = hash_leaf(&sk, rc);
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                hash_node(sib, &cur, rc)
            } else {
                hash_node(&cur, sib, rc)
            };
        }
        let nullifier = hash_nullifier(&sk, &scope, rc);
        Self {
            sk,
            siblings,
            leaf_index,
            public: SemaphorePublicInputs {
                root: cur,
                scope,
                nullifier,
                signal,
            },
        }
    }
}

// LogUp chain relation: (step, sk[0..9], digest[0..9]) = 1 + 9 + 9 = 19 M31 elements.
relation!(ChainElements, 19);

pub type SemaphoreComponent = FrameworkComponent<SemaphoreEval>;

fn pp_ids() -> [PreProcessedColumnId; 4] {
    [
        PreProcessedColumnId { id: String::from("is_leaf") },
        PreProcessedColumnId { id: String::from("is_merkle") },
        PreProcessedColumnId { id: String::from("is_null") },
        PreProcessedColumnId { id: String::from("row_idx") },
    ]
}

pub fn generate_preprocessed_trace(
    log_n_rows: u32,
) -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
    let n = 1usize << log_n_rows;
    assert!(n >= MERKLE_DEPTH + 2, "trace height must fit 22 active rows");

    let mut is_leaf = Col::<SimdBackend, BaseField>::zeros(n);
    let mut is_merkle = Col::<SimdBackend, BaseField>::zeros(n);
    let mut is_null = Col::<SimdBackend, BaseField>::zeros(n);
    let mut row_idx = Col::<SimdBackend, BaseField>::zeros(n);

    is_leaf.set(0, M31::one());
    for r in 1..=MERKLE_DEPTH {
        is_merkle.set(r, M31::one());
    }
    is_null.set(MERKLE_DEPTH + 1, M31::one());
    for r in 0..n {
        row_idx.set(r, M31::from_u32_unchecked(r as u32));
    }

    let domain = CanonicCoset::new(log_n_rows).circle_domain();
    vec![is_leaf, is_merkle, is_null, row_idx]
        .into_iter()
        .map(|c| CircleEvaluation::new(domain, c))
        .collect()
}

/// Main trace column count:
/// - sk (9) + cur (9) + sib (9) + dir (1) = 28
/// - p2_inputs (32)
/// - 4 begin full rounds: 4 * (32 x2 + 32 post) = 256
/// - 30 partial rounds: 30 * (1 x2 + 1 post) = 60
/// - 4 end full rounds: 4 * (32 x2 + 32 post) = 256
/// Total = 632 columns.
pub const NUM_MAIN_COLS: usize = 28 + WIDTH + HALF_FULL_ROUNDS * 2 * WIDTH + PARTIAL_ROUNDS * 2 + HALF_FULL_ROUNDS * 2 * WIDTH;

#[derive(Clone)]
pub struct SemaphoreEval {
    pub log_n_rows: u32,
    pub public: SemaphorePublicInputs,
    pub rc: RoundConstants,
    pub lookup_elements: ChainElements,
}

impl FrameworkEval for SemaphoreEval {
    fn log_size(&self) -> u32 {
        self.log_n_rows
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_n_rows + LOG_EXPAND
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [id_leaf, id_merkle, id_null, id_idx] = pp_ids();
        let is_leaf = eval.get_preprocessed_column(id_leaf);
        let is_merkle = eval.get_preprocessed_column(id_merkle);
        let is_null = eval.get_preprocessed_column(id_null);
        let row_idx = eval.get_preprocessed_column(id_idx);

        // Witness columns
        let sk: [E::F; DIGEST_ELEMS] = core::array::from_fn(|_| eval.next_trace_mask());
        let cur: [E::F; DIGEST_ELEMS] = core::array::from_fn(|_| eval.next_trace_mask());
        let sib: [E::F; DIGEST_ELEMS] = core::array::from_fn(|_| eval.next_trace_mask());
        let dir = eval.next_trace_mask();
        let p2_inputs: [E::F; WIDTH] = core::array::from_fn(|_| eval.next_trace_mask());

        // Booleanity of Merkle direction bit
        eval.add_constraint(dir.clone() * (E::F::one() - dir.clone()));

        // 1. Poseidon2 Width-32 permutation constraints (all degree <= 3)
        let mut state = p2_inputs.clone();
        apply_external_linear(&mut state);

        for r in 0..HALF_FULL_ROUNDS {
            for i in 0..WIDTH {
                let x = state[i].clone() + E::F::from(self.rc.ext_init[r][i]);
                let x2 = eval.next_trace_mask();
                let post = eval.next_trace_mask();
                eval.add_constraint(x2.clone() - x.clone() * x.clone());
                eval.add_constraint(post.clone() - x2.clone() * x2 * x);
                state[i] = post;
            }
            apply_external_linear(&mut state);
        }

        for r in 0..PARTIAL_ROUNDS {
            let x = state[0].clone() + E::F::from(self.rc.internal[r]);
            let x2 = eval.next_trace_mask();
            let post = eval.next_trace_mask();
            eval.add_constraint(x2.clone() - x.clone() * x.clone());
            eval.add_constraint(post.clone() - x2.clone() * x2 * x);
            state[0] = post;
            apply_internal_linear(&mut state);
        }

        for r in 0..HALF_FULL_ROUNDS {
            for i in 0..WIDTH {
                let x = state[i].clone() + E::F::from(self.rc.ext_final[r][i]);
                let x2 = eval.next_trace_mask();
                let post = eval.next_trace_mask();
                eval.add_constraint(x2.clone() - x.clone() * x.clone());
                eval.add_constraint(post.clone() - x2.clone() * x2 * x);
                state[i] = post;
            }
            apply_external_linear(&mut state);
        }
        // `state[0..DIGEST_ELEMS]` is now the exact Poseidon2-32 digest output.

        // 2. Phase-specific input/output constraints (all degree <= 3)
        // Leaf row (row 0): p2_inputs = [DOMAIN_MEMBER, sk[0..9], 0..0]
        eval.add_constraint(
            is_leaf.clone() * (p2_inputs[0].clone() - E::F::from(M31::from_u32_unchecked(DOMAIN_MEMBER))),
        );
        for i in 0..DIGEST_ELEMS {
            eval.add_constraint(is_leaf.clone() * (p2_inputs[1 + i].clone() - sk[i].clone()));
        }
        for i in (1 + DIGEST_ELEMS)..WIDTH {
            eval.add_constraint(is_leaf.clone() * p2_inputs[i].clone());
        }

        // Merkle rows (rows 1..=20): p2_inputs = [DOMAIN_NODE, left[0..9], right[0..9], 0..0]
        eval.add_constraint(
            is_merkle.clone() * (p2_inputs[0].clone() - E::F::from(M31::from_u32_unchecked(DOMAIN_NODE))),
        );
        for i in 0..DIGEST_ELEMS {
            let left = cur[i].clone() + dir.clone() * (sib[i].clone() - cur[i].clone());
            let right = sib[i].clone() + dir.clone() * (cur[i].clone() - sib[i].clone());
            eval.add_constraint(is_merkle.clone() * (p2_inputs[1 + i].clone() - left));
            eval.add_constraint(
                is_merkle.clone() * (p2_inputs[1 + DIGEST_ELEMS + i].clone() - right),
            );
        }
        for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
            eval.add_constraint(is_merkle.clone() * p2_inputs[i].clone());
        }

        // Nullifier row (row 21):
        // - cur == public.root
        // - p2_inputs = [DOMAIN_NULL, sk[0..9], public.scope[0..9], 0..0]
        // - state[0..9] == public.nullifier
        eval.add_constraint(
            is_null.clone() * (p2_inputs[0].clone() - E::F::from(M31::from_u32_unchecked(DOMAIN_NULL))),
        );
        for i in 0..DIGEST_ELEMS {
            eval.add_constraint(is_null.clone() * (cur[i].clone() - E::F::from(self.public.root[i])));
            eval.add_constraint(is_null.clone() * (p2_inputs[1 + i].clone() - sk[i].clone()));
            eval.add_constraint(
                is_null.clone()
                    * (p2_inputs[1 + DIGEST_ELEMS + i].clone() - E::F::from(self.public.scope[i])),
            );
            eval.add_constraint(
                is_null.clone() * (state[i].clone() - E::F::from(self.public.nullifier[i])),
            );
        }
        for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
            eval.add_constraint(is_null.clone() * p2_inputs[i].clone());
        }

        // 3. LogUp multiset chaining across rows 0 -> 1 -> ... -> 21:
        //    - Emit (+1 on is_leaf + is_merkle): (row_idx, sk, out)
        //    - Consume (-1 on is_merkle + is_null): (row_idx - 1, sk, cur)
        let mut emit_tuple = Vec::with_capacity(19);
        emit_tuple.push(row_idx.clone());
        emit_tuple.extend_from_slice(&sk);
        emit_tuple.extend_from_slice(&state[..DIGEST_ELEMS]);

        let mut consume_tuple = Vec::with_capacity(19);
        consume_tuple.push(row_idx - E::F::one());
        consume_tuple.extend_from_slice(&sk);
        consume_tuple.extend_from_slice(&cur);

        let mult_emit = E::EF::from(is_leaf + is_merkle.clone());
        let mult_consume = -E::EF::from(is_merkle + is_null);

        eval.add_to_relation(RelationEntry::new(
            &self.lookup_elements,
            mult_emit,
            &emit_tuple,
        ));
        eval.add_to_relation(RelationEntry::new(
            &self.lookup_elements,
            mult_consume,
            &consume_tuple,
        ));
        eval.finalize_logup_in_pairs();

        eval
    }
}

struct LookupData {
    emit_vals: [BaseColumn; 19],
    consume_vals: [BaseColumn; 19],
    mult_emit: BaseColumn,
    mult_consume: BaseColumn,
}

fn generate_main_trace(
    log_n_rows: u32,
    input: &SemaphoreWitnessInput,
    rc: &RoundConstants,
) -> (
    ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
    LookupData,
) {
    let n = 1usize << log_n_rows;
    let mut cols: Vec<BaseColumn> = (0..NUM_MAIN_COLS).map(|_| BaseColumn::zeros(n)).collect();

    let mut emit_vals: [BaseColumn; 19] = core::array::from_fn(|_| BaseColumn::zeros(n));
    let mut consume_vals: [BaseColumn; 19] = core::array::from_fn(|_| BaseColumn::zeros(n));
    let mut mult_emit = BaseColumn::zeros(n);
    let mut mult_consume = BaseColumn::zeros(n);

    let mut cur = [M31::zero(); DIGEST_ELEMS];

    for row in 0..n {
        let mut col_idx = 0usize;
        let is_leaf = row == 0;
        let is_merkle = row >= 1 && row <= MERKLE_DEPTH;
        let is_null = row == MERKLE_DEPTH + 1;

        let (dir_val, sib_val, p2_in) = if is_leaf {
            let mut st = [M31::zero(); WIDTH];
            st[0] = M31::from_u32_unchecked(DOMAIN_MEMBER);
            st[1..1 + DIGEST_ELEMS].copy_from_slice(&input.sk);
            (M31::zero(), [M31::zero(); DIGEST_ELEMS], st)
        } else if is_merkle {
            let lvl = row - 1;
            let is_right = ((input.leaf_index >> lvl) & 1) == 1;
            let sib = input.siblings[lvl];
            let (left, right) = if is_right { (sib, cur) } else { (cur, sib) };
            let mut st = [M31::zero(); WIDTH];
            st[0] = M31::from_u32_unchecked(DOMAIN_NODE);
            st[1..1 + DIGEST_ELEMS].copy_from_slice(&left);
            st[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&right);
            (if is_right { M31::one() } else { M31::zero() }, sib, st)
        } else if is_null {
            let mut st = [M31::zero(); WIDTH];
            st[0] = M31::from_u32_unchecked(DOMAIN_NULL);
            st[1..1 + DIGEST_ELEMS].copy_from_slice(&input.sk);
            st[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&input.public.scope);
            (M31::zero(), [M31::zero(); DIGEST_ELEMS], st)
        } else {
            (M31::zero(), [M31::zero(); DIGEST_ELEMS], [M31::zero(); WIDTH])
        };

        // Write sk, cur, sib, dir, p2_inputs
        for i in 0..DIGEST_ELEMS {
            cols[col_idx].set(row, input.sk[i]);
            col_idx += 1;
        }
        for i in 0..DIGEST_ELEMS {
            cols[col_idx].set(row, cur[i]);
            col_idx += 1;
        }
        for i in 0..DIGEST_ELEMS {
            cols[col_idx].set(row, sib_val[i]);
            col_idx += 1;
        }
        cols[col_idx].set(row, dir_val);
        col_idx += 1;
        for i in 0..WIDTH {
            cols[col_idx].set(row, p2_in[i]);
            col_idx += 1;
        }

        // Run Poseidon2 recording intermediate x2 and post_sbox
        let mut state = p2_in;
        apply_external_linear(&mut state);
        for r in 0..HALF_FULL_ROUNDS {
            for i in 0..WIDTH {
                let (x2, x5) = pow5_m31(state[i] + rc.ext_init[r][i]);
                cols[col_idx].set(row, x2);
                col_idx += 1;
                cols[col_idx].set(row, x5);
                col_idx += 1;
                state[i] = x5;
            }
            apply_external_linear(&mut state);
        }
        for r in 0..PARTIAL_ROUNDS {
            let (x2, x5) = pow5_m31(state[0] + rc.internal[r]);
            cols[col_idx].set(row, x2);
            col_idx += 1;
            cols[col_idx].set(row, x5);
            col_idx += 1;
            state[0] = x5;
            apply_internal_linear(&mut state);
        }
        for r in 0..HALF_FULL_ROUNDS {
            for i in 0..WIDTH {
                let (x2, x5) = pow5_m31(state[i] + rc.ext_final[r][i]);
                cols[col_idx].set(row, x2);
                col_idx += 1;
                cols[col_idx].set(row, x5);
                col_idx += 1;
                state[i] = x5;
            }
            apply_external_linear(&mut state);
        }
        debug_assert_eq!(col_idx, NUM_MAIN_COLS);

        let out_digest: Digest = state[..DIGEST_ELEMS].try_into().unwrap();

        // Populate LogUp lookup tuples for this row
        let row_m31 = M31::from_u32_unchecked(row as u32);
        emit_vals[0].set(row, row_m31);
        consume_vals[0].set(row, row_m31 - M31::one());
        for i in 0..DIGEST_ELEMS {
            emit_vals[1 + i].set(row, input.sk[i]);
            emit_vals[1 + DIGEST_ELEMS + i].set(row, out_digest[i]);
            consume_vals[1 + i].set(row, input.sk[i]);
            consume_vals[1 + DIGEST_ELEMS + i].set(row, cur[i]);
        }
        if is_leaf || is_merkle {
            mult_emit.set(row, M31::one());
        }
        if is_merkle || is_null {
            mult_consume.set(row, -M31::one());
        }

        if is_leaf || is_merkle {
            cur = out_digest;
        }
    }

    let domain = CanonicCoset::new(log_n_rows).circle_domain();
    let trace = cols
        .into_iter()
        .map(|c| CircleEvaluation::new(domain, c))
        .collect();
    (
        trace,
        LookupData {
            emit_vals,
            consume_vals,
            mult_emit,
            mult_consume,
        },
    )
}

fn generate_interaction_trace(
    log_n_rows: u32,
    lookup_data: &LookupData,
    lookup_elements: &ChainElements,
) -> (
    ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
    SecureField,
) {
    let mut logup_gen = unsafe { LogupTraceGenerator::uninitialized(log_n_rows) };
    let n_vecs = 1usize << (log_n_rows - LOG_N_LANES);

    logup_gen.col_from_iter((0..n_vecs).map(|vec_row| {
        let emit_packed: [PackedBaseField; 19] =
            core::array::from_fn(|i| lookup_data.emit_vals[i].data[vec_row]);
        let consume_packed: [PackedBaseField; 19] =
            core::array::from_fn(|i| lookup_data.consume_vals[i].data[vec_row]);

        let denom_emit: PackedSecureField = lookup_elements.combine(&emit_packed);
        let denom_consume: PackedSecureField = lookup_elements.combine(&consume_packed);

        let m_emit = PackedSecureField::from(lookup_data.mult_emit.data[vec_row]);
        let m_consume = PackedSecureField::from(lookup_data.mult_consume.data[vec_row]);

        // m_emit / denom_emit + m_consume / denom_consume
        // = (m_emit * denom_consume + m_consume * denom_emit) / (denom_emit * denom_consume)
        (
            m_emit * denom_consume + m_consume * denom_emit,
            denom_emit * denom_consume,
        )
    }));

    logup_gen.finalize_last()
}

/// Target 128-bit conjectured Circle-FRI parameters (`log_blowup = 2`, `n_queries = 56`,
/// `pow_bits = 16` -> `2 * 56 + 16 = 128` bits; note QM31 field size is 124 bits).
pub fn default_pcs_config(_log_n_rows: u32) -> PcsConfig {
    let log_blowup_factor = 2;
    PcsConfig {
        pow_bits: 16,
        fri_config: FriConfig::new(2, log_blowup_factor, 56, 1),
        min_lifting_log_size: 0,
    }
}

#[derive(Clone, Debug)]
pub struct StwoVerifierKey {
    pub log_n_rows: u32,
    pub config: PcsConfig,
    pub preprocessed_root: Blake2sHash,
}

pub fn setup_vk(log_n_rows: u32, config: PcsConfig) -> StwoVerifierKey {
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(log_n_rows + LOG_EXPAND + config.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );
    let mut channel = Blake2sChannel::default();
    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(generate_preprocessed_trace(log_n_rows));
    tree_builder.commit(&mut channel);
    let preprocessed_root = commitment_scheme.trees[0].commitment.root();
    StwoVerifierKey {
        log_n_rows,
        config,
        preprocessed_root,
    }
}

pub fn prove_semaphore(
    log_n_rows: u32,
    config: PcsConfig,
    input: &SemaphoreWitnessInput,
    rc: &RoundConstants,
) -> StarkProof<Blake2sMerkleHasher> {
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(log_n_rows + LOG_EXPAND + config.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );

    let channel = &mut Blake2sChannel::default();
    config.mix_into(channel);
    input.public.mix_into(channel);

    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
    commitment_scheme.set_store_polynomials_coefficients();

    // Tree 0: Preprocessed trace
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(generate_preprocessed_trace(log_n_rows));
    tree_builder.commit(channel);

    // Tree 1: Main trace
    let (main_trace, lookup_data) = generate_main_trace(log_n_rows, input, rc);
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(main_trace);
    tree_builder.commit(channel);

    // Draw LogUp lookup elements
    let lookup_elements = ChainElements::draw(channel);

    // Tree 2: LogUp interaction trace
    let (interaction_trace, claimed_sum) =
        generate_interaction_trace(log_n_rows, &lookup_data, &lookup_elements);
    assert_eq!(
        claimed_sum,
        SecureField::zero(),
        "valid Semaphore witness must have zero LogUp sum"
    );
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(interaction_trace);
    tree_builder.commit(channel);

    let mut allocator = TraceLocationAllocator::new_with_preprocessed_columns(&pp_ids());
    let component = SemaphoreComponent::new(
        &mut allocator,
        SemaphoreEval {
            log_n_rows,
            public: input.public.clone(),
            rc: rc.clone(),
            lookup_elements,
        },
        SecureField::zero(),
    );

    prove::<SimdBackend, Blake2sMerkleChannel>(&[&component], channel, commitment_scheme)
        .expect("Stwo prove must succeed")
}

pub fn verify_semaphore(
    vk: &StwoVerifierKey,
    public: &SemaphorePublicInputs,
    rc: &RoundConstants,
    proof: StarkProof<Blake2sMerkleHasher>,
) -> Result<(), String> {
    if proof.config != vk.config {
        return Err("proof config mismatch".into());
    }
    if proof.commitments.len() < 3 {
        return Err("missing trace commitments".into());
    }
    if proof.commitments[0] != vk.preprocessed_root {
        return Err("preprocessed commitment root mismatch".into());
    }

    let channel = &mut Blake2sChannel::default();
    vk.config.mix_into(channel);
    public.mix_into(channel);

    let commitment_scheme =
        &mut CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(vk.config);

    // Pre-build component sizes using a dummy lookup element (column shapes don't depend on it)
    let mut dummy_alloc = TraceLocationAllocator::new_with_preprocessed_columns(&pp_ids());
    let dummy_comp = SemaphoreComponent::new(
        &mut dummy_alloc,
        SemaphoreEval {
            log_n_rows: vk.log_n_rows,
            public: public.clone(),
            rc: rc.clone(),
            lookup_elements: ChainElements::dummy(),
        },
        SecureField::zero(),
    );
    let sizes = dummy_comp.trace_log_degree_bounds();

    // Commit preprocessed & main trace
    commitment_scheme.commit(proof.commitments[0], &sizes[0], channel);
    commitment_scheme.commit(proof.commitments[1], &sizes[1], channel);

    // Draw real LogUp lookup elements
    let lookup_elements = ChainElements::draw(channel);

    // Commit interaction trace
    commitment_scheme.commit(proof.commitments[2], &sizes[2], channel);

    let mut allocator = TraceLocationAllocator::new_with_preprocessed_columns(&pp_ids());
    let component = SemaphoreComponent::new(
        &mut allocator,
        SemaphoreEval {
            log_n_rows: vk.log_n_rows,
            public: public.clone(),
            rc: rc.clone(),
            lookup_elements,
        },
        SecureField::zero(),
    );

    verify(&[&component], channel, commitment_scheme, proof)
        .map_err(|e| format!("Stwo verification failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::core::pcs::TreeVec;
    use stwo_constraint_framework::assert_constraints_on_polys;

    #[test]
    fn debug_assert_constraints() {
        let rc = round_constants();
        let log_n_rows = 5;
        let sk = bytes_to_digest(b"stwo-member-sk-1");
        let scope = bytes_to_digest(b"ministry:freedink:poll-stwo");
        let signal = bytes_to_digest(b"vote:option-1");
        let input = SemaphoreWitnessInput::build_valid(sk, scope, signal, 0x7_b4a1, &rc);

        let pp = generate_preprocessed_trace(log_n_rows);
        let (main, lookup_data) = generate_main_trace(log_n_rows, &input, &rc);
        let mut ch = Blake2sChannel::default();
        let lookup_elements = ChainElements::draw(&mut ch);
        let (inter, claimed_sum) =
            generate_interaction_trace(log_n_rows, &lookup_data, &lookup_elements);
        assert_eq!(claimed_sum, SecureField::zero());

        let traces = TreeVec::new(vec![pp, main, inter]);
        let trace_polys =
            traces.map(|t| t.into_iter().map(|c| c.interpolate()).collect::<Vec<_>>());
        let eval_struct = SemaphoreEval {
            log_n_rows,
            public: input.public,
            rc,
            lookup_elements,
        };
        assert_constraints_on_polys(
            &trace_polys,
            CanonicCoset::new(log_n_rows),
            |e| {
                eval_struct.evaluate(e);
            },
            SecureField::zero(),
        );
    }

    #[test]
    fn valid_and_negative_verification_depth20() {
        let rc = round_constants();
        let log_n_rows = 5; // N = 32 rows (22 active + 10 pad)
        let config = default_pcs_config(log_n_rows);
        let vk = setup_vk(log_n_rows, config);

        let sk = bytes_to_digest(b"stwo-member-sk-1");
        let scope = bytes_to_digest(b"ministry:freedink:poll-stwo");
        let signal = bytes_to_digest(b"vote:option-1");
        let input = SemaphoreWitnessInput::build_valid(sk, scope, signal, 0x7_b4a1, &rc);

        let proof = prove_semaphore(log_n_rows, config, &input, &rc);
        let bytes = postcard::to_allocvec(&proof).expect("serialize proof");

        // Positive case
        let decoded: StarkProof<Blake2sMerkleHasher> =
            postcard::from_bytes(&bytes).expect("deserialize proof");
        verify_semaphore(&vk, &input.public, &rc, decoded)
            .expect("valid Stwo proof must verify");

        // Negative 1: wrong root
        let mut bad_root = input.public.clone();
        bad_root.root[0] += M31::one();
        let p: StarkProof<Blake2sMerkleHasher> = postcard::from_bytes(&bytes).unwrap();
        assert!(verify_semaphore(&vk, &bad_root, &rc, p).is_err());

        // Negative 2: wrong scope
        let mut bad_scope = input.public.clone();
        bad_scope.scope[0] += M31::one();
        let p: StarkProof<Blake2sMerkleHasher> = postcard::from_bytes(&bytes).unwrap();
        assert!(verify_semaphore(&vk, &bad_scope, &rc, p).is_err());

        // Negative 3: wrong nullifier
        let mut bad_null = input.public.clone();
        bad_null.nullifier[0] += M31::one();
        let p: StarkProof<Blake2sMerkleHasher> = postcard::from_bytes(&bytes).unwrap();
        assert!(verify_semaphore(&vk, &bad_null, &rc, p).is_err());

        // Negative 4: wrong signal
        let mut bad_sig = input.public.clone();
        bad_sig.signal[0] += M31::one();
        let p: StarkProof<Blake2sMerkleHasher> = postcard::from_bytes(&bytes).unwrap();
        assert!(verify_semaphore(&vk, &bad_sig, &rc, p).is_err());

        // Negative 5: tampered proof bytes
        for &offset in &[0usize, 32, bytes.len() / 2, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[offset] ^= 0x01;
            if let Ok(bad_proof) = postcard::from_bytes::<StarkProof<Blake2sMerkleHasher>>(&tampered) {
                assert!(
                    verify_semaphore(&vk, &input.public, &rc, bad_proof).is_err(),
                    "tampered Stwo proof at byte {offset} unexpectedly verified"
                );
            }
        }
    }
}
