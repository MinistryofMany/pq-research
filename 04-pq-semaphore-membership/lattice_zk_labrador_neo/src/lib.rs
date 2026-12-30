use std::collections::BTreeMap;

use ark_std::{One, Zero};
use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
use latticefold::{
    arith::{
        r1cs::{Constraint, ConstraintSystem, LinearCombination, R1CS},
        Witness, CCCS, CCS, LCCCS,
    },
    commitment::AjtaiCommitmentScheme,
    decomposition_parameters::DecompositionParams,
    nifs::{
        linearization::{LFLinearizationProver, LinearizationProver},
        LFProof, NIFSProver, NIFSVerifier,
    },
    transcript::poseidon::PoseidonTranscript,
};

pub type R = GoldilocksRingNTT;
pub type T = PoseidonTranscript<R, GoldilocksChallengeSet>;

pub const TREE_DEPTH: usize = 20;
const RF: usize = 8;
const RP: usize = 22;

const DOMAIN_LEAF: u64 = 0x4d49_4e49_5354_5201;
const DOMAIN_NODE: u64 = 0x4d49_4e49_5354_5202;
const DOMAIN_NULL: u64 = 0x4d49_4e49_5354_5203;

/// 128-bit Module-SIS Goldilocks parameters from NethermindEth/latticefold
/// `crates/latticefold/benches/config.toml` (goldilocks, n = 16384):
///   kappa = 17, B = 8192 (2^13), L = 5 (B^L = 2^65 > q_Goldilocks), B_SMALL = 2, K = 13.
pub const GOLDILOCKS_128_KAPPA: usize = 17;

#[derive(Clone, Debug)]
pub struct Goldilocks128DP;

impl DecompositionParams for Goldilocks128DP {
    const B: u128 = 8192;
    const L: usize = 5;
    const B_SMALL: usize = 2;
    const K: usize = 13;
}

/// Deterministic nothing-up-my-sleeve round constants (splitmix64 over ASCII seed).
fn round_constant(round: usize, lane: usize) -> R {
    let mut x = 0x4d49_4e49_5354_5259u64
        .wrapping_add((round as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .wrapping_add((lane as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9));
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    // Keep strictly below Goldilocks modulus (2^64 - 2^32 + 1)
    let q = 0xffff_ffff_0000_0001u64;
    R::from(x % q)
}

/// Native evaluation of the width-3 Poseidon-style permutation over GoldilocksRingNTT.
pub fn permute_native(mut s: [R; 3]) -> [R; 3] {
    let mut r_idx = 0usize;
    let sbox = |x: R| -> R {
        let x2 = x * x;
        let x4 = x2 * x2;
        x4 * x
    };
    let mds = |a: [R; 3]| -> [R; 3] {
        let sum = a[0] + a[1] + a[2];
        [sum + a[0], sum + a[1], sum + a[2]]
    };

    for _ in 0..(RF / 2) {
        for lane in 0..3 {
            s[lane] = sbox(s[lane] + round_constant(r_idx, lane));
        }
        s = mds(s);
        r_idx += 1;
    }
    for _ in 0..RP {
        s[0] = sbox(s[0] + round_constant(r_idx, 0));
        s = mds(s);
        r_idx += 1;
    }
    for _ in 0..(RF / 2) {
        for lane in 0..3 {
            s[lane] = sbox(s[lane] + round_constant(r_idx, lane));
        }
        s = mds(s);
        r_idx += 1;
    }
    s
}

pub fn hash_leaf_native(sk: R) -> R {
    permute_native([sk, R::zero(), R::from(DOMAIN_LEAF)])[0]
}

pub fn hash_node_native(left: R, right: R) -> R {
    permute_native([left, right, R::from(DOMAIN_NODE)])[0]
}

pub fn hash_nullifier_native(sk: R, scope: R) -> R {
    permute_native([sk, scope, R::from(DOMAIN_NULL)])[0]
}

/// Depth-20 Semaphore witness input.
#[derive(Clone, Debug)]
pub struct SemaphoreInput {
    pub sk: R,
    pub siblings: [R; TREE_DEPTH],
    pub indices: [bool; TREE_DEPTH],
    pub scope: R,
    pub signal_hash: R,
    pub root: R,
    pub nullifier: R,
}

impl SemaphoreInput {
    pub fn generate(seed: u64) -> Self {
        let sk = R::from(seed.wrapping_mul(0x517c_c1b7_2722_0a95).wrapping_add(1337));
        let scope = R::from(0x4672_6565_6449_6e6bu64 ^ seed);
        let signal_hash = R::from(0xdead_beef_cafe_babeu64.wrapping_add(seed));

        let mut siblings = [R::zero(); TREE_DEPTH];
        let mut indices = [false; TREE_DEPTH];
        for i in 0..TREE_DEPTH {
            siblings[i] = hash_leaf_native(R::from(seed * 100 + i as u64 + 1));
            indices[i] = ((seed as usize + i) & 1) == 1;
        }

        let mut cur = hash_leaf_native(sk);
        for i in 0..TREE_DEPTH {
            let (left, right) = if indices[i] {
                (siblings[i], cur)
            } else {
                (cur, siblings[i])
            };
            cur = hash_node_native(left, right);
        }
        let root = cur;
        let nullifier = hash_nullifier_native(sk, scope);

        Self {
            sk,
            siblings,
            indices,
            scope,
            signal_hash,
            root,
            nullifier,
        }
    }
}

/// R1CS builder aligned with LatticeFold's `CCCS::get_z_vector` layout:
///   z = [x_ccs[0..4], ONE, w_ccs[0..wit_len]]
/// where:
///   0: root (public)
///   1: scope (public)
///   2: nullifier (public)
///   3: signal_hash (public)
///   4: constant 1
///   5..: private witnesses
struct R1csBuilder {
    cs: ConstraintSystem<R>,
    vals: Vec<R>,
}

const IDX_ROOT: usize = 0;
const IDX_SCOPE: usize = 1;
const IDX_NULLIFIER: usize = 2;
const IDX_SIGNAL: usize = 3;
const IDX_ONE: usize = 4;

impl R1csBuilder {
    fn new(root: R, scope: R, nullifier: R, signal_hash: R) -> Self {
        let mut cs = ConstraintSystem::new();
        // Public inputs (4) + constant 1 slot (ninputs=4 for R1CS::l, 1 slot for ONE)
        cs.ninputs = 4;
        cs.nauxs = 1; // index 4 is ONE, remaining auxs are private witnesses
        let vals = vec![root, scope, nullifier, signal_hash, R::one()];
        Self { cs, vals }
    }

    fn alloc(&mut self, v: R) -> usize {
        let idx = self.vals.len();
        self.vals.push(v);
        self.cs.nauxs += 1;
        idx
    }

    fn enforce(&mut self, a: LinearCombination<R>, b: LinearCombination<R>, c: LinearCombination<R>) {
        self.cs.add_constraint(Constraint::new(a, b, c));
    }

    fn lc_var(idx: usize) -> LinearCombination<R> {
        LinearCombination::single_term(R::one(), idx)
    }

    fn lc_const(c: R) -> LinearCombination<R> {
        LinearCombination::single_term(c, IDX_ONE)
    }

    fn add_sbox(&mut self, x_lc: LinearCombination<R>, x_val: R) -> (usize, R) {
        let x2_val = x_val * x_val;
        let x2_idx = self.alloc(x2_val);
        self.enforce(x_lc.clone(), x_lc.clone(), Self::lc_var(x2_idx));

        let x4_val = x2_val * x2_val;
        let x4_idx = self.alloc(x4_val);
        self.enforce(Self::lc_var(x2_idx), Self::lc_var(x2_idx), Self::lc_var(x4_idx));

        let x5_val = x4_val * x_val;
        let x5_idx = self.alloc(x5_val);
        self.enforce(Self::lc_var(x4_idx), x_lc, Self::lc_var(x5_idx));

        (x5_idx, x5_val)
    }

    fn add_permute(&mut self, init_lcs: [LinearCombination<R>; 3], mut vals: [R; 3]) -> (LinearCombination<R>, R) {
        let mut lcs = init_lcs;
        let mut r_idx = 0usize;

        let apply_mds = |lcs: &[LinearCombination<R>; 3], vals: [R; 3]| -> ([LinearCombination<R>; 3], [R; 3]) {
            let two = R::from(2u64);
            let mut out_lcs = [
                LinearCombination::new(),
                LinearCombination::new(),
                LinearCombination::new(),
            ];
            for row in 0..3 {
                let mut acc: BTreeMap<usize, R> = BTreeMap::new();
                for col in 0..3 {
                    let mult = if row == col { two } else { R::one() };
                    for &(coeff, idx) in &lcs[col].terms {
                        *acc.entry(idx).or_insert_with(R::zero) += coeff * mult;
                    }
                }
                for (idx, coeff) in acc {
                    if !coeff.is_zero() {
                        out_lcs[row].terms.push((coeff, idx));
                    }
                }
            }
            let sum = vals[0] + vals[1] + vals[2];
            (out_lcs, [sum + vals[0], sum + vals[1], sum + vals[2]])
        };

        for _ in 0..(RF / 2) {
            let mut next_lcs = [
                LinearCombination::new(),
                LinearCombination::new(),
                LinearCombination::new(),
            ];
            let mut next_vals = [R::zero(); 3];
            for lane in 0..3 {
                let rc = round_constant(r_idx, lane);
                let inp_lc = lcs[lane].clone().add_term(rc, IDX_ONE);
                let (idx, v) = self.add_sbox(inp_lc, vals[lane] + rc);
                next_lcs[lane] = Self::lc_var(idx);
                next_vals[lane] = v;
            }
            let (m_lcs, m_vals) = apply_mds(&next_lcs, next_vals);
            lcs = m_lcs;
            vals = m_vals;
            r_idx += 1;
        }

        for _ in 0..RP {
            let rc = round_constant(r_idx, 0);
            let inp_lc = lcs[0].clone().add_term(rc, IDX_ONE);
            let (idx, v) = self.add_sbox(inp_lc, vals[0] + rc);
            lcs[0] = Self::lc_var(idx);
            vals[0] = v;
            let (m_lcs, m_vals) = apply_mds(&lcs, vals);
            lcs = m_lcs;
            vals = m_vals;
            r_idx += 1;
        }

        for _ in 0..(RF / 2) {
            let mut next_lcs = [
                LinearCombination::new(),
                LinearCombination::new(),
                LinearCombination::new(),
            ];
            let mut next_vals = [R::zero(); 3];
            for lane in 0..3 {
                let rc = round_constant(r_idx, lane);
                let inp_lc = lcs[lane].clone().add_term(rc, IDX_ONE);
                let (idx, v) = self.add_sbox(inp_lc, vals[lane] + rc);
                next_lcs[lane] = Self::lc_var(idx);
                next_vals[lane] = v;
            }
            let (m_lcs, m_vals) = apply_mds(&next_lcs, next_vals);
            lcs = m_lcs;
            vals = m_vals;
            r_idx += 1;
        }

        (lcs[0].clone(), vals[0])
    }
}

pub struct BuiltSemaphoreCircuit {
    pub r1cs: R1CS<R>,
    pub ccs: CCS<R>,
    pub x_ccs: Vec<R>,
    pub w_ccs: Vec<R>,
    pub raw_constraints: usize,
    pub raw_witnesses: usize,
}

/// Build the full depth-20 PQ Semaphore R1CS and padded LatticeFold CCS.
pub fn build_depth20_semaphore_ccs(inp: &SemaphoreInput) -> BuiltSemaphoreCircuit {
    let mut b = R1csBuilder::new(inp.root, inp.scope, inp.nullifier, inp.signal_hash);

    // Allocate private sk
    let sk_idx = b.alloc(inp.sk);

    // 1. Leaf commitment: leaf = H(sk, 0, DOMAIN_LEAF)
    let (mut cur_lc, mut cur_val) = b.add_permute(
        [
            R1csBuilder::lc_var(sk_idx),
            LinearCombination::new(),
            R1csBuilder::lc_const(R::from(DOMAIN_LEAF)),
        ],
        [inp.sk, R::zero(), R::from(DOMAIN_LEAF)],
    );

    // 2. Depth-20 Merkle path verification
    for i in 0..TREE_DEPTH {
        let sib_val = inp.siblings[i];
        let sib_idx = b.alloc(sib_val);
        let bit_val = if inp.indices[i] { R::one() } else { R::zero() };
        let bit_idx = b.alloc(bit_val);

        // Enforce booleanity: bit * (bit - 1) = 0
        let bit_minus_one = LinearCombination::single_term(R::one(), bit_idx)
            .add_term(-R::one(), IDX_ONE);
        b.enforce(
            R1csBuilder::lc_var(bit_idx),
            bit_minus_one,
            LinearCombination::new(),
        );

        // Branchless conditional swap:
        //   swap = bit * (sib - cur)
        //   left = cur + swap
        //   right = sib - swap
        let mut diff_lc = LinearCombination::single_term(R::one(), sib_idx);
        for &(c, idx) in &cur_lc.terms {
            diff_lc.terms.push((-c, idx));
        }
        let swap_val = bit_val * (sib_val - cur_val);
        let swap_idx = b.alloc(swap_val);
        b.enforce(R1csBuilder::lc_var(bit_idx), diff_lc, R1csBuilder::lc_var(swap_idx));

        let mut left_lc = cur_lc.clone();
        left_lc.terms.push((R::one(), swap_idx));
        let left_val = cur_val + swap_val;

        let right_lc = LinearCombination::single_term(R::one(), sib_idx)
            .add_term(-R::one(), swap_idx);
        let right_val = sib_val - swap_val;

        let (next_lc, next_val) = b.add_permute(
            [left_lc, right_lc, R1csBuilder::lc_const(R::from(DOMAIN_NODE))],
            [left_val, right_val, R::from(DOMAIN_NODE)],
        );
        cur_lc = next_lc;
        cur_val = next_val;
    }

    // Assert computed root == public root (index 0)
    b.enforce(cur_lc, R1csBuilder::lc_var(IDX_ONE), R1csBuilder::lc_var(IDX_ROOT));

    // 3. Deterministic per-scope nullifier: H(sk, scope, DOMAIN_NULL) == public nullifier (index 2)
    let (null_lc, _) = b.add_permute(
        [
            R1csBuilder::lc_var(sk_idx),
            R1csBuilder::lc_var(IDX_SCOPE),
            R1csBuilder::lc_const(R::from(DOMAIN_NULL)),
        ],
        [inp.sk, inp.scope, R::from(DOMAIN_NULL)],
    );
    b.enforce(null_lc, R1csBuilder::lc_var(IDX_ONE), R1csBuilder::lc_var(IDX_NULLIFIER));

    // 4. Signal hash binding constraint: signal_hash * signal_hash = signal_sq
    let sig_sq = inp.signal_hash * inp.signal_hash;
    let sig_sq_idx = b.alloc(sig_sq);
    b.enforce(
        R1csBuilder::lc_var(IDX_SIGNAL),
        R1csBuilder::lc_var(IDX_SIGNAL),
        R1csBuilder::lc_var(sig_sq_idx),
    );

    let raw_constraints = b.cs.nconstraints();
    let raw_witnesses = b.vals.len() - 5;

    let r1cs = b.cs.to_r1cs();
    let w_ccs = b.vals[5..].to_vec();
    let x_ccs = b.vals[0..4].to_vec();

    // Pad CCS rows per LatticeFold sanity_check: max((n - l - 1) * L, m).next_power_of_two()
    let ccs = CCS::<R>::from_r1cs_padded(r1cs.clone(), raw_constraints, Goldilocks128DP::L);

    BuiltSemaphoreCircuit {
        r1cs,
        ccs,
        x_ccs,
        w_ccs,
        raw_constraints,
        raw_witnesses,
    }
}

/// Run a full LatticeFold NIFS folding step on two depth-20 Semaphore instances
/// (accumulated LCCCS + fresh CCCS).
pub fn fold_two_semaphore_instances(
    acc: &LCCCS<R>,
    w_acc: &Witness<R>,
    cm_i: &CCCS<R>,
    w_i: &Witness<R>,
    ccs: &CCS<R>,
    scheme: &AjtaiCommitmentScheme<R>,
) -> (LCCCS<R>, Witness<R>, LFProof<R>) {
    let mut transcript = T::default();
    NIFSProver::<R, Goldilocks128DP, T>::prove(acc, w_acc, cm_i, w_i, &mut transcript, ccs, scheme)
        .expect("LatticeFold NIFSProver failed")
}

pub fn verify_folded_semaphore_proof(
    acc: &LCCCS<R>,
    cm_i: &CCCS<R>,
    proof: &LFProof<R>,
    ccs: &CCS<R>,
) -> Result<LCCCS<R>, latticefold::nifs::error::LatticefoldError<R>> {
    let mut transcript = T::default();
    NIFSVerifier::<R, Goldilocks128DP, T>::verify(acc, cm_i, proof, &mut transcript, ccs)
}

pub fn linearize_initial_instance(
    cm0: &CCCS<R>,
    w0: &Witness<R>,
    ccs: &CCS<R>,
) -> LCCCS<R> {
    let mut transcript = T::default();
    let (acc, _) = LFLinearizationProver::<R, T>::prove(cm0, w0, &mut transcript, ccs)
        .expect("Initial linearization failed");
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress};
    use latticefold::arith::{Arith, Instance};

    #[test]
    fn test_depth20_r1cs_and_latticefold_nifs_valid() {
        let inp1 = SemaphoreInput::generate(1);
        let inp2 = SemaphoreInput::generate(2);

        let b1 = build_depth20_semaphore_ccs(&inp1);
        let b2 = build_depth20_semaphore_ccs(&inp2);
        assert_eq!(b1.ccs, b2.ccs, "Circuit structure must be input-independent");

        // Verify raw R1CS + CCS satisfaction on both instances
        let z1 = {
            let mut z = b1.x_ccs.clone();
            z.push(R::one());
            z.extend_from_slice(&b1.w_ccs);
            z
        };
        let z2 = {
            let mut z = b2.x_ccs.clone();
            z.push(R::one());
            z.extend_from_slice(&b2.w_ccs);
            z
        };
        b1.r1cs.check_relation(&z1).expect("Instance 1 R1CS must satisfy");
        b2.r1cs.check_relation(&z2).expect("Instance 2 R1CS must satisfy");
        b1.ccs.check_relation(&z1).expect("Instance 1 CCS must satisfy");
        b2.ccs.check_relation(&z2).expect("Instance 2 CCS must satisfy");

        let mut rng = ark_std::test_rng();
        let wit1 = Witness::<R>::from_w_ccs::<Goldilocks128DP>(b1.w_ccs);
        let wit2 = Witness::<R>::from_w_ccs::<Goldilocks128DP>(b2.w_ccs);
        let scheme = AjtaiCommitmentScheme::<R>::rand(GOLDILOCKS_128_KAPPA, wit1.f.len(), &mut rng);

        let cm1 = CCCS {
            cm: wit1.commit::<Goldilocks128DP>(&scheme).unwrap(),
            x_ccs: b1.x_ccs,
        };
        let cm2 = CCCS {
            cm: wit2.commit::<Goldilocks128DP>(&scheme).unwrap(),
            x_ccs: b2.x_ccs,
        };
        assert_eq!(cm1.get_z_vector(&wit1.w_ccs), z1);

        let acc = linearize_initial_instance(&cm1, &wit1, &b1.ccs);
        let (folded_p, _folded_w, proof) =
            fold_two_semaphore_instances(&acc, &wit1, &cm2, &wit2, &b1.ccs, &scheme);

        // Round-trip proof serialization
        let mut bytes = Vec::new();
        proof.serialize_with_mode(&mut bytes, Compress::Yes).unwrap();
        let proof_rt = LFProof::<R>::deserialize_with_mode(&bytes[..], Compress::Yes, ark_serialize::Validate::Yes).unwrap();

        let folded_v = verify_folded_semaphore_proof(&acc, &cm2, &proof_rt, &b1.ccs)
            .expect("Valid folded proof must verify");
        assert_eq!(folded_p, folded_v);
    }

    #[test]
    fn test_rejects_wrong_root_scope_nullifier() {
        let mut bad_root = SemaphoreInput::generate(7);
        bad_root.root = bad_root.root + R::one();
        let b = build_depth20_semaphore_ccs(&bad_root);
        let mut z = b.x_ccs.clone();
        z.push(R::one());
        z.extend_from_slice(&b.w_ccs);
        assert!(b.ccs.check_relation(&z).is_err(), "Wrong root must fail CCS");

        let mut bad_scope = SemaphoreInput::generate(7);
        bad_scope.scope = bad_scope.scope + R::one();
        let b = build_depth20_semaphore_ccs(&bad_scope);
        let mut z = b.x_ccs.clone();
        z.push(R::one());
        z.extend_from_slice(&b.w_ccs);
        assert!(b.ccs.check_relation(&z).is_err(), "Wrong scope must fail CCS");

        let mut bad_null = SemaphoreInput::generate(7);
        bad_null.nullifier = bad_null.nullifier + R::one();
        let b = build_depth20_semaphore_ccs(&bad_null);
        let mut z = b.x_ccs.clone();
        z.push(R::one());
        z.extend_from_slice(&b.w_ccs);
        assert!(b.ccs.check_relation(&z).is_err(), "Wrong nullifier must fail CCS");
    }

    #[test]
    fn test_verifier_rejects_tampered_proof_and_public_inputs() {
        let inp1 = SemaphoreInput::generate(10);
        let inp2 = SemaphoreInput::generate(11);
        let b1 = build_depth20_semaphore_ccs(&inp1);
        let b2 = build_depth20_semaphore_ccs(&inp2);

        let mut rng = ark_std::test_rng();
        let wit1 = Witness::<R>::from_w_ccs::<Goldilocks128DP>(b1.w_ccs);
        let wit2 = Witness::<R>::from_w_ccs::<Goldilocks128DP>(b2.w_ccs);
        let scheme = AjtaiCommitmentScheme::<R>::rand(GOLDILOCKS_128_KAPPA, wit1.f.len(), &mut rng);

        let cm1 = CCCS {
            cm: wit1.commit::<Goldilocks128DP>(&scheme).unwrap(),
            x_ccs: b1.x_ccs,
        };
        let cm2 = CCCS {
            cm: wit2.commit::<Goldilocks128DP>(&scheme).unwrap(),
            x_ccs: b2.x_ccs,
        };
        let acc = linearize_initial_instance(&cm1, &wit1, &b1.ccs);
        let (_, _, proof) =
            fold_two_semaphore_instances(&acc, &wit1, &cm2, &wit2, &b1.ccs, &scheme);

        // 1. Tampered public root in cm2
        let mut cm2_bad_root = cm2.clone();
        cm2_bad_root.x_ccs[IDX_ROOT] = cm2_bad_root.x_ccs[IDX_ROOT] + R::one();
        assert!(
            verify_folded_semaphore_proof(&acc, &cm2_bad_root, &proof, &b1.ccs).is_err(),
            "Verifier must reject wrong public root"
        );

        // 2. Tampered public signal_hash in cm2
        let mut cm2_bad_sig = cm2.clone();
        cm2_bad_sig.x_ccs[IDX_SIGNAL] = cm2_bad_sig.x_ccs[IDX_SIGNAL] + R::one();
        assert!(
            verify_folded_semaphore_proof(&acc, &cm2_bad_sig, &proof, &b1.ccs).is_err(),
            "Verifier must reject tampered public signal_hash"
        );

        // 3. Tampered sumcheck evaluation inside LFProof
        let mut bad_proof = proof.clone();
        bad_proof.linearization_proof.u[0] = bad_proof.linearization_proof.u[0] + R::one();
        assert!(
            verify_folded_semaphore_proof(&acc, &cm2, &bad_proof, &b1.ccs).is_err(),
            "Verifier must reject tampered linearization proof"
        );
    }
}
