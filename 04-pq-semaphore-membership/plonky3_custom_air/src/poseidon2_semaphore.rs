use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_32,
    BABYBEAR_POSEIDON2_RC_32_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_32_INTERNAL, BabyBear, GenericPoseidon2LinearLayersBabyBear,
    default_babybear_poseidon2_32,
};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;

pub const MERKLE_DEPTH: usize = 20;
/// Width-32 BabyBear Poseidon2 permutation:
/// - 9-element digests = 279 bits (> 256 bits)
/// - 13-element capacity on 2-to-1 / nullifier calls = 403 bits -> ~2^134 quantum sponge bound
/// - 22-element capacity on leaf commitment calls = 682 bits -> ~2^227 quantum sponge bound
/// - Official Grain-LFSR constants: RF = 8 (4+4 full rounds), RP = 30 partial rounds.
pub const WIDTH: usize = 32;
pub const DIGEST_ELEMS: usize = 9;
pub const HALF_FULL: usize = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS; // 4
pub const PARTIAL: usize = BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_32; // 30
/// Trace height N = 256 satisfies HidingFriPcs hiding budget:
/// 2 * (56 queries + 5 ext_deg * 2 opening_pts) = 132 <= 256.
pub const TRACE_HEIGHT: usize = 256;

pub const DOMAIN_MEMBER: u32 = 0x4d45_4d42; // "MEMB"
pub const DOMAIN_NODE: u32 = 0x4e4f_4445; // "NODE"
pub const DOMAIN_NULL: u32 = 0x4e55_4c4c; // "NULL"

pub type Digest = [BabyBear; DIGEST_ELEMS];

pub fn poseidon2_hash_leaf(sk: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_MEMBER);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(sk);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn poseidon2_hash_node(left: &Digest, right: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_NODE);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(left);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(right);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn poseidon2_hash_nullifier(sk: &Digest, scope: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_NULL);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(sk);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(scope);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn bytes_to_digest(bytes: &[u8]) -> Digest {
    let hash = blake3::hash(bytes);
    let b = hash.as_bytes();
    // Map 32 bytes cleanly into 9 BabyBear elements (each 28-bit slice < 2^31 - 2^27 + 1)
    core::array::from_fn(|i| {
        let mut acc = 0u32;
        for j in 0..4 {
            acc |= (b[(i * 3 + j) % 32] as u32) << (8 * j);
        }
        BabyBear::from_u32(acc & 0x0fff_ffff)
    })
}

pub struct Poseidon2WitnessInput {
    pub sk: Digest,
    pub siblings: [Digest; MERKLE_DEPTH],
    pub leaf_index: u64,
    pub scope: Digest,
    pub signal: Digest,
    pub root: Digest,
    pub nullifier: Digest,
}

impl Poseidon2WitnessInput {
    pub fn build_valid(sk: Digest, scope: Digest, signal: Digest, leaf_index: u64) -> Self {
        let mut siblings = [[BabyBear::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            *sib = bytes_to_digest(format!("p2-sibling-{lvl}").as_bytes());
        }
        let mut cur = poseidon2_hash_leaf(&sk);
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                poseidon2_hash_node(sib, &cur)
            } else {
                poseidon2_hash_node(&cur, sib)
            };
        }
        let nullifier = poseidon2_hash_nullifier(&sk, &scope);
        Self {
            sk,
            siblings,
            leaf_index,
            scope,
            signal,
            root: cur,
            nullifier,
        }
    }

    pub fn public_values(&self) -> Vec<BabyBear> {
        let mut pis = Vec::with_capacity(4 * DIGEST_ELEMS);
        pis.extend_from_slice(&self.root);
        pis.extend_from_slice(&self.scope);
        pis.extend_from_slice(&self.nullifier);
        pis.extend_from_slice(&self.signal);
        pis
    }
}

/// Full-round columns with degree-3 S-box decomposition for x^7:
/// `x3 = x^3`, `post = linear(x3 * x3 * x)` (or post-sbox stored before linear).
/// Storing `x3` and `post_sbox` keeps every constraint degree <= 3.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FullRoundCols<T> {
    pub x3: [T; WIDTH],
    pub post_sbox: [T; WIDTH],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PartialRoundCols<T> {
    pub x3: T,
    pub post_sbox: T,
}

/// Row layout for the depth-20 Wide Poseidon2-32 Semaphore AIR.
/// Columns read at `next` row are placed FIRST so `main_next_row_columns()` is a small prefix.
#[repr(C)]
pub struct Poseidon2SemaphoreRow<T> {
    // --- Columns read in `next` row (prefix 0..NEXT_ROW_COL_COUNT) ---
    pub is_leaf: T,
    pub is_merkle: T,
    pub is_null: T,
    pub is_pad: T,
    pub step: T,
    pub sk: [T; DIGEST_ELEMS],
    pub cur: [T; DIGEST_ELEMS],

    // --- Single-row columns (never read from `next`) ---
    pub is_last_merkle: T,
    pub merkle_cont: T,
    pub merkle_done: T,
    pub inv_step_diff: T,
    pub dir: T,
    pub sibling: [T; DIGEST_ELEMS],
    pub signal: [T; DIGEST_ELEMS],

    // --- Poseidon2 width-32 permutation columns ---
    pub p2_inputs: [T; WIDTH],
    pub p2_begin: [FullRoundCols<T>; HALF_FULL],
    pub p2_partial: [PartialRoundCols<T>; PARTIAL],
    /// State checkpoints after partial rounds 7, 15, 22 to bound symbolic expression depth <= 8.
    pub p2_partial_chk: [[T; WIDTH]; 3],
    pub p2_end: [FullRoundCols<T>; HALF_FULL],
}

pub const NEXT_ROW_COL_COUNT: usize = 5 + 2 * DIGEST_ELEMS; // 23 columns
pub const NUM_POSEIDON2_SEMAPHORE_COLS: usize = size_of::<Poseidon2SemaphoreRow<u8>>();

impl<T> Borrow<Poseidon2SemaphoreRow<T>> for [T] {
    fn borrow(&self) -> &Poseidon2SemaphoreRow<T> {
        debug_assert_eq!(self.len(), NUM_POSEIDON2_SEMAPHORE_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to::<Poseidon2SemaphoreRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &rows[0]
    }
}

impl<T> BorrowMut<Poseidon2SemaphoreRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut Poseidon2SemaphoreRow<T> {
        debug_assert_eq!(self.len(), NUM_POSEIDON2_SEMAPHORE_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to_mut::<Poseidon2SemaphoreRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &mut rows[0]
    }
}

fn fill_poseidon2_row(row: &mut Poseidon2SemaphoreRow<BabyBear>, inputs: [BabyBear; WIDTH]) -> [BabyBear; WIDTH] {
    row.p2_inputs = inputs;
    let mut state = inputs;
    GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);

    for r in 0..HALF_FULL {
        for i in 0..WIDTH {
            let x = state[i] + BABYBEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL[r][i];
            let x2 = x * x;
            let x3 = x2 * x;
            let x7 = x3 * x3 * x;
            row.p2_begin[r].x3[i] = x3;
            row.p2_begin[r].post_sbox[i] = x7;
            state[i] = x7;
        }
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
    }

    for r in 0..PARTIAL {
        let x = state[0] + BABYBEAR_POSEIDON2_RC_32_INTERNAL[r];
        let x2 = x * x;
        let x3 = x2 * x;
        let x7 = x3 * x3 * x;
        row.p2_partial[r].x3 = x3;
        row.p2_partial[r].post_sbox = x7;
        state[0] = x7;
        GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(&mut state);
        match r {
            7 => row.p2_partial_chk[0] = state,
            15 => row.p2_partial_chk[1] = state,
            22 => row.p2_partial_chk[2] = state,
            _ => {}
        }
    }

    for r in 0..HALF_FULL {
        for i in 0..WIDTH {
            let x = state[i] + BABYBEAR_POSEIDON2_RC_32_EXTERNAL_FINAL[r][i];
            let x2 = x * x;
            let x3 = x2 * x;
            let x7 = x3 * x3 * x;
            row.p2_end[r].x3[i] = x3;
            row.p2_end[r].post_sbox[i] = x7;
            state[i] = x7;
        }
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
    }

    state
}

pub fn generate_poseidon2_trace(input: &Poseidon2WitnessInput) -> RowMajorMatrix<BabyBear> {
    let mut trace = RowMajorMatrix::new(
        BabyBear::zero_vec(TRACE_HEIGHT * NUM_POSEIDON2_SEMAPHORE_COLS),
        NUM_POSEIDON2_SEMAPHORE_COLS,
    );
    let (prefix, rows, suffix) =
        unsafe { trace.values.align_to_mut::<Poseidon2SemaphoreRow<BabyBear>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == TRACE_HEIGHT);

    // Row 0: Leaf hash H(DOMAIN_MEMBER, sk)
    let mut leaf_in = [BabyBear::ZERO; WIDTH];
    leaf_in[0] = BabyBear::from_u32(DOMAIN_MEMBER);
    leaf_in[1..1 + DIGEST_ELEMS].copy_from_slice(&input.sk);
    rows[0].is_leaf = BabyBear::ONE;
    rows[0].sk = input.sk;
    rows[0].signal = input.signal;
    let leaf_out = fill_poseidon2_row(&mut rows[0], leaf_in);
    let mut cur: Digest = leaf_out[..DIGEST_ELEMS].try_into().unwrap();

    // Rows 1..=20: Merkle levels 0..20
    let target_step = BabyBear::from_u32(MERKLE_DEPTH as u32);
    for lvl in 0..MERKLE_DEPTH {
        let r = 1 + lvl;
        let step_val = BabyBear::from_u32((lvl + 1) as u32);
        let is_last = lvl + 1 == MERKLE_DEPTH;
        let is_right = ((input.leaf_index >> lvl) & 1) == 1;
        let sib = input.siblings[lvl];

        rows[r].is_merkle = BabyBear::ONE;
        rows[r].step = step_val;
        rows[r].sk = input.sk;
        rows[r].cur = cur;
        rows[r].is_last_merkle = if is_last { BabyBear::ONE } else { BabyBear::ZERO };
        rows[r].merkle_cont = if is_last { BabyBear::ZERO } else { BabyBear::ONE };
        rows[r].merkle_done = if is_last { BabyBear::ONE } else { BabyBear::ZERO };
        rows[r].inv_step_diff = if is_last {
            BabyBear::ZERO
        } else {
            (step_val - target_step).inverse()
        };
        rows[r].dir = if is_right { BabyBear::ONE } else { BabyBear::ZERO };
        rows[r].sibling = sib;
        rows[r].signal = input.signal;

        let (left, right) = if is_right { (sib, cur) } else { (cur, sib) };
        let mut node_in = [BabyBear::ZERO; WIDTH];
        node_in[0] = BabyBear::from_u32(DOMAIN_NODE);
        node_in[1..1 + DIGEST_ELEMS].copy_from_slice(&left);
        node_in[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&right);
        let node_out = fill_poseidon2_row(&mut rows[r], node_in);
        cur = node_out[..DIGEST_ELEMS].try_into().unwrap();
    }

    // Row 21: Nullifier hash H(DOMAIN_NULL, sk, scope) + Merkle root check
    let null_row = 1 + MERKLE_DEPTH;
    rows[null_row].is_null = BabyBear::ONE;
    rows[null_row].sk = input.sk;
    rows[null_row].cur = cur;
    rows[null_row].signal = input.signal;
    let mut null_in = [BabyBear::ZERO; WIDTH];
    null_in[0] = BabyBear::from_u32(DOMAIN_NULL);
    null_in[1..1 + DIGEST_ELEMS].copy_from_slice(&input.sk);
    null_in[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&input.scope);
    let _null_out = fill_poseidon2_row(&mut rows[null_row], null_in);

    // Rows 22..TRACE_HEIGHT: Padding rows (valid dummy Poseidon2 evaluations)
    let zero_in = [BabyBear::ZERO; WIDTH];
    for r in (null_row + 1)..TRACE_HEIGHT {
        rows[r].is_pad = BabyBear::ONE;
        rows[r].sk = input.sk;
        rows[r].cur = cur;
        rows[r].signal = input.signal;
        let _ = fill_poseidon2_row(&mut rows[r], zero_in);
    }

    trace
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Poseidon2SemaphoreAir;

impl BaseAir<BabyBear> for Poseidon2SemaphoreAir {
    fn width(&self) -> usize {
        NUM_POSEIDON2_SEMAPHORE_COLS
    }

    fn num_public_values(&self) -> usize {
        4 * DIGEST_ELEMS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..NEXT_ROW_COL_COUNT).collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for Poseidon2SemaphoreAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &Poseidon2SemaphoreRow<AB::Var> = main.current_slice().borrow();
        let next: &Poseidon2SemaphoreRow<AB::Var> = main.next_slice().borrow();

        let pis = builder.public_values().to_vec();
        let pub_root = &pis[0..DIGEST_ELEMS];
        let pub_scope = &pis[DIGEST_ELEMS..2 * DIGEST_ELEMS];
        let pub_null = &pis[2 * DIGEST_ELEMS..3 * DIGEST_ELEMS];
        let pub_signal = &pis[3 * DIGEST_ELEMS..4 * DIGEST_ELEMS];

        // 1. Evaluate Poseidon2 Width-32 permutation on every row (max degree 3)
        let mut state: [AB::Expr; WIDTH] = core::array::from_fn(|i| local.p2_inputs[i].into());
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);

        for r in 0..HALF_FULL {
            for i in 0..WIDTH {
                let x = state[i].clone() + BABYBEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL[r][i];
                let x3: AB::Expr = local.p2_begin[r].x3[i].into();
                let post: AB::Expr = local.p2_begin[r].post_sbox[i].into();
                builder.assert_eq(x3.clone(), x.clone() * x.clone() * x.clone());
                builder.assert_eq(post.clone(), x3.clone() * x3 * x);
                state[i] = post;
            }
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        }

        for r in 0..PARTIAL {
            let x = state[0].clone() + BABYBEAR_POSEIDON2_RC_32_INTERNAL[r];
            let x3: AB::Expr = local.p2_partial[r].x3.into();
            let post: AB::Expr = local.p2_partial[r].post_sbox.into();
            builder.assert_eq(x3.clone(), x.clone() * x.clone() * x.clone());
            builder.assert_eq(post.clone(), x3.clone() * x3 * x);
            state[0] = post;
            GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(&mut state);
            let chk_idx = match r {
                7 => Some(0),
                15 => Some(1),
                22 => Some(2),
                _ => None,
            };
            if let Some(ci) = chk_idx {
                for i in 0..WIDTH {
                    let c: AB::Expr = local.p2_partial_chk[ci][i].into();
                    builder.assert_eq(c.clone(), state[i].clone());
                    state[i] = c;
                }
            }
        }

        for r in 0..HALF_FULL {
            for i in 0..WIDTH {
                let x = state[i].clone() + BABYBEAR_POSEIDON2_RC_32_EXTERNAL_FINAL[r][i];
                let x3: AB::Expr = local.p2_end[r].x3[i].into();
                let post: AB::Expr = local.p2_end[r].post_sbox[i].into();
                builder.assert_eq(x3.clone(), x.clone() * x.clone() * x.clone());
                builder.assert_eq(post.clone(), x3.clone() * x3 * x);
                state[i] = post;
            }
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        }
        // `state[0..DIGEST_ELEMS]` is now the exact Poseidon2-32 output for this row.

        // 2. Booleanity & one-hot phase flags
        builder.assert_bool(local.is_leaf);
        builder.assert_bool(local.is_merkle);
        builder.assert_bool(local.is_null);
        builder.assert_bool(local.is_pad);
        builder.assert_bool(local.is_last_merkle);
        builder.assert_bool(local.dir);
        builder.assert_one(
            local.is_leaf.into()
                + local.is_merkle.into()
                + local.is_null.into()
                + local.is_pad.into(),
        );

        // 3. First row boundary: must start in leaf phase and bind public signal
        {
            let mut first = builder.when_first_row();
            first.assert_one(local.is_leaf);
            first.assert_zero(local.is_merkle);
            first.assert_zero(local.is_null);
            first.assert_zero(local.is_pad);
            first.assert_zero(local.step);
            for i in 0..DIGEST_ELEMS {
                first.assert_eq(local.signal[i], pub_signal[i]);
            }
        }

        // 4. Last row boundary: must have reached pad phase (forces full leaf -> 20 merkle -> null)
        builder.when_last_row().assert_one(local.is_pad);

        // 5. Phase state machine transitions (all constraints strictly degree <= 3)
        let target_step = AB::Expr::from_u32(MERKLE_DEPTH as u32);
        let step_diff = local.step.into() - target_step;
        let not_last = AB::Expr::ONE - local.is_last_merkle.into();
        builder.assert_eq(local.merkle_cont, local.is_merkle.into() * not_last);
        builder.assert_eq(local.merkle_done, local.is_merkle.into() * local.is_last_merkle.into());
        // When in Merkle phase: is_last_merkle == 1 iff step == MERKLE_DEPTH
        builder.assert_zero(local.merkle_done.into() * step_diff.clone());
        builder.assert_zero(
            local.merkle_cont.into() * (step_diff * local.inv_step_diff.into() - AB::Expr::ONE),
        );

        {
            let mut tr = builder.when_transition();
            // `is_leaf` is strictly row 0
            tr.assert_zero(next.is_leaf);

            // From `is_leaf` -> `is_merkle` with step = 1
            tr.when(local.is_leaf).assert_one(next.is_merkle);
            tr.when(local.is_leaf).assert_zero(next.is_null);
            tr.when(local.is_leaf).assert_zero(next.is_pad);
            tr.when(local.is_leaf).assert_one(next.step);

            // From `is_merkle` & not last -> stay `is_merkle`, step + 1
            tr.when(local.merkle_cont).assert_one(next.is_merkle);
            tr.when(local.merkle_cont).assert_zero(next.is_null);
            tr.when(local.merkle_cont).assert_zero(next.is_pad);
            tr.when(local.merkle_cont)
                .assert_eq(next.step, local.step.into() + AB::Expr::ONE);

            // From `is_merkle` & last -> `is_null`
            tr.when(local.merkle_done).assert_zero(next.is_merkle);
            tr.when(local.merkle_done).assert_one(next.is_null);
            tr.when(local.merkle_done).assert_zero(next.is_pad);

            // From `is_null` or `is_pad` -> `is_pad`
            let to_pad = local.is_null.into() + local.is_pad.into();
            tr.assert_zero(to_pad.clone() * next.is_merkle.into());
            tr.assert_zero(to_pad.clone() * next.is_null.into());
            tr.assert_zero(to_pad * (next.is_pad.into() - AB::Expr::ONE));

            // Carry secret key `sk` unchanged across all rows
            for i in 0..DIGEST_ELEMS {
                tr.assert_eq(next.sk[i], local.sk[i]);
            }

            // Chain hash output into `next.cur` after leaf and each Merkle row
            let active_chain = local.is_leaf.into() + local.is_merkle.into();
            for i in 0..DIGEST_ELEMS {
                tr.assert_zero(active_chain.clone() * (next.cur[i].into() - state[i].clone()));
            }
        }

        // 6. Phase-specific input and output constraints
        // Leaf row: p2_inputs = [DOMAIN_MEMBER, sk[0..9], 0..0]
        {
            let mut when_leaf = builder.when(local.is_leaf);
            when_leaf.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_MEMBER));
            for i in 0..DIGEST_ELEMS {
                when_leaf.assert_eq(local.p2_inputs[1 + i], local.sk[i]);
            }
            for i in (1 + DIGEST_ELEMS)..WIDTH {
                when_leaf.assert_zero(local.p2_inputs[i]);
            }
        }

        // Merkle rows: p2_inputs = [DOMAIN_NODE, left[0..9], right[0..9], 0..0]
        {
            let dir: AB::Expr = local.dir.into();
            let mut when_merkle = builder.when(local.is_merkle);
            when_merkle.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_NODE));
            for i in 0..DIGEST_ELEMS {
                let cur_i: AB::Expr = local.cur[i].into();
                let sib_i: AB::Expr = local.sibling[i].into();
                let left_i = cur_i.clone() + dir.clone() * (sib_i.clone() - cur_i.clone());
                let right_i = sib_i.clone() + dir.clone() * (cur_i - sib_i);
                when_merkle.assert_eq(local.p2_inputs[1 + i], left_i);
                when_merkle.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS + i], right_i);
            }
            for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
                when_merkle.assert_zero(local.p2_inputs[i]);
            }
        }

        // Nullifier row:
        // - local.cur == pub_root
        // - p2_inputs = [DOMAIN_NULL, sk[0..9], pub_scope[0..9], 0..0]
        // - state[0..9] == pub_null
        {
            let mut when_null = builder.when(local.is_null);
            when_null.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_NULL));
            for i in 0..DIGEST_ELEMS {
                when_null.assert_eq(local.cur[i], pub_root[i]);
                when_null.assert_eq(local.p2_inputs[1 + i], local.sk[i]);
                when_null.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS + i], pub_scope[i]);
                when_null.assert_eq(state[i].clone(), pub_null[i]);
            }
            for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
                when_null.assert_zero(local.p2_inputs[i]);
            }
        }
    }
}
