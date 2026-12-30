use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_32,
    BABYBEAR_POSEIDON2_RC_32_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_32_INTERNAL, BabyBear, GenericPoseidon2LinearLayersBabyBear,
    default_babybear_poseidon2_32,
};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;

pub const MERKLE_DEPTH: usize = 20;
pub const WIDTH: usize = 32;
pub const DIGEST_ELEMS: usize = 9;
pub const HALF_FULL: usize = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS; // 4
pub const PARTIAL: usize = BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_32; // 30
pub const TRACE_HEIGHT: usize = 256;

pub const DOMAIN_VOTE_KEY: u32 = 0x564b_4559; // "VKEY"
pub const DOMAIN_VOTE_LEAF: u32 = 0x564c_4541; // "VLEA"
pub const DOMAIN_NODE: u32 = 0x4e4f_4445; // "NODE"
pub const DOMAIN_VOTE_NULL: u32 = 0x564e_554c; // "VNUL"

pub type Digest = [BabyBear; DIGEST_ELEMS];

pub fn digest_to_u32_array(d: &Digest) -> [u32; DIGEST_ELEMS] {
    core::array::from_fn(|i| d[i].as_canonical_u32())
}

pub fn digest_from_u32_array(arr: &[u32; DIGEST_ELEMS]) -> Digest {
    core::array::from_fn(|i| BabyBear::from_u32(arr[i]))
}

pub fn bytes_to_digest(bytes: &[u8]) -> Digest {
    let hash = blake3::hash(bytes);
    let b = hash.as_bytes();
    core::array::from_fn(|i| {
        let mut acc = 0u32;
        for j in 0..4 {
            acc |= (b[(i * 3 + j) % 32] as u32) << (8 * j);
        }
        BabyBear::from_u32(acc & 0x0fff_ffff)
    })
}

pub fn scope_digest(version_id: &str) -> Digest {
    let scoped = format!("freedink-vote:{version_id}");
    bytes_to_digest(scoped.as_bytes())
}

pub fn hash_vote_inner(pk_hash: &Digest, opening: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_VOTE_KEY);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(pk_hash);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(opening);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_vote_leaf_from_inner(inner: &Digest, scope: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_VOTE_LEAF);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(inner);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(scope);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_vote_leaf(pk_hash: &Digest, opening: &Digest, scope: &Digest) -> Digest {
    let inner = hash_vote_inner(pk_hash, opening);
    hash_vote_leaf_from_inner(&inner, scope)
}

pub fn hash_merkle_node(left: &Digest, right: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_NODE);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(left);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(right);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_vote_nullifier(inner: &Digest, scope: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_VOTE_NULL);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(inner);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(scope);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub struct VoteMembershipWitness {
    pub pk_hash: Digest,
    pub opening: Digest,
    pub siblings: [Digest; MERKLE_DEPTH],
    pub leaf_index: u64,
    pub scope: Digest,
    pub root: Digest,
    pub nullifier: Digest,
}

impl VoteMembershipWitness {
    pub fn public_values(&self) -> Vec<BabyBear> {
        public_values_from_digests(&self.root, &self.scope, &self.nullifier, &self.pk_hash)
    }
}

pub fn public_values_from_digests(
    root: &Digest,
    scope: &Digest,
    nullifier: &Digest,
    pk_hash: &Digest,
) -> Vec<BabyBear> {
    let mut pis = Vec::with_capacity(4 * DIGEST_ELEMS);
    pis.extend_from_slice(root);
    pis.extend_from_slice(scope);
    pis.extend_from_slice(nullifier);
    pis.extend_from_slice(pk_hash);
    pis
}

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

#[repr(C)]
pub struct VoteMembershipRow<T> {
    // --- Columns read in `next` row (prefix 0..NEXT_ROW_COL_COUNT) ---
    pub is_leaf_a: T,
    pub is_leaf_b: T,
    pub is_merkle: T,
    pub is_null: T,
    pub is_pad: T,
    pub step: T,
    pub inner: [T; DIGEST_ELEMS],
    pub cur: [T; DIGEST_ELEMS],

    // --- Single-row columns (never read from `next`) ---
    pub is_last_merkle: T,
    pub merkle_cont: T,
    pub merkle_done: T,
    pub inv_step_diff: T,
    pub dir: T,
    pub pk_hash: [T; DIGEST_ELEMS],
    pub opening: [T; DIGEST_ELEMS],
    pub sibling: [T; DIGEST_ELEMS],

    // --- Poseidon2 width-32 permutation columns ---
    pub p2_inputs: [T; WIDTH],
    pub p2_begin: [FullRoundCols<T>; HALF_FULL],
    pub p2_partial: [PartialRoundCols<T>; PARTIAL],
    pub p2_partial_chk: [[T; WIDTH]; 3],
    pub p2_end: [FullRoundCols<T>; HALF_FULL],
}

pub const NEXT_ROW_COL_COUNT: usize = 6 + 2 * DIGEST_ELEMS; // 24 columns
pub const NUM_VOTE_AIR_COLS: usize = size_of::<VoteMembershipRow<u8>>();

impl<T> Borrow<VoteMembershipRow<T>> for [T] {
    fn borrow(&self) -> &VoteMembershipRow<T> {
        debug_assert_eq!(self.len(), NUM_VOTE_AIR_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to::<VoteMembershipRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &rows[0]
    }
}

impl<T> BorrowMut<VoteMembershipRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut VoteMembershipRow<T> {
        debug_assert_eq!(self.len(), NUM_VOTE_AIR_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to_mut::<VoteMembershipRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &mut rows[0]
    }
}

fn fill_poseidon2_row(
    row: &mut VoteMembershipRow<BabyBear>,
    inputs: [BabyBear; WIDTH],
) -> [BabyBear; WIDTH] {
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

pub fn generate_vote_trace(input: &VoteMembershipWitness) -> RowMajorMatrix<BabyBear> {
    let mut trace = RowMajorMatrix::new(
        BabyBear::zero_vec(TRACE_HEIGHT * NUM_VOTE_AIR_COLS),
        NUM_VOTE_AIR_COLS,
    );
    let (prefix, rows, suffix) =
        unsafe { trace.values.align_to_mut::<VoteMembershipRow<BabyBear>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == TRACE_HEIGHT);

    // Row 0: inner = H(DOMAIN_VOTE_KEY, pk_hash, opening)
    let mut key_in = [BabyBear::ZERO; WIDTH];
    key_in[0] = BabyBear::from_u32(DOMAIN_VOTE_KEY);
    key_in[1..1 + DIGEST_ELEMS].copy_from_slice(&input.pk_hash);
    key_in[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&input.opening);
    rows[0].is_leaf_a = BabyBear::ONE;
    rows[0].pk_hash = input.pk_hash;
    rows[0].opening = input.opening;
    let inner_out = fill_poseidon2_row(&mut rows[0], key_in);
    let inner: Digest = inner_out[..DIGEST_ELEMS].try_into().unwrap();

    // Row 1: leaf = H(DOMAIN_VOTE_LEAF, inner, scope)
    let mut leaf_in = [BabyBear::ZERO; WIDTH];
    leaf_in[0] = BabyBear::from_u32(DOMAIN_VOTE_LEAF);
    leaf_in[1..1 + DIGEST_ELEMS].copy_from_slice(&inner);
    leaf_in[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&input.scope);
    rows[1].is_leaf_b = BabyBear::ONE;
    rows[1].inner = inner;
    let leaf_out = fill_poseidon2_row(&mut rows[1], leaf_in);
    let mut cur: Digest = leaf_out[..DIGEST_ELEMS].try_into().unwrap();

    // Rows 2..=21: Merkle levels 0..20
    let target_step = BabyBear::from_u32(MERKLE_DEPTH as u32);
    for lvl in 0..MERKLE_DEPTH {
        let r = 2 + lvl;
        let step_val = BabyBear::from_u32((lvl + 1) as u32);
        let is_last = lvl + 1 == MERKLE_DEPTH;
        let is_right = ((input.leaf_index >> lvl) & 1) == 1;
        let sib = input.siblings[lvl];

        rows[r].is_merkle = BabyBear::ONE;
        rows[r].step = step_val;
        rows[r].inner = inner;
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

        let (left, right) = if is_right { (sib, cur) } else { (cur, sib) };
        let mut node_in = [BabyBear::ZERO; WIDTH];
        node_in[0] = BabyBear::from_u32(DOMAIN_NODE);
        node_in[1..1 + DIGEST_ELEMS].copy_from_slice(&left);
        node_in[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&right);
        let node_out = fill_poseidon2_row(&mut rows[r], node_in);
        cur = node_out[..DIGEST_ELEMS].try_into().unwrap();
    }

    // Row 22: Nullifier H(DOMAIN_VOTE_NULL, inner, scope) + Root check
    let null_row = 2 + MERKLE_DEPTH;
    rows[null_row].is_null = BabyBear::ONE;
    rows[null_row].inner = inner;
    rows[null_row].cur = cur;
    let mut null_in = [BabyBear::ZERO; WIDTH];
    null_in[0] = BabyBear::from_u32(DOMAIN_VOTE_NULL);
    null_in[1..1 + DIGEST_ELEMS].copy_from_slice(&inner);
    null_in[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(&input.scope);
    let _null_out = fill_poseidon2_row(&mut rows[null_row], null_in);

    // Rows 23..TRACE_HEIGHT: Padding rows
    let zero_in = [BabyBear::ZERO; WIDTH];
    for r in (null_row + 1)..TRACE_HEIGHT {
        rows[r].is_pad = BabyBear::ONE;
        rows[r].inner = inner;
        rows[r].cur = cur;
        let _ = fill_poseidon2_row(&mut rows[r], zero_in);
    }

    trace
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VoteMembershipAir;

impl BaseAir<BabyBear> for VoteMembershipAir {
    fn width(&self) -> usize {
        NUM_VOTE_AIR_COLS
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

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for VoteMembershipAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &VoteMembershipRow<AB::Var> = main.current_slice().borrow();
        let next: &VoteMembershipRow<AB::Var> = main.next_slice().borrow();

        let pis = builder.public_values().to_vec();
        let pub_root = &pis[0..DIGEST_ELEMS];
        let pub_scope = &pis[DIGEST_ELEMS..2 * DIGEST_ELEMS];
        let pub_null = &pis[2 * DIGEST_ELEMS..3 * DIGEST_ELEMS];
        let pub_pk_hash = &pis[3 * DIGEST_ELEMS..4 * DIGEST_ELEMS];

        // 1. Evaluate Poseidon2 Width-32 permutation on every row (degree <= 3)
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

        // 2. Booleanity & one-hot phase flags
        builder.assert_bool(local.is_leaf_a);
        builder.assert_bool(local.is_leaf_b);
        builder.assert_bool(local.is_merkle);
        builder.assert_bool(local.is_null);
        builder.assert_bool(local.is_pad);
        builder.assert_bool(local.is_last_merkle);
        builder.assert_bool(local.dir);
        builder.assert_one(
            local.is_leaf_a.into()
                + local.is_leaf_b.into()
                + local.is_merkle.into()
                + local.is_null.into()
                + local.is_pad.into(),
        );

        // 3. First row boundary: must start in leaf_a phase and bind pub_pk_hash
        {
            let mut first = builder.when_first_row();
            first.assert_one(local.is_leaf_a);
            first.assert_zero(local.is_leaf_b);
            first.assert_zero(local.is_merkle);
            first.assert_zero(local.is_null);
            first.assert_zero(local.is_pad);
            first.assert_zero(local.step);
            for i in 0..DIGEST_ELEMS {
                first.assert_eq(local.pk_hash[i], pub_pk_hash[i]);
            }
        }

        // 4. Last row boundary: must reach pad phase
        builder.when_last_row().assert_one(local.is_pad);

        // 5. Phase state machine transitions
        let target_step = AB::Expr::from_u32(MERKLE_DEPTH as u32);
        let step_diff = local.step.into() - target_step;
        let not_last = AB::Expr::ONE - local.is_last_merkle.into();
        builder.assert_eq(local.merkle_cont, local.is_merkle.into() * not_last);
        builder.assert_eq(
            local.merkle_done,
            local.is_merkle.into() * local.is_last_merkle.into(),
        );
        builder.assert_zero(local.merkle_done.into() * step_diff.clone());
        builder.assert_zero(
            local.merkle_cont.into() * (step_diff * local.inv_step_diff.into() - AB::Expr::ONE),
        );

        {
            let mut tr = builder.when_transition();
            tr.assert_zero(next.is_leaf_a);

            // is_leaf_a -> is_leaf_b, next.inner = state[0..9]
            tr.when(local.is_leaf_a).assert_one(next.is_leaf_b);
            tr.when(local.is_leaf_a).assert_zero(next.is_merkle);
            tr.when(local.is_leaf_a).assert_zero(next.is_null);
            tr.when(local.is_leaf_a).assert_zero(next.is_pad);
            for i in 0..DIGEST_ELEMS {
                tr.assert_zero(
                    local.is_leaf_a.into() * (next.inner[i].into() - state[i].clone()),
                );
            }

            // is_leaf_b -> is_merkle (step = 1)
            tr.when(local.is_leaf_b).assert_zero(next.is_leaf_b);
            tr.when(local.is_leaf_b).assert_one(next.is_merkle);
            tr.when(local.is_leaf_b).assert_zero(next.is_null);
            tr.when(local.is_leaf_b).assert_zero(next.is_pad);
            tr.when(local.is_leaf_b).assert_one(next.step);

            // is_merkle & not last -> is_merkle (step + 1)
            tr.when(local.merkle_cont).assert_zero(next.is_leaf_b);
            tr.when(local.merkle_cont).assert_one(next.is_merkle);
            tr.when(local.merkle_cont).assert_zero(next.is_null);
            tr.when(local.merkle_cont).assert_zero(next.is_pad);
            tr.when(local.merkle_cont)
                .assert_eq(next.step, local.step.into() + AB::Expr::ONE);

            // is_merkle & last -> is_null
            tr.when(local.merkle_done).assert_zero(next.is_leaf_b);
            tr.when(local.merkle_done).assert_zero(next.is_merkle);
            tr.when(local.merkle_done).assert_one(next.is_null);
            tr.when(local.merkle_done).assert_zero(next.is_pad);

            // is_null or is_pad -> is_pad
            let to_pad = local.is_null.into() + local.is_pad.into();
            tr.assert_zero(to_pad.clone() * next.is_leaf_b.into());
            tr.assert_zero(to_pad.clone() * next.is_merkle.into());
            tr.assert_zero(to_pad.clone() * next.is_null.into());
            tr.assert_zero(to_pad * (next.is_pad.into() - AB::Expr::ONE));

            // Carry `inner` unchanged from row 1 onward (i.e. whenever not in `is_leaf_a`)
            let carry_inner = AB::Expr::ONE - local.is_leaf_a.into();
            for i in 0..DIGEST_ELEMS {
                tr.assert_zero(
                    carry_inner.clone() * (next.inner[i].into() - local.inner[i].into()),
                );
            }

            // Chain hash output into `next.cur` after `is_leaf_b` and each `is_merkle` row
            let active_chain = local.is_leaf_b.into() + local.is_merkle.into();
            for i in 0..DIGEST_ELEMS {
                tr.assert_zero(active_chain.clone() * (next.cur[i].into() - state[i].clone()));
            }
        }

        // 6. Phase-specific input and output constraints
        // Row 0 (is_leaf_a): p2_inputs = [DOMAIN_VOTE_KEY, pk_hash[0..9], opening[0..9], 0..0]
        {
            let mut when_a = builder.when(local.is_leaf_a);
            when_a.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_VOTE_KEY));
            for i in 0..DIGEST_ELEMS {
                when_a.assert_eq(local.p2_inputs[1 + i], local.pk_hash[i]);
                when_a.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS + i], local.opening[i]);
            }
            for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
                when_a.assert_zero(local.p2_inputs[i]);
            }
        }

        // Row 1 (is_leaf_b): p2_inputs = [DOMAIN_VOTE_LEAF, inner[0..9], pub_scope[0..9], 0..0]
        {
            let mut when_b = builder.when(local.is_leaf_b);
            when_b.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_VOTE_LEAF));
            for i in 0..DIGEST_ELEMS {
                when_b.assert_eq(local.p2_inputs[1 + i], local.inner[i]);
                when_b.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS + i], pub_scope[i]);
            }
            for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
                when_b.assert_zero(local.p2_inputs[i]);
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
        // - p2_inputs = [DOMAIN_VOTE_NULL, inner[0..9], pub_scope[0..9], 0..0]
        // - state[0..9] == pub_null
        {
            let mut when_null = builder.when(local.is_null);
            when_null.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_VOTE_NULL));
            for i in 0..DIGEST_ELEMS {
                when_null.assert_eq(local.cur[i], pub_root[i]);
                when_null.assert_eq(local.p2_inputs[1 + i], local.inner[i]);
                when_null.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS + i], pub_scope[i]);
                when_null.assert_eq(state[i].clone(), pub_null[i]);
            }
            for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
                when_null.assert_zero(local.p2_inputs[i]);
            }
        }
    }
}
