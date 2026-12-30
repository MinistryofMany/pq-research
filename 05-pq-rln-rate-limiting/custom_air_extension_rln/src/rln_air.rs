use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_32,
    BABYBEAR_POSEIDON2_RC_32_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_32_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_32_INTERNAL, BabyBear, GenericPoseidon2LinearLayersBabyBear,
    default_babybear_poseidon2_32,
};
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;

pub const MERKLE_DEPTH: usize = 20;
/// Width-32 BabyBear Poseidon2 permutation:
/// - 9-element digests = 278.2 bits (> 256 bits)
/// - 13-element capacity on 2-to-1 / slope calls = 401.8 bits -> ~2^134 quantum sponge bound
/// - Official Grain-LFSR constants: RF = 8 (4+4 full rounds), RP = 30 partial rounds.
pub const WIDTH: usize = 32;
pub const DIGEST_ELEMS: usize = 9;
/// Degree-8 binomial extension field K = F_p[u] / (u^8 - 11) over BabyBear:
/// - |K| = (2^31 - 2^27 + 1)^8 ~= 2^247.26 (single true finite field, zero divisors impossible)
/// - Exact irreducible polynomial: u^8 - W with W = 11 (matches Plonky3 BinomialExtensionField<BabyBear, 8>)
pub const EXT_DEGREE: usize = 8;
pub const EXT_W: u32 = 11;
/// 16-bit quota range bound: enforces 0 <= messageId < userMessageLimit <= 65535 without wraparound.
pub const QUOTA_BITS: usize = 16;

pub const HALF_FULL: usize = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS; // 4
pub const PARTIAL: usize = BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_32; // 30
/// Trace height N = 256 satisfies HidingFriPcs hiding budget:
/// 2 * (57 queries + 5 ext_deg * 2 opening_pts) = 134 <= 256.
pub const TRACE_HEIGHT: usize = 256;

pub const DOMAIN_ID: u32 = 0x524c_4e49; // "RLNI" (identity commitment)
pub const DOMAIN_RATE: u32 = 0x524c_4e52; // "RLNR" (rate commitment)
pub const DOMAIN_NODE: u32 = 0x524c_4e4d; // "RLNM" (merkle node)
pub const DOMAIN_A1: u32 = 0x524c_4e41; // "RLNA" (Shamir slope a1)
pub const DOMAIN_NULL: u32 = 0x524c_4e4e; // "RLNN" (internal nullifier)

pub type Digest = [BabyBear; DIGEST_ELEMS];
/// Canonical basis representation of an element of K = F_p[u] / (u^8 - 11).
pub type ExtElem = [BabyBear; EXT_DEGREE];
/// Plonky3 native degree-8 binomial extension field K = F_p[u] / (u^8 - 11).
pub type ShamirField = BinomialExtensionField<BabyBear, EXT_DEGREE>;

pub const NUM_PUBLIC_VALUES: usize = 3 * DIGEST_ELEMS + 2 * EXT_DEGREE; // 43

#[inline]
pub fn to_shamir_field(e: &ExtElem) -> ShamirField {
    ShamirField::from_basis_coefficients_slice(e).expect("EXT_DEGREE == 8")
}

#[inline]
pub fn from_shamir_field(e: ShamirField) -> ExtElem {
    e.as_basis_coefficients_slice()
        .try_into()
        .expect("EXT_DEGREE == 8")
}

/// Explicit multiplication in K = F_p[u] / (u^8 - 11):
///   c_k = sum_{i=0..=k} a_i * b_{k-i} + 11 * sum_{i=k+1..8} a_i * b_{8+k-i}
pub fn ext_mul_native(a: &ExtElem, b: &ExtElem) -> ExtElem {
    let w = BabyBear::from_u32(EXT_W);
    core::array::from_fn(|k| {
        let mut acc = BabyBear::ZERO;
        for i in 0..=k {
            acc += a[i] * b[k - i];
        }
        let mut wrap = BabyBear::ZERO;
        for i in (k + 1)..EXT_DEGREE {
            wrap += a[i] * b[EXT_DEGREE + k - i];
        }
        acc + w * wrap
    })
}

pub fn ext_add_native(a: &ExtElem, b: &ExtElem) -> ExtElem {
    core::array::from_fn(|i| a[i] + b[i])
}

pub fn ext_is_zero(a: &ExtElem) -> bool {
    a.iter().all(|c| c.is_zero())
}

pub fn ext_inv_native(a: &ExtElem) -> Option<ExtElem> {
    if ext_is_zero(a) {
        return None;
    }
    Some(from_shamir_field(to_shamir_field(a).inverse()))
}

/// Discreetly server Shamir slashing recovery over K = F_p[u] / (u^8 - 11):
///   s_recovered = y1 - x1 * (y2 - y1) * (x2 - x1)^{-1}
pub fn slash_recover_secret(
    x1: &ExtElem,
    y1: &ExtElem,
    x2: &ExtElem,
    y2: &ExtElem,
) -> Result<ExtElem, &'static str> {
    let x1_k = to_shamir_field(x1);
    let y1_k = to_shamir_field(y1);
    let x2_k = to_shamir_field(x2);
    let y2_k = to_shamir_field(y2);
    let dx = x2_k - x1_k;
    if dx.is_zero() {
        return Err("duplicate x: replay, not a slashing collision");
    }
    let slope = (y2_k - y1_k) * dx.inverse();
    let s_recovered = y1_k - x1_k * slope;
    Ok(from_shamir_field(s_recovered))
}

pub fn hash_identity_commitment(s: &ExtElem) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_ID);
    state[1..1 + EXT_DEGREE].copy_from_slice(s);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_rate_commitment(id_comm: &Digest, user_message_limit: u16) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_RATE);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(id_comm);
    state[1 + DIGEST_ELEMS] = BabyBear::from_u32(user_message_limit as u32);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_node(left: &Digest, right: &Digest) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_NODE);
    state[1..1 + DIGEST_ELEMS].copy_from_slice(left);
    state[1 + DIGEST_ELEMS..1 + 2 * DIGEST_ELEMS].copy_from_slice(right);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
}

pub fn hash_slope_a1(s: &ExtElem, external_nullifier: &Digest, message_id: u16) -> ExtElem {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_A1);
    state[1..1 + EXT_DEGREE].copy_from_slice(s);
    state[1 + EXT_DEGREE..1 + EXT_DEGREE + DIGEST_ELEMS].copy_from_slice(external_nullifier);
    state[1 + EXT_DEGREE + DIGEST_ELEMS] = BabyBear::from_u32(message_id as u32);
    perm.permute_mut(&mut state);
    state[..EXT_DEGREE].try_into().unwrap()
}

pub fn hash_nullifier(a1: &ExtElem) -> Digest {
    let perm = default_babybear_poseidon2_32();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[0] = BabyBear::from_u32(DOMAIN_NULL);
    state[1..1 + EXT_DEGREE].copy_from_slice(a1);
    perm.permute_mut(&mut state);
    state[..DIGEST_ELEMS].try_into().unwrap()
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

/// Map arbitrary signal bytes into K \ {0} (explicitly rejects/remaps zero).
pub fn bytes_to_nonzero_ext(bytes: &[u8]) -> ExtElem {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ministry-rln-signal-k8:");
    hasher.update(bytes);
    let b = hasher.finalize();
    let b = b.as_bytes();
    let mut elem: ExtElem = core::array::from_fn(|i| {
        let mut acc = 0u32;
        for j in 0..4 {
            acc |= (b[(i * 4 + j) % 32] as u32) << (8 * j);
        }
        BabyBear::from_u32(acc & 0x3fff_ffff)
    });
    if ext_is_zero(&elem) {
        elem[0] = BabyBear::ONE;
    }
    elem
}

#[derive(Clone, Debug)]
pub struct RlnWitnessInput {
    pub s: ExtElem,
    pub user_message_limit: u16,
    pub message_id: u16,
    pub siblings: [Digest; MERKLE_DEPTH],
    pub leaf_index: u64,
    pub external_nullifier: Digest,
    pub x: ExtElem,
    pub root: Digest,
    pub nullifier: Digest,
    pub y: ExtElem,
    pub rate_commitment: Digest,
}

impl RlnWitnessInput {
    pub fn build_valid(
        s: ExtElem,
        user_message_limit: u16,
        message_id: u16,
        external_nullifier: Digest,
        x: ExtElem,
        leaf_index: u64,
    ) -> Result<Self, &'static str> {
        if message_id >= user_message_limit {
            return Err("quota violation: message_id >= user_message_limit");
        }
        if ext_is_zero(&x) {
            return Err("invalid signal: x == 0 in K");
        }
        let mut siblings = [[BabyBear::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            *sib = bytes_to_digest(format!("rln-p2-sibling-{lvl}").as_bytes());
        }
        let id_comm = hash_identity_commitment(&s);
        let rate_commitment = hash_rate_commitment(&id_comm, user_message_limit);
        let mut cur = rate_commitment;
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                hash_node(sib, &cur)
            } else {
                hash_node(&cur, sib)
            };
        }
        let a1 = hash_slope_a1(&s, &external_nullifier, message_id);
        let nullifier = hash_nullifier(&a1);
        let y = ext_add_native(&s, &ext_mul_native(&a1, &x));
        Ok(Self {
            s,
            user_message_limit,
            message_id,
            siblings,
            leaf_index,
            external_nullifier,
            x,
            root: cur,
            nullifier,
            y,
            rate_commitment,
        })
    }

    /// Construct a raw witness bypassing precondition checks (strictly for negative testing).
    pub fn build_unchecked(
        s: ExtElem,
        user_message_limit: u16,
        message_id: u16,
        external_nullifier: Digest,
        x: ExtElem,
        leaf_index: u64,
    ) -> Self {
        let mut siblings = [[BabyBear::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            *sib = bytes_to_digest(format!("rln-p2-sibling-{lvl}").as_bytes());
        }
        let id_comm = hash_identity_commitment(&s);
        let rate_commitment = hash_rate_commitment(&id_comm, user_message_limit);
        let mut cur = rate_commitment;
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                hash_node(sib, &cur)
            } else {
                hash_node(&cur, sib)
            };
        }
        let a1 = hash_slope_a1(&s, &external_nullifier, message_id);
        let nullifier = hash_nullifier(&a1);
        let y = ext_add_native(&s, &ext_mul_native(&a1, &x));
        Self {
            s,
            user_message_limit,
            message_id,
            siblings,
            leaf_index,
            external_nullifier,
            x,
            root: cur,
            nullifier,
            y,
            rate_commitment,
        }
    }

    pub fn public_values(&self) -> Vec<BabyBear> {
        let mut pis = Vec::with_capacity(NUM_PUBLIC_VALUES);
        pis.extend_from_slice(&self.root);
        pis.extend_from_slice(&self.external_nullifier);
        pis.extend_from_slice(&self.nullifier);
        pis.extend_from_slice(&self.x);
        pis.extend_from_slice(&self.y);
        pis
    }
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

/// Row layout for the depth-20 PQ-RLN AIR over BabyBear F_{p^8}.
/// Columns read at `next` row are placed FIRST so `main_next_row_columns()` is a small prefix.
#[repr(C)]
pub struct RlnRow<T> {
    // --- Columns read in `next` row (prefix 0..NEXT_ROW_COL_COUNT) ---
    pub is_id: T,
    pub is_rate: T,
    pub is_merkle: T,
    pub is_a1: T,
    pub is_null_share: T,
    pub is_pad: T,
    pub step: T,
    pub s: [T; EXT_DEGREE],
    pub message_id: T,
    pub cur: [T; DIGEST_ELEMS],

    // --- Single-row columns (never read from `next`) ---
    pub is_last_merkle: T,
    pub merkle_cont: T,
    pub merkle_done: T,
    pub inv_step_diff: T,
    pub dir: T,
    pub sibling: [T; DIGEST_ELEMS],
    pub user_message_limit: T,
    pub msg_id_bits: [T; QUOTA_BITS],
    pub limit_bits: [T; QUOTA_BITS],
    pub diff_bits: [T; QUOTA_BITS],
    pub x_inv: [T; EXT_DEGREE],

    // --- Poseidon2 width-32 permutation columns ---
    pub p2_inputs: [T; WIDTH],
    pub p2_begin: [FullRoundCols<T>; HALF_FULL],
    pub p2_partial: [PartialRoundCols<T>; PARTIAL],
    /// State checkpoints after partial rounds 7, 15, 22 to bound symbolic expression depth <= 8.
    pub p2_partial_chk: [[T; WIDTH]; 3],
    pub p2_end: [FullRoundCols<T>; HALF_FULL],
}

pub const NEXT_ROW_COL_COUNT: usize = 7 + EXT_DEGREE + 1 + DIGEST_ELEMS; // 25 columns
pub const NUM_RLN_COLS: usize = size_of::<RlnRow<u8>>();

impl<T> Borrow<RlnRow<T>> for [T] {
    fn borrow(&self) -> &RlnRow<T> {
        debug_assert_eq!(self.len(), NUM_RLN_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to::<RlnRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &rows[0]
    }
}

impl<T> BorrowMut<RlnRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut RlnRow<T> {
        debug_assert_eq!(self.len(), NUM_RLN_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to_mut::<RlnRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &mut rows[0]
    }
}

fn fill_poseidon2_row(row: &mut RlnRow<BabyBear>, inputs: [BabyBear; WIDTH]) -> [BabyBear; WIDTH] {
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

fn fill_bits(val: u16) -> [BabyBear; QUOTA_BITS] {
    core::array::from_fn(|i| {
        if ((val >> i) & 1) == 1 {
            BabyBear::ONE
        } else {
            BabyBear::ZERO
        }
    })
}

pub fn generate_rln_trace(input: &RlnWitnessInput) -> RowMajorMatrix<BabyBear> {
    let mut trace = RowMajorMatrix::new(
        BabyBear::zero_vec(TRACE_HEIGHT * NUM_RLN_COLS),
        NUM_RLN_COLS,
    );
    let (prefix, rows, suffix) = unsafe { trace.values.align_to_mut::<RlnRow<BabyBear>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == TRACE_HEIGHT);

    let msg_id_f = BabyBear::from_u32(input.message_id as u32);
    let limit_f = BabyBear::from_u32(input.user_message_limit as u32);

    // Row 0: identityCommitment = H_ID(s)
    let mut id_in = [BabyBear::ZERO; WIDTH];
    id_in[0] = BabyBear::from_u32(DOMAIN_ID);
    id_in[1..1 + EXT_DEGREE].copy_from_slice(&input.s);
    rows[0].is_id = BabyBear::ONE;
    rows[0].s = input.s;
    rows[0].message_id = msg_id_f;
    let id_out = fill_poseidon2_row(&mut rows[0], id_in);
    let id_comm: Digest = id_out[..DIGEST_ELEMS].try_into().unwrap();

    // Row 1: rateCommitment = H_RATE(id_comm, userMessageLimit) + 16-bit quota range check
    rows[1].is_rate = BabyBear::ONE;
    rows[1].s = input.s;
    rows[1].message_id = msg_id_f;
    rows[1].cur = id_comm;
    rows[1].user_message_limit = limit_f;
    rows[1].msg_id_bits = fill_bits(input.message_id);
    rows[1].limit_bits = fill_bits(input.user_message_limit);
    let diff = input
        .user_message_limit
        .saturating_sub(1)
        .saturating_sub(input.message_id);
    rows[1].diff_bits = fill_bits(diff);
    let mut rate_in = [BabyBear::ZERO; WIDTH];
    rate_in[0] = BabyBear::from_u32(DOMAIN_RATE);
    rate_in[1..1 + DIGEST_ELEMS].copy_from_slice(&id_comm);
    rate_in[1 + DIGEST_ELEMS] = limit_f;
    let rate_out = fill_poseidon2_row(&mut rows[1], rate_in);
    let mut cur: Digest = rate_out[..DIGEST_ELEMS].try_into().unwrap();

    // Rows 2..=21: Depth-20 Merkle path
    let target_step = BabyBear::from_u32(MERKLE_DEPTH as u32);
    for lvl in 0..MERKLE_DEPTH {
        let r = 2 + lvl;
        let step_val = BabyBear::from_u32((lvl + 1) as u32);
        let is_last = lvl + 1 == MERKLE_DEPTH;
        let is_right = ((input.leaf_index >> lvl) & 1) == 1;
        let sib = input.siblings[lvl];

        rows[r].is_merkle = BabyBear::ONE;
        rows[r].step = step_val;
        rows[r].s = input.s;
        rows[r].message_id = msg_id_f;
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

    // Row 22: Root check + slope a1 = H_A1(s, externalNullifier, messageId)
    let a1_row = 2 + MERKLE_DEPTH;
    rows[a1_row].is_a1 = BabyBear::ONE;
    rows[a1_row].s = input.s;
    rows[a1_row].message_id = msg_id_f;
    rows[a1_row].cur = cur;
    let mut a1_in = [BabyBear::ZERO; WIDTH];
    a1_in[0] = BabyBear::from_u32(DOMAIN_A1);
    a1_in[1..1 + EXT_DEGREE].copy_from_slice(&input.s);
    a1_in[1 + EXT_DEGREE..1 + EXT_DEGREE + DIGEST_ELEMS]
        .copy_from_slice(&input.external_nullifier);
    a1_in[1 + EXT_DEGREE + DIGEST_ELEMS] = msg_id_f;
    let a1_out = fill_poseidon2_row(&mut rows[a1_row], a1_in);
    let a1_cur: Digest = a1_out[..DIGEST_ELEMS].try_into().unwrap();

    // Row 23: Internal nullifier H_NULL(a1) + Shamir share y = s + a1*x in K + x != 0 invertibility
    let ns_row = a1_row + 1;
    rows[ns_row].is_null_share = BabyBear::ONE;
    rows[ns_row].s = input.s;
    rows[ns_row].message_id = msg_id_f;
    rows[ns_row].cur = a1_cur;
    rows[ns_row].x_inv = ext_inv_native(&input.x).unwrap_or([BabyBear::ZERO; EXT_DEGREE]);
    let mut null_in = [BabyBear::ZERO; WIDTH];
    null_in[0] = BabyBear::from_u32(DOMAIN_NULL);
    null_in[1..1 + EXT_DEGREE].copy_from_slice(&a1_cur[..EXT_DEGREE]);
    let _null_out = fill_poseidon2_row(&mut rows[ns_row], null_in);

    // Rows 24..TRACE_HEIGHT: Padding rows (valid dummy Poseidon2 evaluations)
    let zero_in = [BabyBear::ZERO; WIDTH];
    for r in (ns_row + 1)..TRACE_HEIGHT {
        rows[r].is_pad = BabyBear::ONE;
        rows[r].s = input.s;
        rows[r].message_id = msg_id_f;
        rows[r].cur = a1_cur;
        let _ = fill_poseidon2_row(&mut rows[r], zero_in);
    }

    trace
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ExtensionRlnAir;

impl BaseAir<BabyBear> for ExtensionRlnAir {
    fn width(&self) -> usize {
        NUM_RLN_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..NEXT_ROW_COL_COUNT).collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for ExtensionRlnAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &RlnRow<AB::Var> = main.current_slice().borrow();
        let next: &RlnRow<AB::Var> = main.next_slice().borrow();

        let pis = builder.public_values().to_vec();
        let pub_root = &pis[0..DIGEST_ELEMS];
        let pub_ext_null = &pis[DIGEST_ELEMS..2 * DIGEST_ELEMS];
        let pub_null = &pis[2 * DIGEST_ELEMS..3 * DIGEST_ELEMS];
        let pub_x = &pis[3 * DIGEST_ELEMS..3 * DIGEST_ELEMS + EXT_DEGREE];
        let pub_y = &pis[3 * DIGEST_ELEMS + EXT_DEGREE..NUM_PUBLIC_VALUES];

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

        // 2. Booleanity & one-hot phase flags
        builder.assert_bool(local.is_id);
        builder.assert_bool(local.is_rate);
        builder.assert_bool(local.is_merkle);
        builder.assert_bool(local.is_a1);
        builder.assert_bool(local.is_null_share);
        builder.assert_bool(local.is_pad);
        builder.assert_bool(local.is_last_merkle);
        builder.assert_bool(local.dir);
        builder.assert_one(
            local.is_id.into()
                + local.is_rate.into()
                + local.is_merkle.into()
                + local.is_a1.into()
                + local.is_null_share.into()
                + local.is_pad.into(),
        );

        // Quota bit booleanity on every row (degree 2)
        for j in 0..QUOTA_BITS {
            builder.assert_bool(local.msg_id_bits[j]);
            builder.assert_bool(local.limit_bits[j]);
            builder.assert_bool(local.diff_bits[j]);
        }

        // 3. First row boundary: must start in identity-commitment phase
        {
            let mut first = builder.when_first_row();
            first.assert_one(local.is_id);
            first.assert_zero(local.step);
        }

        // 4. Last row boundary: must have reached pad phase (forces full id -> rate -> 20 merkle -> a1 -> null_share)
        builder.when_last_row().assert_one(local.is_pad);

        // 5. Phase state machine transitions (all constraints strictly degree <= 3)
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
            // `is_id` is strictly row 0
            tr.assert_zero(next.is_id);

            // Row 0 (`is_id`) -> Row 1 (`is_rate`)
            tr.when(local.is_id).assert_one(next.is_rate);
            tr.when(local.is_id).assert_zero(next.step);

            // Row 1 (`is_rate`) -> Row 2 (`is_merkle`, step = 1)
            tr.when(local.is_rate).assert_one(next.is_merkle);
            tr.when(local.is_rate).assert_one(next.step);

            // `is_merkle` & not last -> stay `is_merkle`, step + 1
            tr.when(local.merkle_cont).assert_one(next.is_merkle);
            tr.when(local.merkle_cont)
                .assert_eq(next.step, local.step.into() + AB::Expr::ONE);

            // `is_merkle` & last (step == 20) -> `is_a1`
            tr.when(local.merkle_done).assert_one(next.is_a1);

            // `is_a1` -> `is_null_share`
            tr.when(local.is_a1).assert_one(next.is_null_share);

            // `is_null_share` or `is_pad` -> `is_pad`
            let to_pad = local.is_null_share.into() + local.is_pad.into();
            tr.assert_zero(to_pad * (next.is_pad.into() - AB::Expr::ONE));

            // Carry secret `s` (in K) and `message_id` unchanged across all rows
            for i in 0..EXT_DEGREE {
                tr.assert_eq(next.s[i], local.s[i]);
            }
            tr.assert_eq(next.message_id, local.message_id);

            // Chain Poseidon2 digest output into `next.cur` after id, rate, merkle, and a1 rows
            let active_chain = local.is_id.into()
                + local.is_rate.into()
                + local.is_merkle.into()
                + local.is_a1.into();
            for i in 0..DIGEST_ELEMS {
                tr.assert_zero(active_chain.clone() * (next.cur[i].into() - state[i].clone()));
            }
        }

        // 6. Phase-specific input, quota, Merkle, and extension-field Shamir constraints

        // Row 0 (`is_id`): identityCommitment = H_ID(s)
        {
            let mut w = builder.when(local.is_id);
            w.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_ID));
            for i in 0..EXT_DEGREE {
                w.assert_eq(local.p2_inputs[1 + i], local.s[i]);
            }
            for i in (1 + EXT_DEGREE)..WIDTH {
                w.assert_zero(local.p2_inputs[i]);
            }
        }

        // Row 1 (`is_rate`): rateCommitment = H_RATE(id_comm, userMessageLimit)
        // AND quota check: 0 <= messageId < userMessageLimit <= 65535
        {
            let mut msg_sum = AB::Expr::ZERO;
            let mut lim_sum = AB::Expr::ZERO;
            let mut diff_sum = AB::Expr::ZERO;
            for j in 0..QUOTA_BITS {
                let pow2 = AB::Expr::from_u32(1u32 << j);
                msg_sum = msg_sum + pow2.clone() * local.msg_id_bits[j].into();
                lim_sum = lim_sum + pow2.clone() * local.limit_bits[j].into();
                diff_sum = diff_sum + pow2 * local.diff_bits[j].into();
            }

            let mut w = builder.when(local.is_rate);
            w.assert_eq(local.message_id, msg_sum);
            w.assert_eq(local.user_message_limit, lim_sum);
            // Exact integer bound: messageId + 1 + diff == userMessageLimit (no mod-p wraparound possible for 16-bit values)
            w.assert_eq(
                local.message_id.into() + AB::Expr::ONE + diff_sum,
                local.user_message_limit.into(),
            );

            w.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_RATE));
            for i in 0..DIGEST_ELEMS {
                w.assert_eq(local.p2_inputs[1 + i], local.cur[i]);
            }
            w.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS], local.user_message_limit);
            for i in (2 + DIGEST_ELEMS)..WIDTH {
                w.assert_zero(local.p2_inputs[i]);
            }
        }

        // Rows 2..=21 (`is_merkle`): depth-20 Merkle path
        {
            let dir: AB::Expr = local.dir.into();
            let mut w = builder.when(local.is_merkle);
            w.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_NODE));
            for i in 0..DIGEST_ELEMS {
                let cur_i: AB::Expr = local.cur[i].into();
                let sib_i: AB::Expr = local.sibling[i].into();
                let left_i = cur_i.clone() + dir.clone() * (sib_i.clone() - cur_i.clone());
                let right_i = sib_i.clone() + dir.clone() * (cur_i - sib_i);
                w.assert_eq(local.p2_inputs[1 + i], left_i);
                w.assert_eq(local.p2_inputs[1 + DIGEST_ELEMS + i], right_i);
            }
            for i in (1 + 2 * DIGEST_ELEMS)..WIDTH {
                w.assert_zero(local.p2_inputs[i]);
            }
        }

        // Row 22 (`is_a1`): verify Merkle root and compute slope a1 = H_A1(s, externalNullifier, messageId)
        {
            let mut w = builder.when(local.is_a1);
            for i in 0..DIGEST_ELEMS {
                w.assert_eq(local.cur[i], pub_root[i]);
            }
            w.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_A1));
            for i in 0..EXT_DEGREE {
                w.assert_eq(local.p2_inputs[1 + i], local.s[i]);
            }
            for i in 0..DIGEST_ELEMS {
                w.assert_eq(local.p2_inputs[1 + EXT_DEGREE + i], pub_ext_null[i]);
            }
            w.assert_eq(
                local.p2_inputs[1 + EXT_DEGREE + DIGEST_ELEMS],
                local.message_id,
            );
            for i in (2 + EXT_DEGREE + DIGEST_ELEMS)..WIDTH {
                w.assert_zero(local.p2_inputs[i]);
            }
        }

        // Row 23 (`is_null_share`):
        // - Internal nullifier: H_NULL(a1) == pub_null (with a1 = local.cur[0..8])
        // - Shamir share over K = F_p[u]/(u^8 - 11): pub_y == s + a1 * pub_x
        // - Explicit x != 0 in K: pub_x * x_inv == (1, 0, 0, 0, 0, 0, 0, 0)
        {
            let w_const = AB::Expr::from_u32(EXT_W);
            let mut w = builder.when(local.is_null_share);

            // Nullifier hash input & output binding
            w.assert_eq(local.p2_inputs[0], AB::Expr::from_u32(DOMAIN_NULL));
            for i in 0..EXT_DEGREE {
                w.assert_eq(local.p2_inputs[1 + i], local.cur[i]);
            }
            for i in (1 + EXT_DEGREE)..WIDTH {
                w.assert_zero(local.p2_inputs[i]);
            }
            for i in 0..DIGEST_ELEMS {
                w.assert_eq(state[i].clone(), pub_null[i]);
            }

            // Extension-field Shamir share y = s + a1 * x in K = F_p[u]/(u^8 - 11)
            // and invertibility proof x * x_inv == 1 in K
            for k in 0..EXT_DEGREE {
                let mut prod_y = AB::Expr::ZERO;
                let mut wrap_y = AB::Expr::ZERO;
                let mut prod_inv = AB::Expr::ZERO;
                let mut wrap_inv = AB::Expr::ZERO;

                for i in 0..=k {
                    let a1_i: AB::Expr = local.cur[i].into();
                    let x_ki: AB::Expr = pub_x[k - i].into();
                    let x_i: AB::Expr = pub_x[i].into();
                    let xinv_ki: AB::Expr = local.x_inv[k - i].into();
                    prod_y = prod_y + a1_i * x_ki;
                    prod_inv = prod_inv + x_i * xinv_ki;
                }
                for i in (k + 1)..EXT_DEGREE {
                    let a1_i: AB::Expr = local.cur[i].into();
                    let x_wrap: AB::Expr = pub_x[EXT_DEGREE + k - i].into();
                    let x_i: AB::Expr = pub_x[i].into();
                    let xinv_wrap: AB::Expr = local.x_inv[EXT_DEGREE + k - i].into();
                    wrap_y = wrap_y + a1_i * x_wrap;
                    wrap_inv = wrap_inv + x_i * xinv_wrap;
                }

                let mul_k = prod_y + w_const.clone() * wrap_y;
                w.assert_eq(pub_y[k].into(), local.s[k].into() + mul_k);

                let inv_k = prod_inv + w_const.clone() * wrap_inv;
                let expected_one = if k == 0 {
                    AB::Expr::ONE
                } else {
                    AB::Expr::ZERO
                };
                w.assert_eq(inv_k, expected_one);
            }
        }
    }
}
