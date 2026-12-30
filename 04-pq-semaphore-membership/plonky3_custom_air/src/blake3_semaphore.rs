use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::utils::{pack_bits_le, u32_to_bits_le};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_blake3_air::{
    BITS_PER_LIMB, Blake3Air, Blake3Cols, Blake3CompressionInput, NUM_BLAKE3_COLS,
    generate_trace_rows_with_inputs,
};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

pub const MERKLE_DEPTH: usize = 20;
pub const TRACE_HEIGHT: usize = 256;

/// BLAKE3 flags: CHUNK_START (1) | CHUNK_END (2) | ROOT (8) | KEYED_HASH (16) = 27.
const BLAKE3_KEYED_SINGLE_BLOCK_FLAGS: u32 = 1 | 2 | 8 | 16;

/// Distinct 32-byte domain-separation keys for standard `blake3::keyed_hash`.
pub const KEY_MEMBER: [u8; 32] = *b"ministry:pq-sem:member-leaf-v1\0\0";
pub const KEY_NODE: [u8; 32] = *b"ministry:pq-sem:merkle-node-v1\0\0";
pub const KEY_NULL: [u8; 32] = *b"ministry:pq-sem:nullifier-v1\0\0\0\0";

fn bytes32_to_u32_le(bytes: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

fn bytes32_to_u16_limbs(bytes: &[u8; 32]) -> [BabyBear; 16] {
    core::array::from_fn(|i| {
        let v = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        BabyBear::from_u16(v)
    })
}

pub fn blake3_hash_leaf(sk: &[u8; 32]) -> [u8; 32] {
    *blake3::keyed_hash(&KEY_MEMBER, sk).as_bytes()
}

pub fn blake3_hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    *blake3::keyed_hash(&KEY_NODE, &buf).as_bytes()
}

pub fn blake3_hash_nullifier(sk: &[u8; 32], scope: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(sk);
    buf[32..].copy_from_slice(scope);
    *blake3::keyed_hash(&KEY_NULL, &buf).as_bytes()
}

pub struct Blake3WitnessInput {
    pub sk: [u8; 32],
    pub siblings: [[u8; 32]; MERKLE_DEPTH],
    pub leaf_index: u64,
    pub scope: [u8; 32],
    pub signal: [u8; 32],
    pub root: [u8; 32],
    pub nullifier: [u8; 32],
}

impl Blake3WitnessInput {
    pub fn build_valid(sk: [u8; 32], scope: [u8; 32], signal: [u8; 32], leaf_index: u64) -> Self {
        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            *sib = *blake3::hash(format!("b3-sibling-{lvl}").as_bytes()).as_bytes();
        }
        let mut cur = blake3_hash_leaf(&sk);
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                blake3_hash_node(sib, &cur)
            } else {
                blake3_hash_node(&cur, sib)
            };
        }
        let nullifier = blake3_hash_nullifier(&sk, &scope);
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
        let mut pis = Vec::with_capacity(64);
        pis.extend_from_slice(&bytes32_to_u16_limbs(&self.root));
        pis.extend_from_slice(&bytes32_to_u16_limbs(&self.scope));
        pis.extend_from_slice(&bytes32_to_u16_limbs(&self.nullifier));
        pis.extend_from_slice(&bytes32_to_u16_limbs(&self.signal));
        pis
    }
}

/// Full BLAKE3-in-circuit Semaphore row:
/// - `blake3` prefix is delegated directly to `p3_blake3_air::Blake3Air` (never read at `next`!).
/// - Next-row accessed columns are contiguous right after `blake3` (`NEXT_START..NEXT_END`).
#[repr(C)]
pub struct Blake3SemaphoreRow<T> {
    pub blake3: Blake3Cols<T>,

    // --- Columns read at `next` row (NEXT_START..NEXT_END) ---
    pub is_leaf: T,
    pub is_merkle: T,
    pub is_null: T,
    pub is_pad: T,
    pub step: T,
    pub sk_bits: [[T; 32]; 8],
    pub cur_bits: [[T; 32]; 8],

    // --- Single-row columns ---
    pub is_last_merkle: T,
    pub merkle_cont: T,
    pub merkle_done: T,
    pub inv_step_diff: T,
    pub dir: T,
    pub sib_bits: [[T; 32]; 8],
    pub signal: [T; 16],
}

pub const NEXT_START: usize = NUM_BLAKE3_COLS;
pub const NEXT_COUNT: usize = 5 + 256 + 256; // 517 columns out of ~10k
pub const NUM_BLAKE3_SEMAPHORE_COLS: usize = size_of::<Blake3SemaphoreRow<u8>>();

impl<T> Borrow<Blake3SemaphoreRow<T>> for [T] {
    fn borrow(&self) -> &Blake3SemaphoreRow<T> {
        debug_assert_eq!(self.len(), NUM_BLAKE3_SEMAPHORE_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to::<Blake3SemaphoreRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &rows[0]
    }
}

impl<T> BorrowMut<Blake3SemaphoreRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut Blake3SemaphoreRow<T> {
        debug_assert_eq!(self.len(), NUM_BLAKE3_SEMAPHORE_COLS);
        let (prefix, rows, suffix) = unsafe { self.align_to_mut::<Blake3SemaphoreRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(rows.len(), 1);
        &mut rows[0]
    }
}

/// Thin `AirBuilder` adapter exposing `0..width` of the main trace so `Blake3Air::eval`
/// runs unmodified inside `Blake3SemaphoreAir`.
#[derive(Clone)]
struct PrefixWindow<W> {
    inner: W,
    width: usize,
}

impl<T, W: WindowAccess<T>> WindowAccess<T> for PrefixWindow<W> {
    fn current_slice(&self) -> &[T] {
        &self.inner.current_slice()[..self.width]
    }

    fn next_slice(&self) -> &[T] {
        &self.inner.next_slice()[..self.width]
    }
}

struct PrefixAirBuilder<'a, AB: AirBuilder> {
    inner: &'a mut AB,
    width: usize,
}

impl<'a, AB: AirBuilder> AirBuilder for PrefixAirBuilder<'a, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = PrefixWindow<AB::MainWindow>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        PrefixWindow {
            inner: self.inner.main(),
            width: self.width,
        }
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.inner.preprocessed()
    }

    fn is_first_row(&self) -> Self::Expr {
        self.inner.is_first_row()
    }

    fn is_last_row(&self) -> Self::Expr {
        self.inner.is_last_row()
    }

    fn is_transition(&self) -> Self::Expr {
        self.inner.is_transition()
    }

    fn is_transition_window(&self, size: usize) -> Self::Expr {
        self.inner.is_transition_window(size)
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.inner.assert_zero(x);
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.inner.public_values()
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.inner.periodic_values()
    }
}

pub fn generate_blake3_trace(input: &Blake3WitnessInput) -> RowMajorMatrix<BabyBear> {
    let key_member_w = bytes32_to_u32_le(&KEY_MEMBER);
    let key_node_w = bytes32_to_u32_le(&KEY_NODE);
    let key_null_w = bytes32_to_u32_le(&KEY_NULL);
    let sk_w = bytes32_to_u32_le(&input.sk);
    let scope_w = bytes32_to_u32_le(&input.scope);
    let signal_limbs = bytes32_to_u16_limbs(&input.signal);

    let mut b3_inputs: Vec<Blake3CompressionInput> = Vec::with_capacity(TRACE_HEIGHT);
    let mut cur_bytes_per_row: Vec<[u8; 32]> = Vec::with_capacity(TRACE_HEIGHT);

    // Row 0: leaf = blake3::keyed_hash(KEY_MEMBER, sk)
    let mut leaf_block = [0u32; 16];
    leaf_block[..8].copy_from_slice(&sk_w);
    b3_inputs.push(Blake3CompressionInput {
        chaining_value: key_member_w,
        block: leaf_block,
        counter: 0,
        block_len: 32,
        flags: BLAKE3_KEYED_SINGLE_BLOCK_FLAGS,
    });
    cur_bytes_per_row.push([0u8; 32]);

    let mut cur = blake3_hash_leaf(&input.sk);

    // Rows 1..=20: Merkle levels
    for lvl in 0..MERKLE_DEPTH {
        cur_bytes_per_row.push(cur);
        let sib = input.siblings[lvl];
        let is_right = ((input.leaf_index >> lvl) & 1) == 1;
        let (left, right) = if is_right { (sib, cur) } else { (cur, sib) };
        let left_w = bytes32_to_u32_le(&left);
        let right_w = bytes32_to_u32_le(&right);
        let mut block = [0u32; 16];
        block[..8].copy_from_slice(&left_w);
        block[8..].copy_from_slice(&right_w);
        b3_inputs.push(Blake3CompressionInput {
            chaining_value: key_node_w,
            block,
            counter: 0,
            block_len: 64,
            flags: BLAKE3_KEYED_SINGLE_BLOCK_FLAGS,
        });
        cur = blake3_hash_node(&left, &right);
    }

    // Row 21: nullifier = blake3::keyed_hash(KEY_NULL, sk || scope)
    cur_bytes_per_row.push(cur);
    let mut null_block = [0u32; 16];
    null_block[..8].copy_from_slice(&sk_w);
    null_block[8..].copy_from_slice(&scope_w);
    b3_inputs.push(Blake3CompressionInput {
        chaining_value: key_null_w,
        block: null_block,
        counter: 0,
        block_len: 64,
        flags: BLAKE3_KEYED_SINGLE_BLOCK_FLAGS,
    });

    // Rows 22..TRACE_HEIGHT: padding
    let pad_input = Blake3CompressionInput {
        chaining_value: key_node_w,
        block: [0u32; 16],
        counter: 0,
        block_len: 64,
        flags: BLAKE3_KEYED_SINGLE_BLOCK_FLAGS,
    };
    while b3_inputs.len() < TRACE_HEIGHT {
        cur_bytes_per_row.push(cur);
        b3_inputs.push(pad_input);
    }

    // Generate all 256 BLAKE3 compression rows via upstream p3-blake3-air
    let b3_matrix = generate_trace_rows_with_inputs::<BabyBear>(b3_inputs, 0);
    assert_eq!(b3_matrix.width(), NUM_BLAKE3_COLS);
    assert_eq!(b3_matrix.height(), TRACE_HEIGHT);

    // Assemble full Semaphore trace matrix
    let mut trace = RowMajorMatrix::new(
        BabyBear::zero_vec(TRACE_HEIGHT * NUM_BLAKE3_SEMAPHORE_COLS),
        NUM_BLAKE3_SEMAPHORE_COLS,
    );
    let sk_bits: [[BabyBear; 32]; 8] = sk_w.map(u32_to_bits_le);
    let target_step = BabyBear::from_u32(MERKLE_DEPTH as u32);

    for r in 0..TRACE_HEIGHT {
        let dst_row = trace.row_mut(r);
        let src_row = b3_matrix.row_slice(r).unwrap();
        dst_row[..NUM_BLAKE3_COLS].copy_from_slice(&src_row);

        let row: &mut Blake3SemaphoreRow<BabyBear> = dst_row.borrow_mut();
        row.sk_bits = sk_bits;
        row.cur_bits = bytes32_to_u32_le(&cur_bytes_per_row[r]).map(u32_to_bits_le);
        row.signal = signal_limbs;

        if r == 0 {
            row.is_leaf = BabyBear::ONE;
        } else if r <= MERKLE_DEPTH {
            let lvl = r - 1;
            let step_val = BabyBear::from_u32(r as u32);
            let is_last = r == MERKLE_DEPTH;
            let is_right = ((input.leaf_index >> lvl) & 1) == 1;

            row.is_merkle = BabyBear::ONE;
            row.step = step_val;
            row.is_last_merkle = if is_last { BabyBear::ONE } else { BabyBear::ZERO };
            row.merkle_cont = if is_last { BabyBear::ZERO } else { BabyBear::ONE };
            row.merkle_done = if is_last { BabyBear::ONE } else { BabyBear::ZERO };
            row.inv_step_diff = if is_last {
                BabyBear::ZERO
            } else {
                (step_val - target_step).inverse()
            };
            row.dir = if is_right { BabyBear::ONE } else { BabyBear::ZERO };
            row.sib_bits = bytes32_to_u32_le(&input.siblings[lvl]).map(u32_to_bits_le);
        } else if r == MERKLE_DEPTH + 1 {
            row.is_null = BabyBear::ONE;
        } else {
            row.is_pad = BabyBear::ONE;
        }
    }

    trace
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Blake3SemaphoreAir;

impl BaseAir<BabyBear> for Blake3SemaphoreAir {
    fn width(&self) -> usize {
        NUM_BLAKE3_SEMAPHORE_COLS
    }

    fn num_public_values(&self) -> usize {
        64
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (NEXT_START..NEXT_START + NEXT_COUNT).collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

fn assert_u32_bits_const<AB: AirBuilder<F = BabyBear>>(
    builder: &mut AB,
    selector: AB::Expr,
    bits: &[AB::Var; 32],
    val: u32,
) {
    for b in 0..32 {
        let target = if ((val >> b) & 1) == 1 {
            AB::Expr::ONE
        } else {
            AB::Expr::ZERO
        };
        builder.assert_zero(selector.clone() * (bits[b].into() - target));
    }
}

fn assert_chaining_key<AB: AirBuilder<F = BabyBear>>(
    builder: &mut AB,
    selector: AB::Expr,
    cv: &[[[AB::Var; 32]; 4]; 2],
    key: &[u32; 8],
) {
    for i in 0..4 {
        assert_u32_bits_const(builder, selector.clone(), &cv[0][i], key[i]);
        assert_u32_bits_const(builder, selector.clone(), &cv[1][i], key[4 + i]);
    }
}

fn assert_words_match_public_u16<AB: AirBuilder<F = BabyBear>>(
    builder: &mut AB,
    selector: AB::Expr,
    words: &[[AB::Var; 32]; 8],
    pub_limbs: &[AB::PublicVar],
) {
    for w in 0..8 {
        let lo = pack_bits_le(words[w][..BITS_PER_LIMB].iter().copied());
        let hi = pack_bits_le(words[w][BITS_PER_LIMB..].iter().copied());
        builder.assert_zero(selector.clone() * (lo - pub_limbs[2 * w].into()));
        builder.assert_zero(selector.clone() * (hi - pub_limbs[2 * w + 1].into()));
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for Blake3SemaphoreAir {
    fn eval(&self, builder: &mut AB) {
        // 1. Delegate full 7-round BLAKE3 compression constraints to upstream Blake3Air
        {
            let mut sub = PrefixAirBuilder {
                inner: builder,
                width: NUM_BLAKE3_COLS,
            };
            Blake3Air {}.eval(&mut sub);
        }

        let main = builder.main();
        let local: &Blake3SemaphoreRow<AB::Var> = main.current_slice().borrow();
        let next: &Blake3SemaphoreRow<AB::Var> = main.next_slice().borrow();

        let pis = builder.public_values().to_vec();
        let pub_root = &pis[0..16];
        let pub_scope = &pis[16..32];
        let pub_null = &pis[32..48];
        let pub_signal = &pis[48..64];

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

        // 3. First & last row boundaries
        {
            let mut first = builder.when_first_row();
            first.assert_one(local.is_leaf);
            first.assert_zero(local.is_merkle);
            first.assert_zero(local.is_null);
            first.assert_zero(local.is_pad);
            first.assert_zero(local.step);
            for i in 0..16 {
                first.assert_eq(local.signal[i], pub_signal[i]);
            }
        }
        builder.when_last_row().assert_one(local.is_pad);

        // 4. Phase state machine (strictly degree <= 3)
        let target_step = AB::Expr::from_u32(MERKLE_DEPTH as u32);
        let step_diff = local.step.into() - target_step;
        let not_last = AB::Expr::ONE - local.is_last_merkle.into();
        builder.assert_eq(local.merkle_cont, local.is_merkle.into() * not_last);
        builder.assert_eq(local.merkle_done, local.is_merkle.into() * local.is_last_merkle.into());
        builder.assert_zero(local.merkle_done.into() * step_diff.clone());
        builder.assert_zero(
            local.merkle_cont.into() * (step_diff * local.inv_step_diff.into() - AB::Expr::ONE),
        );

        {
            let mut tr = builder.when_transition();
            tr.assert_zero(next.is_leaf);

            tr.when(local.is_leaf).assert_one(next.is_merkle);
            tr.when(local.is_leaf).assert_zero(next.is_null);
            tr.when(local.is_leaf).assert_zero(next.is_pad);
            tr.when(local.is_leaf).assert_one(next.step);

            tr.when(local.merkle_cont).assert_one(next.is_merkle);
            tr.when(local.merkle_cont).assert_zero(next.is_null);
            tr.when(local.merkle_cont).assert_zero(next.is_pad);
            tr.when(local.merkle_cont)
                .assert_eq(next.step, local.step.into() + AB::Expr::ONE);

            tr.when(local.merkle_done).assert_zero(next.is_merkle);
            tr.when(local.merkle_done).assert_one(next.is_null);
            tr.when(local.merkle_done).assert_zero(next.is_pad);

            let to_pad = local.is_null.into() + local.is_pad.into();
            tr.assert_zero(to_pad.clone() * next.is_merkle.into());
            tr.assert_zero(to_pad.clone() * next.is_null.into());
            tr.assert_zero(to_pad * (next.is_pad.into() - AB::Expr::ONE));

            // Carry secret key bits unchanged across all rows
            for w in 0..8 {
                for b in 0..32 {
                    tr.assert_eq(next.sk_bits[w][b], local.sk_bits[w][b]);
                }
            }

            // Chain BLAKE3 digest output[0..2] (8 x 32 bits) into next.cur_bits
            let active_chain = local.is_leaf.into() + local.is_merkle.into();
            for w in 0..4 {
                for b in 0..32 {
                    tr.assert_zero(
                        active_chain.clone()
                            * (next.cur_bits[w][b].into() - local.blake3.outputs[0][w][b].into()),
                    );
                    tr.assert_zero(
                        active_chain.clone()
                            * (next.cur_bits[4 + w][b].into()
                                - local.blake3.outputs[1][w][b].into()),
                    );
                }
            }
        }

        // 5. Common BLAKE3 metadata on all active rows (counter = 0, flags = 27)
        let active = local.is_leaf.into() + local.is_merkle.into() + local.is_null.into();
        assert_u32_bits_const(builder, active.clone(), &local.blake3.counter_low, 0);
        assert_u32_bits_const(builder, active.clone(), &local.blake3.counter_hi, 0);
        assert_u32_bits_const(
            builder,
            active,
            &local.blake3.flags,
            BLAKE3_KEYED_SINGLE_BLOCK_FLAGS,
        );

        let key_member_w = bytes32_to_u32_le(&KEY_MEMBER);
        let key_node_w = bytes32_to_u32_le(&KEY_NODE);
        let key_null_w = bytes32_to_u32_le(&KEY_NULL);

        // 6. Leaf row: keyed_hash(KEY_MEMBER, sk) with block_len = 32
        let is_leaf: AB::Expr = local.is_leaf.into();
        assert_chaining_key(builder, is_leaf.clone(), &local.blake3.chaining_values, &key_member_w);
        assert_u32_bits_const(builder, is_leaf.clone(), &local.blake3.block_len, 32);
        for w in 0..8 {
            for b in 0..32 {
                builder.assert_zero(
                    is_leaf.clone()
                        * (local.blake3.inputs[w][b].into() - local.sk_bits[w][b].into()),
                );
                builder.assert_zero(is_leaf.clone() * local.blake3.inputs[8 + w][b].into());
            }
        }

        // 7. Merkle rows: keyed_hash(KEY_NODE, left || right) with block_len = 64
        let is_merkle: AB::Expr = local.is_merkle.into();
        let dir: AB::Expr = local.dir.into();
        assert_chaining_key(builder, is_merkle.clone(), &local.blake3.chaining_values, &key_node_w);
        assert_u32_bits_const(builder, is_merkle.clone(), &local.blake3.block_len, 64);
        for w in 0..8 {
            for b in 0..32 {
                let c: AB::Expr = local.cur_bits[w][b].into();
                let s: AB::Expr = local.sib_bits[w][b].into();
                let left = c.clone() + dir.clone() * (s.clone() - c.clone());
                let right = s.clone() + dir.clone() * (c - s);
                builder.assert_zero(
                    is_merkle.clone() * (local.blake3.inputs[w][b].into() - left),
                );
                builder.assert_zero(
                    is_merkle.clone() * (local.blake3.inputs[8 + w][b].into() - right),
                );
            }
        }

        // 8. Nullifier row: keyed_hash(KEY_NULL, sk || scope) + root & nullifier checks
        let is_null: AB::Expr = local.is_null.into();
        assert_chaining_key(builder, is_null.clone(), &local.blake3.chaining_values, &key_null_w);
        assert_u32_bits_const(builder, is_null.clone(), &local.blake3.block_len, 64);
        for w in 0..8 {
            for b in 0..32 {
                builder.assert_zero(
                    is_null.clone()
                        * (local.blake3.inputs[w][b].into() - local.sk_bits[w][b].into()),
                );
            }
        }
        let scope_words: [[AB::Var; 32]; 8] =
            core::array::from_fn(|w| local.blake3.inputs[8 + w]);
        let out_words: [[AB::Var; 32]; 8] = core::array::from_fn(|w| {
            if w < 4 {
                local.blake3.outputs[0][w]
            } else {
                local.blake3.outputs[1][w - 4]
            }
        });
        assert_words_match_public_u16(builder, is_null.clone(), &local.cur_bits, pub_root);
        assert_words_match_public_u16(builder, is_null.clone(), &scope_words, pub_scope);
        assert_words_match_public_u16(builder, is_null, &out_words, pub_null);
    }
}
