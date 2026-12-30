use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;

use crate::mldsa_ref::{
    MlDsaParams, MlDsaPublicKeyExpanded, MlDsaVerificationWitness, N, N_INV_MOD_Q, Q, Q_I64,
    decompose_fips204, use_hint_fips204, zeta_table,
};

pub const BIT_POOL_SIZE: usize = 6016; // 64 * 94 == 128 * 47

/// Concrete schedule sizes:
/// - ML-DSA-44 (K=4, L=4): N_ACTIVE = 218, TRACE_HEIGHT = 256
/// - ML-DSA-65 (K=6, L=5): N_ACTIVE = 312, TRACE_HEIGHT = 512
pub const MLDSA44_K: usize = 4;
pub const MLDSA44_L: usize = 4;
pub const MLDSA44_ACTIVE: usize = 218;
pub const MLDSA44_HEIGHT: usize = 256;

pub const MLDSA65_K: usize = 6;
pub const MLDSA65_L: usize = 5;
pub const MLDSA65_ACTIVE: usize = 312;
pub const MLDSA65_HEIGHT: usize = 512;

/// Precomputed FIPS 204 butterfly schedule for stage `s in 0..8`, butterfly `bf in 0..128`.
#[derive(Clone, Copy)]
struct Butterfly {
    u: usize,
    v: usize,
    zeta: u64,
}

fn forward_ntt_stage_butterflies(stage: usize) -> [Butterfly; 128] {
    let zetas = zeta_table();
    let len = 128usize >> stage;
    let mut m = (1usize << stage) - 1;
    let mut out = [Butterfly { u: 0, v: 0, zeta: 0 }; 128];
    let mut idx = 0usize;
    let mut start = 0usize;
    while start < N {
        m += 1;
        let zeta = zetas[m];
        for j in start..(start + len) {
            out[idx] = Butterfly {
                u: j,
                v: j + len,
                zeta,
            };
            idx += 1;
        }
        start += 2 * len;
    }
    assert_eq!(idx, 128);
    out
}

fn inverse_ntt_stage_butterflies(stage: usize) -> [Butterfly; 128] {
    let zetas = zeta_table();
    let len = 1usize << stage;
    // In FIPS 204 Algorithm 42, m starts at 256 and decrements across blocks of size 2*len.
    // At the start of stage `stage`, m = 256 - sum_{t < stage} (128 >> t) = 256 >> stage.
    let mut m = 256usize >> stage;
    let mut out = [Butterfly { u: 0, v: 0, zeta: 0 }; 128];
    let mut idx = 0usize;
    let mut start = 0usize;
    while start < N {
        m -= 1;
        let neg_zeta = (Q - zetas[m]) % Q;
        for j in start..(start + len) {
            out[idx] = Butterfly {
                u: j,
                v: j + len,
                zeta: neg_zeta,
            };
            idx += 1;
        }
        start += 2 * len;
    }
    assert_eq!(idx, 128);
    out
}

#[repr(C)]
pub struct MldsaAlgRow<T, const K: usize, const N_ACTIVE: usize> {
    // --- Prefix read in `next` row ---
    pub step_flag: [T; N_ACTIVE],
    pub state: [T; N],
    pub acc: [[T; N]; K],
    pub c_weight: T,
    pub hint_weight: T,

    // --- Single-row columns (never read in `next`) ---
    pub mac_in: [T; 128],
    pub mac_state: [T; 128],
    pub bits: [T; BIT_POOL_SIZE],
}

pub const fn next_row_col_count<const K: usize, const N_ACTIVE: usize>() -> usize {
    N_ACTIVE + N + K * N + 2
}

pub const fn total_col_count<const K: usize, const N_ACTIVE: usize>() -> usize {
    size_of::<MldsaAlgRow<u8, K, N_ACTIVE>>()
}

impl<T, const K: usize, const N_ACTIVE: usize> Borrow<MldsaAlgRow<T, K, N_ACTIVE>> for [T] {
    fn borrow(&self) -> &MldsaAlgRow<T, K, N_ACTIVE> {
        debug_assert_eq!(self.len(), total_col_count::<K, N_ACTIVE>());
        let (prefix, rows, suffix) =
            unsafe { self.align_to::<MldsaAlgRow<T, K, N_ACTIVE>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == 1);
        &rows[0]
    }
}

impl<T, const K: usize, const N_ACTIVE: usize> BorrowMut<MldsaAlgRow<T, K, N_ACTIVE>> for [T] {
    fn borrow_mut(&mut self) -> &mut MldsaAlgRow<T, K, N_ACTIVE> {
        debug_assert_eq!(self.len(), total_col_count::<K, N_ACTIVE>());
        let (prefix, rows, suffix) =
            unsafe { self.align_to_mut::<MldsaAlgRow<T, K, N_ACTIVE>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == 1);
        &mut rows[0]
    }
}

#[derive(Clone, Copy, Debug)]
enum RowRole {
    ZNorm { l: usize, half: usize },
    FwdNtt { stage: usize, half: usize },
    MacPos { k: usize, l: usize, half: usize, is_last_of_poly: bool },
    CCheck { half: usize },
    MacNeg { k: usize, half: usize, is_last_of_poly: bool },
    InvNtt { k: usize, stage: usize, half: usize, load_acc: bool },
    Scale { half: usize },
    UseHint { chunk: usize, is_last_of_k: bool },
}

fn build_schedule<const K: usize, const L: usize>() -> Vec<RowRole> {
    let mut sched = Vec::new();
    for l in 0..L {
        for half in 0..2 {
            sched.push(RowRole::ZNorm { l, half });
        }
        for stage in 0..8 {
            for half in 0..2 {
                sched.push(RowRole::FwdNtt { stage, half });
            }
        }
        for k in 0..K {
            for half in 0..2 {
                let is_last = k == K - 1 && half == 1;
                sched.push(RowRole::MacPos {
                    k,
                    l,
                    half,
                    is_last_of_poly: is_last,
                });
            }
        }
    }
    for half in 0..2 {
        sched.push(RowRole::CCheck { half });
    }
    for stage in 0..8 {
        for half in 0..2 {
            sched.push(RowRole::FwdNtt { stage, half });
        }
    }
    for k in 0..K {
        for half in 0..2 {
            let is_last = k == K - 1 && half == 1;
            sched.push(RowRole::MacNeg {
                k,
                half,
                is_last_of_poly: is_last,
            });
        }
    }
    for k in 0..K {
        for stage in 0..8 {
            for half in 0..2 {
                let load_acc = stage == 0 && half == 0;
                sched.push(RowRole::InvNtt {
                    k,
                    stage,
                    half,
                    load_acc,
                });
            }
        }
        for half in 0..2 {
            sched.push(RowRole::Scale { half });
        }
        for chunk in 0..4 {
            sched.push(RowRole::UseHint {
                chunk,
                is_last_of_k: chunk == 3,
            });
        }
    }
    sched
}

fn write_bits(dst: &mut [Goldilocks], offset: &mut usize, val: u64, nbits: usize) {
    debug_assert!(val < (1u64 << nbits), "val={val} exceeds {nbits} bits");
    for b in 0..nbits {
        dst[*offset] = if ((val >> b) & 1) == 1 {
            Goldilocks::ONE
        } else {
            Goldilocks::ZERO
        };
        *offset += 1;
    }
}

fn pack_bits_expr<AB: AirBuilder<F = Goldilocks>>(
    bits: &[AB::Var],
    offset: &mut usize,
    nbits: usize,
) -> AB::Expr {
    let mut acc = AB::Expr::ZERO;
    for b in 0..nbits {
        let coeff = Goldilocks::from_u64(1u64 << b);
        acc += bits[*offset].into() * coeff;
        *offset += 1;
    }
    acc
}

pub fn generate_mldsa_trace<const K: usize, const L: usize, const N_ACTIVE: usize, const HEIGHT: usize>(
    pk_exp: &MlDsaPublicKeyExpanded,
    wit: &MlDsaVerificationWitness,
) -> RowMajorMatrix<Goldilocks> {
    let sched = build_schedule::<K, L>();
    assert_eq!(sched.len(), N_ACTIVE);
    let cols = total_col_count::<K, N_ACTIVE>();
    let mut trace = RowMajorMatrix::new(Goldilocks::zero_vec(HEIGHT * cols), cols);
    let (prefix, rows, suffix) =
        unsafe { trace.values.align_to_mut::<MldsaAlgRow<Goldilocks, K, N_ACTIVE>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == HEIGHT);

    let p = pk_exp.params;
    let z_bits: usize = if p.gamma1 == (1 << 17) { 17 } else { 19 };
    let z_max = (p.gamma1 - p.beta - 1) as u64;
    let r1_bits: usize = if p.m_bins == 16 { 4 } else { 6 };
    let r0_bits: usize = 18; // covers both 95232 and 261888

    let mut cur_state = [0u64; N];
    let mut cur_acc = [[0u64; N]; K];
    let mut cur_c_weight = 0u64;
    let mut cur_hint_weight = 0u64;

    // Track current k for UseHint
    let mut cur_uh_k = 0usize;

    for (r, &role) in sched.iter().enumerate() {
        rows[r].step_flag[r] = Goldilocks::ONE;

        // Load inputs before recording row state
        match role {
            RowRole::ZNorm { l, half: 0 } => {
                for j in 0..N {
                    cur_state[j] = wit.z_signed[l][j].rem_euclid(Q_I64) as u64;
                }
            }
            RowRole::CCheck { half: 0 } => {
                for j in 0..N {
                    cur_state[j] = match wit.c_signed[j] {
                        1 => 1,
                        -1 => Q - 1,
                        _ => 0,
                    };
                }
            }
            RowRole::InvNtt {
                k,
                load_acc: true,
                ..
            } => {
                cur_state = cur_acc[k];
                cur_uh_k = k;
            }
            _ => {}
        }

        for j in 0..N {
            rows[r].state[j] = Goldilocks::from_u64(cur_state[j]);
        }
        for k in 0..K {
            for j in 0..N {
                rows[r].acc[k][j] = Goldilocks::from_u64(cur_acc[k][j]);
            }
        }
        rows[r].c_weight = Goldilocks::from_u64(cur_c_weight);
        rows[r].hint_weight = Goldilocks::from_u64(cur_hint_weight);

        let mut bit_off = 0usize;
        match role {
            RowRole::ZNorm { l, half } => {
                let base = half * 128;
                for b in 0..128 {
                    let v = wit.z_signed[l][base + b];
                    let sign = if v < 0 { 1u64 } else { 0u64 };
                    let abs_v = v.unsigned_abs();
                    let slack = z_max - abs_v;
                    write_bits(&mut rows[r].bits, &mut bit_off, sign, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, abs_v, z_bits);
                    write_bits(&mut rows[r].bits, &mut bit_off, slack, z_bits);
                }
            }
            RowRole::FwdNtt { stage, half } => {
                let bfs = forward_ntt_stage_butterflies(stage);
                let mut next_state = cur_state;
                for b in 0..64 {
                    let bf = bfs[half * 64 + b];
                    let u = cur_state[bf.u];
                    let v = cur_state[bf.v];
                    let prod = bf.zeta * v;
                    let q_div = prod / Q;
                    let t = prod % Q;
                    let sum = u + t;
                    let b_add = if sum >= Q { 1u64 } else { 0u64 };
                    let u_out = sum - b_add * Q;
                    let b_sub = if u < t { 1u64 } else { 0u64 };
                    let v_out = u + b_sub * Q - t;

                    write_bits(&mut rows[r].bits, &mut bit_off, q_div, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, t, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, u_out, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, v_out, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, b_add, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, b_sub, 1);

                    next_state[bf.u] = u_out;
                    next_state[bf.v] = v_out;
                }
                cur_state = next_state;
            }
            RowRole::MacPos { k, l, half, .. } => {
                let base = half * 128;
                for b in 0..128 {
                    let j = base + b;
                    let a_in = cur_acc[k][j];
                    let s_in = cur_state[j];
                    rows[r].mac_in[b] = Goldilocks::from_u64(a_in);
                    rows[r].mac_state[b] = Goldilocks::from_u64(s_in);
                    let lhs = a_in + pk_exp.a_hat[k][l][j] * s_in;
                    let q_div = lhs / Q;
                    let rem = lhs % Q;
                    write_bits(&mut rows[r].bits, &mut bit_off, q_div, 24);
                    write_bits(&mut rows[r].bits, &mut bit_off, rem, 23);
                    cur_acc[k][j] = rem;
                }
            }
            RowRole::CCheck { half } => {
                let base = half * 128;
                for b in 0..128 {
                    let cv = wit.c_signed[base + b];
                    let c_pos = if cv == 1 { 1u64 } else { 0u64 };
                    let c_neg = if cv == -1 { 1u64 } else { 0u64 };
                    write_bits(&mut rows[r].bits, &mut bit_off, c_pos, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, c_neg, 1);
                    cur_c_weight += c_pos + c_neg;
                }
            }
            RowRole::MacNeg { k, half, .. } => {
                let base = half * 128;
                for b in 0..128 {
                    let j = base + b;
                    let a_in = cur_acc[k][j];
                    let s_in = cur_state[j];
                    rows[r].mac_in[b] = Goldilocks::from_u64(a_in);
                    rows[r].mac_state[b] = Goldilocks::from_u64(s_in);
                    let prod = pk_exp.t1_2d_hat[k][j] * s_in;
                    let rem = ((a_in as i128 - prod as i128).rem_euclid(Q as i128)) as u64;
                    let q_div = (prod + rem - a_in) / Q;
                    debug_assert_eq!(a_in + q_div * Q, prod + rem);
                    write_bits(&mut rows[r].bits, &mut bit_off, q_div, 24);
                    write_bits(&mut rows[r].bits, &mut bit_off, rem, 23);
                    cur_acc[k][j] = rem;
                }
            }
            RowRole::InvNtt { stage, half, .. } => {
                let bfs = inverse_ntt_stage_butterflies(stage);
                let mut next_state = cur_state;
                for b in 0..64 {
                    let bf = bfs[half * 64 + b];
                    let u = cur_state[bf.u];
                    let v = cur_state[bf.v];
                    let sum = u + v;
                    let b_add = if sum >= Q { 1u64 } else { 0u64 };
                    let u_out = sum - b_add * Q;
                    let b_sub = if u < v { 1u64 } else { 0u64 };
                    let diff = u + b_sub * Q - v;
                    let prod = bf.zeta * diff;
                    let q_div = prod / Q;
                    let v_out = prod % Q;

                    write_bits(&mut rows[r].bits, &mut bit_off, q_div, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, diff, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, u_out, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, v_out, 23);
                    write_bits(&mut rows[r].bits, &mut bit_off, b_add, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, b_sub, 1);

                    next_state[bf.u] = u_out;
                    next_state[bf.v] = v_out;
                }
                cur_state = next_state;
            }
            RowRole::Scale { half } => {
                let base = half * 128;
                for b in 0..128 {
                    let j = base + b;
                    let prod = N_INV_MOD_Q * cur_state[j];
                    let q_div = prod / Q;
                    let rem = prod % Q;
                    write_bits(&mut rows[r].bits, &mut bit_off, q_div, 24);
                    write_bits(&mut rows[r].bits, &mut bit_off, rem, 23);
                    cur_state[j] = rem;
                }
            }
            RowRole::UseHint { chunk, .. } => {
                let base = chunk * 64;
                for b in 0..64 {
                    let j = base + b;
                    let wa = cur_state[j];
                    let h_bit = wit.h_bits[cur_uh_k][j] as u64;
                    let (r1, r0, wrap) = decompose_fips204(p.gamma2, wa);
                    let w1 = use_hint_fips204(p.gamma2, h_bit as u8, wa);
                    debug_assert_eq!(w1, wit.w1[cur_uh_k][j]);

                    let is_pos = if r0 > 0 { 1u64 } else { 0u64 };
                    let wrap_u = if wrap { 1u64 } else { 0u64 };
                    let r0_abs = r0.unsigned_abs();
                    let min_r0 = is_pos + wrap_u;
                    let max_r0 = (p.gamma2 as u64 - 1) + is_pos + wrap_u;
                    let r0_lo = r0_abs - min_r0;
                    let r0_hi = max_r0 - r0_abs;

                    let step_signed: i64 = if h_bit == 0 {
                        0
                    } else if is_pos == 1 {
                        1
                    } else {
                        -1
                    };
                    let raw = r1 as i64 + step_signed;
                    let b_hi = if raw >= p.m_bins as i64 { 1u64 } else { 0u64 };
                    let b_lo = if raw < 0 { 1u64 } else { 0u64 };

                    write_bits(&mut rows[r].bits, &mut bit_off, r1, r1_bits);
                    write_bits(&mut rows[r].bits, &mut bit_off, w1, r1_bits);
                    if p.m_bins != 16 {
                        write_bits(&mut rows[r].bits, &mut bit_off, p.m_bins - 1 - r1, r1_bits);
                        write_bits(&mut rows[r].bits, &mut bit_off, p.m_bins - 1 - w1, r1_bits);
                    }
                    write_bits(&mut rows[r].bits, &mut bit_off, r0_lo, r0_bits);
                    write_bits(&mut rows[r].bits, &mut bit_off, r0_hi, r0_bits);
                    write_bits(&mut rows[r].bits, &mut bit_off, is_pos, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, wrap_u, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, h_bit, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, b_hi, 1);
                    write_bits(&mut rows[r].bits, &mut bit_off, b_lo, 1);

                    cur_hint_weight += h_bit;
                }
            }
        }
        assert!(bit_off <= BIT_POOL_SIZE);
    }

    // Padding rows N_ACTIVE..HEIGHT
    for r in N_ACTIVE..HEIGHT {
        for j in 0..N {
            rows[r].state[j] = Goldilocks::from_u64(cur_state[j]);
        }
        for k in 0..K {
            for j in 0..N {
                rows[r].acc[k][j] = Goldilocks::from_u64(cur_acc[k][j]);
            }
        }
        rows[r].c_weight = Goldilocks::from_u64(cur_c_weight);
        rows[r].hint_weight = Goldilocks::from_u64(cur_hint_weight);
    }

    // Last row carries 7-bit slack proving hint_weight <= omega
    let mut slack_off = 0usize;
    let hint_slack = p.omega as u64 - cur_hint_weight;
    write_bits(&mut rows[HEIGHT - 1].bits, &mut slack_off, hint_slack, 7);

    trace
}

#[derive(Clone)]
pub struct MldsaAlgAir<const K: usize, const L: usize, const N_ACTIVE: usize> {
    pub params: MlDsaParams,
    pub a_hat: Vec<Vec<[u64; N]>>,
    pub t1_2d_hat: Vec<[u64; N]>,
}

impl<const K: usize, const L: usize, const N_ACTIVE: usize> MldsaAlgAir<K, L, N_ACTIVE> {
    pub fn from_expanded_pk(pk_exp: &MlDsaPublicKeyExpanded) -> Self {
        assert_eq!(pk_exp.params.k, K);
        assert_eq!(pk_exp.params.l, L);
        Self {
            params: pk_exp.params,
            a_hat: pk_exp.a_hat.clone(),
            t1_2d_hat: pk_exp.t1_2d_hat.clone(),
        }
    }
}

impl<const K: usize, const L: usize, const N_ACTIVE: usize> BaseAir<Goldilocks>
    for MldsaAlgAir<K, L, N_ACTIVE>
{
    fn width(&self) -> usize {
        total_col_count::<K, N_ACTIVE>()
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..next_row_col_count::<K, N_ACTIVE>()).collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = Goldilocks>, const K: usize, const L: usize, const N_ACTIVE: usize> Air<AB>
    for MldsaAlgAir<K, L, N_ACTIVE>
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &MldsaAlgRow<AB::Var, K, N_ACTIVE> = main.current_slice().borrow();
        let next: &MldsaAlgRow<AB::Var, K, N_ACTIVE> = main.next_slice().borrow();

        let sched = build_schedule::<K, L>();
        let p = self.params;
        let q_f = Goldilocks::from_u64(Q);
        let z_bits: usize = if p.gamma1 == (1 << 17) { 17 } else { 19 };
        let z_max = Goldilocks::from_u64((p.gamma1 - p.beta - 1) as u64);
        let r1_bits: usize = if p.m_bins == 16 { 4 } else { 6 };
        let r0_bits: usize = 18;

        // 1. All bit-pool entries are boolean on every row (degree 2)
        for i in 0..BIT_POOL_SIZE {
            builder.assert_bool(local.bits[i]);
        }

        // 2. Deterministic shift-register schedule on `step_flag`
        {
            let mut first = builder.when_first_row();
            first.assert_one(local.step_flag[0]);
            for r in 1..N_ACTIVE {
                first.assert_zero(local.step_flag[r]);
            }
            for k in 0..K {
                for j in 0..N {
                    first.assert_zero(local.acc[k][j]);
                }
            }
            first.assert_zero(local.c_weight);
            first.assert_zero(local.hint_weight);
        }
        {
            let mut tr = builder.when_transition();
            tr.assert_zero(next.step_flag[0]);
            for r in 0..(N_ACTIVE - 1) {
                tr.assert_eq(next.step_flag[r + 1], local.step_flag[r]);
            }
        }
        {
            let mut last = builder.when_last_row();
            for r in 0..N_ACTIVE {
                last.assert_zero(local.step_flag[r]);
            }
            last.assert_eq(local.c_weight, AB::Expr::from_u64(p.tau as u64));
            let mut off = 0usize;
            let hint_slack = pack_bits_expr::<AB>(&local.bits, &mut off, 7);
            last.assert_eq(
                local.hint_weight.into() + hint_slack,
                AB::Expr::from_u64(p.omega as u64),
            );
        }

        // Helper: aggregate linear selectors by role (all degree 1!)
        let mut is_znorm_h = [AB::Expr::ZERO, AB::Expr::ZERO];
        let mut is_fwd_ntt: [AB::Expr; 16] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut is_mac_pos = AB::Expr::ZERO;
        let mut is_mac_neg = AB::Expr::ZERO;
        let mut is_mac_h = [AB::Expr::ZERO, AB::Expr::ZERO];
        let mut is_mac_kh: [[AB::Expr; 2]; K] =
            core::array::from_fn(|_| [AB::Expr::ZERO, AB::Expr::ZERO]);
        let mut is_c_h = [AB::Expr::ZERO, AB::Expr::ZERO];
        let mut is_inv_ntt: [AB::Expr; 16] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut is_scale_h = [AB::Expr::ZERO, AB::Expr::ZERO];
        let mut is_uh_chunk: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut state_preserved = AB::Expr::ZERO;

        let mut coeff_a: [AB::Expr; 128] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut coeff_t: [AB::Expr; 128] = core::array::from_fn(|_| AB::Expr::ZERO);

        for (r, &role) in sched.iter().enumerate() {
            let sf: AB::Expr = local.step_flag[r].into();
            match role {
                RowRole::ZNorm { half, .. } => {
                    is_znorm_h[half] += sf.clone();
                    state_preserved += sf;
                }
                RowRole::FwdNtt { stage, half } => {
                    is_fwd_ntt[stage * 2 + half] += sf;
                }
                RowRole::MacPos {
                    k,
                    l,
                    half,
                    is_last_of_poly,
                } => {
                    is_mac_pos += sf.clone();
                    is_mac_h[half] += sf.clone();
                    is_mac_kh[k][half] += sf.clone();
                    if !is_last_of_poly {
                        state_preserved += sf.clone();
                    }
                    let base = half * 128;
                    for b in 0..128 {
                        coeff_a[b] += sf.clone() * Goldilocks::from_u64(self.a_hat[k][l][base + b]);
                    }
                }
                RowRole::CCheck { half } => {
                    is_c_h[half] += sf.clone();
                    state_preserved += sf;
                }
                RowRole::MacNeg {
                    k,
                    half,
                    is_last_of_poly,
                } => {
                    is_mac_neg += sf.clone();
                    is_mac_h[half] += sf.clone();
                    is_mac_kh[k][half] += sf.clone();
                    if !is_last_of_poly {
                        state_preserved += sf.clone();
                    }
                    let base = half * 128;
                    for b in 0..128 {
                        coeff_t[b] += sf.clone() * Goldilocks::from_u64(self.t1_2d_hat[k][base + b]);
                    }
                }
                RowRole::InvNtt {
                    k,
                    stage,
                    half,
                    load_acc,
                } => {
                    is_inv_ntt[stage * 2 + half] += sf.clone();
                    if load_acc {
                        for j in 0..N {
                            builder.assert_zero(
                                sf.clone() * (local.state[j].into() - local.acc[k][j].into()),
                            );
                        }
                    }
                }
                RowRole::Scale { half } => {
                    is_scale_h[half] += sf;
                }
                RowRole::UseHint {
                    chunk,
                    is_last_of_k,
                } => {
                    is_uh_chunk[chunk] += sf.clone();
                    if !is_last_of_k {
                        state_preserved += sf;
                    }
                }
            }
        }

        // 3. State preservation on rows that don't mutate `state`
        {
            let mut tr = builder.when_transition();
            for j in 0..N {
                tr.assert_zero(
                    state_preserved.clone() * (next.state[j].into() - local.state[j].into()),
                );
            }
        }

        // 4. Exact ||z||_inf < gamma1 - beta check (degree <= 3)
        let is_znorm = is_znorm_h[0].clone() + is_znorm_h[1].clone();
        {
            let mut off = 0usize;
            for b in 0..128 {
                let sign: AB::Expr = local.bits[off].into();
                off += 1;
                let abs_v = pack_bits_expr::<AB>(&local.bits, &mut off, z_bits);
                let slack = pack_bits_expr::<AB>(&local.bits, &mut off, z_bits);
                builder.assert_zero(
                    is_znorm.clone() * (abs_v.clone() + slack - z_max),
                );
                let expected_mod_q =
                    abs_v.clone() + sign * (AB::Expr::from(q_f) - abs_v.clone() - abs_v);
                builder.assert_zero(
                    is_znorm_h[0].clone() * (local.state[b].into() - expected_mod_q.clone()),
                );
                builder.assert_zero(
                    is_znorm_h[1].clone() * (local.state[128 + b].into() - expected_mod_q),
                );
            }
        }

        // 5. Forward NTT (8 stages x 2 halves = 16 selectors, 64 butterflies/row, degree 2!)
        for stage in 0..8 {
            let bfs = forward_ntt_stage_butterflies(stage);
            for half in 0..2 {
                let sel = &is_fwd_ntt[stage * 2 + half];
                let mut touched = [false; N];
                let mut off = 0usize;
                for b in 0..64 {
                    let bf = bfs[half * 64 + b];
                    touched[bf.u] = true;
                    touched[bf.v] = true;
                    let q_div = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let t = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let u_out = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let v_out = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let b_add: AB::Expr = local.bits[off].into();
                    off += 1;
                    let b_sub: AB::Expr = local.bits[off].into();
                    off += 1;

                    let u_in: AB::Expr = local.state[bf.u].into();
                    let v_in: AB::Expr = local.state[bf.v].into();
                    let zeta_f = Goldilocks::from_u64(bf.zeta);

                    builder.assert_zero(sel.clone() * (v_in * zeta_f - q_div * q_f - t.clone()));
                    builder.assert_zero(
                        sel.clone() * (u_out.clone() + b_add * q_f - u_in.clone() - t.clone()),
                    );
                    builder.assert_zero(
                        sel.clone() * (v_out.clone() + t - u_in - b_sub * q_f),
                    );
                    let mut tr = builder.when_transition();
                    tr.assert_zero(sel.clone() * (next.state[bf.u].into() - u_out));
                    tr.assert_zero(sel.clone() * (next.state[bf.v].into() - v_out));
                }
                let mut tr = builder.when_transition();
                for j in 0..N {
                    if !touched[j] {
                        tr.assert_zero(sel.clone() * (next.state[j].into() - local.state[j].into()));
                    }
                }
            }
        }

        // 6. Matrix-vector MAC (+A_hat * z_hat and -t1_2d_hat * c_hat) & acc preservation (degree 2!)
        {
            let mut mac_rems: [AB::Expr; 128] = core::array::from_fn(|_| AB::Expr::ZERO);
            let mut off = 0usize;
            for b in 0..128 {
                let q_div = pack_bits_expr::<AB>(&local.bits, &mut off, 24);
                let rem = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                mac_rems[b] = rem.clone();

                // Bind mac_state[b] == state[128*half + b]
                builder.assert_zero(
                    is_mac_h[0].clone() * (local.mac_state[b].into() - local.state[b].into()),
                );
                builder.assert_zero(
                    is_mac_h[1].clone() * (local.mac_state[b].into() - local.state[128 + b].into()),
                );

                // Positive MAC: is_mac_pos * (mac_in - q_div * Q - rem) + coeff_a * mac_state == 0
                // Note coeff_a is identically 0 whenever is_mac_pos == 0!
                builder.assert_zero(
                    is_mac_pos.clone() * (local.mac_in[b].into() - q_div.clone() * q_f - rem.clone())
                        + coeff_a[b].clone() * local.mac_state[b].into(),
                );
                // Negative MAC: is_mac_neg * (mac_in + q_div * Q - rem) - coeff_t * mac_state == 0
                // Note coeff_t is identically 0 whenever is_mac_neg == 0!
                builder.assert_zero(
                    is_mac_neg.clone() * (local.mac_in[b].into() + q_div * q_f - rem)
                        - coeff_t[b].clone() * local.mac_state[b].into(),
                );
            }

            // Bind mac_in and update/preserve acc[k]
            let mut tr = builder.when_transition();
            for k in 0..K {
                for half in 0..2 {
                    let sel = &is_mac_kh[k][half];
                    let not_sel = AB::Expr::ONE - sel.clone();
                    let base = half * 128;
                    for b in 0..128 {
                        let j = base + b;
                        tr.assert_zero(
                            sel.clone() * (local.mac_in[b].into() - local.acc[k][j].into()),
                        );
                        tr.assert_zero(
                            sel.clone() * (next.acc[k][j].into() - mac_rems[b].clone()),
                        );
                        tr.assert_zero(
                            not_sel.clone() * (next.acc[k][j].into() - local.acc[k][j].into()),
                        );
                    }
                }
            }
        }

        // 7. Challenge polynomial c in {-1, 0, 1} and weight accumulation (degree 2!)
        let is_c_any = is_c_h[0].clone() + is_c_h[1].clone();
        {
            let mut c_delta = AB::Expr::ZERO;
            let mut off = 0usize;
            let q_minus_1 = Goldilocks::from_u64(Q - 1);
            for b in 0..128 {
                let c_pos: AB::Expr = local.bits[off].into();
                off += 1;
                let c_neg: AB::Expr = local.bits[off].into();
                off += 1;
                builder.assert_zero(is_c_any.clone() * c_pos.clone() * c_neg.clone());
                let c_mod_q = c_pos.clone() + c_neg.clone() * q_minus_1;
                builder.assert_zero(is_c_h[0].clone() * (local.state[b].into() - c_mod_q.clone()));
                builder.assert_zero(is_c_h[1].clone() * (local.state[128 + b].into() - c_mod_q));
                c_delta += c_pos + c_neg;
            }
            let mut tr = builder.when_transition();
            tr.assert_eq(
                next.c_weight.into() - local.c_weight.into(),
                is_c_any * c_delta,
            );
        }

        // 8. Inverse NTT (8 stages x 2 halves = 16 selectors, 64 butterflies/row, degree 2!)
        for stage in 0..8 {
            let bfs = inverse_ntt_stage_butterflies(stage);
            for half in 0..2 {
                let sel = &is_inv_ntt[stage * 2 + half];
                let mut touched = [false; N];
                let mut off = 0usize;
                for b in 0..64 {
                    let bf = bfs[half * 64 + b];
                    touched[bf.u] = true;
                    touched[bf.v] = true;
                    let q_div = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let diff = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let u_out = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let v_out = pack_bits_expr::<AB>(&local.bits, &mut off, 23);
                    let b_add: AB::Expr = local.bits[off].into();
                    off += 1;
                    let b_sub: AB::Expr = local.bits[off].into();
                    off += 1;

                    let u_in: AB::Expr = local.state[bf.u].into();
                    let v_in: AB::Expr = local.state[bf.v].into();
                    let neg_zeta_f = Goldilocks::from_u64(bf.zeta);

                    builder.assert_zero(
                        sel.clone() * (u_out.clone() + b_add * q_f - u_in.clone() - v_in.clone()),
                    );
                    builder.assert_zero(
                        sel.clone() * (diff.clone() + v_in - u_in - b_sub * q_f),
                    );
                    builder.assert_zero(
                        sel.clone() * (diff * neg_zeta_f - q_div * q_f - v_out.clone()),
                    );
                    let mut tr = builder.when_transition();
                    tr.assert_zero(sel.clone() * (next.state[bf.u].into() - u_out));
                    tr.assert_zero(sel.clone() * (next.state[bf.v].into() - v_out));
                }
                let mut tr = builder.when_transition();
                for j in 0..N {
                    if !touched[j] {
                        tr.assert_zero(sel.clone() * (next.state[j].into() - local.state[j].into()));
                    }
                }
            }
        }

        // 9. Final invNTT scaling by 256^{-1} mod Q (128 coeffs/row, degree 2!)
        {
            let n_inv_f = Goldilocks::from_u64(N_INV_MOD_Q);
            let mut off = 0usize;
            for b in 0..128 {
                let q_div = pack_bits_expr::<AB>(&local.bits, &mut off, 24);
                let rem = pack_bits_expr::<AB>(&local.bits, &mut off, 23);

                builder.assert_zero(
                    is_scale_h[0].clone()
                        * (local.state[b].into() * n_inv_f - q_div.clone() * q_f - rem.clone()),
                );
                builder.assert_zero(
                    is_scale_h[1].clone()
                        * (local.state[128 + b].into() * n_inv_f - q_div * q_f - rem.clone()),
                );

                let mut tr = builder.when_transition();
                tr.assert_zero(is_scale_h[0].clone() * (next.state[b].into() - rem.clone()));
                tr.assert_zero(
                    is_scale_h[0].clone() * (next.state[128 + b].into() - local.state[128 + b].into()),
                );
                tr.assert_zero(is_scale_h[1].clone() * (next.state[128 + b].into() - rem));
                tr.assert_zero(
                    is_scale_h[1].clone() * (next.state[b].into() - local.state[b].into()),
                );
            }
        }

        // 10. Exact FIPS 204 Decompose + UseHint + hint weight (64 coeffs/row, degree <= 3!)
        let is_uh_any = is_uh_chunk[0].clone()
            + is_uh_chunk[1].clone()
            + is_uh_chunk[2].clone()
            + is_uh_chunk[3].clone();
        {
            let two_g2 = Goldilocks::from_u64((2 * p.gamma2) as u64);
            let g2_minus_1 = Goldilocks::from_u64((p.gamma2 - 1) as u64);
            let m_f = Goldilocks::from_u64(p.m_bins);
            let m_minus_1 = Goldilocks::from_u64(p.m_bins - 1);

            let mut hint_delta = AB::Expr::ZERO;
            let mut off = 0usize;
            for b in 0..64 {
                let r1 = pack_bits_expr::<AB>(&local.bits, &mut off, r1_bits);
                let w1 = pack_bits_expr::<AB>(&local.bits, &mut off, r1_bits);
                let (r1_slack, w1_slack) = if p.m_bins != 16 {
                    let s1 = pack_bits_expr::<AB>(&local.bits, &mut off, r1_bits);
                    let s2 = pack_bits_expr::<AB>(&local.bits, &mut off, r1_bits);
                    (Some(s1), Some(s2))
                } else {
                    (None, None)
                };
                let r0_lo = pack_bits_expr::<AB>(&local.bits, &mut off, r0_bits);
                let r0_hi = pack_bits_expr::<AB>(&local.bits, &mut off, r0_bits);
                let is_pos: AB::Expr = local.bits[off].into();
                off += 1;
                let wrap: AB::Expr = local.bits[off].into();
                off += 1;
                let h_bit: AB::Expr = local.bits[off].into();
                off += 1;
                let b_hi: AB::Expr = local.bits[off].into();
                off += 1;
                let b_lo: AB::Expr = local.bits[off].into();
                off += 1;

                // Exact m_bins upper bound for ML-DSA-44 (m = 44)
                if let (Some(s1), Some(s2)) = (r1_slack, w1_slack) {
                    builder.assert_zero(is_uh_any.clone() * (r1.clone() + s1 - m_minus_1));
                    builder.assert_zero(is_uh_any.clone() * (w1.clone() + s2 - m_minus_1));
                }

                // wrap => r1 == 0 and is_pos == 0 (degree 3 with is_uh_any)
                builder.assert_zero(is_uh_any.clone() * wrap.clone() * r1.clone());
                builder.assert_zero(is_uh_any.clone() * wrap.clone() * is_pos.clone());

                // Exact r0 range: min_r0 = is_pos + wrap, max_r0 = (gamma2 - 1) + is_pos + wrap
                // r0_abs = r0_lo + is_pos + wrap; r0_abs + r0_hi == (gamma2 - 1) + is_pos + wrap
                let min_r0 = is_pos.clone() + wrap.clone();
                let r0_abs = r0_lo.clone() + min_r0.clone();
                builder.assert_zero(
                    is_uh_any.clone() * (r0_lo + r0_hi - g2_minus_1),
                );

                // Decompose reconstruction:
                // w_approx + (1 - is_pos) * r0_abs == r1 * (2*gamma2) + wrap * Q + is_pos * r0_abs
                // => w_approx == r1 * (2*gamma2) + wrap * Q + (2*is_pos - 1) * r0_abs
                let two_is_pos_m1 = is_pos.clone() + is_pos.clone() - AB::Expr::ONE;
                let recon = r1.clone() * two_g2 + wrap * q_f + two_is_pos_m1.clone() * r0_abs;
                for c in 0..4 {
                    builder.assert_zero(
                        is_uh_chunk[c].clone() * (local.state[c * 64 + b].into() - recon.clone()),
                    );
                }

                // UseHint(h, r1, is_pos) == w1:
                // w1 + b_hi * m == r1 + h * (2*is_pos - 1) + b_lo * m
                let step = h_bit.clone() * two_is_pos_m1;
                builder.assert_zero(
                    is_uh_any.clone() * (w1 + b_hi * m_f - r1 - step - b_lo * m_f),
                );

                hint_delta += h_bit;
            }
            let mut tr = builder.when_transition();
            tr.assert_eq(
                next.hint_weight.into() - local.hint_weight.into(),
                is_uh_any * hint_delta,
            );
        }
    }
}
