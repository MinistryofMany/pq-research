use crate::signet_key_pin_constant;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug)]
pub enum Gate {
    Xor(u32, u32, u32),
    And(u32, u32, u32),
    Inv(u32, u32),
}

/// Boolean circuit with Signet inputs `[0..num_inputs_a)` and Minister inputs
/// `[num_inputs_a..num_inputs_a + num_inputs_b)`.
#[derive(Clone, Debug)]
pub struct Circuit {
    pub name: &'static str,
    pub num_inputs_a: usize,
    pub num_inputs_b: usize,
    pub num_wires: usize,
    pub gates: Vec<Gate>,
    pub outputs: Vec<u32>,
    pub num_and_gates: usize,
    pub num_xor_gates: usize,
    pub num_inv_gates: usize,
}

impl Circuit {
    /// Plaintext evaluation for unit tests and reference verification.
    pub fn eval_plaintext(&self, inputs_a: &[bool], inputs_b: &[bool]) -> Vec<bool> {
        assert_eq!(inputs_a.len(), self.num_inputs_a);
        assert_eq!(inputs_b.len(), self.num_inputs_b);
        let mut wires = vec![false; self.num_wires];
        wires[..self.num_inputs_a].copy_from_slice(inputs_a);
        wires[self.num_inputs_a..self.num_inputs_a + self.num_inputs_b].copy_from_slice(inputs_b);
        for &g in &self.gates {
            match g {
                Gate::Xor(a, b, c) => wires[c as usize] = wires[a as usize] ^ wires[b as usize],
                Gate::And(a, b, c) => wires[c as usize] = wires[a as usize] & wires[b as usize],
                Gate::Inv(a, c) => wires[c as usize] = !wires[a as usize],
            }
        }
        self.outputs.iter().map(|&w| wires[w as usize]).collect()
    }
}

/// Convert bytes to LSB-first bit vector (bit `0` of byte `0` first).
pub fn bytes_to_bits(bytes: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for &byte in bytes {
        for bit in 0..8 {
            bits.push(((byte >> bit) & 1) != 0);
        }
    }
    bits
}

/// Convert LSB-first bit vector back to bytes.
pub fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    assert_eq!(bits.len() % 8, 0);
    let mut out = vec![0u8; bits.len() / 8];
    for (idx, &b) in bits.iter().enumerate() {
        if b {
            out[idx / 8] |= 1 << (idx % 8);
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
enum Wire {
    Const(bool),
    Var(u32),
}

struct Builder {
    num_inputs_a: usize,
    num_inputs_b: usize,
    next_wire: u32,
    gates: Vec<Gate>,
    num_and: usize,
    num_xor: usize,
    num_inv: usize,
    zero_wire: Option<u32>,
}

impl Builder {
    fn new(num_inputs_a: usize, num_inputs_b: usize) -> Self {
        Self {
            num_inputs_a,
            num_inputs_b,
            next_wire: (num_inputs_a + num_inputs_b) as u32,
            gates: Vec::new(),
            num_and: 0,
            num_xor: 0,
            num_inv: 0,
            zero_wire: None,
        }
    }

    fn alloc(&mut self) -> u32 {
        let w = self.next_wire;
        self.next_wire += 1;
        w
    }

    fn inv(&mut self, a: Wire) -> Wire {
        match a {
            Wire::Const(v) => Wire::Const(!v),
            Wire::Var(w) => {
                let c = self.alloc();
                self.gates.push(Gate::Inv(w, c));
                self.num_inv += 1;
                Wire::Var(c)
            }
        }
    }

    fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        match (a, b) {
            (Wire::Const(x), Wire::Const(y)) => Wire::Const(x ^ y),
            (Wire::Const(false), v) | (v, Wire::Const(false)) => v,
            (Wire::Const(true), v) | (v, Wire::Const(true)) => self.inv(v),
            (Wire::Var(wa), Wire::Var(wb)) => {
                if wa == wb {
                    return Wire::Const(false);
                }
                let c = self.alloc();
                self.gates.push(Gate::Xor(wa, wb, c));
                self.num_xor += 1;
                Wire::Var(c)
            }
        }
    }

    fn and(&mut self, a: Wire, b: Wire) -> Wire {
        match (a, b) {
            (Wire::Const(x), Wire::Const(y)) => Wire::Const(x & y),
            (Wire::Const(false), _) | (_, Wire::Const(false)) => Wire::Const(false),
            (Wire::Const(true), v) | (v, Wire::Const(true)) => v,
            (Wire::Var(wa), Wire::Var(wb)) => {
                if wa == wb {
                    return Wire::Var(wa);
                }
                let c = self.alloc();
                self.gates.push(Gate::And(wa, wb, c));
                self.num_and += 1;
                Wire::Var(c)
            }
        }
    }

    fn materialize(&mut self, w: Wire) -> u32 {
        match w {
            Wire::Var(id) => id,
            Wire::Const(val) => {
                let z = match self.zero_wire {
                    Some(z) => z,
                    None => {
                        let c = self.alloc();
                        self.gates.push(Gate::Xor(0, 0, c));
                        self.num_xor += 1;
                        self.zero_wire = Some(c);
                        c
                    }
                };
                if !val {
                    z
                } else {
                    let c = self.alloc();
                    self.gates.push(Gate::Inv(z, c));
                    self.num_inv += 1;
                    c
                }
            }
        }
    }

    fn finish(mut self, name: &'static str, outputs: Vec<Wire>) -> Circuit {
        let out_ids: Vec<u32> = outputs.into_iter().map(|w| self.materialize(w)).collect();
        Circuit {
            name,
            num_inputs_a: self.num_inputs_a,
            num_inputs_b: self.num_inputs_b,
            num_wires: self.next_wire as usize,
            gates: self.gates,
            outputs: out_ids,
            num_and_gates: self.num_and,
            num_xor_gates: self.num_xor,
            num_inv_gates: self.num_inv,
        }
    }
}

// ---------------------------------------------------------------------------
// Tower-Field GF(((2^2)^2)^2) AES S-Box (36 AND gates/S-box, algebraically exact)
// ---------------------------------------------------------------------------

// Scalar tower-field arithmetic used once at init to compute the exact 8x8 linear
// isomorphism between AES GF(2)[x]/(x^8+x^4+x^3+x+1) and GF(((2^2)^2)^2).
fn gf2_2_mul_u8(a: u8, b: u8) -> u8 {
    let (a0, a1) = (a & 1, (a >> 1) & 1);
    let (b0, b1) = (b & 1, (b >> 1) & 1);
    let p0 = a0 & b0;
    let p1 = a1 & b1;
    let p2 = (a0 ^ a1) & (b0 ^ b1);
    (p1 ^ p0) | ((p2 ^ p0) << 1)
}

fn gf2_2_scale_w_u8(a: u8) -> u8 {
    let (a0, a1) = (a & 1, (a >> 1) & 1);
    a1 | ((a0 ^ a1) << 1)
}

fn gf2_4_mul_u8(a: u8, b: u8) -> u8 {
    let (a0, a1) = (a & 3, (a >> 2) & 3);
    let (b0, b1) = (b & 3, (b >> 2) & 3);
    let p0 = gf2_2_mul_u8(a0, b0);
    let p1 = gf2_2_mul_u8(a1, b1);
    let p2 = gf2_2_mul_u8(a0 ^ a1, b0 ^ b1);
    let lo = gf2_2_scale_w_u8(p1) ^ p0;
    let hi = p2 ^ p0;
    lo | (hi << 2)
}

fn gf2_4_scale_yw_u8(a: u8) -> u8 {
    // Multiply by nu = y*w = (a1=2, a0=0) in GF(2^4) = GF(2^2)[y]/(y^2+y+w)
    gf2_4_mul_u8(a, 0b10_00)
}

fn gf2_8_tower_mul_u8(a: u8, b: u8) -> u8 {
    let (a0, a1) = (a & 0xf, (a >> 4) & 0xf);
    let (b0, b1) = (b & 0xf, (b >> 4) & 0xf);
    let p0 = gf2_4_mul_u8(a0, b0);
    let p1 = gf2_4_mul_u8(a1, b1);
    let p2 = gf2_4_mul_u8(a0 ^ a1, b0 ^ b1);
    let lo = gf2_4_scale_yw_u8(p1) ^ p0;
    let hi = p2 ^ p0;
    lo | (hi << 4)
}

/// Returns `(to_tower_rows, from_tower_rows)` as 8x8 GF(2) matrices (row `r` is a bitmask of input bits).
fn aes_tower_isomorphism() -> &'static ([u8; 8], [u8; 8]) {
    static ISO: OnceLock<([u8; 8], [u8; 8])> = OnceLock::new();
    ISO.get_or_init(|| {
        // Find root g of x^8 + x^4 + x^3 + x + 1 in the tower field
        let mut g = 0u8;
        for cand in 2u8..=255 {
            let mut p = 1u8;
            let mut powers = [0u8; 9];
            powers[0] = 1;
            for k in 1..=8 {
                p = gf2_8_tower_mul_u8(p, cand);
                powers[k] = p;
            }
            if (powers[8] ^ powers[4] ^ powers[3] ^ powers[1] ^ 1) == 0 {
                g = cand;
                break;
            }
        }
        assert_ne!(g, 0, "failed to find AES polynomial root in tower field");

        // Column j of M is g^j (maps standard basis x^j -> tower basis)
        let mut cols = [0u8; 8];
        cols[0] = 1;
        for j in 1..8 {
            cols[j] = gf2_8_tower_mul_u8(cols[j - 1], g);
        }

        // Convert columns to rows: to_tower[r] has bit j set iff bit r of cols[j] is 1
        let mut to_tower = [0u8; 8];
        for r in 0..8 {
            let mut mask = 0u8;
            for j in 0..8 {
                if ((cols[j] >> r) & 1) != 0 {
                    mask |= 1 << j;
                }
            }
            to_tower[r] = mask;
        }

        // Invert 8x8 GF(2) matrix via Gauss-Jordan
        let mut a = to_tower;
        let mut inv = [0u8; 8];
        for i in 0..8 {
            inv[i] = 1 << i;
        }
        for col in 0..8 {
            let pivot = (col..8).find(|&r| ((a[r] >> col) & 1) != 0).unwrap();
            a.swap(col, pivot);
            inv.swap(col, pivot);
            for r in 0..8 {
                if r != col && ((a[r] >> col) & 1) != 0 {
                    a[r] ^= a[col];
                    inv[r] ^= inv[col];
                }
            }
        }
        (to_tower, inv)
    })
}

fn gf2_2_mul(b: &mut Builder, x: [Wire; 2], y: [Wire; 2]) -> [Wire; 2] {
    let p0 = b.and(x[0], y[0]);
    let p1 = b.and(x[1], y[1]);
    let x01 = b.xor(x[0], x[1]);
    let y01 = b.xor(y[0], y[1]);
    let p2 = b.and(x01, y01);
    [b.xor(p1, p0), b.xor(p2, p0)]
}

fn gf2_2_scale_w(b: &mut Builder, x: [Wire; 2]) -> [Wire; 2] {
    [x[1], b.xor(x[0], x[1])]
}

fn gf2_2_sq_inv(b: &mut Builder, x: [Wire; 2]) -> [Wire; 2] {
    // In GF(2^2), x^2 == x^{-1} = (x1 w + (x0 ^ x1))
    [b.xor(x[0], x[1]), x[1]]
}

fn gf2_4_xor(b: &mut Builder, x: [Wire; 4], y: [Wire; 4]) -> [Wire; 4] {
    [
        b.xor(x[0], y[0]),
        b.xor(x[1], y[1]),
        b.xor(x[2], y[2]),
        b.xor(x[3], y[3]),
    ]
}

fn gf2_4_mul(b: &mut Builder, x: [Wire; 4], y: [Wire; 4]) -> [Wire; 4] {
    let x0 = [x[0], x[1]];
    let x1 = [x[2], x[3]];
    let y0 = [y[0], y[1]];
    let y1 = [y[2], y[3]];
    let p0 = gf2_2_mul(b, x0, y0);
    let p1 = gf2_2_mul(b, x1, y1);
    let x01 = [b.xor(x0[0], x1[0]), b.xor(x0[1], x1[1])];
    let y01 = [b.xor(y0[0], y1[0]), b.xor(y0[1], y1[1])];
    let p2 = gf2_2_mul(b, x01, y01);
    let sp1 = gf2_2_scale_w(b, p1);
    let lo = [b.xor(sp1[0], p0[0]), b.xor(sp1[1], p0[1])];
    let hi = [b.xor(p2[0], p0[0]), b.xor(p2[1], p0[1])];
    [lo[0], lo[1], hi[0], hi[1]]
}

/// GF(2^4) inversion: 9 AND gates (3 in `a0*a1` + 6 in `n_inv * x^4`).
fn gf2_4_inv(b: &mut Builder, x: [Wire; 4]) -> [Wire; 4] {
    let a0 = [x[0], x[1]];
    let a1 = [x[2], x[3]];
    // N = a1^2 * w ^ a0^2 ^ a0 * a1
    let a1_sq = gf2_2_sq_inv(b, a1);
    let a1_sq_w = gf2_2_scale_w(b, a1_sq);
    let a0_sq = gf2_2_sq_inv(b, a0);
    let a0_a1 = gf2_2_mul(b, a0, a1);
    let n0_tmp = b.xor(a1_sq_w[0], a0_sq[0]);
    let n1_tmp = b.xor(a1_sq_w[1], a0_sq[1]);
    let n = [b.xor(n0_tmp, a0_a1[0]), b.xor(n1_tmp, a0_a1[1])];
    let n_inv = gf2_2_sq_inv(b, n);
    let a0_xor_a1 = [b.xor(a0[0], a1[0]), b.xor(a0[1], a1[1])];
    let lo = gf2_2_mul(b, n_inv, a0_xor_a1);
    let hi = gf2_2_mul(b, n_inv, a1);
    [lo[0], lo[1], hi[0], hi[1]]
}

/// Square in GF(2^4): `(a1 y + a0)^2 = a1^2 (y + w) + a0^2`.
fn gf2_4_sq(b: &mut Builder, x: [Wire; 4]) -> [Wire; 4] {
    let a0_sq = gf2_2_sq_inv(b, [x[0], x[1]]);
    let a1_sq = gf2_2_sq_inv(b, [x[2], x[3]]);
    let a1_sq_w = gf2_2_scale_w(b, a1_sq);
    [
        b.xor(a0_sq[0], a1_sq_w[0]),
        b.xor(a0_sq[1], a1_sq_w[1]),
        a1_sq[0],
        a1_sq[1],
    ]
}

/// Scale by `nu = y*w` in GF(2^4): `(a1 y + a0) * (y w) = (a1 w + a0 w) y + a1 w^2`.
fn gf2_4_scale_yw(b: &mut Builder, x: [Wire; 4]) -> [Wire; 4] {
    let a0 = [x[0], x[1]];
    let a1 = [x[2], x[3]];
    // a1 * w^2 = a1 * (w + 1) = (a1_0^a1_1, a1_0) -> wait:
    // (a1_1 w + a1_0)(w + 1) = a1_1 (w+1) + (a1_1 + a1_0) w + a1_0 = a1_0 w + (a1_1 + a1_0)
    let lo = [b.xor(a1[0], a1[1]), a1[0]];
    let a0_xor_a1 = [b.xor(a0[0], a1[0]), b.xor(a0[1], a1[1])];
    let hi = gf2_2_scale_w(b, a0_xor_a1);
    [lo[0], lo[1], hi[0], hi[1]]
}

fn apply_gf2_mat(b: &mut Builder, mat_rows: &[u8; 8], x: [Wire; 8]) -> [Wire; 8] {
    let mut out = [Wire::Const(false); 8];
    for r in 0..8 {
        let mut acc = Wire::Const(false);
        for c in 0..8 {
            if ((mat_rows[r] >> c) & 1) != 0 {
                acc = b.xor(acc, x[c]);
            }
        }
        out[r] = acc;
    }
    out
}

/// Exact FIPS 197 AES S-Box (36 AND gates).
fn aes_sbox(b: &mut Builder, x: [Wire; 8]) -> [Wire; 8] {
    let (to_tower, from_tower) = aes_tower_isomorphism();
    let t = apply_gf2_mat(b, to_tower, x);

    // GF(2^8) inversion in tower field (9 + 9 + 9 + 9 = 36 AND gates)
    let b0 = [t[0], t[1], t[2], t[3]];
    let b1 = [t[4], t[5], t[6], t[7]];
    let b1_sq = gf2_4_sq(b, b1);
    let b1_sq_nu = gf2_4_scale_yw(b, b1_sq);
    let b0_sq = gf2_4_sq(b, b0);
    let b0_b1 = gf2_4_mul(b, b0, b1);
    let n_tmp = gf2_4_xor(b, b1_sq_nu, b0_sq);
    let n = gf2_4_xor(b, n_tmp, b0_b1);
    let n_inv = gf2_4_inv(b, n);
    let b0_xor_b1 = gf2_4_xor(b, b0, b1);
    let lo = gf2_4_mul(b, n_inv, b0_xor_b1);
    let hi = gf2_4_mul(b, n_inv, b1);
    let inv_t = [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]];

    // Map back to AES basis
    let y = apply_gf2_mat(b, from_tower, inv_t);

    // AES affine transformation: out[i] = y[i] ^ y[(i+4)%8] ^ y[(i+5)%8] ^ y[(i+6)%8] ^ y[(i+7)%8] ^ c[i]
    // where c = 0x63 = 0b0110_0011 (LSB-first: bits 0, 1, 5, 6 are 1)
    let mut out = [Wire::Const(false); 8];
    for i in 0..8 {
        let v = b.xor(y[i], y[(i + 4) % 8]);
        let v = b.xor(v, y[(i + 5) % 8]);
        let v = b.xor(v, y[(i + 6) % 8]);
        let v = b.xor(v, y[(i + 7) % 8]);
        out[i] = if ((0x63u8 >> i) & 1) != 0 { b.inv(v) } else { v };
    }
    out
}

fn xor_byte(b: &mut Builder, x: [Wire; 8], y: [Wire; 8]) -> [Wire; 8] {
    let mut out = [Wire::Const(false); 8];
    for i in 0..8 {
        out[i] = b.xor(x[i], y[i]);
    }
    out
}

fn const_byte(val: u8) -> [Wire; 8] {
    let mut out = [Wire::Const(false); 8];
    for i in 0..8 {
        out[i] = Wire::Const(((val >> i) & 1) != 0);
    }
    out
}

fn xtime(b: &mut Builder, x: [Wire; 8]) -> [Wire; 8] {
    // Multiply by x mod (x^8 + x^4 + x^3 + x + 1)
    let hi = x[7];
    [
        hi,
        b.xor(x[0], hi),
        x[1],
        b.xor(x[2], hi),
        b.xor(x[3], hi),
        x[4],
        x[5],
        x[6],
    ]
}

fn aes256_expand_key(b: &mut Builder, key: &[[Wire; 8]; 32]) -> [[[Wire; 8]; 16]; 15] {
    // 60 4-byte words = 240 bytes = 15 round keys
    let mut w = [[[Wire::Const(false); 8]; 4]; 60];
    for i in 0..8 {
        for j in 0..4 {
            w[i][j] = key[4 * i + j];
        }
    }
    const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            // RotWord + SubWord + Rcon
            temp = [
                aes_sbox(b, temp[1]),
                aes_sbox(b, temp[2]),
                aes_sbox(b, temp[3]),
                aes_sbox(b, temp[0]),
            ];
            let rc = const_byte(RCON[i / 8 - 1]);
            temp[0] = xor_byte(b, temp[0], rc);
        } else if i % 8 == 4 {
            // SubWord
            temp = [
                aes_sbox(b, temp[0]),
                aes_sbox(b, temp[1]),
                aes_sbox(b, temp[2]),
                aes_sbox(b, temp[3]),
            ];
        }
        for j in 0..4 {
            w[i][j] = xor_byte(b, w[i - 8][j], temp[j]);
        }
    }

    let mut rks = [[[Wire::Const(false); 8]; 16]; 15];
    for r in 0..15 {
        for col in 0..4 {
            for row in 0..4 {
                rks[r][4 * col + row] = w[4 * r + col][row];
            }
        }
    }
    rks
}

fn aes256_encrypt_block_with_rks(
    b: &mut Builder,
    rks: &[[[Wire; 8]; 16]; 15],
    pt: &[[Wire; 8]; 16],
) -> [[Wire; 8]; 16] {
    let mut s = *pt;
    // Initial AddRoundKey
    for i in 0..16 {
        s[i] = xor_byte(b, s[i], rks[0][i]);
    }
    for round in 1..=14 {
        // SubBytes
        for i in 0..16 {
            s[i] = aes_sbox(b, s[i]);
        }
        // ShiftRows (column-major: index = 4*col + row)
        let prev = s;
        for col in 0..4 {
            s[4 * col] = prev[4 * col];
            s[4 * col + 1] = prev[4 * ((col + 1) % 4) + 1];
            s[4 * col + 2] = prev[4 * ((col + 2) % 4) + 2];
            s[4 * col + 3] = prev[4 * ((col + 3) % 4) + 3];
        }
        // MixColumns (rounds 1..=13)
        if round < 14 {
            for col in 0..4 {
                let a0 = s[4 * col];
                let a1 = s[4 * col + 1];
                let a2 = s[4 * col + 2];
                let a3 = s[4 * col + 3];
                let a0_xor_a1 = xor_byte(b, a0, a1);
                let a2_xor_a3 = xor_byte(b, a2, a3);
                let t = xor_byte(b, a0_xor_a1, a2_xor_a3);
                let u = a0;
                let a01 = xtime(b, a0_xor_a1);
                let a1_xor_a2 = xor_byte(b, a1, a2);
                let a12 = xtime(b, a1_xor_a2);
                let a23 = xtime(b, a2_xor_a3);
                let a3_xor_u = xor_byte(b, a3, u);
                let a30 = xtime(b, a3_xor_u);
                let r0 = xor_byte(b, a01, t);
                let r1 = xor_byte(b, a12, t);
                let r2 = xor_byte(b, a23, t);
                let r3 = xor_byte(b, a30, t);
                s[4 * col] = xor_byte(b, a0, r0);
                s[4 * col + 1] = xor_byte(b, a1, r1);
                s[4 * col + 2] = xor_byte(b, a2, r2);
                s[4 * col + 3] = xor_byte(b, a3, r3);
            }
        }
        // AddRoundKey
        for i in 0..16 {
            s[i] = xor_byte(b, s[i], rks[round][i]);
        }
    }
    s
}

/// Build the 4-block AES-256 Davies-Meyer Nullifier + In-Circuit Key Pinning circuit:
/// - Inputs A (Signet, 256 bits): secret key `K`
/// - Inputs B (Minister, 256 bits): input digest `x = x_0 || x_1`
/// - Outputs (512 bits): `N_dedup (256 bits) || Com_K (256 bits)`
///   where all 4 AES-256 blocks share the exact same expanded key schedule of `K`!
pub fn build_aes256_dm_circuit() -> Circuit {
    let mut b = Builder::new(256, 256);

    let mut key = [[Wire::Const(false); 8]; 32];
    for byte_i in 0..32 {
        for bit_i in 0..8 {
            key[byte_i][bit_i] = Wire::Var((byte_i * 8 + bit_i) as u32);
        }
    }

    let mut x_bytes = [[Wire::Const(false); 8]; 32];
    for byte_i in 0..32 {
        for bit_i in 0..8 {
            x_bytes[byte_i][bit_i] = Wire::Var((256 + byte_i * 8 + bit_i) as u32);
        }
    }

    let pin_const = signet_key_pin_constant();
    let mut pin_bytes = [[Wire::Const(false); 8]; 32];
    for byte_i in 0..32 {
        pin_bytes[byte_i] = const_byte(pin_const[byte_i]);
    }

    // Expand AES-256 key schedule ONCE for all 4 blocks!
    let rks = aes256_expand_key(&mut b, &key);

    let mut outputs = Vec::with_capacity(512);
    // Blocks 0 & 1: N_dedup = (AES_K(x_0) ^ x_0) || (AES_K(x_1) ^ x_1)
    for half in 0..2 {
        let mut blk = [[Wire::Const(false); 8]; 16];
        blk.copy_from_slice(&x_bytes[half * 16..(half + 1) * 16]);
        let enc = aes256_encrypt_block_with_rks(&mut b, &rks, &blk);
        for i in 0..16 {
            let dm = xor_byte(&mut b, enc[i], blk[i]);
            outputs.extend_from_slice(&dm);
        }
    }
    // Blocks 2 & 3: Com_K = (AES_K(pin_0) ^ pin_0) || (AES_K(pin_1) ^ pin_1)
    for half in 0..2 {
        let mut blk = [[Wire::Const(false); 8]; 16];
        blk.copy_from_slice(&pin_bytes[half * 16..(half + 1) * 16]);
        let enc = aes256_encrypt_block_with_rks(&mut b, &rks, &blk);
        for i in 0..16 {
            let dm = xor_byte(&mut b, enc[i], blk[i]);
            outputs.extend_from_slice(&dm);
        }
    }

    b.finish("AES-256-DM (4 blocks + key pin)", outputs)
}

// ---------------------------------------------------------------------------
// SHA-256(K || x) + SHA-256(K || pin) Boolean Circuit (Exact FIPS 180-4)
// ---------------------------------------------------------------------------

type Word32 = [Wire; 32]; // LSB-first bit order (bit 0 = LSB, bit 31 = MSB)

fn const_u32(val: u32) -> Word32 {
    let mut w = [Wire::Const(false); 32];
    for i in 0..32 {
        w[i] = Wire::Const(((val >> i) & 1) != 0);
    }
    w
}

fn xor32(b: &mut Builder, x: Word32, y: Word32) -> Word32 {
    let mut out = [Wire::Const(false); 32];
    for i in 0..32 {
        out[i] = b.xor(x[i], y[i]);
    }
    out
}

fn rotr32(x: Word32, n: usize) -> Word32 {
    let mut out = [Wire::Const(false); 32];
    for i in 0..32 {
        out[i] = x[(i + n) % 32];
    }
    out
}

fn shr32(x: Word32, n: usize) -> Word32 {
    let mut out = [Wire::Const(false); 32];
    for i in 0..(32 - n) {
        out[i] = x[i + n];
    }
    out
}

/// 32-bit ripple-carry adder using 1 AND gate per bit (`c_out = c_in ^ ((a ^ c_in) & (b ^ c_in))`).
fn add32(b: &mut Builder, x: Word32, y: Word32) -> Word32 {
    let mut out = [Wire::Const(false); 32];
    let mut carry = Wire::Const(false);
    for i in 0..32 {
        let a_xor_c = b.xor(x[i], carry);
        let b_xor_c = b.xor(y[i], carry);
        out[i] = b.xor(a_xor_c, y[i]);
        if i < 31 {
            let t = b.and(a_xor_c, b_xor_c);
            carry = b.xor(t, carry);
        }
    }
    out
}

fn ch32(b: &mut Builder, e: Word32, f: Word32, g: Word32) -> Word32 {
    // Ch(e, f, g) = g ^ (e & (f ^ g)) — 1 AND per bit
    let mut out = [Wire::Const(false); 32];
    for i in 0..32 {
        let fg = b.xor(f[i], g[i]);
        let t = b.and(e[i], fg);
        out[i] = b.xor(g[i], t);
    }
    out
}

fn maj32(b: &mut Builder, a: Word32, b_w: Word32, c: Word32) -> Word32 {
    // Maj(a, b, c) = a ^ ((a ^ b) & (a ^ c)) — 1 AND per bit!!
    // Check: if a=0 -> 0 ^ (b & c) = b&c; if a=1 -> 1 ^ (!b & !c) = b|c. Exact!
    let mut out = [Wire::Const(false); 32];
    for i in 0..32 {
        let ab = b.xor(a[i], b_w[i]);
        let ac = b.xor(a[i], c[i]);
        let t = b.and(ab, ac);
        out[i] = b.xor(a[i], t);
    }
    out
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha256_compress(b: &mut Builder, state: [Word32; 8], block: [Word32; 16]) -> [Word32; 8] {
    let mut w = [[Wire::Const(false); 32]; 64];
    w[..16].copy_from_slice(&block);
    for i in 16..64 {
        let s0_a = xor32(b, rotr32(w[i - 15], 7), rotr32(w[i - 15], 18));
        let s0 = xor32(b, s0_a, shr32(w[i - 15], 3));
        let s1_a = xor32(b, rotr32(w[i - 2], 17), rotr32(w[i - 2], 19));
        let s1 = xor32(b, s1_a, shr32(w[i - 2], 10));
        let t1 = add32(b, w[i - 16], s0);
        let t2 = add32(b, w[i - 7], s1);
        w[i] = add32(b, t1, t2);
    }

    let [mut a, mut b_v, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    for i in 0..64 {
        let s1_a = xor32(b, rotr32(e, 6), rotr32(e, 11));
        let s1 = xor32(b, s1_a, rotr32(e, 25));
        let ch = ch32(b, e, f, g);
        let k_i = const_u32(SHA256_K[i]);
        let h_s1 = add32(b, h, s1);
        let h_s1_ch = add32(b, h_s1, ch);
        let k_w = add32(b, k_i, w[i]);
        let temp1 = add32(b, h_s1_ch, k_w);

        let s0_a = xor32(b, rotr32(a, 2), rotr32(a, 13));
        let s0 = xor32(b, s0_a, rotr32(a, 22));
        let maj = maj32(b, a, b_v, c);
        let temp2 = add32(b, s0, maj);

        h = g;
        g = f;
        f = e;
        e = add32(b, d, temp1);
        d = c;
        c = b_v;
        b_v = a;
        a = add32(b, temp1, temp2);
    }

    [
        add32(b, state[0], a),
        add32(b, state[1], b_v),
        add32(b, state[2], c),
        add32(b, state[3], d),
        add32(b, state[4], e),
        add32(b, state[5], f),
        add32(b, state[6], g),
        add32(b, state[7], h),
    ]
}

fn bytes32_to_be_words(bytes: &[[Wire; 8]; 32]) -> [Word32; 8] {
    let mut words = [[Wire::Const(false); 32]; 8];
    for w_idx in 0..8 {
        // Big-endian word: byte 0 is bits 24..31, byte 3 is bits 0..7
        for byte_in_w in 0..4 {
            let b_wires = bytes[4 * w_idx + byte_in_w];
            let shift = (3 - byte_in_w) * 8;
            for bit in 0..8 {
                words[w_idx][shift + bit] = b_wires[bit];
            }
        }
    }
    words
}

fn be_words_to_output_bits(words: &[Word32; 8]) -> Vec<Wire> {
    let mut out = Vec::with_capacity(256);
    for w in words {
        for byte_in_w in 0..4 {
            let shift = (3 - byte_in_w) * 8;
            for bit in 0..8 {
                out.push(w[shift + bit]);
            }
        }
    }
    out
}

/// Build the SHA-256(K || x) + SHA-256(K || pin) circuit (exact FIPS 180-4, 64-byte inputs).
pub fn build_sha256_prf_circuit() -> Circuit {
    let mut b = Builder::new(256, 256);

    let mut key = [[Wire::Const(false); 8]; 32];
    for byte_i in 0..32 {
        for bit_i in 0..8 {
            key[byte_i][bit_i] = Wire::Var((byte_i * 8 + bit_i) as u32);
        }
    }

    let mut x_bytes = [[Wire::Const(false); 8]; 32];
    for byte_i in 0..32 {
        for bit_i in 0..8 {
            x_bytes[byte_i][bit_i] = Wire::Var((256 + byte_i * 8 + bit_i) as u32);
        }
    }

    let pin_const = signet_key_pin_constant();
    let mut pin_bytes = [[Wire::Const(false); 8]; 32];
    for byte_i in 0..32 {
        pin_bytes[byte_i] = const_byte(pin_const[byte_i]);
    }

    let iv = SHA256_IV.map(const_u32);
    // Padding block for 64-byte (512-bit) message: 0x80000000, 0..., 0x00000200
    let mut pad_block = [const_u32(0); 16];
    pad_block[0] = const_u32(0x8000_0000);
    pad_block[15] = const_u32(512);

    let k_words = bytes32_to_be_words(&key);
    let x_words = bytes32_to_be_words(&x_bytes);
    let pin_words = bytes32_to_be_words(&pin_bytes);

    let mut blk_kx = [const_u32(0); 16];
    blk_kx[..8].copy_from_slice(&k_words);
    blk_kx[8..].copy_from_slice(&x_words);

    let st1 = sha256_compress(&mut b, iv, blk_kx);
    let n_dedup = sha256_compress(&mut b, st1, pad_block);

    let mut blk_kpin = [const_u32(0); 16];
    blk_kpin[..8].copy_from_slice(&k_words);
    blk_kpin[8..].copy_from_slice(&pin_words);

    let st2 = sha256_compress(&mut b, iv, blk_kpin);
    let com_k = sha256_compress(&mut b, st2, pad_block);

    let mut outputs = Vec::with_capacity(512);
    outputs.extend(be_words_to_output_bits(&n_dedup));
    outputs.extend(be_words_to_output_bits(&com_k));

    b.finish("SHA-256(K||x) + SHA-256(K||pin)", outputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode_minister_input, reference_aes256_dm, reference_sha256_prf};

    #[test]
    fn test_aes256_dm_circuit_matches_reference() {
        let circ = build_aes256_dm_circuit();
        let key = [0x42u8; 32];
        let x = encode_minister_input("github:1234567", "github");
        let (exp_n, exp_com) = reference_aes256_dm(&key, &x);

        let out_bits = circ.eval_plaintext(&bytes_to_bits(&key), &bytes_to_bits(&x));
        let out_bytes = bits_to_bytes(&out_bits);
        assert_eq!(&out_bytes[..32], &exp_n);
        assert_eq!(&out_bytes[32..64], &exp_com);
    }

    #[test]
    fn test_sha256_prf_circuit_matches_reference() {
        let circ = build_sha256_prf_circuit();
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(5));
        let x = encode_minister_input("alice@example.com", "email");
        let (exp_n, exp_com) = reference_sha256_prf(&key, &x);

        let out_bits = circ.eval_plaintext(&bytes_to_bits(&key), &bytes_to_bits(&x));
        let out_bytes = bits_to_bytes(&out_bits);
        assert_eq!(&out_bytes[..32], &exp_n);
        assert_eq!(&out_bytes[32..64], &exp_com);
    }
}
