use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

pub const Q: u64 = 8_380_417;
pub const Q_I64: i64 = 8_380_417;
pub const N: usize = 256;
pub const D: usize = 13;
pub const ZETA_ROOT: u64 = 1753;
/// 256^{-1} mod Q = 8347681
pub const N_INV_MOD_Q: u64 = 8_347_681;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsaParams {
    pub name: &'static str,
    pub k: usize,
    pub l: usize,
    pub gamma1: i64,
    pub gamma2: i64,
    pub tau: usize,
    pub beta: i64,
    pub omega: usize,
    pub lambda_div4: usize,
    pub w1_len: usize,
    pub z_packed_bits: usize,
    pub m_bins: u64,
}

pub const ML_DSA_44_PARAMS: MlDsaParams = MlDsaParams {
    name: "ML-DSA-44",
    k: 4,
    l: 4,
    gamma1: 1 << 17,        // 131072
    gamma2: (Q_I64 - 1) / 88, // 95232
    tau: 39,
    beta: 78,
    omega: 80,
    lambda_div4: 32,
    w1_len: 768,
    z_packed_bits: 18,
    m_bins: 44,
};

pub const ML_DSA_65_PARAMS: MlDsaParams = MlDsaParams {
    name: "ML-DSA-65",
    k: 6,
    l: 5,
    gamma1: 1 << 19,        // 524288
    gamma2: (Q_I64 - 1) / 32, // 261888
    tau: 49,
    beta: 196,
    omega: 55,
    lambda_div4: 48,
    w1_len: 768,
    z_packed_bits: 20,
    m_bins: 16,
};

pub fn pow_mod_q(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1u64;
    base %= Q;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % Q;
        }
        base = (base * base) % Q;
        exp >>= 1;
    }
    acc
}

pub fn bitrev8(mut x: usize) -> usize {
    let mut r = 0usize;
    for _ in 0..8 {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    r
}

pub fn zeta_table() -> [u64; 256] {
    core::array::from_fn(|m| {
        if m == 0 {
            0
        } else {
            pow_mod_q(ZETA_ROOT, bitrev8(m) as u64)
        }
    })
}

/// Forward NTT (FIPS 204 Algorithm 41) in canonical `[0, Q)`.
pub fn ntt_forward(poly: &[u64; N]) -> [u64; N] {
    let zetas = zeta_table();
    let mut w = *poly;
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let zeta = zetas[m];
            for j in start..(start + len) {
                let t = (zeta * w[j + len]) % Q;
                let u = w[j];
                w[j] = (u + t) % Q;
                w[j + len] = (u + Q - t) % Q;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    w
}

/// Inverse NTT (FIPS 204 Algorithm 42) in canonical `[0, Q)`.
pub fn ntt_inverse(poly: &[u64; N]) -> [u64; N] {
    let zetas = zeta_table();
    let mut w = *poly;
    let mut m = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let neg_zeta = (Q - zetas[m]) % Q;
            for j in start..(start + len) {
                let u = w[j];
                let v = w[j + len];
                w[j] = (u + v) % Q;
                let diff = (u + Q - v) % Q;
                w[j + len] = (neg_zeta * diff) % Q;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in &mut w {
        *coeff = (*coeff * N_INV_MOD_Q) % Q;
    }
    w
}

/// FIPS 204 Algorithm 36 `Decompose(r)` returning `(r1, r0, wrap)`.
pub fn decompose_fips204(gamma2: i64, r: u64) -> (u64, i64, bool) {
    let rp = (r % Q) as i64;
    let alpha = 2 * gamma2;
    let mut r0 = rp % alpha;
    if r0 > gamma2 {
        r0 -= alpha;
    }
    if rp - r0 == Q_I64 - 1 {
        (0, r0 - 1, true)
    } else {
        (((rp - r0) / alpha) as u64, r0, false)
    }
}

/// FIPS 204 Algorithm 40 `UseHint(h, r)`.
pub fn use_hint_fips204(gamma2: i64, h: u8, r: u64) -> u64 {
    let m = ((Q_I64 - 1) / (2 * gamma2)) as i64;
    let (r1, r0, _wrap) = decompose_fips204(gamma2, r);
    let r1_i = r1 as i64;
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        ((r1_i + 1).rem_euclid(m)) as u64
    } else {
        ((r1_i - 1).rem_euclid(m)) as u64
    }
}

/// FIPS 204 Algorithm 23 `pkDecode(pk)` -> `(rho, t1[K][256])`.
pub fn pk_decode(params: &MlDsaParams, pk: &[u8]) -> ([u8; 32], Vec<[u64; N]>) {
    let rho: [u8; 32] = pk[..32].try_into().expect("pk rho");
    let mut t1 = Vec::with_capacity(params.k);
    // 10 bits per coefficient -> 320 bytes per polynomial
    for i in 0..params.k {
        let slice = &pk[32 + i * 320..32 + (i + 1) * 320];
        let mut poly = [0u64; N];
        for grp in 0..64 {
            let b = &slice[grp * 5..grp * 5 + 5];
            let v: u64 = (b[0] as u64)
                | ((b[1] as u64) << 8)
                | ((b[2] as u64) << 16)
                | ((b[3] as u64) << 24)
                | ((b[4] as u64) << 32);
            poly[grp * 4] = v & 0x3ff;
            poly[grp * 4 + 1] = (v >> 10) & 0x3ff;
            poly[grp * 4 + 2] = (v >> 20) & 0x3ff;
            poly[grp * 4 + 3] = (v >> 30) & 0x3ff;
        }
        t1.push(poly);
    }
    (rho, t1)
}

/// FIPS 204 Algorithm 32 `ExpandA(rho)` -> `A_hat[K][L][256]` in `[0, Q)`.
pub fn expand_a(params: &MlDsaParams, rho: &[u8; 32]) -> Vec<Vec<[u64; N]>> {
    let mut a_hat = Vec::with_capacity(params.k);
    for r in 0..params.k {
        let mut row = Vec::with_capacity(params.l);
        for s in 0..params.l {
            let mut hasher = Shake128::default();
            hasher.update(rho);
            hasher.update(&[s as u8, r as u8]);
            let mut reader = hasher.finalize_xof();
            let mut poly = [0u64; N];
            let mut j = 0usize;
            let mut buf = [0u8; 3];
            while j < N {
                reader.read(&mut buf);
                let b2 = buf[2] & 0x7f;
                let val = (buf[0] as u64) | ((buf[1] as u64) << 8) | ((b2 as u64) << 16);
                if val < Q {
                    poly[j] = val;
                    j += 1;
                }
            }
            row.push(poly);
        }
        a_hat.push(row);
    }
    a_hat
}

/// FIPS 204 Algorithm 27 `sigDecode(sig)` -> `(c_tilde, z_signed[L][256], h[K][256])`.
pub fn sig_decode(
    params: &MlDsaParams,
    sig: &[u8],
) -> (Vec<u8>, Vec<[i64; N]>, Vec<[u8; N]>) {
    let c_tilde = sig[..params.lambda_div4].to_vec();
    let mut offset = params.lambda_div4;

    let z_poly_bytes = 32 * params.z_packed_bits;
    let mut z = Vec::with_capacity(params.l);
    for _ in 0..params.l {
        let slice = &sig[offset..offset + z_poly_bytes];
        offset += z_poly_bytes;
        let mut poly = [0i64; N];
        if params.z_packed_bits == 18 {
            // 4 coeffs per 9 bytes (ML-DSA-44)
            for grp in 0..64 {
                let b = &slice[grp * 9..grp * 9 + 9];
                let lo: u128 = (b[0] as u128)
                    | ((b[1] as u128) << 8)
                    | ((b[2] as u128) << 16)
                    | ((b[3] as u128) << 24)
                    | ((b[4] as u128) << 32)
                    | ((b[5] as u128) << 40)
                    | ((b[6] as u128) << 48)
                    | ((b[7] as u128) << 56)
                    | ((b[8] as u128) << 64);
                for j in 0..4 {
                    let v = ((lo >> (18 * j)) & 0x3ffff) as i64;
                    poly[grp * 4 + j] = params.gamma1 - v;
                }
            }
        } else {
            // 20 bits per coeff -> 2 coeffs per 5 bytes (ML-DSA-65)
            for grp in 0..128 {
                let b = &slice[grp * 5..grp * 5 + 5];
                let v: u64 = (b[0] as u64)
                    | ((b[1] as u64) << 8)
                    | ((b[2] as u64) << 16)
                    | ((b[3] as u64) << 24)
                    | ((b[4] as u64) << 32);
                let v0 = (v & 0xfffff) as i64;
                let v1 = ((v >> 20) & 0xfffff) as i64;
                poly[grp * 2] = params.gamma1 - v0;
                poly[grp * 2 + 1] = params.gamma1 - v1;
            }
        }
        z.push(poly);
    }

    // HintBitUnpack (Algorithm 21)
    let y = &sig[offset..offset + params.omega + params.k];
    let mut h = vec![[0u8; N]; params.k];
    let mut idx = 0usize;
    for i in 0..params.k {
        let limit = y[params.omega + i] as usize;
        assert!(limit >= idx && limit <= params.omega, "malformed hint encoding");
        while idx < limit {
            h[i][y[idx] as usize] = 1;
            idx += 1;
        }
    }

    (c_tilde, z, h)
}

/// FIPS 204 Algorithm 29 `SampleInBall(c_tilde)`.
pub fn sample_in_ball(tau: usize, c_tilde: &[u8]) -> [i8; N] {
    let mut hasher = Shake256::default();
    hasher.update(c_tilde);
    let mut reader = hasher.finalize_xof();

    let mut sign_bytes = [0u8; 8];
    reader.read(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = [0i8; N];
    let mut byte = [0u8; 1];
    for i in (N - tau)..N {
        let j = loop {
            reader.read(&mut byte);
            if (byte[0] as usize) <= i {
                break byte[0] as usize;
            }
        };
        c[i] = c[j];
        c[j] = if (signs & 1) == 1 { -1 } else { 1 };
        signs >>= 1;
    }
    c
}

/// FIPS 204 Algorithm 28 `w1Encode(w1)`.
pub fn w1_encode(params: &MlDsaParams, w1: &[[u64; N]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(params.w1_len);
    if params.m_bins == 16 {
        // 4 bits per coeff -> 128 bytes/poly (ML-DSA-65)
        for poly in w1 {
            for j in (0..N).step_by(2) {
                out.push(((poly[j] & 0x0f) | ((poly[j + 1] & 0x0f) << 4)) as u8);
            }
        }
    } else {
        // 6 bits per coeff -> 192 bytes/poly (ML-DSA-44)
        for poly in w1 {
            for j in (0..N).step_by(4) {
                let v = (poly[j] & 0x3f)
                    | ((poly[j + 1] & 0x3f) << 6)
                    | ((poly[j + 2] & 0x3f) << 12)
                    | ((poly[j + 3] & 0x3f) << 18);
                out.push((v & 0xff) as u8);
                out.push(((v >> 8) & 0xff) as u8);
                out.push(((v >> 16) & 0xff) as u8);
            }
        }
    }
    out
}

pub struct MlDsaPublicKeyExpanded {
    pub params: MlDsaParams,
    pub rho: [u8; 32],
    pub tr: [u8; 64],
    pub a_hat: Vec<Vec<[u64; N]>>,
    pub t1_2d_hat: Vec<[u64; N]>,
}

impl MlDsaPublicKeyExpanded {
    pub fn from_pk_bytes(params: MlDsaParams, pk_bytes: &[u8]) -> Self {
        let (rho, t1) = pk_decode(&params, pk_bytes);
        let a_hat = expand_a(&params, &rho);
        let t1_2d_hat = t1
            .iter()
            .map(|poly| {
                let shifted: [u64; N] = core::array::from_fn(|j| (poly[j] << D) % Q);
                ntt_forward(&shifted)
            })
            .collect();
        let mut h = Shake256::default();
        h.update(pk_bytes);
        let mut tr = [0u8; 64];
        h.finalize_xof().read(&mut tr);
        Self {
            params,
            rho,
            tr,
            a_hat,
            t1_2d_hat,
        }
    }
}

pub struct MlDsaVerificationWitness {
    pub params: MlDsaParams,
    pub z_signed: Vec<[i64; N]>,
    pub c_signed: [i8; N],
    pub h_bits: Vec<[u8; N]>,
    pub w_approx: Vec<[u64; N]>,
    pub w1: Vec<[u64; N]>,
    pub c_tilde: Vec<u8>,
    pub mu: [u8; 64],
    pub w1_encoded: Vec<u8>,
}

/// Extracts and cross-verifies a complete FIPS 204 witness from a real signature.
pub fn extract_and_verify_witness(
    pk_exp: &MlDsaPublicKeyExpanded,
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> Result<MlDsaVerificationWitness, &'static str> {
    let p = pk_exp.params;
    let (c_tilde, z_signed, h_bits) = sig_decode(&p, sig_bytes);

    // Check ||z||_inf < gamma1 - beta
    for poly in &z_signed {
        for &coeff in poly {
            if coeff.abs() >= p.gamma1 - p.beta {
                return Err("||z||_inf >= gamma1 - beta");
            }
        }
    }

    // Check ||h||_1 <= omega
    let h_weight: usize = h_bits
        .iter()
        .flat_map(|poly| poly.iter())
        .map(|&b| b as usize)
        .sum();
    if h_weight > p.omega {
        return Err("hint weight exceeds omega");
    }

    // Compute mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    let mut h_mu = Shake256::default();
    h_mu.update(&pk_exp.tr);
    h_mu.update(&[0u8, ctx.len() as u8]);
    h_mu.update(ctx);
    h_mu.update(msg);
    let mut mu = [0u8; 64];
    h_mu.finalize_xof().read(&mut mu);

    // SampleInBall(c_tilde)
    let c_signed = sample_in_ball(p.tau, &c_tilde);
    let c_mod_q: [u64; N] = core::array::from_fn(|j| match c_signed[j] {
        1 => 1,
        -1 => Q - 1,
        _ => 0,
    });
    let c_hat = ntt_forward(&c_mod_q);

    // Forward NTT(z)
    let z_hat: Vec<[u64; N]> = z_signed
        .iter()
        .map(|poly| {
            let mod_q: [u64; N] = core::array::from_fn(|j| poly[j].rem_euclid(Q_I64) as u64);
            ntt_forward(&mod_q)
        })
        .collect();

    // w_approx = invNTT(A_hat * z_hat - c_hat * t1_2d_hat)
    let mut w_approx = Vec::with_capacity(p.k);
    let mut w1 = Vec::with_capacity(p.k);
    for k in 0..p.k {
        let mut acc = [0u64; N];
        for l in 0..p.l {
            for j in 0..N {
                acc[j] = (acc[j] + pk_exp.a_hat[k][l][j] * z_hat[l][j]) % Q;
            }
        }
        for j in 0..N {
            let sub = (c_hat[j] * pk_exp.t1_2d_hat[k][j]) % Q;
            acc[j] = (acc[j] + Q - sub) % Q;
        }
        let wa = ntt_inverse(&acc);
        let w1_k: [u64; N] = core::array::from_fn(|j| use_hint_fips204(p.gamma2, h_bits[k][j], wa[j]));
        w_approx.push(wa);
        w1.push(w1_k);
    }

    // Recompute c_tilde' = SHAKE256(mu || w1Encode(w1), lambda/4)
    let w1_encoded = w1_encode(&p, &w1);
    let mut h_c = Shake256::default();
    h_c.update(&mu);
    h_c.update(&w1_encoded);
    let mut c_tilde_check = vec![0u8; p.lambda_div4];
    h_c.finalize_xof().read(&mut c_tilde_check);
    if c_tilde_check != c_tilde {
        return Err("c_tilde mismatch");
    }

    Ok(MlDsaVerificationWitness {
        params: p,
        z_signed,
        c_signed,
        h_bits,
        w_approx,
        w1,
        c_tilde,
        mu,
        w1_encoded,
    })
}
