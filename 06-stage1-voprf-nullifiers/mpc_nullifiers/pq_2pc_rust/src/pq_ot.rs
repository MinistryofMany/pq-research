use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

pub const KAPPA: usize = 128;
const Q: u16 = 3329;
const EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
const CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
const NUM_COEFFS: usize = 768; // k=3 * n=256
const T_BYTES: usize = 1152; // 768 * 12 / 8

/// 128-bit wire / OT block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Block(pub [u8; 16]);

impl Block {
    pub const ZERO: Block = Block([0u8; 16]);

    #[inline]
    pub fn xor(self, rhs: Block) -> Block {
        let a = u128::from_le_bytes(self.0);
        let b = u128::from_le_bytes(rhs.0);
        Block((a ^ b).to_le_bytes())
    }

    #[inline]
    pub fn lsb(self) -> bool {
        (self.0[0] & 1) != 0
    }

    #[inline]
    pub fn set_lsb(mut self) -> Block {
        self.0[0] |= 1;
        self
    }

    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Block {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        Block(bytes)
    }
}

/// Framed byte- and round-counting I/O wrapper around any `Read + Write` (e.g., `TcpStream`).
pub struct CountedChannel<S> {
    pub inner: S,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub sends: u64,
    pub recvs: u64,
    last_was_send: bool,
    pub round_turns: u64,
}

impl<S: Read + Write> CountedChannel<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            bytes_sent: 0,
            bytes_recv: 0,
            sends: 0,
            recvs: 0,
            last_was_send: false,
            round_turns: 0,
        }
    }

    pub fn reset_counters(&mut self) {
        self.bytes_sent = 0;
        self.bytes_recv = 0;
        self.sends = 0;
        self.recvs = 0;
        self.last_was_send = false;
        self.round_turns = 0;
    }

    pub fn send_bytes(&mut self, data: &[u8]) -> std::io::Result<()> {
        let len = (data.len() as u32).to_le_bytes();
        self.inner.write_all(&len)?;
        self.inner.write_all(data)?;
        self.inner.flush()?;
        self.bytes_sent += 4 + data.len() as u64;
        self.sends += 1;
        if !self.last_was_send {
            self.round_turns += 1;
            self.last_was_send = true;
        }
        Ok(())
    }

    pub fn recv_bytes(&mut self) -> std::io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        self.inner.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        self.inner.read_exact(&mut buf)?;
        self.bytes_recv += 4 + len as u64;
        self.recvs += 1;
        if self.last_was_send {
            self.round_turns += 1;
            self.last_was_send = false;
        }
        Ok(buf)
    }
}

/// FIPS 203 ByteDecode_12 on the 1152-byte `t_hat` prefix of an ML-KEM-768 encapsulation key.
fn decode_12(bytes: &[u8]) -> [u16; NUM_COEFFS] {
    let mut out = [0u16; NUM_COEFFS];
    for i in 0..(NUM_COEFFS / 2) {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        out[2 * i] = b0 | ((b1 & 0x0f) << 8);
        out[2 * i + 1] = (b1 >> 4) | (b2 << 4);
    }
    out
}

/// FIPS 203 ByteEncode_12 for 768 coefficients in `[0, 3328]`.
fn encode_12(coeffs: &[u16; NUM_COEFFS]) -> [u8; T_BYTES] {
    let mut out = [0u8; T_BYTES];
    for i in 0..(NUM_COEFFS / 2) {
        let c0 = coeffs[2 * i];
        let c1 = coeffs[2 * i + 1];
        out[3 * i] = (c0 & 0xff) as u8;
        out[3 * i + 1] = (((c0 >> 8) & 0x0f) | ((c1 & 0x0f) << 4)) as u8;
        out[3 * i + 2] = ((c1 >> 4) & 0xff) as u8;
    }
    out
}

/// Deterministically expand a uniform ML-KEM-768 target key `C_i in R_q^3 x {0,1}^256`
/// from `(sid, ot_index)` via SHA-256 rejection sampling mod `q = 3329`.
fn expand_target_ek(sid: &[u8; 32], idx: u16) -> [u8; EK_LEN] {
    let mut coeffs = [0u16; NUM_COEFFS];
    let mut filled = 0usize;
    let mut ctr = 0u32;

    while filled < NUM_COEFFS {
        let mut h = Sha256::new();
        h.update(b"pq-ot-mlkem768-target-v1");
        h.update(sid);
        h.update(idx.to_le_bytes());
        h.update(ctr.to_le_bytes());
        ctr += 1;
        let digest: [u8; 32] = h.finalize().into();

        // Parse pairs of 12-bit integers from 3-byte chunks (20 candidates per 30 bytes)
        for chunk in digest[..30].chunks_exact(3) {
            if filled >= NUM_COEFFS {
                break;
            }
            let d0 = (chunk[0] as u16) | (((chunk[1] & 0x0f) as u16) << 8);
            if d0 < Q {
                coeffs[filled] = d0;
                filled += 1;
            }
            if filled >= NUM_COEFFS {
                break;
            }
            let d1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
            if d1 < Q {
                coeffs[filled] = d1;
                filled += 1;
            }
        }
    }

    let mut out = [0u8; EK_LEN];
    out[..T_BYTES].copy_from_slice(&encode_12(&coeffs));

    let mut h_rho = Sha256::new();
    h_rho.update(b"pq-ot-mlkem768-rho-v1");
    h_rho.update(sid);
    h_rho.update(idx.to_le_bytes());
    out[T_BYTES..].copy_from_slice(&h_rho.finalize());
    out
}

/// Compute `C_i \ominus ek` over `R_q^3 x {0,1}^256`:
/// coefficient-wise `(C_t[j] - t[j]) mod 3329` and `C_rho XOR rho`.
/// Note this involution satisfies `ek_sub(C, ek_sub(C, ek)) == ek`.
fn ek_sub_mod_q(target: &[u8; EK_LEN], ek: &[u8; EK_LEN]) -> Result<[u8; EK_LEN], String> {
    let tc = decode_12(&target[..T_BYTES]);
    let ec = decode_12(&ek[..T_BYTES]);
    let mut diff = [0u16; NUM_COEFFS];
    for j in 0..NUM_COEFFS {
        if ec[j] >= Q {
            return Err("invalid ML-KEM-768 encapsulation key coefficient >= 3329".into());
        }
        diff[j] = (tc[j] + Q - ec[j]) % Q;
    }
    let mut out = [0u8; EK_LEN];
    out[..T_BYTES].copy_from_slice(&encode_12(&diff));
    for j in 0..32 {
        out[T_BYTES + j] = target[T_BYTES + j] ^ ek[T_BYTES + j];
    }
    Ok(out)
}

fn ot_mask(sid: &[u8; 32], idx: u16, branch: u8, shared_secret: &[u8; 32]) -> Block {
    let mut h = Sha256::new();
    h.update(b"pq-ot-mlkem768-mask-v1");
    h.update(sid);
    h.update(idx.to_le_bytes());
    h.update([branch]);
    h.update(shared_secret);
    let d: [u8; 32] = h.finalize().into();
    let mut blk = [0u8; 16];
    blk.copy_from_slice(&d[..16]);
    Block(blk)
}

/// Post-Quantum 1-out-of-2 Base OT (Sender side) using FIPS 203 ML-KEM-768.
///
/// Protocol (Bellare-Micali / Masny-Rindal oblivious-key constraint over `R_q^3 x {0,1}^256`):
/// 1. Sender picks random `sid` (32B) and sends it; target keys `C_i = Expand(sid, i)`.
/// 2. Receiver sends `ek_{i,0}` (1184B) for each OT `i`; Sender derives `ek_{i,1} = C_i \ominus ek_{i,0}`.
/// 3. Sender validates both keys with `EncapsKey::try_from_bytes`, encapsulates to both,
///    and masks `(m_{i,0}, m_{i,1})` under the two ML-KEM-768 shared secrets.
pub fn pq_base_ot_send<S: Read + Write, R: RngCore + CryptoRng>(
    ch: &mut CountedChannel<S>,
    messages: &[(Block, Block)],
    rng: &mut R,
) -> Result<(), String> {
    let mut sid = [0u8; 32];
    rng.fill_bytes(&mut sid);
    ch.send_bytes(&sid).map_err(|e| e.to_string())?;

    let ek0_all = ch.recv_bytes().map_err(|e| e.to_string())?;
    let n = messages.len();
    if ek0_all.len() != n * EK_LEN {
        return Err(format!(
            "base OT: expected {} bytes of ek0, got {}",
            n * EK_LEN,
            ek0_all.len()
        ));
    }

    let mut payload = Vec::with_capacity(n * (2 * CT_LEN + 32));
    for (i, &(m0, m1)) in messages.iter().enumerate() {
        let mut ek0_bytes = [0u8; EK_LEN];
        ek0_bytes.copy_from_slice(&ek0_all[i * EK_LEN..(i + 1) * EK_LEN]);

        let target = expand_target_ek(&sid, i as u16);
        let ek1_bytes = ek_sub_mod_q(&target, &ek0_bytes)?;

        let ek0 = ml_kem_768::EncapsKey::try_from_bytes(ek0_bytes)
            .map_err(|e| format!("base OT invalid ek0: {e}"))?;
        let ek1 = ml_kem_768::EncapsKey::try_from_bytes(ek1_bytes)
            .map_err(|e| format!("base OT invalid ek1: {e}"))?;

        let (ss0, ct0) = ek0
            .try_encaps()
            .map_err(|e| format!("ML-KEM-768 encaps0 failed: {e}"))?;
        let (ss1, ct1) = ek1
            .try_encaps()
            .map_err(|e| format!("ML-KEM-768 encaps1 failed: {e}"))?;

        let mask0 = ot_mask(&sid, i as u16, 0, &ss0.into_bytes());
        let mask1 = ot_mask(&sid, i as u16, 1, &ss1.into_bytes());

        let e0 = m0.xor(mask0);
        let e1 = m1.xor(mask1);

        payload.extend_from_slice(&ct0.into_bytes());
        payload.extend_from_slice(&ct1.into_bytes());
        payload.extend_from_slice(&e0.0);
        payload.extend_from_slice(&e1.0);
    }

    ch.send_bytes(&payload).map_err(|e| e.to_string())
}

/// Post-Quantum 1-out-of-2 Base OT (Receiver side) using FIPS 203 ML-KEM-768.
pub fn pq_base_ot_recv<S: Read + Write>(
    ch: &mut CountedChannel<S>,
    choices: &[bool],
) -> Result<Vec<Block>, String> {
    let sid_vec = ch.recv_bytes().map_err(|e| e.to_string())?;
    if sid_vec.len() != 32 {
        return Err("base OT: expected 32-byte sid".into());
    }
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&sid_vec);

    let n = choices.len();
    let mut dks = Vec::with_capacity(n);
    let mut ek0_all = Vec::with_capacity(n * EK_LEN);

    for (i, &b) in choices.iter().enumerate() {
        let (ek, dk) =
            ml_kem_768::KG::try_keygen().map_err(|e| format!("ML-KEM-768 keygen failed: {e}"))?;
        let ek_bytes = ek.into_bytes();
        let ek0_bytes = if !b {
            ek_bytes
        } else {
            let target = expand_target_ek(&sid, i as u16);
            ek_sub_mod_q(&target, &ek_bytes)?
        };
        ek0_all.extend_from_slice(&ek0_bytes);
        dks.push(dk);
    }

    ch.send_bytes(&ek0_all).map_err(|e| e.to_string())?;

    let payload = ch.recv_bytes().map_err(|e| e.to_string())?;
    let entry_len = 2 * CT_LEN + 32;
    if payload.len() != n * entry_len {
        return Err(format!(
            "base OT: expected {} payload bytes, got {}",
            n * entry_len,
            payload.len()
        ));
    }

    let mut out = Vec::with_capacity(n);
    for (i, (&b, dk)) in choices.iter().zip(dks.iter()).enumerate() {
        let base = i * entry_len;
        let ct_slice = if !b {
            &payload[base..base + CT_LEN]
        } else {
            &payload[base + CT_LEN..base + 2 * CT_LEN]
        };
        let mut ct_bytes = [0u8; CT_LEN];
        ct_bytes.copy_from_slice(ct_slice);
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
            .map_err(|e| format!("ML-KEM-768 invalid ct: {e}"))?;
        let ss = dk
            .try_decaps(&ct)
            .map_err(|e| format!("ML-KEM-768 decaps failed: {e}"))?;
        let mask = ot_mask(&sid, i as u16, u8::from(b), &ss.into_bytes());

        let enc_offset = base + 2 * CT_LEN + if !b { 0 } else { 16 };
        let mut enc_blk = [0u8; 16];
        enc_blk.copy_from_slice(&payload[enc_offset..enc_offset + 16]);
        out.push(Block(enc_blk).xor(mask));
    }

    Ok(out)
}

/// Reusable IKNP/KOS OT Extension Sender state (initialized once via 128 ML-KEM-768 Base OTs).
#[derive(Clone)]
pub struct IknpSenderState {
    pub s_bits: [bool; KAPPA],
    pub s_block: Block,
    pub k_s: [Block; KAPPA],
    pub counter: u64,
}

/// Reusable IKNP/KOS OT Extension Receiver state (initialized once via 128 ML-KEM-768 Base OTs).
#[derive(Clone)]
pub struct IknpReceiverState {
    pub k0: [Block; KAPPA],
    pub k1: [Block; KAPPA],
    pub counter: u64,
}

impl IknpSenderState {
    /// Initialize OT extension sender by acting as Receiver in 128 ML-KEM-768 PQ Base OTs.
    pub fn setup<S: Read + Write, R: RngCore + CryptoRng>(
        ch: &mut CountedChannel<S>,
        rng: &mut R,
    ) -> Result<Self, String> {
        let s_block = Block::random(rng);
        let mut s_bits = [false; KAPPA];
        for i in 0..KAPPA {
            s_bits[i] = ((s_block.0[i / 8] >> (i % 8)) & 1) != 0;
        }
        let seeds = pq_base_ot_recv(ch, &s_bits)?;
        let mut k_s = [Block::ZERO; KAPPA];
        k_s.copy_from_slice(&seeds);
        Ok(Self {
            s_bits,
            s_block,
            k_s,
            counter: 0,
        })
    }

    /// Run IKNP + Fiat-Shamir KOS-checked OT extension to send `messages.len()` chosen-message OTs.
    pub fn send_ext<S: Read + Write>(
        &mut self,
        ch: &mut CountedChannel<S>,
        messages: &[(Block, Block)],
    ) -> Result<(), String> {
        let m = messages.len();
        let m_tot = ((m + KAPPA + 127) / 128) * 128;
        let row_bytes = m_tot / 8;
        let nonce = self.counter;
        self.counter += 1;

        let msg = ch.recv_bytes().map_err(|e| e.to_string())?;
        let expected_len = KAPPA * row_bytes + 32;
        if msg.len() != expected_len {
            return Err(format!(
                "IKNP/KOS sender: expected {} bytes, got {}",
                expected_len,
                msg.len()
            ));
        }

        let u_all = &msg[..KAPPA * row_bytes];
        let mut x_check = [0u8; 16];
        x_check.copy_from_slice(&msg[KAPPA * row_bytes..KAPPA * row_bytes + 16]);
        let mut t_check = [0u8; 16];
        t_check.copy_from_slice(&msg[KAPPA * row_bytes + 16..KAPPA * row_bytes + 32]);

        let mut q_cols = vec![0u8; KAPPA * row_bytes];
        for i in 0..KAPPA {
            let prg = prg_expand(&self.k_s[i], nonce, i as u16, row_bytes);
            let u_row = &u_all[i * row_bytes..(i + 1) * row_bytes];
            let q_row = &mut q_cols[i * row_bytes..(i + 1) * row_bytes];
            if self.s_bits[i] {
                for b in 0..row_bytes {
                    q_row[b] = prg[b] ^ u_row[b];
                }
            } else {
                q_row.copy_from_slice(&prg);
            }
        }

        let q_rows = transpose_128_by_m(&q_cols, m_tot);

        // Verify KOS GF(2^128) consistency check: q_check == t_check ^ (x_check * s)
        let u_hash: [u8; 32] = Sha256::digest(u_all).into();
        let mut q_check = 0u128;
        for (j, q_row) in q_rows.iter().enumerate() {
            let chi = kos_chi(&u_hash, nonce, j as u32);
            q_check ^= gf128_mul(u128::from_le_bytes(q_row.0), chi);
        }
        let expected_q =
            u128::from_le_bytes(t_check) ^ gf128_mul(u128::from_le_bytes(x_check), u128::from_le_bytes(self.s_block.0));
        if q_check != expected_q {
            return Err("KOS OT-extension consistency check failed (malicious receiver detected)".into());
        }

        let mut out_payload = Vec::with_capacity(m * 32);
        for (j, &(m0, m1)) in messages.iter().enumerate() {
            let y0 = m0.xor(cr_hash(nonce, j as u32, q_rows[j]));
            let y1 = m1.xor(cr_hash(nonce, j as u32, q_rows[j].xor(self.s_block)));
            out_payload.extend_from_slice(&y0.0);
            out_payload.extend_from_slice(&y1.0);
        }
        ch.send_bytes(&out_payload).map_err(|e| e.to_string())
    }
}

impl IknpReceiverState {
    /// Initialize OT extension receiver by acting as Sender in 128 ML-KEM-768 PQ Base OTs.
    pub fn setup<S: Read + Write, R: RngCore + CryptoRng>(
        ch: &mut CountedChannel<S>,
        rng: &mut R,
    ) -> Result<Self, String> {
        let mut k0 = [Block::ZERO; KAPPA];
        let mut k1 = [Block::ZERO; KAPPA];
        let mut pairs = Vec::with_capacity(KAPPA);
        for i in 0..KAPPA {
            k0[i] = Block::random(rng);
            k1[i] = Block::random(rng);
            pairs.push((k0[i], k1[i]));
        }
        pq_base_ot_send(ch, &pairs, rng)?;
        Ok(Self { k0, k1, counter: 0 })
    }

    /// Run IKNP + Fiat-Shamir KOS-checked OT extension to receive `choices.len()` blocks.
    pub fn recv_ext<S: Read + Write, R: RngCore + CryptoRng>(
        &mut self,
        ch: &mut CountedChannel<S>,
        choices: &[bool],
        rng: &mut R,
    ) -> Result<Vec<Block>, String> {
        let m = choices.len();
        let m_tot = ((m + KAPPA + 127) / 128) * 128;
        let row_bytes = m_tot / 8;
        let nonce = self.counter;
        self.counter += 1;

        let mut r_bytes = vec![0u8; row_bytes];
        rng.fill_bytes(&mut r_bytes);
        // Set first m bits to actual choices
        for (j, &c) in choices.iter().enumerate() {
            let byte_idx = j / 8;
            let bit_idx = j % 8;
            if c {
                r_bytes[byte_idx] |= 1 << bit_idx;
            } else {
                r_bytes[byte_idx] &= !(1 << bit_idx);
            }
        }

        let mut t_cols = vec![0u8; KAPPA * row_bytes];
        let mut u_all = vec![0u8; KAPPA * row_bytes];

        for i in 0..KAPPA {
            let t_i = prg_expand(&self.k0[i], nonce, i as u16, row_bytes);
            let g_i = prg_expand(&self.k1[i], nonce, i as u16, row_bytes);
            t_cols[i * row_bytes..(i + 1) * row_bytes].copy_from_slice(&t_i);
            let u_row = &mut u_all[i * row_bytes..(i + 1) * row_bytes];
            for b in 0..row_bytes {
                u_row[b] = t_i[b] ^ g_i[b] ^ r_bytes[b];
            }
        }

        let t_rows = transpose_128_by_m(&t_cols, m_tot);

        // Compute KOS GF(2^128) consistency check proof
        let u_hash: [u8; 32] = Sha256::digest(&u_all).into();
        let mut x_check = 0u128;
        let mut t_check = 0u128;
        for (j, t_row) in t_rows.iter().enumerate() {
            let chi = kos_chi(&u_hash, nonce, j as u32);
            let r_j = ((r_bytes[j / 8] >> (j % 8)) & 1) != 0;
            if r_j {
                x_check ^= chi;
            }
            t_check ^= gf128_mul(u128::from_le_bytes(t_row.0), chi);
        }

        let mut msg = Vec::with_capacity(u_all.len() + 32);
        msg.extend_from_slice(&u_all);
        msg.extend_from_slice(&x_check.to_le_bytes());
        msg.extend_from_slice(&t_check.to_le_bytes());
        ch.send_bytes(&msg).map_err(|e| e.to_string())?;

        let y_payload = ch.recv_bytes().map_err(|e| e.to_string())?;
        if y_payload.len() != m * 32 {
            return Err(format!(
                "IKNP/KOS receiver: expected {} bytes, got {}",
                m * 32,
                y_payload.len()
            ));
        }

        let mut out = Vec::with_capacity(m);
        for (j, &c) in choices.iter().enumerate() {
            let offset = j * 32 + if !c { 0 } else { 16 };
            let mut y = [0u8; 16];
            y.copy_from_slice(&y_payload[offset..offset + 16]);
            out.push(Block(y).xor(cr_hash(nonce, j as u32, t_rows[j])));
        }
        Ok(out)
    }
}

/// AES-128 CTR-mode PRG expanding a 128-bit seed to `out_len` bytes (multiple of 16).
fn prg_expand(seed: &Block, nonce: u64, row_idx: u16, out_len: usize) -> Vec<u8> {
    let cipher = Aes128::new((&seed.0).into());
    let num_blocks = (out_len + 15) / 16;
    let mut out = Vec::with_capacity(num_blocks * 16);
    for blk_idx in 0..num_blocks {
        let mut ctr = [0u8; 16];
        ctr[0..8].copy_from_slice(&nonce.to_le_bytes());
        ctr[8..10].copy_from_slice(&row_idx.to_le_bytes());
        ctr[10..14].copy_from_slice(&(blk_idx as u32).to_le_bytes());
        let mut block = aes::Block::from(ctr);
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    out.truncate(out_len);
    out
}

/// Transpose a `128 x m_tot` bit matrix stored row-major (128 rows of `m_tot/8` bytes)
/// into `m_tot` rows of 128-bit `Block`s.
fn transpose_128_by_m(cols: &[u8], m_tot: usize) -> Vec<Block> {
    let row_bytes = m_tot / 8;
    let mut out = vec![Block::ZERO; m_tot];
    for i in 0..KAPPA {
        let out_byte = i / 8;
        let out_mask = 1u8 << (i % 8);
        let row_slice = &cols[i * row_bytes..(i + 1) * row_bytes];
        for (byte_idx, &byte_val) in row_slice.iter().enumerate() {
            if byte_val == 0 {
                continue;
            }
            let base_j = byte_idx * 8;
            for bit in 0..8 {
                if ((byte_val >> bit) & 1) != 0 {
                    out[base_j + bit].0[out_byte] |= out_mask;
                }
            }
        }
    }
    out
}

/// Correlation-robust hash `H(nonce, j, row)` via SHA-256 truncated to 128 bits.
fn cr_hash(nonce: u64, j: u32, row: Block) -> Block {
    let mut h = Sha256::new();
    h.update(b"iknp-cr-v1");
    h.update(nonce.to_le_bytes());
    h.update(j.to_le_bytes());
    h.update(row.0);
    let d: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    Block(out)
}

fn kos_chi(u_hash: &[u8; 32], nonce: u64, j: u32) -> u128 {
    let mut h = Sha256::new();
    h.update(b"kos-chi-v1");
    h.update(u_hash);
    h.update(nonce.to_le_bytes());
    h.update(j.to_le_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    u128::from_le_bytes(out)
}

/// Carryless multiplication in `GF(2^128) = GF(2)[x] / (x^128 + x^7 + x^2 + x + 1)`.
fn gf128_mul(a: u128, b: u128) -> u128 {
    let mut res = 0u128;
    let mut cur = a;
    let mut rhs = b;
    while rhs != 0 {
        if (rhs & 1) != 0 {
            res ^= cur;
        }
        let carry = (cur >> 127) != 0;
        cur <<= 1;
        if carry {
            cur ^= 0x87; // x^7 + x^2 + x + 1
        }
        rhs >>= 1;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn test_pq_base_ot_ml_kem_768() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let mut rng_s = ChaCha20Rng::seed_from_u64(42);
        let msgs: Vec<(Block, Block)> = (0..16)
            .map(|_| (Block::random(&mut rng_s), Block::random(&mut rng_s)))
            .collect();
        let choices: Vec<bool> = (0..16).map(|i| (i % 3) == 0).collect();

        let msgs_c = msgs.clone();
        let sender_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut ch = CountedChannel::new(stream);
            let mut rng = ChaCha20Rng::seed_from_u64(99);
            pq_base_ot_send(&mut ch, &msgs_c, &mut rng).unwrap();
        });

        let stream = TcpStream::connect(addr).unwrap();
        let mut ch = CountedChannel::new(stream);
        let received = pq_base_ot_recv(&mut ch, &choices).unwrap();
        sender_thread.join().unwrap();

        for i in 0..16 {
            let expected = if choices[i] { msgs[i].1 } else { msgs[i].0 };
            assert_eq!(received[i], expected, "mismatch at OT index {i}");
        }
    }

    #[test]
    fn test_iknp_kos_extension_over_ml_kem_768() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let mut rng_s = ChaCha20Rng::seed_from_u64(123);
        let msgs: Vec<(Block, Block)> = (0..256)
            .map(|_| (Block::random(&mut rng_s), Block::random(&mut rng_s)))
            .collect();
        let choices: Vec<bool> = (0..256).map(|i| ((i * 7 + 3) % 5) < 2).collect();

        let msgs_c = msgs.clone();
        let sender_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut ch = CountedChannel::new(stream);
            let mut rng = ChaCha20Rng::seed_from_u64(77);
            let mut state = IknpSenderState::setup(&mut ch, &mut rng).unwrap();
            state.send_ext(&mut ch, &msgs_c).unwrap();
        });

        let stream = TcpStream::connect(addr).unwrap();
        let mut ch = CountedChannel::new(stream);
        let mut rng = ChaCha20Rng::seed_from_u64(88);
        let mut state = IknpReceiverState::setup(&mut ch, &mut rng).unwrap();
        let received = state.recv_ext(&mut ch, &choices, &mut rng).unwrap();
        sender_thread.join().unwrap();

        for i in 0..256 {
            let expected = if choices[i] { msgs[i].1 } else { msgs[i].0 };
            assert_eq!(received[i], expected, "IKNP mismatch at {i}");
        }
    }
}
