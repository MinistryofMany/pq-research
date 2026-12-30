use crate::circuit::{Circuit, Gate};
use crate::pq_ot::Block;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use rand::{CryptoRng, RngCore};

/// Fixed-key AES-128 key for TCCR Half-Gates hashing (Guo et al. GKWY19).
const FIXED_AES_KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];

/// Linear orthomorphism `sigma(x_L || x_R) = (x_R) || (x_L ^ x_R)` on 128-bit blocks (GKWY19).
#[inline]
fn sigma(x: Block) -> Block {
    let lo = u64::from_le_bytes(x.0[0..8].try_into().unwrap());
    let hi = u64::from_le_bytes(x.0[8..16].try_into().unwrap());
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&hi.to_le_bytes());
    out[8..16].copy_from_slice(&(lo ^ hi).to_le_bytes());
    Block(out)
}

/// Tweakable Circular Correlation Robust hash (GKWY19):
/// `H(W, tweak) = AES_fixed(sigma(W) ^ tweak) ^ (sigma(W) ^ tweak)`.
#[inline]
fn tccr_hash(cipher: &Aes128, w: Block, tweak: u64) -> Block {
    let mut s = sigma(w);
    let tw = tweak.to_le_bytes();
    for i in 0..8 {
        s.0[i] ^= tw[i];
    }
    let mut blk = aes::Block::from(s.0);
    cipher.encrypt_block(&mut blk);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = blk[i] ^ s.0[i];
    }
    Block(out)
}

pub struct GarbledCircuitData {
    pub delta: Block,
    pub input_labels_0: Vec<Block>,
    pub output_labels_0: Vec<Block>,
    /// Packed garbled table: `2 * num_and_gates` 16-byte blocks (`32 * num_and_gates` bytes).
    pub table: Vec<u8>,
}

/// Garble a Boolean circuit using Half-Gates + Free-XOR (Zahur-Rosulek-Evans 2015).
pub fn garble<R: RngCore + CryptoRng>(circ: &Circuit, rng: &mut R) -> GarbledCircuitData {
    let cipher = Aes128::new((&FIXED_AES_KEY).into());
    let delta = Block::random(rng).set_lsb();

    let total_inputs = circ.num_inputs_a + circ.num_inputs_b;
    let mut wires = vec![Block::ZERO; circ.num_wires];
    let mut input_labels_0 = Vec::with_capacity(total_inputs);
    for w in 0..total_inputs {
        let lbl = Block::random(rng);
        wires[w] = lbl;
        input_labels_0.push(lbl);
    }

    let mut table = Vec::with_capacity(circ.num_and_gates * 32);
    let mut and_idx = 0u64;

    for &gate in &circ.gates {
        match gate {
            Gate::Xor(a, b, c) => {
                wires[c as usize] = wires[a as usize].xor(wires[b as usize]);
            }
            Gate::Inv(a, c) => {
                wires[c as usize] = wires[a as usize].xor(delta);
            }
            Gate::And(a, b, c) => {
                let wa0 = wires[a as usize];
                let wb0 = wires[b as usize];
                let pa = wa0.lsb();
                let pb = wb0.lsb();

                let j0 = 2 * and_idx;
                let j1 = 2 * and_idx + 1;
                and_idx += 1;

                let ha0 = tccr_hash(&cipher, wa0, j0);
                let ha1 = tccr_hash(&cipher, wa0.xor(delta), j0);
                let mut tg = ha0.xor(ha1);
                if pb {
                    tg = tg.xor(delta);
                }
                let wg0 = if pa { ha0.xor(tg) } else { ha0 };

                let hb0 = tccr_hash(&cipher, wb0, j1);
                let hb1 = tccr_hash(&cipher, wb0.xor(delta), j1);
                let te = hb0.xor(hb1).xor(wa0);
                let we0 = if pb { hb0.xor(te).xor(wa0) } else { hb0 };

                wires[c as usize] = wg0.xor(we0);
                table.extend_from_slice(&tg.0);
                table.extend_from_slice(&te.0);
            }
        }
    }

    let output_labels_0 = circ.outputs.iter().map(|&w| wires[w as usize]).collect();
    GarbledCircuitData {
        delta,
        input_labels_0,
        output_labels_0,
        table,
    }
}

/// Evaluate a Half-Gates + Free-XOR garbled circuit given active input wire labels.
pub fn evaluate(
    circ: &Circuit,
    active_inputs: &[Block],
    table: &[u8],
) -> Result<Vec<Block>, String> {
    let total_inputs = circ.num_inputs_a + circ.num_inputs_b;
    if active_inputs.len() != total_inputs {
        return Err("garbled eval: wrong input label count".into());
    }
    if table.len() != circ.num_and_gates * 32 {
        return Err(format!(
            "garbled eval: expected {} table bytes, got {}",
            circ.num_and_gates * 32,
            table.len()
        ));
    }

    let cipher = Aes128::new((&FIXED_AES_KEY).into());
    let mut wires = vec![Block::ZERO; circ.num_wires];
    wires[..total_inputs].copy_from_slice(active_inputs);

    let mut and_idx = 0usize;
    for &gate in &circ.gates {
        match gate {
            Gate::Xor(a, b, c) => {
                wires[c as usize] = wires[a as usize].xor(wires[b as usize]);
            }
            Gate::Inv(a, c) => {
                wires[c as usize] = wires[a as usize];
            }
            Gate::And(a, b, c) => {
                let wa = wires[a as usize];
                let wb = wires[b as usize];
                let sa = wa.lsb();
                let sb = wb.lsb();

                let j0 = (2 * and_idx) as u64;
                let j1 = (2 * and_idx + 1) as u64;
                let off = and_idx * 32;
                and_idx += 1;

                let mut tg = [0u8; 16];
                tg.copy_from_slice(&table[off..off + 16]);
                let mut te = [0u8; 16];
                te.copy_from_slice(&table[off + 16..off + 32]);
                let tg = Block(tg);
                let te = Block(te);

                let ha = tccr_hash(&cipher, wa, j0);
                let wg = if sa { ha.xor(tg) } else { ha };

                let hb = tccr_hash(&cipher, wb, j1);
                let we = if sb { hb.xor(te).xor(wa) } else { hb };

                wires[c as usize] = wg.xor(we);
            }
        }
    }

    Ok(circ.outputs.iter().map(|&w| wires[w as usize]).collect())
}

/// Output decoding table: 1 bit per output wire (`lsb(W_{i,0})`), packed into bytes.
pub fn encode_decoding_bits(output_labels_0: &[Block]) -> Vec<u8> {
    let mut bytes = vec![0u8; (output_labels_0.len() + 7) / 8];
    for (i, lbl) in output_labels_0.iter().enumerate() {
        if lbl.lsb() {
            bytes[i / 8] |= 1 << (i % 8);
        }
    }
    bytes
}

/// Decode evaluated output wire labels into plaintext bits using Garbler's decoding table.
pub fn decode_output_bits(eval_labels: &[Block], decoding_bytes: &[u8]) -> Vec<bool> {
    eval_labels
        .iter()
        .enumerate()
        .map(|(i, lbl)| {
            let d0 = ((decoding_bytes[i / 8] >> (i % 8)) & 1) != 0;
            lbl.lsb() ^ d0
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_bytes, build_aes256_dm_circuit, bytes_to_bits};
    use crate::{encode_minister_input, reference_aes256_dm};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_half_gates_aes256_dm_local() {
        let circ = build_aes256_dm_circuit();
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let gc = garble(&circ, &mut rng);

        let key = [0x11u8; 32];
        let x = encode_minister_input("github:999", "github");
        let (exp_n, exp_com) = reference_aes256_dm(&key, &x);

        let mut all_bits = bytes_to_bits(&key);
        all_bits.extend(bytes_to_bits(&x));
        let active: Vec<Block> = all_bits
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if b {
                    gc.input_labels_0[i].xor(gc.delta)
                } else {
                    gc.input_labels_0[i]
                }
            })
            .collect();

        let eval_out = evaluate(&circ, &active, &gc.table).unwrap();
        let dec = encode_decoding_bits(&gc.output_labels_0);
        let out_bits = decode_output_bits(&eval_out, &dec);
        let out_bytes = bits_to_bytes(&out_bits);

        assert_eq!(&out_bytes[..32], &exp_n);
        assert_eq!(&out_bytes[32..64], &exp_com);
    }
}
