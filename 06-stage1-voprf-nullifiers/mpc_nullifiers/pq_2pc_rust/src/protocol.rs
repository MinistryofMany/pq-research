use crate::circuit::{bits_to_bytes, bytes_to_bits, Circuit};
use crate::garble::{decode_output_bits, encode_decoding_bits, evaluate, garble};
use crate::pq_ot::{Block, CountedChannel, IknpReceiverState, IknpSenderState};
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// Adversarial fault injection modes for security testing over real TCP sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultMode {
    /// Honest execution.
    None,
    /// Signet flips 1 bit of its secret key `K` (violating `Com_K == pinned_com_k`).
    SignetFlipKeyBit,
    /// Signet flips 1 bit inside the garbled circuit table (corrupting execution 1).
    SignetTamperGarbledTable,
    /// Signet uses the real pinned key `K` in Exec 2 (Minister-garbled),
    /// but injects a corrupted output decoding bit in Exec 1 to try to forge `N_dedup`
    /// while still passing `Com_K == pinned_com_k`!
    SignetForgeNullifierInExec1,
}

#[derive(Clone, Debug)]
pub struct RunMetrics {
    pub n_dedup: [u8; 32],
    pub com_k: [u8; 32],
    pub total_latency: Duration,
    pub base_ot_latency: Duration,
    pub online_latency: Duration,
    pub bytes_minister_to_signet: u64,
    pub bytes_signet_to_minister: u64,
    pub total_bytes: u64,
    pub round_turns: u64,
}

fn pack_blocks(blocks: &[Block]) -> Vec<u8> {
    let mut out = Vec::with_capacity(blocks.len() * 16);
    for b in blocks {
        out.extend_from_slice(&b.0);
    }
    out
}

fn unpack_blocks(bytes: &[u8]) -> Result<Vec<Block>, String> {
    if bytes.len() % 16 != 0 {
        return Err("block buffer length not multiple of 16".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 16);
    for chunk in bytes.chunks_exact(16) {
        let mut b = [0u8; 16];
        b.copy_from_slice(chunk);
        out.push(Block(b));
    }
    Ok(out)
}

fn hash_output_labels(labels: &[Block]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"dualex-labels-v1");
    for lbl in labels {
        h.update(lbl.0);
    }
    h.finalize().into()
}

fn dualex_commit_minister(v: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"dualex-minister-commit-v1");
    h.update(v);
    h.finalize().into()
}

fn dualex_confirm_signet(v: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"dualex-signet-confirm-v1");
    h.update(v);
    h.finalize().into()
}

/// Semi-honest PQ 2PC (1 Half-Gates garbled circuit, Signet = Garbler, Minister = Evaluator)
/// with in-circuit Key Pinning verification (`Com_K == pinned_com_k`).
pub fn signet_semihonest_query<S: Read + Write, R: RngCore + CryptoRng>(
    ch: &mut CountedChannel<S>,
    circ: &Circuit,
    key: &[u8; 32],
    ot_sender: &mut IknpSenderState,
    fault: FaultMode,
    rng: &mut R,
) -> Result<(), String> {
    let mut eff_key = *key;
    if fault == FaultMode::SignetFlipKeyBit {
        eff_key[0] ^= 0x01;
    }

    let mut gc = garble(circ, rng);
    if fault == FaultMode::SignetTamperGarbledTable && gc.table.len() >= 512 {
        // Flip 1 bit in the last 16 AND-gate entries so at least one active (sa=1 or sb=1)
        // branch is guaranteed to be hit regardless of random point-and-permute bits.
        let start = gc.table.len() - 512;
        for g in 0..16 {
            gc.table[start + g * 32] ^= 0x01;
            gc.table[start + g * 32 + 16] ^= 0x01;
        }
    }

    // 1. Send Signet's active key wire labels + garbled table + decoding table
    let k_bits = bytes_to_bits(&eff_key);
    let mut k_active = Vec::with_capacity(circ.num_inputs_a);
    for (i, &bit) in k_bits.iter().enumerate() {
        let lbl = if bit {
            gc.input_labels_0[i].xor(gc.delta)
        } else {
            gc.input_labels_0[i]
        };
        k_active.push(lbl);
    }
    let mut dec_bits = encode_decoding_bits(&gc.output_labels_0);
    if fault == FaultMode::SignetForgeNullifierInExec1 {
        // Flip bit 0 of N_dedup decoding bit while keeping Com_K decoding bits intact!
        dec_bits[0] ^= 0x01;
    }

    let mut bundle = Vec::with_capacity(k_active.len() * 16 + gc.table.len() + dec_bits.len());
    bundle.extend_from_slice(&pack_blocks(&k_active));
    bundle.extend_from_slice(&gc.table);
    bundle.extend_from_slice(&dec_bits);
    ch.send_bytes(&bundle).map_err(|e| e.to_string())?;

    // 2. Run IKNP/KOS OT extension to transfer Minister's input labels for `x`
    let ot_pairs: Vec<(Block, Block)> = (0..circ.num_inputs_b)
        .map(|i| {
            let w0 = gc.input_labels_0[circ.num_inputs_a + i];
            (w0, w0.xor(gc.delta))
        })
        .collect();
    ot_sender.send_ext(ch, &ot_pairs)?;
    Ok(())
}

pub fn minister_semihonest_query<S: Read + Write, R: RngCore + CryptoRng>(
    ch: &mut CountedChannel<S>,
    circ: &Circuit,
    x: &[u8; 32],
    pinned_com_k: &[u8; 32],
    ot_receiver: &mut IknpReceiverState,
    rng: &mut R,
) -> Result<([u8; 32], [u8; 32]), String> {
    // 1. Receive Signet's active key wire labels + garbled table + decoding table
    let bundle = ch.recv_bytes().map_err(|e| e.to_string())?;
    let k_len = circ.num_inputs_a * 16;
    let tbl_len = circ.num_and_gates * 32;
    let dec_len = (circ.outputs.len() + 7) / 8;
    if bundle.len() != k_len + tbl_len + dec_len {
        return Err("semihonest: unexpected bundle length".into());
    }
    let k_active = unpack_blocks(&bundle[..k_len])?;
    let table = &bundle[k_len..k_len + tbl_len];
    let dec_bits = &bundle[k_len + tbl_len..];

    // 2. Receive Minister's input wire labels via IKNP/KOS OT extension
    let x_bits = bytes_to_bits(x);
    let x_active = ot_receiver.recv_ext(ch, &x_bits, rng)?;

    let mut active = Vec::with_capacity(circ.num_inputs_a + circ.num_inputs_b);
    active.extend_from_slice(&k_active);
    active.extend_from_slice(&x_active);

    let out_labels = evaluate(circ, &active, table)?;
    let out_bits = decode_output_bits(&out_labels, dec_bits);
    let out_bytes = bits_to_bytes(&out_bits);

    let mut n_dedup = [0u8; 32];
    let mut com_k = [0u8; 32];
    n_dedup.copy_from_slice(&out_bytes[..32]);
    com_k.copy_from_slice(&out_bytes[32..64]);

    if com_k != *pinned_com_k {
        return Err("ABORT: Signet key-pinning verification failed (Com_K != pinned_com_k)".into());
    }
    Ok((n_dedup, com_k))
}

/// Malicious Dual-Execution PQ 2PC (Mohassel-Franklin / Huang-Katz-Evans DualEx)
/// with commit-before-reveal equality check and in-circuit key pinning.
///
/// Security model (documented explicitly):
/// - Execution 1: Signet garbles, Minister evaluates and obtains candidate `(N_1, Com_1)`.
/// - Execution 2: Minister garbles, Signet evaluates (WITHOUT receiving output decoding bits,
///   so Signet learns 0 bits of `N_dedup`!) and obtains active output labels `W^(2)`.
/// - Equality check:
///   1. Minister commits `h_M = SHA-256("dualex-minister-commit-v1" || H(W^(2)_{out_1}))`.
///   2. Signet verifies `SHA-256("dualex-minister-commit-v1" || H(W^(2)_{out_2})) == h_M`;
///      if mismatch, Signet aborts immediately without revealing `h_S`.
///   3. Otherwise Signet sends `h_S = SHA-256("dualex-signet-confirm-v1" || H(W^(2)_{out_2}))`.
///   4. Minister verifies `h_S` matches `H(W^(2)_{out_1})` AND `Com_1 == pinned_com_k`.
/// - Guarantees:
///   * Zero silent output forgery (Signet cannot forge `N_dedup` even if `Com_K` matches!).
///   * Zero offline key guessing by Minister (at most 1-bit selective-abort leakage per cheated
///     execution with immediate abort/detection — exact DualEx security bound).
pub fn signet_dualex_query<S: Read + Write, R: RngCore + CryptoRng>(
    ch: &mut CountedChannel<S>,
    circ: &Circuit,
    key: &[u8; 32],
    ot_sender_exec1: &mut IknpSenderState,
    ot_receiver_exec2: &mut IknpReceiverState,
    fault: FaultMode,
    rng: &mut R,
) -> Result<(), String> {
    // Execution 1: Signet = Garbler
    signet_semihonest_query(ch, circ, key, ot_sender_exec1, fault, rng)?;

    // Execution 2: Signet = Evaluator (Minister = Garbler, NO decoding bits sent to Signet!)
    let mut eff_key = *key;
    if fault == FaultMode::SignetFlipKeyBit {
        eff_key[0] ^= 0x01;
    }

    let bundle2 = ch.recv_bytes().map_err(|e| e.to_string())?;
    let x_len = circ.num_inputs_b * 16;
    let tbl_len = circ.num_and_gates * 32;
    if bundle2.len() != x_len + tbl_len {
        return Err("dualex exec2: unexpected bundle length".into());
    }
    let x_active = unpack_blocks(&bundle2[..x_len])?;
    let table2 = &bundle2[x_len..];

    let k_bits = bytes_to_bits(&eff_key);
    let k_active = ot_receiver_exec2.recv_ext(ch, &k_bits, rng)?;

    let mut active2 = Vec::with_capacity(circ.num_inputs_a + circ.num_inputs_b);
    active2.extend_from_slice(&k_active);
    active2.extend_from_slice(&x_active);
    let out_labels2 = evaluate(circ, &active2, table2)?;
    let v_s = hash_output_labels(&out_labels2);

    // Receive Minister's commitment h_M before revealing h_S
    let h_m = ch.recv_bytes().map_err(|e| e.to_string())?;
    if h_m.len() != 32 {
        return Err("dualex: expected 32-byte h_M".into());
    }
    let expected_hm = dualex_commit_minister(&v_s);
    if h_m.as_slice() != expected_hm.as_slice() {
        // Send explicit 0-byte abort signal so peer fails cleanly rather than hanging
        let _ = ch.send_bytes(&[]);
        return Err("ABORT (Signet): DualEx equality check failed (h_M mismatch)".into());
    }
    let h_s = dualex_confirm_signet(&v_s);
    ch.send_bytes(&h_s).map_err(|e| e.to_string())
}

pub fn minister_dualex_query<S: Read + Write, R: RngCore + CryptoRng>(
    ch: &mut CountedChannel<S>,
    circ: &Circuit,
    x: &[u8; 32],
    pinned_com_k: &[u8; 32],
    ot_receiver_exec1: &mut IknpReceiverState,
    ot_sender_exec2: &mut IknpSenderState,
    rng: &mut R,
) -> Result<([u8; 32], [u8; 32]), String> {
    // Execution 1: Minister = Evaluator
    let (n_dedup, com_k) =
        minister_semihonest_query(ch, circ, x, pinned_com_k, ot_receiver_exec1, rng)?;

    // Execution 2: Minister = Garbler (does NOT send output decoding bits to Signet!)
    let gc2 = garble(circ, rng);
    let x_bits = bytes_to_bits(x);
    let mut x_active = Vec::with_capacity(circ.num_inputs_b);
    for (i, &bit) in x_bits.iter().enumerate() {
        let w0 = gc2.input_labels_0[circ.num_inputs_a + i];
        x_active.push(if bit { w0.xor(gc2.delta) } else { w0 });
    }
    let mut bundle2 = Vec::with_capacity(x_active.len() * 16 + gc2.table.len());
    bundle2.extend_from_slice(&pack_blocks(&x_active));
    bundle2.extend_from_slice(&gc2.table);
    ch.send_bytes(&bundle2).map_err(|e| e.to_string())?;

    // Transfer Signet's key input labels via IKNP/KOS OT extension
    let ot_pairs: Vec<(Block, Block)> = (0..circ.num_inputs_a)
        .map(|i| {
            let w0 = gc2.input_labels_0[i];
            (w0, w0.xor(gc2.delta))
        })
        .collect();
    ot_sender_exec2.send_ext(ch, &ot_pairs)?;

    // Compute expected Exec-2 output wire labels matching Exec-1's decoded (N_dedup || Com_K)
    let mut out1_bytes = [0u8; 64];
    out1_bytes[..32].copy_from_slice(&n_dedup);
    out1_bytes[32..64].copy_from_slice(&com_k);
    let out1_bits = bytes_to_bits(&out1_bytes);

    let expected_labels2: Vec<Block> = out1_bits
        .iter()
        .enumerate()
        .map(|(i, &bit)| {
            if bit {
                gc2.output_labels_0[i].xor(gc2.delta)
            } else {
                gc2.output_labels_0[i]
            }
        })
        .collect();

    let v_m = hash_output_labels(&expected_labels2);
    let h_m = dualex_commit_minister(&v_m);
    ch.send_bytes(&h_m).map_err(|e| e.to_string())?;

    let h_s = ch.recv_bytes().map_err(|e| e.to_string())?;
    let expected_hs = dualex_confirm_signet(&v_m);
    if h_s.as_slice() != expected_hs.as_slice() {
        return Err(
            "ABORT (Minister): DualEx equality verification failed (Signet garbling/output forgery detected!)"
                .into(),
        );
    }

    Ok((n_dedup, com_k))
}

/// Convenience runner over real loopback TCP sockets (`127.0.0.1`) measuring cold-start
/// (including ML-KEM-768 Base OT) AND amortized per-query latency/bandwidth/rounds.
pub fn run_tcp_session(
    circ: &Circuit,
    key: &[u8; 32],
    x: &[u8; 32],
    pinned_com_k: &[u8; 32],
    dualex: bool,
    fault: FaultMode,
    seed: u64,
) -> Result<(RunMetrics, RunMetrics), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let circ_s = circ.clone();
    let key_s = *key;

    let server_handle = std::thread::spawn(move || -> Result<(), String> {
        let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        let mut ch = CountedChannel::new(stream);
        let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0xA5A5_5A5A);

        let mut ot_s1 = IknpSenderState::setup(&mut ch, &mut rng)?;
        let mut ot_r2 = if dualex {
            Some(IknpReceiverState::setup(&mut ch, &mut rng)?)
        } else {
            None
        };

        // Query 1 (measured cold-start = base OT + query 1)
        if dualex {
            signet_dualex_query(
                &mut ch,
                &circ_s,
                &key_s,
                &mut ot_s1,
                ot_r2.as_mut().unwrap(),
                fault,
                &mut rng,
            )?;
        } else {
            signet_semihonest_query(&mut ch, &circ_s, &key_s, &mut ot_s1, fault, &mut rng)?;
        }

        // Query 2 (session-amortized, reusing ML-KEM-768 Base OT state!)
        if fault == FaultMode::None {
            if dualex {
                signet_dualex_query(
                    &mut ch,
                    &circ_s,
                    &key_s,
                    &mut ot_s1,
                    ot_r2.as_mut().unwrap(),
                    FaultMode::None,
                    &mut rng,
                )?;
            } else {
                signet_semihonest_query(
                    &mut ch,
                    &circ_s,
                    &key_s,
                    &mut ot_s1,
                    FaultMode::None,
                    &mut rng,
                )?;
            }
        }
        Ok(())
    });

    let stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let mut ch = CountedChannel::new(stream);
    let mut rng = ChaCha20Rng::seed_from_u64(seed);

    let t_start = Instant::now();
    let mut ot_r1 = IknpReceiverState::setup(&mut ch, &mut rng)?;
    let mut ot_s2 = if dualex {
        Some(IknpSenderState::setup(&mut ch, &mut rng)?)
    } else {
        None
    };
    let base_ot_latency = t_start.elapsed();

    let t_q1 = Instant::now();
    let q1_res = if dualex {
        minister_dualex_query(
            &mut ch,
            circ,
            x,
            pinned_com_k,
            &mut ot_r1,
            ot_s2.as_mut().unwrap(),
            &mut rng,
        )
    } else {
        minister_semihonest_query(&mut ch, circ, x, pinned_com_k, &mut ot_r1, &mut rng)
    };
    let q1_online = t_q1.elapsed();
    let cold_total = t_start.elapsed();

    let (n1, com1) = match q1_res {
        Ok(v) => v,
        Err(e) => {
            drop(ch);
            let _ = server_handle.join();
            return Err(e);
        }
    };

    let cold_metrics = RunMetrics {
        n_dedup: n1,
        com_k: com1,
        total_latency: cold_total,
        base_ot_latency,
        online_latency: q1_online,
        bytes_minister_to_signet: ch.bytes_sent,
        bytes_signet_to_minister: ch.bytes_recv,
        total_bytes: ch.bytes_sent + ch.bytes_recv,
        round_turns: ch.round_turns,
    };

    // Query 2 (session-amortized)
    ch.reset_counters();
    let t_q2 = Instant::now();
    let (n2, com2) = if dualex {
        minister_dualex_query(
            &mut ch,
            circ,
            x,
            pinned_com_k,
            &mut ot_r1,
            ot_s2.as_mut().unwrap(),
            &mut rng,
        )?
    } else {
        minister_semihonest_query(&mut ch, circ, x, pinned_com_k, &mut ot_r1, &mut rng)?
    };
    let q2_online = t_q2.elapsed();

    let amort_metrics = RunMetrics {
        n_dedup: n2,
        com_k: com2,
        total_latency: q2_online,
        base_ot_latency: Duration::ZERO,
        online_latency: q2_online,
        bytes_minister_to_signet: ch.bytes_sent,
        bytes_signet_to_minister: ch.bytes_recv,
        total_bytes: ch.bytes_sent + ch.bytes_recv,
        round_turns: ch.round_turns,
    };

    server_handle
        .join()
        .map_err(|_| "server thread panicked".to_string())??;

    Ok((cold_metrics, amort_metrics))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{build_aes256_dm_circuit, build_sha256_prf_circuit};
    use crate::{encode_minister_input, reference_aes256_dm, reference_sha256_prf};

    #[test]
    fn test_aes256_dualex_honest_and_adversarial() {
        let circ = build_aes256_dm_circuit();
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7));
        let x = encode_minister_input("github:8675309", "github");
        let (exp_n, exp_com) = reference_aes256_dm(&key, &x);

        // 1. Honest DualEx matches plaintext AES-256-DM bit-for-bit
        let (cold, amort) = run_tcp_session(&circ, &key, &x, &exp_com, true, FaultMode::None, 1)
            .expect("honest DualEx must succeed");
        assert_eq!(cold.n_dedup, exp_n);
        assert_eq!(cold.com_k, exp_com);
        assert_eq!(amort.n_dedup, exp_n);
        assert_eq!(amort.com_k, exp_com);

        // 2. Adversarial: Signet flips 1 bit of K -> Minister MUST abort!
        let err_key = run_tcp_session(
            &circ,
            &key,
            &x,
            &exp_com,
            true,
            FaultMode::SignetFlipKeyBit,
            2,
        )
        .unwrap_err();
        assert!(
            err_key.contains("key-pinning"),
            "expected key-pinning abort, got: {err_key}"
        );

        // 3. Adversarial: Signet tampers 1 bit of garbled table -> Minister MUST abort!
        let err_tbl = run_tcp_session(
            &circ,
            &key,
            &x,
            &exp_com,
            true,
            FaultMode::SignetTamperGarbledTable,
            3,
        )
        .unwrap_err();
        assert!(
            err_tbl.contains("ABORT"),
            "expected tamper abort, got: {err_tbl}"
        );

        // 4. Adversarial: Signet keeps Com_K valid but tries to forge N_dedup in Exec 1!
        // Semi-honest would silently accept the forged N_dedup; DualEx MUST catch and abort!
        let err_forge = run_tcp_session(
            &circ,
            &key,
            &x,
            &exp_com,
            true,
            FaultMode::SignetForgeNullifierInExec1,
            4,
        )
        .unwrap_err();
        assert!(
            err_forge.contains("DualEx"),
            "expected DualEx forgery abort, got: {err_forge}"
        );
    }

    #[test]
    fn test_sha256_dualex_honest_and_key_swap() {
        let circ = build_sha256_prf_circuit();
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(1));
        let x = encode_minister_input("user@example.org", "email");
        let (exp_n, exp_com) = reference_sha256_prf(&key, &x);

        let (cold, amort) = run_tcp_session(&circ, &key, &x, &exp_com, true, FaultMode::None, 10)
            .expect("honest SHA-256 DualEx must succeed");
        assert_eq!(cold.n_dedup, exp_n);
        assert_eq!(cold.com_k, exp_com);
        assert_eq!(amort.n_dedup, exp_n);

        let err_key = run_tcp_session(
            &circ,
            &key,
            &x,
            &exp_com,
            true,
            FaultMode::SignetFlipKeyBit,
            11,
        )
        .unwrap_err();
        assert!(err_key.contains("key-pinning"));
    }
}
