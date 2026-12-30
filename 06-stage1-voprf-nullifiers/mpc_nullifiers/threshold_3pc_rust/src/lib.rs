pub mod field;
pub mod pq_channel;

use field::{mimc256_eval, mimc_round_constants, Fp};
use pq_channel::PqChannel;
use rand::{CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// Canonical Stage-1 Minister input framing mapped into `F_p` (`p = 2^256 - 587`).
pub fn encode_minister_input_fp(sybil_id: &str, badge_type: &str) -> Fp {
    let mut h = Sha256::new();
    for field in ["minister/null/v1", "dedup", sybil_id, badge_type] {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field.as_bytes());
    }
    let digest: [u8; 32] = h.finalize().into();
    Fp::from_bytes_le(&digest)
}

/// Fixed domain-separated key-pinning input in `F_p`.
pub fn signet_key_pin_fp() -> Fp {
    Fp::from_hash(b"signet-key-pin-v1", b"threshold-3pc-mimc256", 0)
}

/// Plaintext reference MiMC-256 PRF + Key Commitment `(N_dedup, Com_K)`.
pub fn reference_mimc256(key: Fp, x: Fp) -> (Fp, Fp) {
    let rcs = mimc_round_constants();
    let pin = signet_key_pin_fp();
    (mimc256_eval(key, x, &rcs), mimc256_eval(key, pin, &rcs))
}

/// Replicated Secret Share held by party `P_i` (`i in {0, 1, 2}`):
/// `s0 = v_i`, `s1 = v_{(i+1) mod 3}` where `v_0 + v_1 + v_2 = v (mod p)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RssShare {
    pub s0: Fp,
    pub s1: Fp,
}

/// SPDZ-wise Authenticated RSS Share: holds both `[v]` and `[m_v] = [alpha * v]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthShare {
    pub val: RssShare,
    pub mac: RssShare,
}

impl RssShare {
    #[inline]
    pub fn add(self, rhs: RssShare) -> RssShare {
        RssShare {
            s0: self.s0.add(rhs.s0),
            s1: self.s1.add(rhs.s1),
        }
    }

    #[inline]
    pub fn sub(self, rhs: RssShare) -> RssShare {
        RssShare {
            s0: self.s0.sub(rhs.s0),
            s1: self.s1.sub(rhs.s1),
        }
    }

    #[inline]
    pub fn scale(self, c: Fp) -> RssShare {
        RssShare {
            s0: self.s0.mul(c),
            s1: self.s1.mul(c),
        }
    }

    /// Add public constant `c` to an RSS share: only `v_0` adds `c`.
    /// Party 0 holds `(v_0, v_1)`, Party 1 holds `(v_1, v_2)`, Party 2 holds `(v_2, v_0)`.
    #[inline]
    pub fn add_const(self, party_id: usize, c: Fp) -> RssShare {
        match party_id {
            0 => RssShare {
                s0: self.s0.add(c),
                s1: self.s1,
            },
            1 => self,
            2 => RssShare {
                s0: self.s0,
                s1: self.s1.add(c),
            },
            _ => unreachable!(),
        }
    }
}

impl AuthShare {
    #[inline]
    pub fn add(self, rhs: AuthShare) -> AuthShare {
        AuthShare {
            val: self.val.add(rhs.val),
            mac: self.mac.add(rhs.mac),
        }
    }

    /// Add public constant `c`: `[v + c]` and `[m_v + c * alpha]`.
    #[inline]
    pub fn add_const(self, party_id: usize, c: Fp, alpha: RssShare) -> AuthShare {
        AuthShare {
            val: self.val.add_const(party_id, c),
            mac: self.mac.add(alpha.scale(c)),
        }
    }
}

/// Split a field value `v` into 3 replicated share pairs `[(v0, v1), (v1, v2), (v2, v0)]`.
pub fn rss_split<R: RngCore + CryptoRng>(v: Fp, rng: &mut R) -> [RssShare; 3] {
    let v0 = Fp::random(rng);
    let v1 = Fp::random(rng);
    let v2 = v.sub(v0).sub(v1);
    [
        RssShare { s0: v0, s1: v1 },
        RssShare { s0: v1, s1: v2 },
        RssShare { s0: v2, s1: v0 },
    ]
}

/// Adversarial fault injection modes for malicious 1-of-3 Signet node testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdFault {
    /// Honest 3-node execution.
    None,
    /// Node P1 flips 1 bit of its secret key share `K` before starting.
    Node1FlipKeyBit,
    /// Node P1 injects an additive error `+1` during MiMC round 50 multiplication.
    Node1CheatMultiplication,
    /// Node P2 tampers with its returned output share of `N_dedup` sent to Minister.
    Node2TamperOutputShare,
}

#[derive(Clone, Debug)]
pub struct ThresholdMetrics {
    pub n_dedup: Fp,
    pub com_k: Fp,
    pub handshake_latency: Duration,
    pub query_latency: Duration,
    pub total_cold_latency: Duration,
    pub minister_bytes_total: u64,
    pub internode_bytes_total: u64,
    pub internode_rounds: u64,
}

/// State for a single Signet MPC node (`party_id in {0, 1, 2}`).
struct NodeConn {
    party_id: usize,
    /// PQ-authenticated TCP channel to `P_{(i+1) mod 3}` (next neighbor).
    next: PqChannel<TcpStream>,
    /// PQ-authenticated TCP channel to `P_{(i+2) mod 3}` (prev neighbor).
    prev: PqChannel<TcpStream>,
    /// Correlated zero-sharing counter (derived from ML-KEM-768 shared secrets).
    zero_ctr: u64,
}

impl NodeConn {
    /// Correlated zero-sharing `z_i = F(k_{i, next}, ctr) - F(k_{prev, i}, ctr) mod p`.
    /// Notice `sum_{i=0..3} z_i == 0 mod p` with ZERO communication!
    fn next_zero_share(&mut self) -> Fp {
        let ctr = self.zero_ctr;
        self.zero_ctr += 1;
        let a = Fp::from_hash(b"rss-zero-v1", &self.next.shared_secret, ctr);
        let b = Fp::from_hash(b"rss-zero-v1", &self.prev.shared_secret, ctr);
        a.sub(b)
    }

    /// Single-round batched RSS multiplication (unauthenticated) over a slice of `(x, y)` pairs.
    /// Each party computes local share `z_i = x_i*y_i + x_i*y_{i+1} + x_{i+1}*y_i + zero_i`,
    /// sends `z_i` to `prev` (`P_{i-1}`), and receives `z_{i+1}` from `next` (`P_{i+1}`).
    fn rss_mul_batch(
        &mut self,
        pairs: &[(RssShare, RssShare)],
        inject_error_idx: Option<usize>,
    ) -> Result<Vec<RssShare>, String> {
        let n = pairs.len();
        let mut local = Vec::with_capacity(n);
        let mut send_buf = Vec::with_capacity(n * 32);

        for (idx, &(x, y)) in pairs.iter().enumerate() {
            let t = x
                .s0
                .mul(y.s0)
                .add(x.s0.mul(y.s1))
                .add(x.s1.mul(y.s0))
                .add(self.next_zero_share());
            let mut z = t;
            if inject_error_idx == Some(idx) {
                z = z.add(Fp::ONE);
            }
            local.push(z);
            send_buf.extend_from_slice(&z.to_bytes_le());
        }

        // Send to prev and recv from next (use party_id ordering to prevent TCP deadlock on large buffers)
        let recv_buf = if self.party_id == 0 {
            self.prev.send(&send_buf)?;
            self.next.recv()?
        } else {
            let r = self.next.recv()?;
            self.prev.send(&send_buf)?;
            r
        };

        if recv_buf.len() != n * 32 {
            return Err("rss_mul_batch: unexpected recv length".into());
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let mut b = [0u8; 32];
            b.copy_from_slice(&recv_buf[i * 32..(i + 1) * 32]);
            out.push(RssShare {
                s0: local[i],
                s1: Fp::from_bytes_le(&b),
            });
        }
        Ok(out)
    }

    /// Batched SPDZ-wise authenticated multiplication:
    /// computes BOTH `[z] = [x * y]` AND `[m_z] = [m_x * y]` in 1 communication round!
    fn auth_mul_batch(
        &mut self,
        pairs: &[(AuthShare, AuthShare)],
        inject_error_idx: Option<usize>,
        transcript: &mut Vec<AuthShare>,
    ) -> Result<Vec<AuthShare>, String> {
        let mut raw_pairs = Vec::with_capacity(pairs.len() * 2);
        for &(x, y) in pairs {
            raw_pairs.push((x.val, y.val));
            raw_pairs.push((x.mac, y.val));
        }
        let err_raw = inject_error_idx.map(|i| 2 * i);
        let res = self.rss_mul_batch(&raw_pairs, err_raw)?;
        let mut out = Vec::with_capacity(pairs.len());
        for i in 0..pairs.len() {
            let a = AuthShare {
                val: res[2 * i],
                mac: res[2 * i + 1],
            };
            transcript.push(a);
            out.push(a);
        }
        Ok(out)
    }

    /// Exchange a byte payload with BOTH neighbors (broadcast to both `next` and `prev`).
    fn broadcast(&mut self, msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        if self.party_id == 0 {
            self.next.send(msg)?;
            self.prev.send(msg)?;
            let from_next = self.next.recv()?;
            let from_prev = self.prev.recv()?;
            Ok((from_next, from_prev))
        } else if self.party_id == 1 {
            let from_prev = self.prev.recv()?;
            self.next.send(msg)?;
            self.prev.send(msg)?;
            let from_next = self.next.recv()?;
            Ok((from_next, from_prev))
        } else {
            let from_next = self.next.recv()?;
            let from_prev = self.prev.recv()?;
            self.next.send(msg)?;
            self.prev.send(msg)?;
            Ok((from_next, from_prev))
        }
    }

    /// 3-party commit-and-open coin toss producing a fresh public 32-byte random seed.
    fn coin_toss<R: RngCore + CryptoRng>(&mut self, rng: &mut R) -> Result<[u8; 32], String> {
        let mut my_seed = [0u8; 32];
        rng.fill_bytes(&mut my_seed);
        let my_commit: [u8; 32] = Sha256::digest(my_seed).into();
        let (c_next, c_prev) = self.broadcast(&my_commit)?;
        let (s_next, s_prev) = self.broadcast(&my_seed)?;

        if Sha256::digest(&s_next).as_slice() != c_next.as_slice()
            || Sha256::digest(&s_prev).as_slice() != c_prev.as_slice()
        {
            return Err("ABORT: 3PC coin-toss commitment mismatch".into());
        }

        // Order seeds canonically by party_id (0, 1, 2)
        let mut ordered = [[0u8; 32]; 3];
        ordered[self.party_id] = my_seed;
        ordered[(self.party_id + 1) % 3].copy_from_slice(&s_next);
        ordered[(self.party_id + 2) % 3].copy_from_slice(&s_prev);

        let mut h = Sha256::new();
        h.update(b"threshold-3pc-coin-v1");
        for s in &ordered {
            h.update(s);
        }
        Ok(h.finalize().into())
    }

    /// Malicious-secure RSS open: every party broadcasts `(s0, s1)`, verifies all 3 redundant
    /// replicated pairs agree (`P_i.s1 == P_{i+1}.s0`), and reconstructs `v = v0 + v1 + v2`.
    fn verified_open(&mut self, share: RssShare) -> Result<Fp, String> {
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(&share.s0.to_bytes_le());
        msg[32..].copy_from_slice(&share.s1.to_bytes_le());
        let (from_next, from_prev) = self.broadcast(&msg)?;
        if from_next.len() != 64 || from_prev.len() != 64 {
            return Err("ABORT: invalid open share size".into());
        }
        let next_s0 = Fp::from_bytes_le(from_next[..32].try_into().unwrap());
        let next_s1 = Fp::from_bytes_le(from_next[32..].try_into().unwrap());
        let prev_s0 = Fp::from_bytes_le(from_prev[..32].try_into().unwrap());
        let prev_s1 = Fp::from_bytes_le(from_prev[32..].try_into().unwrap());

        // Consistency checks:
        // my s0 == prev.s1, my s1 == next.s0, next.s1 == prev.s0
        if share.s0 != prev_s1 || share.s1 != next_s0 || next_s1 != prev_s0 {
            return Err("ABORT: RSS replicated share consistency mismatch during open!".into());
        }
        Ok(share.s0.add(share.s1).add(prev_s0))
    }

    /// Verify pairwise consistency of an un-opened RSS share by exchanging hashes of shared
    /// components: `H(s0)` with `prev` (who holds `s0` as its `s1`) and `H(s1)` with `next`.
    fn verify_rss_share_consistency(&mut self, share: RssShare) -> Result<(), String> {
        let h_s0: [u8; 32] = Sha256::digest(share.s0.to_bytes_le()).into();
        let h_s1: [u8; 32] = Sha256::digest(share.s1.to_bytes_le()).into();
        let mut payload = [0u8; 64];
        payload[..32].copy_from_slice(&h_s0);
        payload[32..].copy_from_slice(&h_s1);
        let (from_next, from_prev) = self.broadcast(&payload)?;
        if from_next.len() != 64 || from_prev.len() != 64 {
            return Err("ABORT: invalid consistency hash payload".into());
        }
        // prev's s1 must equal my s0; next's s0 must equal my s1
        if from_prev[32..64] != h_s0 || from_next[0..32] != h_s1 {
            return Err("ABORT: RSS input/key share consistency check failed!".into());
        }
        Ok(())
    }

    /// Chida et al. CRYPTO 2018 / SPDZ-wise batch MAC check over all recorded `(z_k, m_{z_k})`:
    /// Computes `[T] = sum r_k [z_k]`, `[M_T] = sum r_k [m_{z_k}]`, `[D] = [M_T] - [alpha * T]`,
    /// opens `D` with RSS verification, and aborts iff `D != 0`. Soundness error `<= 2 / p < 2^-254`.
    fn spdz_mac_check<R: RngCore + CryptoRng>(
        &mut self,
        alpha: RssShare,
        transcript: &[AuthShare],
        rng: &mut R,
    ) -> Result<(), String> {
        let coin = self.coin_toss(rng)?;
        let mut t_acc = RssShare {
            s0: Fp::ZERO,
            s1: Fp::ZERO,
        };
        let mut mt_acc = RssShare {
            s0: Fp::ZERO,
            s1: Fp::ZERO,
        };
        for (k, item) in transcript.iter().enumerate() {
            let r_k = Fp::from_hash(b"spdz-mac-chi-v1", &coin, k as u64);
            t_acc = t_acc.add(item.val.scale(r_k));
            mt_acc = mt_acc.add(item.mac.scale(r_k));
        }
        let alpha_t = self.rss_mul_batch(&[(alpha, t_acc)], None)?[0];
        let d_share = mt_acc.sub(alpha_t);
        let d = self.verified_open(d_share)?;
        if d != Fp::ZERO {
            return Err("ABORT: SPDZ-wise MAC check failed (D != 0; malicious multiplication detected!)".into());
        }
        Ok(())
    }
}

/// Run a complete 3-Signet-Node + Minister PQ Threshold MPC session over real `127.0.0.1` TCP sockets!
/// Returns `(cold_start_metrics, session_amortized_metrics)`.
pub fn run_threshold_3pc_tcp(
    key: Fp,
    x: Fp,
    pinned_com_k: Fp,
    fault: ThresholdFault,
    seed: u64,
) -> Result<(ThresholdMetrics, ThresholdMetrics), String> {
    let mut setup_rng = ChaCha20Rng::seed_from_u64(seed);
    let alpha = Fp::random(&mut setup_rng);
    let alpha_shares = rss_split(alpha, &mut setup_rng);
    let mut key_shares = rss_split(key, &mut setup_rng);
    let key_mac_shares = rss_split(key.mul(alpha), &mut setup_rng);

    if fault == ThresholdFault::Node1FlipKeyBit {
        // Malicious node P1 perturbs its share of K by 1
        key_shares[1].s0 = key_shares[1].s0.add(Fp::ONE);
    }

    // Bind 3 listeners for inter-node mesh (P0 listens for P1 & P2; P1 listens for P2)
    let l_0_1 = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let l_0_2 = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let l_1_2 = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr_0_1 = l_0_1.local_addr().unwrap();
    let addr_0_2 = l_0_2.local_addr().unwrap();
    let addr_1_2 = l_1_2.local_addr().unwrap();

    // Bind 3 listeners for Minister -> Signet Node i (1-RTT HTTP/TCP shape!)
    let l_m0 = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let l_m1 = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let l_m2 = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let m_addrs = [
        l_m0.local_addr().unwrap(),
        l_m1.local_addr().unwrap(),
        l_m2.local_addr().unwrap(),
    ];
    let m_listeners = [l_m0, l_m1, l_m2];
    let rcs = mimc_round_constants();
    let pin_fp = signet_key_pin_fp();

    let mut handles = Vec::with_capacity(3);
    let mut m_l_iter = m_listeners.into_iter();
    let mut l_0_1 = Some(l_0_1);
    let mut l_0_2 = Some(l_0_2);
    let mut l_1_2 = Some(l_1_2);

    for party_id in 0..3 {
        let m_listener = m_l_iter.next().unwrap();
        let a_share = alpha_shares[party_id];
        let k_share = AuthShare {
            val: key_shares[party_id],
            mac: key_mac_shares[party_id],
        };
        let rcs_c = rcs.clone();
        let l01 = if party_id == 0 { l_0_1.take() } else { None };
        let l02 = if party_id == 0 { l_0_2.take() } else { None };
        let l12 = if party_id == 1 { l_1_2.take() } else { None };

        handles.push(std::thread::spawn(move || -> Result<(Duration, u64, u64, u64, u64), String> {
            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ ((party_id as u64 + 1) * 0x9e37_79b9));

            // 1. Establish pairwise FIPS 203 ML-KEM-768 + AES-256-GCM inter-node mesh
            let t_hs = Instant::now();
            let (next_ch, prev_ch) = match party_id {
                0 => {
                    let (s_next, _) = l01.unwrap().accept().map_err(|e| e.to_string())?;
                    let (s_prev, _) = l02.unwrap().accept().map_err(|e| e.to_string())?;
                    s_next.set_nodelay(true).unwrap();
                    s_prev.set_nodelay(true).unwrap();
                    let next_ch = PqChannel::handshake_initiator(s_next)?;
                    let prev_ch = PqChannel::handshake_initiator(s_prev)?;
                    (next_ch, prev_ch)
                }
                1 => {
                    let s_prev = TcpStream::connect(addr_0_1).map_err(|e| e.to_string())?;
                    s_prev.set_nodelay(true).unwrap();
                    let prev_ch = PqChannel::handshake_responder(s_prev)?;
                    let (s_next, _) = l12.unwrap().accept().map_err(|e| e.to_string())?;
                    s_next.set_nodelay(true).unwrap();
                    let next_ch = PqChannel::handshake_initiator(s_next)?;
                    (next_ch, prev_ch)
                }
                2 => {
                    let s_next = TcpStream::connect(addr_0_2).map_err(|e| e.to_string())?;
                    s_next.set_nodelay(true).unwrap();
                    let next_ch = PqChannel::handshake_responder(s_next)?;
                    let s_prev = TcpStream::connect(addr_1_2).map_err(|e| e.to_string())?;
                    s_prev.set_nodelay(true).unwrap();
                    let prev_ch = PqChannel::handshake_responder(s_prev)?;
                    (next_ch, prev_ch)
                }
                _ => unreachable!(),
            };

            // Accept Minister -> Node PQ channel
            let (s_min, _) = m_listener.accept().map_err(|e| e.to_string())?;
            s_min.set_nodelay(true).unwrap();
            let mut min_ch = PqChannel::handshake_responder(s_min)?;
            let hs_dur = t_hs.elapsed();

            let mut node = NodeConn {
                party_id,
                next: next_ch,
                prev: prev_ch,
                zero_ctr: 0,
            };

            let hs_internode_bytes =
                node.next.bytes_sent + node.next.bytes_recv + node.prev.bytes_sent + node.prev.bytes_recv;

            // Helper to execute one query
            let mut run_one = |do_fault: ThresholdFault| -> Result<(u64, u64), String> {
                node.next.reset_counters();
                node.prev.reset_counters();

                // Receive Minister's replicated share (x_i, x_{i+1})
                let req = min_ch.recv()?;
                if req.len() != 64 {
                    return Err("node: expected 64-byte input share".into());
                }
                let x_share = RssShare {
                    s0: Fp::from_bytes_le(req[..32].try_into().unwrap()),
                    s1: Fp::from_bytes_le(req[32..].try_into().unwrap()),
                };

                // Verify RSS consistency of BOTH key share K and input share x
                node.verify_rss_share_consistency(k_share.val)?;
                node.verify_rss_share_consistency(x_share)?;

                // Authenticate [x] -> [m_x] = [alpha * x]
                let x_mac = node.rss_mul_batch(&[(a_share, x_share)], None)?[0];
                let x_auth = AuthShare {
                    val: x_share,
                    mac: x_mac,
                };
                // Public pin input as authenticated share: val = pin, mac = pin * alpha
                let pin_auth = AuthShare {
                    val: RssShare {
                        s0: Fp::ZERO,
                        s1: Fp::ZERO,
                    }
                    .add_const(party_id, pin_fp),
                    mac: a_share.scale(pin_fp),
                };

                let mut transcript = Vec::with_capacity(rcs_c.len() * 4 + 4);
                transcript.push(k_share);
                transcript.push(x_auth);

                // Evaluate MiMC-256(K, x) AND MiMC-256(K, pin) IN LOCKSTEP (2 parallel lanes)!
                let mut s_x = x_auth;
                let mut s_pin = pin_auth;
                for (round, &rc) in rcs_c.iter().enumerate() {
                    let t_x = s_x.add(k_share).add_const(party_id, rc, a_share);
                    let t_pin = s_pin.add(k_share).add_const(party_id, rc, a_share);

                    let err_sq = if do_fault == ThresholdFault::Node1CheatMultiplication
                        && party_id == 1
                        && round == 50
                    {
                        Some(0)
                    } else {
                        None
                    };

                    // Round step A: squares t^2 for both lanes in 1 round
                    let sqs = node.auth_mul_batch(&[(t_x, t_x), (t_pin, t_pin)], err_sq, &mut transcript)?;
                    // Round step B: cubes t^3 = t^2 * t for both lanes in 1 round
                    let cubes = node.auth_mul_batch(&[(sqs[0], t_x), (sqs[1], t_pin)], None, &mut transcript)?;
                    s_x = cubes[0];
                    s_pin = cubes[1];
                }

                let n_out = s_x.add(k_share);
                let com_out = s_pin.add(k_share);
                transcript.push(n_out);
                transcript.push(com_out);

                // SPDZ-wise batch MAC check over ALL 648 multiplications + inputs + outputs!
                node.spdz_mac_check(a_share, &transcript, &mut rng)?;

                // Open Com_K with verified RSS consistency and check against pinned_com_k
                let com_val = node.verified_open(com_out.val)?;
                if com_val != pinned_com_k {
                    return Err("ABORT (Node): Com_K != pinned_com_k".into());
                }

                // Return replicated share (n_i, n_{i+1}) + com_val to Minister
                let mut n_s0 = n_out.val.s0;
                if do_fault == ThresholdFault::Node2TamperOutputShare && party_id == 2 {
                    n_s0 = n_s0.add(Fp::ONE);
                }
                let mut resp = [0u8; 96];
                resp[0..32].copy_from_slice(&n_s0.to_bytes_le());
                resp[32..64].copy_from_slice(&n_out.val.s1.to_bytes_le());
                resp[64..96].copy_from_slice(&com_val.to_bytes_le());
                min_ch.send(&resp)?;

                let q_bytes = node.next.bytes_sent + node.prev.bytes_sent;
                let q_rounds = node.next.turns;
                Ok((q_bytes, q_rounds))
            };

            let (q1_bytes, q1_rounds) = run_one(fault)?;
            let (q2_bytes, q2_rounds) = if fault == ThresholdFault::None {
                run_one(ThresholdFault::None)?
            } else {
                (0, 0)
            };

            Ok((hs_dur, hs_internode_bytes / 2, q1_bytes, q1_rounds, q2_bytes + q2_rounds * 0))
        }));
    }

    // Minister connects to all 3 Signet nodes with FIPS 203 ML-KEM-768 + AES-256-GCM
    let t_cold_start = Instant::now();
    let mut m_chans: Vec<PqChannel<TcpStream>> = Vec::with_capacity(3);
    for &addr in &m_addrs {
        let s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        s.set_nodelay(true).unwrap();
        m_chans.push(PqChannel::handshake_initiator(s)?);
    }
    let minister_hs_dur = t_cold_start.elapsed();
    let minister_hs_bytes: u64 = m_chans.iter().map(|c| c.bytes_sent + c.bytes_recv).sum();

    let mut minister_query = |rng: &mut ChaCha20Rng| -> Result<(Fp, Fp, Duration, u64), String> {
        for c in &mut m_chans {
            c.reset_counters();
        }
        let t_q = Instant::now();
        let x_shares = rss_split(x, rng);

        // 1-RTT from Minister: send (x_i, x_{i+1}) to all 3 Signet nodes, receive (n_i, n_{i+1}, com_k)
        for i in 0..3 {
            let mut req = [0u8; 64];
            req[..32].copy_from_slice(&x_shares[i].s0.to_bytes_le());
            req[32..].copy_from_slice(&x_shares[i].s1.to_bytes_le());
            m_chans[i].send(&req)?;
        }

        let mut resps = [RssShare {
            s0: Fp::ZERO,
            s1: Fp::ZERO,
        }; 3];
        let mut coms = [Fp::ZERO; 3];
        for i in 0..3 {
            let buf = m_chans[i].recv()?;
            if buf.len() != 96 {
                return Err("ABORT (Minister): invalid response from Signet node".into());
            }
            resps[i] = RssShare {
                s0: Fp::from_bytes_le(buf[0..32].try_into().unwrap()),
                s1: Fp::from_bytes_le(buf[32..64].try_into().unwrap()),
            };
            coms[i] = Fp::from_bytes_le(buf[64..96].try_into().unwrap());
        }
        let q_dur = t_q.elapsed();

        // Minister verifies key commitment from all 3 nodes
        for (i, &c) in coms.iter().enumerate() {
            if c != pinned_com_k {
                return Err(format!("ABORT (Minister): node P{i} returned wrong Com_K!"));
            }
        }
        // Minister verifies replicated share consistency:
        // n_0 from P0 == P2, n_1 from P1 == P0, n_2 from P2 == P1!
        if resps[0].s0 != resps[2].s1 || resps[1].s0 != resps[0].s1 || resps[2].s0 != resps[1].s1 {
            return Err("ABORT (Minister): tampered output share detected via RSS consistency check!".into());
        }
        let n_dedup = resps[0].s0.add(resps[1].s0).add(resps[2].s0);
        let m_bytes: u64 = m_chans.iter().map(|c| c.bytes_sent + c.bytes_recv).sum();
        Ok((n_dedup, coms[0], q_dur, m_bytes))
    };

    let mut m_rng = ChaCha20Rng::seed_from_u64(seed ^ 0x5555_AAAA);
    let q1_res = minister_query(&mut m_rng);
    let (n1, com1, q1_dur, q1_m_bytes) = match q1_res {
        Ok(v) => v,
        Err(e) => {
            drop(m_chans);
            let mut node_errs = Vec::new();
            for h in handles {
                if let Ok(Err(ne)) = h.join() {
                    node_errs.push(ne);
                }
            }
            if !node_errs.is_empty() {
                return Err(format!("{e} | node aborts: {}", node_errs.join("; ")));
            }
            return Err(e);
        }
    };
    let cold_total = t_cold_start.elapsed();

    let (n2, com2, q2_dur, q2_m_bytes) = if fault == ThresholdFault::None {
        minister_query(&mut m_rng)?
    } else {
        (n1, com1, q1_dur, q1_m_bytes)
    };

    drop(m_chans);
    let mut total_hs_internode = 0u64;
    let mut total_q1_internode = 0u64;
    let mut total_q2_internode = 0u64;
    let mut internode_rounds = 0u64;
    for h in handles {
        let (_hs_d, hs_in, q1_in, q1_r, q2_in) = h
            .join()
            .map_err(|_| "node thread panicked".to_string())??;
        total_hs_internode += hs_in;
        total_q1_internode += q1_in;
        total_q2_internode += q2_in;
        internode_rounds = q1_r;
    }

    let cold = ThresholdMetrics {
        n_dedup: n1,
        com_k: com1,
        handshake_latency: minister_hs_dur,
        query_latency: q1_dur,
        total_cold_latency: cold_total,
        minister_bytes_total: minister_hs_bytes + q1_m_bytes,
        internode_bytes_total: total_hs_internode + total_q1_internode,
        internode_rounds,
    };
    let amort = ThresholdMetrics {
        n_dedup: n2,
        com_k: com2,
        handshake_latency: Duration::ZERO,
        query_latency: q2_dur,
        total_cold_latency: q2_dur,
        minister_bytes_total: q2_m_bytes,
        internode_bytes_total: total_q2_internode,
        internode_rounds,
    };
    Ok((cold, amort))
}

pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threshold_3pc_honest_and_adversarial() {
        let mut rng = ChaCha20Rng::seed_from_u64(777);
        let key = Fp::random(&mut rng);
        let x = encode_minister_input_fp("github:8675309", "github");
        let (exp_n, exp_com) = reference_mimc256(key, x);

        // 1. Honest 3PC matches plaintext MiMC-256 bit-for-bit!
        let (cold, amort) =
            run_threshold_3pc_tcp(key, x, exp_com, ThresholdFault::None, 1).unwrap();
        assert_eq!(cold.n_dedup, exp_n);
        assert_eq!(cold.com_k, exp_com);
        assert_eq!(amort.n_dedup, exp_n);
        assert_eq!(amort.com_k, exp_com);

        // 2. Adversarial: Node P1 flips 1 bit of its share of K -> ABORT!
        let e1 = run_threshold_3pc_tcp(key, x, exp_com, ThresholdFault::Node1FlipKeyBit, 2)
            .unwrap_err();
        assert!(e1.contains("ABORT"), "expected key-flip abort, got: {e1}");

        // 3. Adversarial: Node P1 cheats in MiMC round 50 mult -> SPDZ MAC check ABORT!
        let e2 = run_threshold_3pc_tcp(key, x, exp_com, ThresholdFault::Node1CheatMultiplication, 3)
            .unwrap_err();
        assert!(
            e2.contains("SPDZ-wise MAC check failed"),
            "expected SPDZ MAC abort, got: {e2}"
        );

        // 4. Adversarial: Node P2 tampers with output share returned to Minister -> ABORT!
        let e3 = run_threshold_3pc_tcp(key, x, exp_com, ThresholdFault::Node2TamperOutputShare, 4)
            .unwrap_err();
        assert!(
            e3.contains("tampered output share"),
            "expected output share tamper abort, got: {e3}"
        );
    }
}
