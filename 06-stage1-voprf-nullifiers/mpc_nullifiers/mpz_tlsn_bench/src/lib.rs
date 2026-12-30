pub mod pq_base_ot;

use aes::{
    Aes128,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use futures::{AsyncRead, AsyncWrite};
use mpz_circuits::{AES128_KS, AES128_POST_KS, Circuit, CircuitBuilder, SHA256_COMPRESS};
use mpz_common::{Context, Flush};
use mpz_core::Block;
use mpz_garble::protocol::semihonest::{Evaluator, Garbler};
use mpz_memory_core::{
    Array, MemoryExt, ViewExt,
    binary::{U8, U32},
    correlated::Delta,
};
use mpz_ot::{
    chou_orlandi::{Receiver as CoReceiver, Sender as CoSender},
    cot::{DerandCOTReceiver, DerandCOTSender},
    kos::{Receiver as KosReceiver, ReceiverConfig, Sender as KosSender, SenderConfig},
    ot::{OTReceiver, OTSender},
};
use mpz_vm_core::{Call, CallableExt, Execute};
use pq_base_ot::{MlKem768OtReceiver, MlKem768OtSender};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use sha2::{Digest, Sha256};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};

pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Canonical Stage-1 Minister input framing:
/// `x = SHA-256(LP("minister/null/v1") || LP("dedup") || LP(sybil_id) || LP(badge_type))`.
pub fn encode_minister_input(sybil_id: &str, badge_type: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    for field in ["minister/null/v1", "dedup", sybil_id, badge_type] {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field.as_bytes());
    }
    h.finalize().into()
}

pub fn signet_key_pin_constant() -> [u8; 32] {
    Sha256::digest(b"signet-key-pin-v1").into()
}

/// 64-byte FIPS 180-4 SHA-256 padding block for a 64-byte (512-bit) message.
pub fn sha256_pad_block_64() -> [u8; 64] {
    let mut pad = [0u8; 64];
    pad[0] = 0x80;
    pad[62] = 0x02; // 512 bits = 0x0200
    pad
}

/// Plaintext reference `SHA-256(K || x)` + `SHA-256(K || pin)`.
pub fn reference_sha256_prf(key: &[u8; 32], x: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let pin = signet_key_pin_constant();
    let mut h1 = Sha256::new();
    h1.update(key);
    h1.update(x);
    let n: [u8; 32] = h1.finalize().into();

    let mut h2 = Sha256::new();
    h2.update(key);
    h2.update(pin);
    let com: [u8; 32] = h2.finalize().into();
    (n, com)
}

/// Plaintext reference 4-block AES-128 Davies-Meyer PRF + Key Pinning.
/// NOTE: AES-128 uses a 128-bit key (64-bit Grover PQ key security), benchmarked because
/// `mpz-circuits-data` ships prebuilt `AES128_KS` / `AES128_POST_KS` (not AES-256).
pub fn reference_aes128_dm(key: &[u8; 16], x: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let aes = Aes128::new_from_slice(key).unwrap();
    let pin = signet_key_pin_constant();

    let eval2 = |inp: &[u8; 32]| -> [u8; 32] {
        let mut out = [0u8; 32];
        for half in 0..2 {
            let mut blk: [u8; 16] = inp[half * 16..(half + 1) * 16].try_into().unwrap();
            let mut arr = blk.into();
            aes.encrypt_block(&mut arr);
            blk = arr.into();
            for i in 0..16 {
                out[half * 16 + i] = blk[i] ^ inp[half * 16 + i];
            }
        }
        out
    };
    (eval2(x), eval2(&pin))
}

fn words_to_bytes_be(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// 0-AND-gate XOR circuit over `bits` bits (used to mask `N_dedup ^ mask_minister` so Signet
/// learns 0 bits of `N_dedup`, and for Davies-Meyer feed-forward XOR).
pub fn build_xor_circuit(bits: usize) -> Arc<Circuit> {
    let mut b = CircuitBuilder::new();
    let lhs: Vec<_> = (0..bits).map(|_| b.add_input()).collect();
    let rhs: Vec<_> = (0..bits).map(|_| b.add_input()).collect();
    for i in 0..bits {
        let o = b.add_xor_gate(lhs[i], rhs[i]);
        b.add_output(o);
    }
    Arc::new(b.build().unwrap())
}

#[derive(Clone, Default)]
pub struct IoStats {
    pub bytes_written: Arc<AtomicU64>,
    pub bytes_read: Arc<AtomicU64>,
    pub turns: Arc<AtomicU64>,
    last_write: Arc<AtomicBool>,
}

impl IoStats {
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.bytes_written.load(Ordering::Relaxed),
            self.bytes_read.load(Ordering::Relaxed),
            self.turns.load(Ordering::Relaxed),
        )
    }
}

pub struct CountedIo<T> {
    inner: T,
    stats: IoStats,
}

impl<T: AsyncRead + Unpin> AsyncRead for CountedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.stats.bytes_read.fetch_add(*n as u64, Ordering::Relaxed);
                if self.stats.last_write.swap(false, Ordering::Relaxed) {
                    self.stats.turns.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.stats
                    .bytes_written
                    .fetch_add(*n as u64, Ordering::Relaxed);
                if !self.stats.last_write.swap(true, Ordering::Relaxed) {
                    self.stats.turns.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        res
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

async fn tcp_pair() -> (
    Context,
    Context,
    IoStats,
    IoStats,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (server_res, client_res) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (s_stream, _) = server_res.unwrap();
    let c_stream = client_res.unwrap();
    s_stream.set_nodelay(true).unwrap();
    c_stream.set_nodelay(true).unwrap();

    let stats_s = IoStats::default();
    let stats_c = IoStats::default();
    let io_s: CountedIo<Compat<TcpStream>> = CountedIo {
        inner: s_stream.compat(),
        stats: stats_s.clone(),
    };
    let io_c: CountedIo<Compat<TcpStream>> = CountedIo {
        inner: c_stream.compat(),
        stats: stats_c.clone(),
    };
    (
        Context::new_single_threaded(io_s),
        Context::new_single_threaded(io_c),
        stats_s,
        stats_c,
    )
}

#[derive(Clone, Debug)]
pub struct MpzMetrics {
    pub n_dedup: [u8; 32],
    pub com_k: [u8; 32],
    pub latency: Duration,
    pub bytes_minister_to_signet: u64,
    pub bytes_signet_to_minister: u64,
    pub total_bytes: u64,
    pub turns: u64,
}

/// Run real `mpz-garble` evaluating `SHA-256(K || x)` + in-circuit `Com_K = SHA-256(K || pin)`
/// over real loopback TCP sockets (`127.0.0.1`), with either:
/// - `use_pq_base_ot = false`: Stock `mpz_ot::chou_orlandi` (classical Ristretto255 ECDH) + KOS
/// - `use_pq_base_ot = true`:  Drop-in `MlKem768Ot` (FIPS 203 ML-KEM-768) + KOS
pub async fn run_mpz_sha256_nullifier(
    key: [u8; 32],
    x: [u8; 32],
    pinned_com_k: [u8; 32],
    use_pq_base_ot: bool,
    flip_key_bit: bool,
    seed: u64,
) -> Result<MpzMetrics, String> {
    let mut eff_key = key;
    if flip_key_bit {
        eff_key[0] ^= 0x01;
    }
    let pin = signet_key_pin_constant();
    let pad = sha256_pad_block_64();
    let xor256 = build_xor_circuit(256);

    let mut rng = StdRng::seed_from_u64(seed);
    let delta = Delta::random(&mut rng);
    let mask_minister: [u32; 8] = rng.random();

    let (mut ctx_signet, mut ctx_minister, _stats_s, stats_m) = tcp_pair().await;

    let t0 = Instant::now();
    let (n_masked_words, com_words) = if use_pq_base_ot {
        let kos_s = KosSender::new(
            SenderConfig::default(),
            delta.into_inner(),
            MlKem768OtReceiver::new(),
        );
        let kos_r = KosReceiver::new(ReceiverConfig::default(), MlKem768OtSender::new());
        let mut gb = Garbler::new(DerandCOTSender::new(kos_s), [0u8; 16], delta);
        let mut ev = Evaluator::new(DerandCOTReceiver::new(kos_r));
        exec_sha256_pair(
            &mut gb,
            &mut ev,
            &mut ctx_signet,
            &mut ctx_minister,
            eff_key,
            x,
            pin,
            pad,
            mask_minister,
            xor256,
        )
        .await?
    } else {
        let kos_s = KosSender::new(
            SenderConfig::default(),
            delta.into_inner(),
            CoReceiver::new(),
        );
        let kos_r = KosReceiver::new(ReceiverConfig::default(), CoSender::new());
        let mut gb = Garbler::new(DerandCOTSender::new(kos_s), [0u8; 16], delta);
        let mut ev = Evaluator::new(DerandCOTReceiver::new(kos_r));
        exec_sha256_pair(
            &mut gb,
            &mut ev,
            &mut ctx_signet,
            &mut ctx_minister,
            eff_key,
            x,
            pin,
            pad,
            mask_minister,
            xor256,
        )
        .await?
    };
    let latency = t0.elapsed();

    let mut n_words = [0u32; 8];
    for i in 0..8 {
        n_words[i] = n_masked_words[i] ^ mask_minister[i];
    }
    let n_dedup = words_to_bytes_be(&n_words);
    let com_k = words_to_bytes_be(&com_words);

    if com_k != pinned_com_k {
        return Err("ABORT (mpz): Signet key-pinning verification failed (Com_K != pinned_com_k)".into());
    }

    let (m_sent, m_recv, turns) = stats_m.snapshot();
    Ok(MpzMetrics {
        n_dedup,
        com_k,
        latency,
        bytes_minister_to_signet: m_sent,
        bytes_signet_to_minister: m_recv,
        total_bytes: m_sent + m_recv,
        turns,
    })
}

async fn exec_sha256_pair<COTSend, COTRecv>(
    gb: &mut Garbler<COTSend>,
    ev: &mut Evaluator<COTRecv>,
    ctx_s: &mut Context,
    ctx_m: &mut Context,
    key: [u8; 32],
    x: [u8; 32],
    pin: [u8; 32],
    pad: [u8; 64],
    mask_minister: [u32; 8],
    xor256: Arc<Circuit>,
) -> Result<([u32; 8], [u32; 8]), String>
where
    COTSend: mpz_ot::cot::COTSender<Block> + Flush + Send + 'static,
    COTRecv: mpz_ot::cot::COTReceiver<bool, Block> + Flush + Send + 'static,
{
    let xor256_ev = xor256.clone();
    let (res_s, res_m) = futures::join!(
        async {
            let k_ref: Array<U8, 32> = gb.alloc().map_err(|e| e.to_string())?;
            let x_ref: Array<U8, 32> = gb.alloc().map_err(|e| e.to_string())?;
            let pin_ref: Array<U8, 32> = gb.alloc().map_err(|e| e.to_string())?;
            let pad_ref: Array<U8, 64> = gb.alloc().map_err(|e| e.to_string())?;
            let iv_ref: Array<U32, 8> = gb.alloc().map_err(|e| e.to_string())?;
            let mask_ref: Array<U32, 8> = gb.alloc().map_err(|e| e.to_string())?;

            gb.mark_private(k_ref).map_err(|e| e.to_string())?;
            gb.mark_blind(x_ref).map_err(|e| e.to_string())?;
            gb.mark_public(pin_ref).map_err(|e| e.to_string())?;
            gb.mark_public(pad_ref).map_err(|e| e.to_string())?;
            gb.mark_public(iv_ref).map_err(|e| e.to_string())?;
            gb.mark_blind(mask_ref).map_err(|e| e.to_string())?;

            // SHA-256(K || x)
            let st1: Array<U32, 8> = gb
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(k_ref)
                        .arg(x_ref)
                        .arg(iv_ref)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;
            let n_raw: Array<U32, 8> = gb
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(pad_ref)
                        .arg(st1)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;
            let n_masked: Array<U32, 8> = gb
                .call(
                    Call::builder(xor256)
                        .arg(n_raw)
                        .arg(mask_ref)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;

            // SHA-256(K || pin) using the EXACT SAME key wires k_ref!
            let st2: Array<U32, 8> = gb
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(k_ref)
                        .arg(pin_ref)
                        .arg(iv_ref)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;
            let com_k: Array<U32, 8> = gb
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(pad_ref)
                        .arg(st2)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;

            let _d_n = gb.decode(n_masked).map_err(|e| e.to_string())?;
            let _d_c = gb.decode(com_k).map_err(|e| e.to_string())?;

            gb.assign(k_ref, key).map_err(|e| e.to_string())?;
            gb.assign(pin_ref, pin).map_err(|e| e.to_string())?;
            gb.assign(pad_ref, pad).map_err(|e| e.to_string())?;
            gb.assign(iv_ref, SHA256_IV).map_err(|e| e.to_string())?;

            gb.commit(k_ref).map_err(|e| e.to_string())?;
            gb.commit(x_ref).map_err(|e| e.to_string())?;
            gb.commit(pin_ref).map_err(|e| e.to_string())?;
            gb.commit(pad_ref).map_err(|e| e.to_string())?;
            gb.commit(iv_ref).map_err(|e| e.to_string())?;
            gb.commit(mask_ref).map_err(|e| e.to_string())?;

            gb.execute_all(ctx_s).await.map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        },
        async {
            let k_ref: Array<U8, 32> = ev.alloc().map_err(|e| e.to_string())?;
            let x_ref: Array<U8, 32> = ev.alloc().map_err(|e| e.to_string())?;
            let pin_ref: Array<U8, 32> = ev.alloc().map_err(|e| e.to_string())?;
            let pad_ref: Array<U8, 64> = ev.alloc().map_err(|e| e.to_string())?;
            let iv_ref: Array<U32, 8> = ev.alloc().map_err(|e| e.to_string())?;
            let mask_ref: Array<U32, 8> = ev.alloc().map_err(|e| e.to_string())?;

            ev.mark_blind(k_ref).map_err(|e| e.to_string())?;
            ev.mark_private(x_ref).map_err(|e| e.to_string())?;
            ev.mark_public(pin_ref).map_err(|e| e.to_string())?;
            ev.mark_public(pad_ref).map_err(|e| e.to_string())?;
            ev.mark_public(iv_ref).map_err(|e| e.to_string())?;
            ev.mark_private(mask_ref).map_err(|e| e.to_string())?;

            let st1: Array<U32, 8> = ev
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(k_ref)
                        .arg(x_ref)
                        .arg(iv_ref)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;
            let n_raw: Array<U32, 8> = ev
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(pad_ref)
                        .arg(st1)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;
            let n_masked: Array<U32, 8> = ev
                .call(
                    Call::builder(xor256_ev)
                        .arg(n_raw)
                        .arg(mask_ref)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;

            let st2: Array<U32, 8> = ev
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(k_ref)
                        .arg(pin_ref)
                        .arg(iv_ref)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;
            let com_k: Array<U32, 8> = ev
                .call(
                    Call::builder(SHA256_COMPRESS.clone())
                        .arg(pad_ref)
                        .arg(st2)
                        .build()
                        .unwrap(),
                )
                .map_err(|e| e.to_string())?;

            let mut d_n = ev.decode(n_masked).map_err(|e| e.to_string())?;
            let mut d_c = ev.decode(com_k).map_err(|e| e.to_string())?;

            ev.assign(x_ref, x).map_err(|e| e.to_string())?;
            ev.assign(pin_ref, pin).map_err(|e| e.to_string())?;
            ev.assign(pad_ref, pad).map_err(|e| e.to_string())?;
            ev.assign(iv_ref, SHA256_IV).map_err(|e| e.to_string())?;
            ev.assign(mask_ref, mask_minister)
                .map_err(|e| e.to_string())?;

            ev.commit(k_ref).map_err(|e| e.to_string())?;
            ev.commit(x_ref).map_err(|e| e.to_string())?;
            ev.commit(pin_ref).map_err(|e| e.to_string())?;
            ev.commit(pad_ref).map_err(|e| e.to_string())?;
            ev.commit(iv_ref).map_err(|e| e.to_string())?;
            ev.commit(mask_ref).map_err(|e| e.to_string())?;

            ev.execute_all(ctx_m).await.map_err(|e| e.to_string())?;
            let n_out = d_n.try_recv().map_err(|e| e.to_string())?.unwrap();
            let c_out = d_c.try_recv().map_err(|e| e.to_string())?.unwrap();
            Ok::<([u32; 8], [u32; 8]), String>((n_out, c_out))
        }
    );
    res_s?;
    res_m
}

/// Run real `mpz-garble` evaluating 4-block AES-128 Davies-Meyer + Key Pinning (1 `AES128_KS` +
/// 4 `AES128_POST_KS`) over real loopback TCP sockets (`127.0.0.1`).
pub async fn run_mpz_aes128_nullifier(
    key: [u8; 16],
    x: [u8; 32],
    pinned_com_k: [u8; 32],
    use_pq_base_ot: bool,
    flip_key_bit: bool,
    seed: u64,
) -> Result<MpzMetrics, String> {
    let mut eff_key = key;
    if flip_key_bit {
        eff_key[0] ^= 0x01;
    }
    let pin = signet_key_pin_constant();
    let x0: [u8; 16] = x[..16].try_into().unwrap();
    let x1: [u8; 16] = x[16..].try_into().unwrap();
    let p0: [u8; 16] = pin[..16].try_into().unwrap();
    let p1: [u8; 16] = pin[16..].try_into().unwrap();
    let xor128 = build_xor_circuit(128);

    let mut rng = StdRng::seed_from_u64(seed);
    let delta = Delta::random(&mut rng);
    let mask0: [u8; 16] = rng.random();
    let mask1: [u8; 16] = rng.random();

    let (mut ctx_signet, mut ctx_minister, _stats_s, stats_m) = tcp_pair().await;

    let t0 = Instant::now();
    let (nm0, nm1, c0, c1) = if use_pq_base_ot {
        let kos_s = KosSender::new(
            SenderConfig::default(),
            delta.into_inner(),
            MlKem768OtReceiver::new(),
        );
        let kos_r = KosReceiver::new(ReceiverConfig::default(), MlKem768OtSender::new());
        let mut gb = Garbler::new(DerandCOTSender::new(kos_s), [0u8; 16], delta);
        let mut ev = Evaluator::new(DerandCOTReceiver::new(kos_r));
        exec_aes128_pair(
            &mut gb,
            &mut ev,
            &mut ctx_signet,
            &mut ctx_minister,
            eff_key,
            x0,
            x1,
            p0,
            p1,
            mask0,
            mask1,
            xor128,
        )
        .await?
    } else {
        let kos_s = KosSender::new(
            SenderConfig::default(),
            delta.into_inner(),
            CoReceiver::new(),
        );
        let kos_r = KosReceiver::new(ReceiverConfig::default(), CoSender::new());
        let mut gb = Garbler::new(DerandCOTSender::new(kos_s), [0u8; 16], delta);
        let mut ev = Evaluator::new(DerandCOTReceiver::new(kos_r));
        exec_aes128_pair(
            &mut gb,
            &mut ev,
            &mut ctx_signet,
            &mut ctx_minister,
            eff_key,
            x0,
            x1,
            p0,
            p1,
            mask0,
            mask1,
            xor128,
        )
        .await?
    };
    let latency = t0.elapsed();

    let mut n_dedup = [0u8; 32];
    let mut com_k = [0u8; 32];
    for i in 0..16 {
        n_dedup[i] = nm0[i] ^ mask0[i] ^ x0[i];
        n_dedup[16 + i] = nm1[i] ^ mask1[i] ^ x1[i];
        com_k[i] = c0[i] ^ p0[i];
        com_k[16 + i] = c1[i] ^ p1[i];
    }

    if com_k != pinned_com_k {
        return Err("ABORT (mpz): Signet key-pinning verification failed (Com_K != pinned_com_k)".into());
    }

    let (m_sent, m_recv, turns) = stats_m.snapshot();
    Ok(MpzMetrics {
        n_dedup,
        com_k,
        latency,
        bytes_minister_to_signet: m_sent,
        bytes_signet_to_minister: m_recv,
        total_bytes: m_sent + m_recv,
        turns,
    })
}

#[allow(clippy::too_many_arguments)]
async fn exec_aes128_pair<COTSend, COTRecv>(
    gb: &mut Garbler<COTSend>,
    ev: &mut Evaluator<COTRecv>,
    ctx_s: &mut Context,
    ctx_m: &mut Context,
    key: [u8; 16],
    x0: [u8; 16],
    x1: [u8; 16],
    p0: [u8; 16],
    p1: [u8; 16],
    mask0: [u8; 16],
    mask1: [u8; 16],
    xor128: Arc<Circuit>,
) -> Result<([u8; 16], [u8; 16], [u8; 16], [u8; 16]), String>
where
    COTSend: mpz_ot::cot::COTSender<Block> + Flush + Send + 'static,
    COTRecv: mpz_ot::cot::COTReceiver<bool, Block> + Flush + Send + 'static,
{
    let xor_ev = xor128.clone();
    let (res_s, res_m) = futures::join!(
        async {
            let k_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;
            let x0_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;
            let x1_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;
            let p0_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;
            let p1_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;
            let m0_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;
            let m1_ref: Array<U8, 16> = gb.alloc().map_err(|e| e.to_string())?;

            gb.mark_private(k_ref).map_err(|e| e.to_string())?;
            gb.mark_blind(x0_ref).map_err(|e| e.to_string())?;
            gb.mark_blind(x1_ref).map_err(|e| e.to_string())?;
            gb.mark_public(p0_ref).map_err(|e| e.to_string())?;
            gb.mark_public(p1_ref).map_err(|e| e.to_string())?;
            gb.mark_blind(m0_ref).map_err(|e| e.to_string())?;
            gb.mark_blind(m1_ref).map_err(|e| e.to_string())?;

            let ks: Array<U8, 176> = gb
                .call(Call::builder(AES128_KS.clone()).arg(k_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_x0: Array<U8, 16> = gb
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(x0_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_x1: Array<U8, 16> = gb
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(x1_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_p0: Array<U8, 16> = gb
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(p0_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_p1: Array<U8, 16> = gb
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(p1_ref).build().unwrap())
                .map_err(|e| e.to_string())?;

            let nm0: Array<U8, 16> = gb
                .call(Call::builder(xor128.clone()).arg(e_x0).arg(m0_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let nm1: Array<U8, 16> = gb
                .call(Call::builder(xor128).arg(e_x1).arg(m1_ref).build().unwrap())
                .map_err(|e| e.to_string())?;

            let _d0 = gb.decode(nm0).map_err(|e| e.to_string())?;
            let _d1 = gb.decode(nm1).map_err(|e| e.to_string())?;
            let _d2 = gb.decode(e_p0).map_err(|e| e.to_string())?;
            let _d3 = gb.decode(e_p1).map_err(|e| e.to_string())?;

            gb.assign(k_ref, key).map_err(|e| e.to_string())?;
            gb.assign(p0_ref, p0).map_err(|e| e.to_string())?;
            gb.assign(p1_ref, p1).map_err(|e| e.to_string())?;

            gb.commit(k_ref).map_err(|e| e.to_string())?;
            gb.commit(x0_ref).map_err(|e| e.to_string())?;
            gb.commit(x1_ref).map_err(|e| e.to_string())?;
            gb.commit(p0_ref).map_err(|e| e.to_string())?;
            gb.commit(p1_ref).map_err(|e| e.to_string())?;
            gb.commit(m0_ref).map_err(|e| e.to_string())?;
            gb.commit(m1_ref).map_err(|e| e.to_string())?;

            gb.execute_all(ctx_s).await.map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        },
        async {
            let k_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;
            let x0_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;
            let x1_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;
            let p0_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;
            let p1_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;
            let m0_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;
            let m1_ref: Array<U8, 16> = ev.alloc().map_err(|e| e.to_string())?;

            ev.mark_blind(k_ref).map_err(|e| e.to_string())?;
            ev.mark_private(x0_ref).map_err(|e| e.to_string())?;
            ev.mark_private(x1_ref).map_err(|e| e.to_string())?;
            ev.mark_public(p0_ref).map_err(|e| e.to_string())?;
            ev.mark_public(p1_ref).map_err(|e| e.to_string())?;
            ev.mark_private(m0_ref).map_err(|e| e.to_string())?;
            ev.mark_private(m1_ref).map_err(|e| e.to_string())?;

            let ks: Array<U8, 176> = ev
                .call(Call::builder(AES128_KS.clone()).arg(k_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_x0: Array<U8, 16> = ev
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(x0_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_x1: Array<U8, 16> = ev
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(x1_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_p0: Array<U8, 16> = ev
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(p0_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let e_p1: Array<U8, 16> = ev
                .call(Call::builder(AES128_POST_KS.clone()).arg(ks).arg(p1_ref).build().unwrap())
                .map_err(|e| e.to_string())?;

            let nm0: Array<U8, 16> = ev
                .call(Call::builder(xor_ev.clone()).arg(e_x0).arg(m0_ref).build().unwrap())
                .map_err(|e| e.to_string())?;
            let nm1: Array<U8, 16> = ev
                .call(Call::builder(xor_ev).arg(e_x1).arg(m1_ref).build().unwrap())
                .map_err(|e| e.to_string())?;

            let mut d0 = ev.decode(nm0).map_err(|e| e.to_string())?;
            let mut d1 = ev.decode(nm1).map_err(|e| e.to_string())?;
            let mut d2 = ev.decode(e_p0).map_err(|e| e.to_string())?;
            let mut d3 = ev.decode(e_p1).map_err(|e| e.to_string())?;

            ev.assign(x0_ref, x0).map_err(|e| e.to_string())?;
            ev.assign(x1_ref, x1).map_err(|e| e.to_string())?;
            ev.assign(p0_ref, p0).map_err(|e| e.to_string())?;
            ev.assign(p1_ref, p1).map_err(|e| e.to_string())?;
            ev.assign(m0_ref, mask0).map_err(|e| e.to_string())?;
            ev.assign(m1_ref, mask1).map_err(|e| e.to_string())?;

            ev.commit(k_ref).map_err(|e| e.to_string())?;
            ev.commit(x0_ref).map_err(|e| e.to_string())?;
            ev.commit(x1_ref).map_err(|e| e.to_string())?;
            ev.commit(p0_ref).map_err(|e| e.to_string())?;
            ev.commit(p1_ref).map_err(|e| e.to_string())?;
            ev.commit(m0_ref).map_err(|e| e.to_string())?;
            ev.commit(m1_ref).map_err(|e| e.to_string())?;

            ev.execute_all(ctx_m).await.map_err(|e| e.to_string())?;
            Ok::<([u8; 16], [u8; 16], [u8; 16], [u8; 16]), String>((
                d0.try_recv().map_err(|e| e.to_string())?.unwrap(),
                d1.try_recv().map_err(|e| e.to_string())?.unwrap(),
                d2.try_recv().map_err(|e| e.to_string())?.unwrap(),
                d3.try_recv().map_err(|e| e.to_string())?.unwrap(),
            ))
        }
    );
    res_s?;
    res_m
}

/// Standalone 128-OT Base OT benchmark over real TCP:
/// Stock `mpz_ot::chou_orlandi` (Ristretto255 ECDH) vs. Drop-in `MlKem768Ot` (FIPS 203 ML-KEM-768).
pub async fn bench_128_base_ot(use_pq: bool) -> (Duration, u64, u64) {
    let mut rng = StdRng::seed_from_u64(555);
    let msgs: Vec<[Block; 2]> = (0..128)
        .map(|_| [Block::random(&mut rng), Block::random(&mut rng)])
        .collect();
    let choices: Vec<bool> = (0..128).map(|_| rng.random()).collect();

    let (mut ctx_s, mut ctx_r, _stats_s, stats_r) = tcp_pair().await;
    let t0 = Instant::now();
    if use_pq {
        let mut s = MlKem768OtSender::new();
        let mut r = MlKem768OtReceiver::new();
        let _sf = s.queue_send_ot(&msgs).unwrap();
        let rf = r.queue_recv_ot(&choices).unwrap();
        let (a, b) = futures::join!(s.flush(&mut ctx_s), r.flush(&mut ctx_r));
        a.unwrap();
        b.unwrap();
        let out = rf.await.unwrap().msgs;
        for i in 0..128 {
            assert_eq!(out[i], msgs[i][usize::from(choices[i])]);
        }
    } else {
        let mut s = CoSender::new();
        let mut r = CoReceiver::new();
        let _sf = s.queue_send_ot(&msgs).unwrap();
        let rf = r.queue_recv_ot(&choices).unwrap();
        let (a, b) = futures::join!(s.flush(&mut ctx_s), r.flush(&mut ctx_r));
        a.unwrap();
        b.unwrap();
        let out = rf.await.unwrap().msgs;
        for i in 0..128 {
            assert_eq!(out[i], msgs[i][usize::from(choices[i])]);
        }
    }
    let elapsed = t0.elapsed();
    let (r_sent, r_recv, _) = stats_r.snapshot();
    (elapsed, r_sent + r_recv, r_sent)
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

    #[tokio::test]
    async fn test_mpz_sha256_correctness_and_key_swap_abort() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(3));
        let x = encode_minister_input("github:77777", "github");
        let (exp_n, exp_com) = reference_sha256_prf(&key, &x);

        // Stock CO15 base OT
        let m_co = run_mpz_sha256_nullifier(key, x, exp_com, false, false, 1)
            .await
            .unwrap();
        assert_eq!(m_co.n_dedup, exp_n);
        assert_eq!(m_co.com_k, exp_com);

        // Drop-in FIPS 203 ML-KEM-768 PQ base OT
        let m_pq = run_mpz_sha256_nullifier(key, x, exp_com, true, false, 2)
            .await
            .unwrap();
        assert_eq!(m_pq.n_dedup, exp_n);
        assert_eq!(m_pq.com_k, exp_com);

        // Adversarial: Signet flips 1 bit of K -> Minister MUST abort!
        let err = run_mpz_sha256_nullifier(key, x, exp_com, true, true, 3)
            .await
            .unwrap_err();
        assert!(err.contains("key-pinning"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn test_mpz_aes128_correctness_and_key_swap_abort() {
        let key: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(7));
        let x = encode_minister_input("alice@example.com", "email");
        let (exp_n, exp_com) = reference_aes128_dm(&key, &x);

        let m = run_mpz_aes128_nullifier(key, x, exp_com, true, false, 4)
            .await
            .unwrap();
        assert_eq!(m.n_dedup, exp_n);
        assert_eq!(m.com_k, exp_com);

        let err = run_mpz_aes128_nullifier(key, x, exp_com, true, true, 5)
            .await
            .unwrap_err();
        assert!(err.contains("key-pinning"), "unexpected error: {err}");
    }
}
