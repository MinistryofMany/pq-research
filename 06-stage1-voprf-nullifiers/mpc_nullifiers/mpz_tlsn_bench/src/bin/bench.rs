use mpz_tlsn_bench::{
    bench_128_base_ot, encode_minister_input, peak_rss_kib, reference_aes128_dm,
    reference_sha256_prf, run_mpz_aes128_nullifier, run_mpz_sha256_nullifier,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    println!("mpz_tlsn_bench — Real tlsnotary/mpz (rev a56adf8) 2PC Nullifier & PQ Base-OT Audit");
    println!("(Real local TCP 127.0.0.1 loopback sockets, single-threaded Tokio runtime)");
    println!();

    // 1. Direct Base OT head-to-head (128 OTs): Classical CO15 Ristretto255 vs FIPS 203 ML-KEM-768
    let iters = 5usize;
    let mut co_ms = Vec::with_capacity(iters);
    let mut co_bytes = 0u64;
    let mut pq_ms = Vec::with_capacity(iters);
    let mut pq_bytes = 0u64;
    for _ in 0..iters {
        let (d, b, _) = bench_128_base_ot(false).await;
        co_ms.push(d.as_secs_f64() * 1000.0);
        co_bytes = b;
        let (d2, b2, _) = bench_128_base_ot(true).await;
        pq_ms.push(d2.as_secs_f64() * 1000.0);
        pq_bytes = b2;
    }
    co_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    pq_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("=== Standalone 128-OT Base OT Head-to-Head ===");
    println!(
        "  Stock mpz_ot::chou_orlandi (Ristretto255 ECDH, CLASSICAL): median {:.2} ms, {} bytes ({:.2} KiB)",
        co_ms[iters / 2],
        co_bytes,
        co_bytes as f64 / 1024.0
    );
    println!(
        "  Drop-in MlKem768Ot (FIPS 203 ML-KEM-768, POST-QUANTUM):    median {:.2} ms, {} bytes ({:.2} KiB)",
        pq_ms[iters / 2],
        pq_bytes,
        pq_bytes as f64 / 1024.0
    );
    println!();

    let key32: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(23).wrapping_add(5));
    let key16: [u8; 16] = key32[..16].try_into().unwrap();
    let x = encode_minister_input("github:424242", "github");
    let (sha_n, sha_com) = reference_sha256_prf(&key32, &x);
    let (aes_n, aes_com) = reference_aes128_dm(&key16, &x);

    // 2. mpz-garble SHA-256(K || x) + KeyPin (full 256-bit key K)
    for (label, use_pq) in [
        ("mpz-garble SHA-256 + KeyPin [Stock CO15 ECDH Base OT -> CLASSICAL]", false),
        ("mpz-garble SHA-256 + KeyPin [Drop-in ML-KEM-768 Base OT -> PQ Base OT]", true),
    ] {
        let mut ms = Vec::with_capacity(iters);
        let mut last = None;
        for i in 0..iters {
            let m = run_mpz_sha256_nullifier(key32, x, sha_com, use_pq, false, 100 + i as u64)
                .await
                .unwrap();
            assert_eq!(m.n_dedup, sha_n);
            assert_eq!(m.com_k, sha_com);
            ms.push(m.latency.as_secs_f64() * 1000.0);
            last = Some(m);
        }
        ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let m = last.unwrap();
        println!("=== {label} ===");
        println!(
            "  Cold-start (Base OT + KOS + Garble): median {:.2} ms, {} bytes ({:.2} KiB; M->S {} B, S->M {} B), {} IO-turns",
            ms[iters / 2],
            m.total_bytes,
            m.total_bytes as f64 / 1024.0,
            m.bytes_minister_to_signet,
            m.bytes_signet_to_minister,
            m.turns
        );
    }

    // 3. mpz-garble AES-128-DM (4 blocks + KeyPin; 128-bit key caveat!)
    for (label, use_pq) in [
        ("mpz-garble AES-128-DM (4 blks) + KeyPin [Stock CO15 ECDH -> CLASSICAL]", false),
        ("mpz-garble AES-128-DM (4 blks) + KeyPin [Drop-in ML-KEM-768 -> PQ Base OT]", true),
    ] {
        let mut ms = Vec::with_capacity(iters);
        let mut last = None;
        for i in 0..iters {
            let m = run_mpz_aes128_nullifier(key16, x, aes_com, use_pq, false, 200 + i as u64)
                .await
                .unwrap();
            assert_eq!(m.n_dedup, aes_n);
            assert_eq!(m.com_k, aes_com);
            ms.push(m.latency.as_secs_f64() * 1000.0);
            last = Some(m);
        }
        ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let m = last.unwrap();
        println!("=== {label} ===");
        println!(
            "  Cold-start (Base OT + KOS + Garble): median {:.2} ms, {} bytes ({:.2} KiB; M->S {} B, S->M {} B), {} IO-turns",
            ms[iters / 2],
            m.total_bytes,
            m.total_bytes as f64 / 1024.0,
            m.bytes_minister_to_signet,
            m.bytes_signet_to_minister,
            m.turns
        );
    }

    // 4. Adversarial key-swap check
    println!();
    println!("Adversarial key-swap verification:");
    let err = run_mpz_sha256_nullifier(key32, x, sha_com, true, true, 999)
        .await
        .unwrap_err();
    println!("  [PASS - DETECTED & ABORTED] Signet flips 1 bit of K (SHA-256) -> {err}");

    if let Some(rss) = peak_rss_kib() {
        println!();
        println!("Peak RSS (VmHWM): {} KiB ({:.2} MiB)", rss, rss as f64 / 1024.0);
    }
}
