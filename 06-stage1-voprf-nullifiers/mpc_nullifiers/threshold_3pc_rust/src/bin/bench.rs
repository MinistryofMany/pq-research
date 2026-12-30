use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use threshold_3pc_rust::field::Fp;
use threshold_3pc_rust::{
    encode_minister_input_fp, peak_rss_kib, reference_mimc256, run_threshold_3pc_tcp,
    ThresholdFault,
};

fn main() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026);
    let key = Fp::random(&mut rng);
    let x = encode_minister_input_fp("github:424242", "github");
    let (exp_n, exp_com) = reference_mimc256(key, x);

    println!("threshold_3pc_rust — Pure-Rust 3PC Malicious Honest-Majority RSS (SPDZ-wise MAC)");
    println!("  PRF: MiMC-256 (162 rounds, x^3 over p = 2^256 - 587) + In-Circuit Key Pinning");
    println!("  Channels: FIPS 203 ML-KEM-768 + AES-256-GCM over real TCP 127.0.0.1 sockets");
    println!("  Minister view: 1-RTT secret-share upload & replicated-share reconstruction");
    println!();

    let iters = 5usize;
    let mut cold_ms = Vec::with_capacity(iters);
    let mut hs_ms = Vec::with_capacity(iters);
    let mut amort_ms = Vec::with_capacity(iters);
    let mut cold_m_bytes = 0u64;
    let mut cold_in_bytes = 0u64;
    let mut amort_m_bytes = 0u64;
    let mut amort_in_bytes = 0u64;
    let mut rounds = 0u64;

    for i in 0..iters {
        let (cold, amort) =
            run_threshold_3pc_tcp(key, x, exp_com, ThresholdFault::None, 500 + i as u64).unwrap();
        assert_eq!(cold.n_dedup, exp_n);
        assert_eq!(cold.com_k, exp_com);
        assert_eq!(amort.n_dedup, exp_n);
        assert_eq!(amort.com_k, exp_com);

        cold_ms.push(cold.total_cold_latency.as_secs_f64() * 1000.0);
        hs_ms.push(cold.handshake_latency.as_secs_f64() * 1000.0);
        amort_ms.push(amort.query_latency.as_secs_f64() * 1000.0);
        cold_m_bytes = cold.minister_bytes_total;
        cold_in_bytes = cold.internode_bytes_total;
        amort_m_bytes = amort.minister_bytes_total;
        amort_in_bytes = amort.internode_bytes_total;
        rounds = amort.internode_rounds;
    }

    cold_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    hs_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    amort_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());

    println!("=== MiMC-256 + KeyPin [3PC Malicious RSS + SPDZ-wise MAC, 100% PQ] ===");
    println!(
        "  Cold-start (6x ML-KEM-768 handshakes + Query): median {:.2} ms (Minister HS: {:.2} ms)",
        cold_ms[iters / 2],
        hs_ms[iters / 2]
    );
    println!(
        "    Traffic: Minister<->3 Nodes = {} B ({:.2} KiB), Inter-Node Mesh = {} B ({:.2} KiB), Total = {:.2} KiB",
        cold_m_bytes,
        cold_m_bytes as f64 / 1024.0,
        cold_in_bytes,
        cold_in_bytes as f64 / 1024.0,
        (cold_m_bytes + cold_in_bytes) as f64 / 1024.0
    );
    println!(
        "  Session-amortized (persistent ML-KEM channels): median {:.2} ms",
        amort_ms[iters / 2]
    );
    println!(
        "    Traffic: Minister<->3 Nodes = {} B (1 RTT), Inter-Node Mesh = {} B ({:.2} KiB, {} turns), Total = {:.2} KiB",
        amort_m_bytes,
        amort_in_bytes,
        amort_in_bytes as f64 / 1024.0,
        rounds,
        (amort_m_bytes + amort_in_bytes) as f64 / 1024.0
    );

    println!();
    println!("Adversarial 3PC TCP verification checks (1-of-3 malicious Signet node):");
    for (name, fault) in [
        ("Node P1 flips 1 bit of key share K", ThresholdFault::Node1FlipKeyBit),
        ("Node P1 cheats in MiMC round 50 multiplication", ThresholdFault::Node1CheatMultiplication),
        ("Node P2 tampers with output share returned to Minister", ThresholdFault::Node2TamperOutputShare),
    ] {
        let err = run_threshold_3pc_tcp(key, x, exp_com, fault, 9000).unwrap_err();
        println!("  [PASS - DETECTED & ABORTED] {name} -> {err}");
    }

    if let Some(rss) = peak_rss_kib() {
        println!();
        println!("Peak RSS (VmHWM): {} KiB ({:.2} MiB)", rss, rss as f64 / 1024.0);
    }
}
