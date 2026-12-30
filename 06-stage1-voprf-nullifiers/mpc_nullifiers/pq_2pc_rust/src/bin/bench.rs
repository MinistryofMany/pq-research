use pq_2pc_rust::circuit::{build_aes256_dm_circuit, build_sha256_prf_circuit, Circuit};
use pq_2pc_rust::protocol::{run_tcp_session, FaultMode};
use pq_2pc_rust::{
    encode_minister_input, peak_rss_kib, reference_aes256_dm, reference_sha256_prf,
};

fn bench_variant(
    label: &str,
    circ: &Circuit,
    key: &[u8; 32],
    x: &[u8; 32],
    exp_n: &[u8; 32],
    exp_com: &[u8; 32],
    dualex: bool,
    iters: usize,
) {
    let mut cold_ms = Vec::with_capacity(iters);
    let mut base_ms = Vec::with_capacity(iters);
    let mut amort_ms = Vec::with_capacity(iters);
    let mut cold_bytes = 0u64;
    let mut cold_m2s = 0u64;
    let mut cold_s2m = 0u64;
    let mut cold_turns = 0u64;
    let mut amort_bytes = 0u64;
    let mut amort_m2s = 0u64;
    let mut amort_s2m = 0u64;
    let mut amort_turns = 0u64;

    for i in 0..iters {
        let (cold, amort) =
            run_tcp_session(circ, key, x, exp_com, dualex, FaultMode::None, 1000 + i as u64)
                .expect("benchmark run failed");
        assert_eq!(&cold.n_dedup, exp_n);
        assert_eq!(&cold.com_k, exp_com);
        assert_eq!(&amort.n_dedup, exp_n);
        assert_eq!(&amort.com_k, exp_com);

        cold_ms.push(cold.total_latency.as_secs_f64() * 1000.0);
        base_ms.push(cold.base_ot_latency.as_secs_f64() * 1000.0);
        amort_ms.push(amort.total_latency.as_secs_f64() * 1000.0);
        cold_bytes = cold.total_bytes;
        cold_m2s = cold.bytes_minister_to_signet;
        cold_s2m = cold.bytes_signet_to_minister;
        cold_turns = cold.round_turns;
        amort_bytes = amort.total_bytes;
        amort_m2s = amort.bytes_minister_to_signet;
        amort_s2m = amort.bytes_signet_to_minister;
        amort_turns = amort.round_turns;
    }

    cold_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    base_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    amort_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let med = |v: &[f64]| v[v.len() / 2];
    println!("=== {label} ===");
    println!(
        "  Circuit: {} AND, {} XOR, {} INV ({} wires)",
        circ.num_and_gates, circ.num_xor_gates, circ.num_inv_gates, circ.num_wires
    );
    println!(
        "  Cold-start (ML-KEM-768 Base OT + Query): median {:.2} ms (Base OT: {:.2} ms), {} bytes ({:.2} KiB; M->S {} B, S->M {} B), {} msg-turns",
        med(&cold_ms),
        med(&base_ms),
        cold_bytes,
        cold_bytes as f64 / 1024.0,
        cold_m2s,
        cold_s2m,
        cold_turns
    );
    println!(
        "  Session-amortized (reusing Base OT):     median {:.2} ms, {} bytes ({:.2} KiB; M->S {} B, S->M {} B), {} msg-turns",
        med(&amort_ms),
        amort_bytes,
        amort_bytes as f64 / 1024.0,
        amort_m2s,
        amort_s2m,
        amort_turns
    );
}

fn main() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(11));
    let x = encode_minister_input("github:424242", "github");

    let aes_circ = build_aes256_dm_circuit();
    let (aes_n, aes_com) = reference_aes256_dm(&key, &x);

    let sha_circ = build_sha256_prf_circuit();
    let (sha_n, sha_com) = reference_sha256_prf(&key, &x);

    println!("pq_2pc_rust — Pure-Rust FIPS 203 ML-KEM-768 + IKNP/KOS + Half-Gates 2PC Benchmark");
    println!("(Real local TCP 127.0.0.1 loopback sockets, single-threaded)");
    println!();

    bench_variant(
        "AES-256-DM + KeyPin [Semi-Honest, 100% PQ]",
        &aes_circ,
        &key,
        &x,
        &aes_n,
        &aes_com,
        false,
        5,
    );
    bench_variant(
        "AES-256-DM + KeyPin [Malicious DualEx (<=1-bit abort leakage), 100% PQ]",
        &aes_circ,
        &key,
        &x,
        &aes_n,
        &aes_com,
        true,
        5,
    );
    bench_variant(
        "SHA-256(K||x) + KeyPin [Semi-Honest, 100% PQ]",
        &sha_circ,
        &key,
        &x,
        &sha_n,
        &sha_com,
        false,
        5,
    );
    bench_variant(
        "SHA-256(K||x) + KeyPin [Malicious DualEx (<=1-bit abort leakage), 100% PQ]",
        &sha_circ,
        &key,
        &x,
        &sha_n,
        &sha_com,
        true,
        5,
    );

    // Run adversarial verification checks
    println!();
    println!("Adversarial TCP verification checks:");
    for (name, fault) in [
        ("Signet flips 1 bit of K", FaultMode::SignetFlipKeyBit),
        ("Signet tampers 1 bit of garbled table", FaultMode::SignetTamperGarbledTable),
        ("Signet forges N_dedup in Exec 1 (with valid Com_K)", FaultMode::SignetForgeNullifierInExec1),
    ] {
        let res = run_tcp_session(&aes_circ, &key, &x, &aes_com, true, fault, 9999);
        match res {
            Err(e) => println!("  [PASS - DETECTED & ABORTED] {name} -> {e}"),
            Ok(_) => panic!("FAIL: adversarial attack {name} was NOT detected!"),
        }
    }

    if let Some(rss) = peak_rss_kib() {
        println!();
        println!("Peak RSS (VmHWM): {} KiB ({:.2} MiB)", rss, rss as f64 / 1024.0);
    }
}
