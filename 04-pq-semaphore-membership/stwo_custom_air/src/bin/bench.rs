use std::time::{Duration, Instant};

use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
use stwo_semaphore_air::{
    MERKLE_DEPTH, NUM_MAIN_COLS, SemaphoreWitnessInput, bytes_to_digest, default_pcs_config,
    prove_semaphore, round_constants, setup_vk, verify_semaphore,
};

fn read_vm_hwm_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

fn median_ms(mut times: Vec<Duration>) -> f64 {
    times.sort();
    times[times.len() / 2].as_secs_f64() * 1e3
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let log_n_rows: u32 = args
        .iter()
        .position(|a| a == "--log-rows")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    let threads = rayon::current_num_threads();
    let config = default_pcs_config(log_n_rows);
    let rc = round_constants();

    println!("=== Stwo v2.2.0 Depth-{MERKLE_DEPTH} Circle-STARK Semaphore Benchmark (VALIDITY-ONLY, NOT ZK) ===");
    println!(
        "threads={} | log_n_rows={} (N={}) | main_cols={} | Blake2sMerkle | FRI(log_blowup={}, queries={}, pow={}b -> pcs_security={}b, QM31=124b)",
        threads,
        log_n_rows,
        1usize << log_n_rows,
        NUM_MAIN_COLS,
        config.fri_config.log_blowup_factor,
        config.fri_config.n_queries,
        config.pow_bits,
        config.security_bits(),
    );

    let t_vk = Instant::now();
    let vk = setup_vk(log_n_rows, config);
    let vk_ms = t_vk.elapsed().as_secs_f64() * 1e3;

    let sk = bytes_to_digest(b"stwo-bench-sk");
    let scope = bytes_to_digest(b"stwo-bench-scope");
    let signal = bytes_to_digest(b"stwo-bench-signal");
    let input = SemaphoreWitnessInput::build_valid(sk, scope, signal, 0x7_b4a1, &rc);

    let samples = 5usize;
    let mut prove_times = Vec::with_capacity(samples);
    let mut verify_times = Vec::with_capacity(samples);
    let mut proof_bytes_len = 0usize;
    let mut size_est = 0usize;

    for _ in 0..samples {
        let t0 = Instant::now();
        let proof = prove_semaphore(log_n_rows, config, &input, &rc);
        size_est = proof.size_estimate();
        let bytes = postcard::to_allocvec(&proof).expect("serialize");
        prove_times.push(t0.elapsed());
        proof_bytes_len = bytes.len();

        let t1 = Instant::now();
        let decoded: StarkProof<Blake2sMerkleHasher> =
            postcard::from_bytes(&bytes).expect("deserialize");
        verify_semaphore(&vk, &input.public, &rc, decoded).expect("verify");
        verify_times.push(t1.elapsed());
    }

    println!(
        "stwo-m31-p2    | N={:>3} | threads={} | vk_setup={:>6.2} ms (32 B root) | prove={:>7.2} ms | verify={:>6.2} ms | proof={} B ({:.1} KiB; est={} B)",
        1usize << log_n_rows,
        threads,
        vk_ms,
        median_ms(prove_times),
        median_ms(verify_times),
        proof_bytes_len,
        proof_bytes_len as f64 / 1024.0,
        size_est,
    );

    if let Some(hwm) = read_vm_hwm_kb() {
        println!("Peak RSS (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
