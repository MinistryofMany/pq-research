use std::time::{Duration, Instant};

use p3_uni_stark::{Proof, prove, verify};
use plonky3_semaphore_air::blake3_semaphore::{
    Blake3SemaphoreAir, Blake3WitnessInput, NUM_BLAKE3_SEMAPHORE_COLS, generate_blake3_trace,
};
use plonky3_semaphore_air::configs::{
    Blake3ZkConfig, FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, HIDING_RANDOM_CODEWORDS,
    MMCS_SALT_ELEMS, Poseidon2ZkConfig, conjectured_ldt_security_bits, make_blake3_zk_config,
    make_poseidon2_zk_config,
};
use plonky3_semaphore_air::poseidon2_semaphore::{
    MERKLE_DEPTH, NUM_POSEIDON2_SEMAPHORE_COLS, Poseidon2SemaphoreAir, Poseidon2WitnessInput,
    TRACE_HEIGHT, bytes_to_digest, generate_poseidon2_trace,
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
    let variant = args
        .iter()
        .position(|a| a == "--variant")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .unwrap_or("all");

    let threads = rayon::current_num_threads();
    println!("=== Plonky3 Depth-{MERKLE_DEPTH} Explicit-ZK Semaphore Benchmark ===");
    println!(
        "threads={} | trace_height={} | ext=BabyBear^5 (155b) | HidingFriPcs(rand_cw={}) + MerkleTreeHidingMmcs(salt={}x31b=155b) | FRI(log_blowup={}, queries={}, q_pow={}b -> conjectured_ldt={}b)",
        threads,
        TRACE_HEIGHT,
        HIDING_RANDOM_CODEWORDS,
        MMCS_SALT_ELEMS,
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        FRI_QUERY_POW_BITS,
        conjectured_ldt_security_bits(),
    );

    let samples = 5usize;

    if variant == "all" || variant == "p2-p2" {
        let sk = bytes_to_digest(b"bench-sk-p2");
        let scope = bytes_to_digest(b"bench-scope-p2");
        let signal = bytes_to_digest(b"bench-signal-p2");
        let input = Poseidon2WitnessInput::build_valid(sk, scope, signal, 0x5_a31b);
        let pis = input.public_values();

        let mut trace_times = Vec::with_capacity(samples);
        let mut prove_times = Vec::with_capacity(samples);
        let mut verify_times = Vec::with_capacity(samples);
        let mut proof_len = 0usize;

        let v_config = make_poseidon2_zk_config(9999);
        for i in 0..samples {
            let t0 = Instant::now();
            let trace = generate_poseidon2_trace(&input);
            trace_times.push(t0.elapsed());

            let p_config = make_poseidon2_zk_config(100 + i as u64);
            let t1 = Instant::now();
            let proof = prove(&p_config, &Poseidon2SemaphoreAir, trace, &pis).expect("prove p2-p2");
            let bytes = postcard::to_allocvec(&proof).expect("serialize");
            prove_times.push(t1.elapsed());
            proof_len = bytes.len();

            let t2 = Instant::now();
            let decoded: Proof<Poseidon2ZkConfig> = postcard::from_bytes(&bytes).expect("decode");
            verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &pis).expect("verify p2-p2");
            verify_times.push(t2.elapsed());
        }

        println!(
            "p3-poseidon2-air + poseidon2-pcs | threads={} | cols={:>5} | trace={:>6.2} ms | prove={:>7.2} ms | verify={:>6.2} ms | proof={:>7} B ({:.1} KiB)",
            threads,
            NUM_POSEIDON2_SEMAPHORE_COLS,
            median_ms(trace_times),
            median_ms(prove_times),
            median_ms(verify_times),
            proof_len,
            proof_len as f64 / 1024.0,
        );
    }

    if variant == "all" || variant == "p2-b3" {
        let sk = bytes_to_digest(b"bench-sk-p2");
        let scope = bytes_to_digest(b"bench-scope-p2");
        let signal = bytes_to_digest(b"bench-signal-p2");
        let input = Poseidon2WitnessInput::build_valid(sk, scope, signal, 0x5_a31b);
        let pis = input.public_values();

        let mut trace_times = Vec::with_capacity(samples);
        let mut prove_times = Vec::with_capacity(samples);
        let mut verify_times = Vec::with_capacity(samples);
        let mut proof_len = 0usize;

        let v_config = make_blake3_zk_config(9999);
        for i in 0..samples {
            let t0 = Instant::now();
            let trace = generate_poseidon2_trace(&input);
            trace_times.push(t0.elapsed());

            let p_config = make_blake3_zk_config(200 + i as u64);
            let t1 = Instant::now();
            let proof = prove(&p_config, &Poseidon2SemaphoreAir, trace, &pis).expect("prove p2-b3");
            let bytes = postcard::to_allocvec(&proof).expect("serialize");
            prove_times.push(t1.elapsed());
            proof_len = bytes.len();

            let t2 = Instant::now();
            let decoded: Proof<Blake3ZkConfig> = postcard::from_bytes(&bytes).expect("decode");
            verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &pis).expect("verify p2-b3");
            verify_times.push(t2.elapsed());
        }

        println!(
            "p3-poseidon2-air + blake3-pcs    | threads={} | cols={:>5} | trace={:>6.2} ms | prove={:>7.2} ms | verify={:>6.2} ms | proof={:>7} B ({:.1} KiB)",
            threads,
            NUM_POSEIDON2_SEMAPHORE_COLS,
            median_ms(trace_times),
            median_ms(prove_times),
            median_ms(verify_times),
            proof_len,
            proof_len as f64 / 1024.0,
        );
    }

    if variant == "all" || variant == "b3-b3" {
        let sk = *blake3::hash(b"bench-sk-b3").as_bytes();
        let scope = *blake3::hash(b"bench-scope-b3").as_bytes();
        let signal = *blake3::hash(b"bench-signal-b3").as_bytes();
        let input = Blake3WitnessInput::build_valid(sk, scope, signal, 0x3_c4d5);
        let pis = input.public_values();

        let b3_samples = 3usize;
        let mut trace_times = Vec::with_capacity(b3_samples);
        let mut prove_times = Vec::with_capacity(b3_samples);
        let mut verify_times = Vec::with_capacity(b3_samples);
        let mut proof_len = 0usize;

        let v_config = make_blake3_zk_config(9999);
        for i in 0..b3_samples {
            let t0 = Instant::now();
            let trace = generate_blake3_trace(&input);
            trace_times.push(t0.elapsed());

            let p_config = make_blake3_zk_config(300 + i as u64);
            let t1 = Instant::now();
            let proof = prove(&p_config, &Blake3SemaphoreAir, trace, &pis).expect("prove b3-b3");
            let bytes = postcard::to_allocvec(&proof).expect("serialize");
            prove_times.push(t1.elapsed());
            proof_len = bytes.len();

            let t2 = Instant::now();
            let decoded: Proof<Blake3ZkConfig> = postcard::from_bytes(&bytes).expect("decode");
            verify(&v_config, &Blake3SemaphoreAir, &decoded, &pis).expect("verify b3-b3");
            verify_times.push(t2.elapsed());
        }

        println!(
            "p3-blake3-air    + blake3-pcs    | threads={} | cols={:>5} | trace={:>6.2} ms | prove={:>7.2} ms | verify={:>6.2} ms | proof={:>7} B ({:.1} KiB)",
            threads,
            NUM_BLAKE3_SEMAPHORE_COLS,
            median_ms(trace_times),
            median_ms(prove_times),
            median_ms(verify_times),
            proof_len,
            proof_len as f64 / 1024.0,
        );
    }

    if let Some(hwm) = read_vm_hwm_kb() {
        println!("Peak RSS (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
