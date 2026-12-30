use std::time::{Duration, Instant};

use binius64_rln::{
    MERKLE_DEPTH, RlnSha256Circuit, RlnWitnessInput, hash_signal_nonzero, prove_non_zk, prove_zk,
    setup_non_zk, setup_zk, verify_non_zk, verify_zk,
};
use binius_utils::SerializeBytes;
use rand::{SeedableRng, rngs::StdRng};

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

fn serialized_len<T: SerializeBytes>(val: &T) -> usize {
    let mut buf = Vec::new();
    val.serialize(&mut buf).expect("serialize");
    buf.len()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args
        .iter()
        .position(|a| a == "--mode")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .unwrap_or("all");
    let samples = 5usize;
    let threads = binius_utils::rayon::current_num_threads();

    let t_build = Instant::now();
    let rln = RlnSha256Circuit::build();
    let build_ms = t_build.elapsed().as_secs_f64() * 1e3;

    let cs = rln.circuit.constraint_system();
    println!("=== Binius64 Depth-{MERKLE_DEPTH} SHA-256 + GF(2^256) PQ-RLN Benchmark ===");
    println!(
        "threads={} | circuit_build={:.2} ms | and={} | imul={} | bmul={} | zero={} | n_inout={} | n_private={} | security_bits={}",
        threads,
        build_ms,
        cs.and_constraints.len(),
        cs.imul_constraints.len(),
        cs.bmul_constraints.len(),
        cs.zero_constraints.len(),
        cs.n_inout,
        cs.n_private,
        binius_verifier::SECURITY_BITS,
    );

    let s = hash_signal_nonzero(b"bench-binius64-rln-secret");
    let ext_null = hash_signal_nonzero(b"bench-binius64-rln-room:epoch-100");
    let x = hash_signal_nonzero(b"bench-binius64-rln-signal");
    let input = RlnWitnessInput::build_valid(s, 5, 2, ext_null, x, 0b10101_11001_00110_10110u64)
        .expect("valid");
    let t_wit = Instant::now();
    let witness = rln.populate_witness(&input).expect("populate_witness");
    let wit_ms = t_wit.elapsed().as_secs_f64() * 1e3;
    let public_words = input.public_inout_words();
    println!("witness_gen={:.2} ms", wit_ms);

    let ctx = b"discreetly-pq-rln-gf256-bench";

    if mode == "all" || mode == "zk" {
        let t_setup = Instant::now();
        let (verifier, prover) = setup_zk(&rln, 1);
        let setup_ms = t_setup.elapsed().as_secs_f64() * 1e3;
        let vk_bytes = serialized_len(&verifier);
        let pk_bytes = serialized_len(&prover);

        let mut prove_times = Vec::with_capacity(samples);
        let mut verify_times = Vec::with_capacity(samples);
        let mut proof_len = 0usize;

        for i in 0..samples {
            let rng = StdRng::seed_from_u64(1000 + i as u64);
            let t0 = Instant::now();
            let proof = prove_zk(&prover, &witness, ctx, rng);
            prove_times.push(t0.elapsed());
            proof_len = proof.len();

            let t1 = Instant::now();
            verify_zk(&verifier, &public_words, ctx, &proof).expect("verify_zk");
            verify_times.push(t1.elapsed());
        }

        println!(
            "binius64-rln-zk    | threads={} | log_inv_rate=1 | setup={:>7.2} ms | pk={} B | vk={} B | prove={:>7.2} ms | verify={:>6.2} ms | proof={} B",
            threads,
            setup_ms,
            pk_bytes,
            vk_bytes,
            median_ms(prove_times),
            median_ms(verify_times),
            proof_len,
        );
    }

    if mode == "all" || mode == "non-zk" {
        let t_setup = Instant::now();
        let (verifier, prover) = setup_non_zk(&rln, 1);
        let setup_ms = t_setup.elapsed().as_secs_f64() * 1e3;
        let vk_bytes = serialized_len(verifier.constraint_system());
        let pk_bytes = vk_bytes + serialized_len(prover.key_collection());

        let mut prove_times = Vec::with_capacity(samples);
        let mut verify_times = Vec::with_capacity(samples);
        let mut proof_len = 0usize;

        for _ in 0..samples {
            let t0 = Instant::now();
            let proof = prove_non_zk(&prover, &witness);
            prove_times.push(t0.elapsed());
            proof_len = proof.len();

            let t1 = Instant::now();
            verify_non_zk(&verifier, &public_words, &proof).expect("verify_non_zk");
            verify_times.push(t1.elapsed());
        }

        println!(
            "binius64-rln-nonzk | threads={} | log_inv_rate=1 | setup={:>7.2} ms | pk={} B | vk={} B | prove={:>7.2} ms | verify={:>6.2} ms | proof={} B",
            threads,
            setup_ms,
            pk_bytes,
            vk_bytes,
            median_ms(prove_times),
            median_ms(verify_times),
            proof_len,
        );
    }

    if let Some(hwm) = read_vm_hwm_kb() {
        println!("Peak RSS (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
