use std::time::Instant;

use ark_serialize::{CanonicalSerialize, Compress};
use latticefold::{
    arith::{Witness, CCCS},
    commitment::AjtaiCommitmentScheme,
    decomposition_parameters::DecompositionParams,
};
use pq_semaphore_latticefold::{
    build_depth20_semaphore_ccs, fold_two_semaphore_instances, linearize_initial_instance,
    verify_folded_semaphore_proof, Goldilocks128DP, SemaphoreInput, GOLDILOCKS_128_KAPPA, R,
};

fn read_vm_hwm_mb() -> f64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kb: f64 = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                return kb / 1024.0;
            }
        }
    }
    0.0
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = xs.len();
    if n % 2 == 1 {
        xs[n / 2]
    } else {
        0.5 * (xs[n / 2 - 1] + xs[n / 2])
    }
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let threads = rayon::current_num_threads();

    let inp1 = SemaphoreInput::generate(1);
    let inp2 = SemaphoreInput::generate(2);
    let b1 = build_depth20_semaphore_ccs(&inp1);
    let b2 = build_depth20_semaphore_ccs(&inp2);

    let wit1 = Witness::<R>::from_w_ccs::<Goldilocks128DP>(b1.w_ccs);
    let wit2 = Witness::<R>::from_w_ccs::<Goldilocks128DP>(b2.w_ccs);

    let mut rng = ark_std::test_rng();
    let t_setup = Instant::now();
    let scheme = AjtaiCommitmentScheme::<R>::rand(GOLDILOCKS_128_KAPPA, wit1.f.len(), &mut rng);
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let cm1 = CCCS {
        cm: wit1.commit::<Goldilocks128DP>(&scheme).unwrap(),
        x_ccs: b1.x_ccs,
    };
    let acc = linearize_initial_instance(&cm1, &wit1, &b1.ccs);

    // Warm-up
    let cm2 = CCCS {
        cm: wit2.commit::<Goldilocks128DP>(&scheme).unwrap(),
        x_ccs: b2.x_ccs.clone(),
    };
    let (_, _, proof0) =
        fold_two_semaphore_instances(&acc, &wit1, &cm2, &wit2, &b1.ccs, &scheme);
    verify_folded_semaphore_proof(&acc, &cm2, &proof0, &b1.ccs).unwrap();

    let mut cm_bytes = Vec::new();
    cm2.cm.serialize_with_mode(&mut cm_bytes, Compress::Yes).unwrap();
    let mut proof_comp = Vec::new();
    proof0.serialize_with_mode(&mut proof_comp, Compress::Yes).unwrap();
    let mut proof_raw = Vec::new();
    proof0.serialize_with_mode(&mut proof_raw, Compress::No).unwrap();

    let mut commit_ms = Vec::with_capacity(runs);
    let mut prove_ms = Vec::with_capacity(runs);
    let mut verify_ms = Vec::with_capacity(runs);

    for _ in 0..runs {
        let tc = Instant::now();
        let cm_cur = CCCS {
            cm: wit2.commit::<Goldilocks128DP>(&scheme).unwrap(),
            x_ccs: b2.x_ccs.clone(),
        };
        commit_ms.push(tc.elapsed().as_secs_f64() * 1000.0);

        let tp = Instant::now();
        let (folded_p, _, proof) =
            fold_two_semaphore_instances(&acc, &wit1, &cm_cur, &wit2, &b1.ccs, &scheme);
        prove_ms.push(tp.elapsed().as_secs_f64() * 1000.0);

        let tv = Instant::now();
        let folded_v = verify_folded_semaphore_proof(&acc, &cm_cur, &proof, &b1.ccs).unwrap();
        verify_ms.push(tv.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(folded_p, folded_v);
    }

    let rss_mb = read_vm_hwm_mb();
    println!("LatticeFold Depth-20 Semaphore R1CS/CCS Benchmark (VALIDITY-ONLY FOLDING, NO ZK)");
    println!("  threads          = {threads}");
    println!(
        "  ring             = GoldilocksRingNTT (Z_q[X]/(X^24-X^12+1), q=2^64-2^32+1, kappa={}, B={}, L={}, B_small={}, K={})",
        GOLDILOCKS_128_KAPPA,
        Goldilocks128DP::B,
        Goldilocks128DP::L,
        Goldilocks128DP::B_SMALL,
        Goldilocks128DP::K
    );
    println!(
        "  r1cs             = {} constraints, {} witnesses, {} public inputs",
        b1.raw_constraints, b1.raw_witnesses, b1.r1cs.l
    );
    println!(
        "  padded_ccs       = m={} rows (s={}), n={} cols, ajtai_len={}",
        b1.ccs.m, b1.ccs.s, b1.ccs.n, wit1.f.len()
    );
    println!("  ajtai_setup_ms   = {:.2}", setup_ms);
    println!("  commitment_bytes = {} B", cm_bytes.len());
    println!(
        "  proof_comp_bytes = {} B ({:.2} KiB)",
        proof_comp.len(),
        proof_comp.len() as f64 / 1024.0
    );
    println!(
        "  proof_raw_bytes  = {} B ({:.2} KiB)",
        proof_raw.len(),
        proof_raw.len() as f64 / 1024.0
    );
    println!("  commit_ms_med    = {:.2}", median(commit_ms));
    println!("  prove_ms_med     = {:.2}", median(prove_ms));
    println!("  verify_ms_med    = {:.2}", median(verify_ms));
    println!("  peak_rss_mb      = {:.2}", rss_mb);
}
