use std::time::{Duration, Instant};

use commit_mldsa_zk_prove::configs::{
    FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, GoldilocksZkConfig,
    HIDING_RANDOM_CODEWORDS, MMCS_SALT_ELEMS, conjectured_ldt_security_bits,
    make_goldilocks_zk_config,
};
use commit_mldsa_zk_prove::keccak_shake::{
    collect_mldsa_vote_keccak_inputs, prove_keccak_shake_component, verify_keccak_shake_component,
};
use commit_mldsa_zk_prove::mldsa_air::{
    MLDSA44_ACTIVE, MLDSA44_HEIGHT, MLDSA44_K, MLDSA44_L, MLDSA65_ACTIVE, MLDSA65_HEIGHT,
    MLDSA65_K, MLDSA65_L, MldsaAlgAir, generate_mldsa_trace, total_col_count,
};
use commit_mldsa_zk_prove::mldsa_ref::{
    ML_DSA_44_PARAMS, ML_DSA_65_PARAMS, MlDsaPublicKeyExpanded, extract_and_verify_witness,
};
use commit_mldsa_zk_prove::protocol::{
    CTX_SIGNET_COMMIT, CommitVoterClient, FreedInkCommitVerifier, MlDsaVariant, SignetCommitIssuer,
    VoteChoice,
};
use p3_uni_stark::{Proof, prove, verify};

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
    let mode = args
        .iter()
        .position(|a| a == "--mode")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .unwrap_or("mldsa44");

    let threads = rayon::current_num_threads();
    println!("=== Candidate 2: Commit + ML-DSA Sign + Plonky3 PQ-ZK ML-DSA Verifier ===");
    println!(
        "mode={} | threads={} | field=Goldilocks (64b) | ext=Goldilocks^2 (128b) | HidingFriPcs(rand_cw={}) + MerkleTreeHidingMmcs(salt={}x64b=192b) | FRI(log_blowup={}, queries={}, q_pow={}b -> conjectured_ldt={}b)",
        mode,
        threads,
        HIDING_RANDOM_CODEWORDS,
        MMCS_SALT_ELEMS,
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        FRI_QUERY_POW_BITS,
        conjectured_ldt_security_bits(),
    );

    let variant = match mode {
        "mldsa65" => MlDsaVariant::MlDsa65,
        _ => MlDsaVariant::MlDsa44,
    };
    let params = match variant {
        MlDsaVariant::MlDsa44 => ML_DSA_44_PARAMS,
        MlDsaVariant::MlDsa65 => ML_DSA_65_PARAMS,
    };

    let mut signet = SignetCommitIssuer::new_from_seed(variant, &[0x42u8; 32]);
    let version_id = "post-300-v1";
    let mut voter = CommitVoterClient::generate(version_id, &[0x21u8; 32], [0x31u8; 32]);

    // 1. Issuance benchmark (Signet ML-DSA-44/65 blind-commitment sign)
    let issue_iters = 15usize;
    let mut issue_times = Vec::with_capacity(issue_iters);
    let mut last_sig = Vec::new();
    for i in 0..issue_iters {
        let t0 = Instant::now();
        let sig = signet
            .sign_blinded_commitment("blog-bench", &format!("u-{i}"), version_id, &voter.commitment)
            .expect("sign");
        issue_times.push(t0.elapsed());
        last_sig = sig;
    }
    voter.store_signet_signature(last_sig.clone());

    let pk_exp = MlDsaPublicKeyExpanded::from_pk_bytes(params, signet.public_key_bytes());
    let wit = extract_and_verify_witness(&pk_exp, &voter.commitment, CTX_SIGNET_COMMIT, &last_sig)
        .expect("extract witness");

    let samples = 3usize;

    // 2. Component 1: Algebraic ML-DSA Verification AIR
    let mut alg_trace_times = Vec::with_capacity(samples);
    let mut alg_prove_times = Vec::with_capacity(samples);
    let mut alg_verify_times = Vec::with_capacity(samples);
    let mut alg_proof_len = 0usize;
    let (alg_cols, alg_rows) = match variant {
        MlDsaVariant::MlDsa44 => (total_col_count::<MLDSA44_K, MLDSA44_ACTIVE>(), MLDSA44_HEIGHT),
        MlDsaVariant::MlDsa65 => (total_col_count::<MLDSA65_K, MLDSA65_ACTIVE>(), MLDSA65_HEIGHT),
    };

    for i in 0..samples {
        match variant {
            MlDsaVariant::MlDsa44 => {
                let air = MldsaAlgAir::<MLDSA44_K, MLDSA44_L, MLDSA44_ACTIVE>::from_expanded_pk(
                    &pk_exp,
                );
                let t0 = Instant::now();
                let trace = generate_mldsa_trace::<
                    MLDSA44_K,
                    MLDSA44_L,
                    MLDSA44_ACTIVE,
                    MLDSA44_HEIGHT,
                >(&pk_exp, &wit);
                alg_trace_times.push(t0.elapsed());

                let cfg = make_goldilocks_zk_config(100 + i as u64);
                let t1 = Instant::now();
                let proof = prove(&cfg, &air, trace, &[]).expect("prove 44");
                let bytes = postcard::to_allocvec(&proof).unwrap();
                alg_prove_times.push(t1.elapsed());
                alg_proof_len = bytes.len();

                let v_cfg = make_goldilocks_zk_config(9999);
                let t2 = Instant::now();
                let decoded: Proof<GoldilocksZkConfig> = postcard::from_bytes(&bytes).unwrap();
                verify(&v_cfg, &air, &decoded, &[]).expect("verify 44");
                alg_verify_times.push(t2.elapsed());
            }
            MlDsaVariant::MlDsa65 => {
                let air = MldsaAlgAir::<MLDSA65_K, MLDSA65_L, MLDSA65_ACTIVE>::from_expanded_pk(
                    &pk_exp,
                );
                let t0 = Instant::now();
                let trace = generate_mldsa_trace::<
                    MLDSA65_K,
                    MLDSA65_L,
                    MLDSA65_ACTIVE,
                    MLDSA65_HEIGHT,
                >(&pk_exp, &wit);
                alg_trace_times.push(t0.elapsed());

                let cfg = make_goldilocks_zk_config(200 + i as u64);
                let t1 = Instant::now();
                let proof = prove(&cfg, &air, trace, &[]).expect("prove 65");
                let bytes = postcard::to_allocvec(&proof).unwrap();
                alg_prove_times.push(t1.elapsed());
                alg_proof_len = bytes.len();

                let v_cfg = make_goldilocks_zk_config(9999);
                let t2 = Instant::now();
                let decoded: Proof<GoldilocksZkConfig> = postcard::from_bytes(&bytes).unwrap();
                verify(&v_cfg, &air, &decoded, &[]).expect("verify 65");
                alg_verify_times.push(t2.elapsed());
            }
        }
    }

    // 3. Component 2: Keccak-f[1600] / SHAKE256 AIR (11 permutations)
    let mut k_prove_times = Vec::with_capacity(samples);
    let mut k_verify_times = Vec::with_capacity(samples);
    let mut k_proof_len = 0usize;
    let mut k_rows = 0usize;
    let mut k_cols = 0usize;
    let mut k_perms = 0usize;

    for i in 0..samples {
        let perms = collect_mldsa_vote_keccak_inputs(
            version_id,
            &voter.nonce,
            &voter.pk_vote_hash,
            &pk_exp.tr,
            CTX_SIGNET_COMMIT,
            &wit.w1_encoded,
            &wit.c_tilde,
        );
        let t0 = Instant::now();
        let summary = prove_keccak_shake_component(perms, 500 + i as u64);
        k_prove_times.push(t0.elapsed());
        k_proof_len = summary.proof_bytes.len();
        k_rows = summary.trace_rows;
        k_cols = summary.trace_cols;
        k_perms = summary.num_permutations;

        let t1 = Instant::now();
        verify_keccak_shake_component(&summary.proof_bytes).expect("verify keccak");
        k_verify_times.push(t1.elapsed());
    }

    // 4. Vote edit benchmark (ephemeral pk_vote, zero ZK)
    let mut edit_sign_times = Vec::with_capacity(20);
    let mut edit_verify_times = Vec::with_capacity(20);
    let mut verifier = FreedInkCommitVerifier::new(variant, signet.public_key_bytes());
    let first_bd = voter
        .build_first_vote(variant, signet.public_key_bytes(), VoteChoice::Approve, 777)
        .unwrap();
    verifier
        .submit_first_vote(version_id, &first_bd.submission)
        .unwrap();
    let mut edit_wire_len = 0usize;
    for i in 0..20usize {
        let c = if i % 2 == 0 {
            VoteChoice::Reject
        } else {
            VoteChoice::Approve
        };
        let t0 = Instant::now();
        let edit = voter.build_vote_edit(c).unwrap();
        let wire = postcard::to_allocvec(&edit).unwrap();
        edit_sign_times.push(t0.elapsed());
        edit_wire_len = wire.len();

        let t1 = Instant::now();
        let dec = postcard::from_bytes(&wire).unwrap();
        verifier.submit_vote_edit(version_id, &dec).unwrap();
        edit_verify_times.push(t1.elapsed());
    }

    let alg_p = median_ms(alg_prove_times);
    let alg_v = median_ms(alg_verify_times);
    let k_p = median_ms(k_prove_times);
    let k_v = median_ms(k_verify_times);

    println!(
        "Issuance     | {} sign={:.3} ms | commit_req=32 B | sig_resp={} B | pk={} B",
        params.name,
        median_ms(issue_times),
        last_sig.len(),
        signet.public_key_bytes().len(),
    );
    println!(
        "Algebraic AIR| {} | cols={} | rows={} | trace={:.2} ms | prove={:.2} ms | verify={:.2} ms | proof={} B ({:.1} KiB)",
        params.name,
        alg_cols,
        alg_rows,
        median_ms(alg_trace_times),
        alg_p,
        alg_v,
        alg_proof_len,
        alg_proof_len as f64 / 1024.0,
    );
    println!(
        "Keccak AIR   | {} perms | cols={} | rows={} | prove={:.2} ms | verify={:.2} ms | proof={} B ({:.1} KiB)",
        k_perms,
        k_cols,
        k_rows,
        k_p,
        k_v,
        k_proof_len,
        k_proof_len as f64 / 1024.0,
    );
    println!(
        "Combined Sum | {} | threads={} | prove={:.2} ms | verify={:.2} ms | total_zk_proof={} B ({:.1} KiB / {:.2} MiB)",
        params.name,
        threads,
        alg_p + k_p,
        alg_v + k_v,
        alg_proof_len + k_proof_len,
        (alg_proof_len + k_proof_len) as f64 / 1024.0,
        (alg_proof_len + k_proof_len) as f64 / (1024.0 * 1024.0),
    );
    println!(
        "Vote Edit    | sign={:.3} ms | verify={:.3} ms | wire={} B ({:.2} KiB) | ZERO ZK re-proving!",
        median_ms(edit_sign_times),
        median_ms(edit_verify_times),
        edit_wire_len,
        edit_wire_len as f64 / 1024.0,
    );
    if let Some(hwm) = read_vm_hwm_kb() {
        println!("Peak RSS (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
