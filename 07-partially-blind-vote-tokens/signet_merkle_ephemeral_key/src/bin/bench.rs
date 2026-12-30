use std::time::{Duration, Instant};

use fips204::ml_dsa_65;
use signet_merkle_ephemeral_key::configs::{
    FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, HIDING_RANDOM_CODEWORDS, MMCS_SALT_ELEMS,
    conjectured_ldt_security_bits,
};
use signet_merkle_ephemeral_key::protocol::{
    FreedInkVerifier, PcsMode, SignetIssuer, VoteChoice, VoterEphemeralState,
};
use signet_merkle_ephemeral_key::vote_air::{MERKLE_DEPTH, NUM_VOTE_AIR_COLS, TRACE_HEIGHT};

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
    let pcs_str = args
        .iter()
        .position(|a| a == "--pcs")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .unwrap_or("blake3");
    let pcs_mode = match pcs_str {
        "poseidon2" => PcsMode::Poseidon2,
        _ => PcsMode::Blake3,
    };

    let threads = rayon::current_num_threads();
    println!("=== Candidate 1: Signet Merkle + Ephemeral ML-DSA-65 + Plonky3 PQ-ZK ===");
    println!(
        "pcs={:?} | threads={} | depth={} | cols={} | trace_height={} | ext=BabyBear^5 (155b) | HidingFriPcs(rand_cw={}) + MerkleTreeHidingMmcs(salt={}x31b=155b) | FRI(log_blowup={}, queries={}, q_pow={}b -> conjectured_ldt={}b)",
        pcs_mode,
        threads,
        MERKLE_DEPTH,
        NUM_VOTE_AIR_COLS,
        TRACE_HEIGHT,
        HIDING_RANDOM_CODEWORDS,
        MMCS_SALT_ELEMS,
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        FRI_QUERY_POW_BITS,
        conjectured_ldt_security_bits(),
    );

    let mut signet = SignetIssuer::new_from_seed(&[0x42u8; 32]);
    let group_id = "blog-bench";
    let version_id = "post-100-v1";

    // Pre-populate 100 cohort voters to simulate realistic cohort size
    for i in 0..100u32 {
        let mut kseed = [0u8; 32];
        let mut oseed = [0u8; 32];
        kseed[..4].copy_from_slice(&i.to_le_bytes());
        oseed[..4].copy_from_slice(&(i + 1000).to_le_bytes());
        let v = VoterEphemeralState::generate(version_id, &kseed, &oseed);
        let _ = signet.issue_leaf(group_id, &format!("cohort-{i}"), version_id, v.leaf_commitment);
    }

    // 1. Issuance benchmark (voter keygen+leaf commit + Signet quota+Merkle insert+ML-DSA-65 checkpoint sign)
    let issue_iters = 15usize;
    let mut voter_gen_times = Vec::with_capacity(issue_iters);
    let mut signet_issue_times = Vec::with_capacity(issue_iters);
    let mut ckpt_wire_bytes = 0usize;
    let mut last_voter = None;
    let mut last_ckpt = None;
    let mut last_idx = 0u64;

    for i in 0..issue_iters {
        let mut kseed = [0xAAu8; 32];
        let mut oseed = [0xBBu8; 32];
        kseed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        oseed[..8].copy_from_slice(&((i + 5000) as u64).to_le_bytes());

        let t0 = Instant::now();
        let voter = VoterEphemeralState::generate(version_id, &kseed, &oseed);
        voter_gen_times.push(t0.elapsed());

        let t1 = Instant::now();
        let (ckpt, idx) = signet
            .issue_leaf(
                group_id,
                &format!("bench-voter-{i}"),
                version_id,
                voter.leaf_commitment,
            )
            .expect("issue leaf");
        signet_issue_times.push(t1.elapsed());

        ckpt_wire_bytes = postcard::to_allocvec(&ckpt).unwrap().len();
        last_voter = Some(voter);
        last_ckpt = Some(ckpt);
        last_idx = idx;
    }

    let leaf_req_bytes = postcard::to_allocvec(&last_voter.as_ref().unwrap().leaf_commitment)
        .unwrap()
        .len();
    let leaves = signet.public_leaves(group_id, version_id);

    // 2. First-vote prove & verify benchmark (5 samples)
    let samples = 5usize;
    let mut prove_times = Vec::with_capacity(samples);
    let mut verify_times = Vec::with_capacity(samples);
    let mut zk_proof_len = 0usize;
    let mut first_vote_wire_len = 0usize;

    let mut voter = last_voter.unwrap();
    let ckpt = last_ckpt.unwrap();
    let mut last_first_sub = None;

    for i in 0..samples {
        let t0 = Instant::now();
        let sub = voter
            .build_first_vote(
                ckpt.clone(),
                &leaves,
                last_idx,
                VoteChoice::Approve,
                pcs_mode,
                100 + i as u64,
            )
            .expect("prove first vote");
        prove_times.push(t0.elapsed());

        zk_proof_len = sub.zk_proof_bytes.len();
        first_vote_wire_len = postcard::to_allocvec(&sub).unwrap().len();

        let mut verifier = FreedInkVerifier::new(signet.public_key_bytes(), pcs_mode).unwrap();
        let t1 = Instant::now();
        verifier
            .submit_first_vote(version_id, &sub)
            .expect("verify first vote");
        verify_times.push(t1.elapsed());
        last_first_sub = Some(sub);
    }

    // 3. Vote-edit sign & verify benchmark (25 samples, zero ZK!)
    let mut verifier = FreedInkVerifier::new(signet.public_key_bytes(), pcs_mode).unwrap();
    verifier
        .submit_first_vote(version_id, last_first_sub.as_ref().unwrap())
        .unwrap();

    let edit_iters = 25usize;
    let mut edit_sign_times = Vec::with_capacity(edit_iters);
    let mut edit_verify_times = Vec::with_capacity(edit_iters);
    let mut edit_wire_len = 0usize;

    for i in 0..edit_iters {
        let choice = if i % 2 == 0 {
            VoteChoice::Reject
        } else {
            VoteChoice::Approve
        };
        let t0 = Instant::now();
        let edit = voter.build_vote_edit(choice).expect("sign edit");
        let wire = postcard::to_allocvec(&edit).unwrap();
        edit_sign_times.push(t0.elapsed());
        edit_wire_len = wire.len();

        let t1 = Instant::now();
        let decoded = postcard::from_bytes(&wire).unwrap();
        verifier
            .submit_vote_edit(version_id, &decoded)
            .expect("verify edit");
        edit_verify_times.push(t1.elapsed());
    }

    println!(
        "Issuance     | voter_keygen+leaf={:.3} ms | signet_quota+merkle+mldsa65={:.3} ms | leaf_req={} B | signed_ckpt={} B (ML-DSA-65 pk={} B, sig={} B)",
        median_ms(voter_gen_times),
        median_ms(signet_issue_times),
        leaf_req_bytes,
        ckpt_wire_bytes,
        ml_dsa_65::PK_LEN,
        ml_dsa_65::SIG_LEN,
    );
    println!(
        "First Vote   | threads={} | prove={:.2} ms | verify={:.2} ms | zk_proof={} B ({:.1} KiB) | full_wire={} B ({:.1} KiB) | cohort_leaves(115)={} B",
        threads,
        median_ms(prove_times),
        median_ms(verify_times),
        zk_proof_len,
        zk_proof_len as f64 / 1024.0,
        first_vote_wire_len,
        first_vote_wire_len as f64 / 1024.0,
        leaves.len() * 36,
    );
    println!(
        "Vote Edit    | sign={:.3} ms | verify={:.3} ms | edit_wire={} B ({:.2} KiB) | ZERO ZK re-proving!",
        median_ms(edit_sign_times),
        median_ms(edit_verify_times),
        edit_wire_len,
        edit_wire_len as f64 / 1024.0,
    );
    if let Some(hwm) = read_vm_hwm_kb() {
        println!("Peak RSS (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
