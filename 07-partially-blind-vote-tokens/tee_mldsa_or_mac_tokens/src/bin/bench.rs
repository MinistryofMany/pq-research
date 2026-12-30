use std::time::{Duration, Instant};

use fips203::ml_kem_768;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, Signer};
use tee_mldsa_or_mac_tokens::{
    CTX_VOTE_CAST, FreedInkOfflineTeeVerifier, FreedInkOnlineMacVerifier, MacFirstVote,
    SignetOnlineMacService, SimulatedTeeEnclave, TeeVoterClient, VoteChoice, hash_pk_vote,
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

fn median_us(mut times: Vec<Duration>) -> f64 {
    times.sort();
    times[times.len() / 2].as_secs_f64() * 1e6
}

fn main() {
    println!("=== Candidate 4: Attested TEE ML-DSA-65 (4A) vs Online Signet HMAC-SHA256 MAC (4B) ===");
    println!("NOTE: Enclave boundary is simulated in-process on this non-Nitro AMD Ryzen host.");

    let iters = 50usize;
    let group_id = "blog-bench";
    let version_id = "post-200-v1";

    // --- 4A: Attested TEE ML-DSA-65 ---
    let (att_root_pk, att_root_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x01u8; 32]);
    let expected_pcr0 = [0xAAu8; 48];
    let mut enclave = SimulatedTeeEnclave::boot(
        &att_root_sk,
        expected_pcr0,
        [0x02u8; 32],
        [0x03u8; 32],
        [0x04u8; 32],
    );
    let att_doc = enclave.attestation_document().clone();
    let att_doc_bytes = postcard::to_allocvec(&att_doc).unwrap().len();

    let mut att_verify_times = Vec::with_capacity(iters);
    let mut att_payload = None;
    for _ in 0..iters {
        let t0 = Instant::now();
        let p = att_doc.verify_and_decode(&att_root_pk, &expected_pcr0).unwrap();
        att_verify_times.push(t0.elapsed());
        att_payload = Some(p);
    }
    let att_payload = att_payload.unwrap();

    let mut client_enc_times = Vec::with_capacity(iters);
    let mut enclave_issue_times = Vec::with_capacity(iters);
    let mut client_dec_times = Vec::with_capacity(iters);
    let mut first_sign_times = Vec::with_capacity(iters);
    let mut first_verify_times = Vec::with_capacity(iters);
    let mut edit_sign_times = Vec::with_capacity(iters);
    let mut edit_verify_times = Vec::with_capacity(iters);

    let mut enc_req_len = 0usize;
    let mut enc_resp_len = 0usize;
    let mut first_vote_len = 0usize;
    let mut edit_vote_len = 0usize;

    let mut offline_verifier =
        FreedInkOfflineTeeVerifier::new(enclave.signet_public_key_bytes()).unwrap();

    for i in 0..iters {
        let mut kseed = [0x10u8; 32];
        let mut nonce = [0x20u8; 32];
        let mut aead_nonce = [0u8; 12];
        kseed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
        aead_nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let pid = format!("user-{i}");

        let t0 = Instant::now();
        let mut voter = TeeVoterClient::generate(version_id, &kseed, nonce);
        let (enc_req, ssk) = voter
            .build_encrypted_issue_request(
                &att_payload.enclave_ml_kem_768_ek,
                group_id,
                &pid,
                aead_nonce,
            )
            .unwrap();
        let req_wire = postcard::to_allocvec(&enc_req).unwrap();
        client_enc_times.push(t0.elapsed());
        enc_req_len = req_wire.len();

        let t1 = Instant::now();
        let dec_req = postcard::from_bytes(&req_wire).unwrap();
        let enc_resp = enclave.issue_blind_token(&dec_req).unwrap();
        let resp_wire = postcard::to_allocvec(&enc_resp).unwrap();
        enclave_issue_times.push(t1.elapsed());
        enc_resp_len = resp_wire.len();

        let t2 = Instant::now();
        let dec_resp = postcard::from_bytes(&resp_wire).unwrap();
        voter
            .decrypt_issue_response(&ssk, group_id, &pid, &dec_resp)
            .unwrap();
        client_dec_times.push(t2.elapsed());

        let t3 = Instant::now();
        let first = voter.build_first_vote(VoteChoice::Approve).unwrap();
        let first_wire = postcard::to_allocvec(&first).unwrap();
        first_sign_times.push(t3.elapsed());
        first_vote_len = first_wire.len();

        let t4 = Instant::now();
        let dec_first = postcard::from_bytes(&first_wire).unwrap();
        offline_verifier
            .submit_first_vote(version_id, &dec_first)
            .unwrap();
        first_verify_times.push(t4.elapsed());

        let t5 = Instant::now();
        let edit = voter.build_vote_edit(VoteChoice::Reject).unwrap();
        let edit_wire = postcard::to_allocvec(&edit).unwrap();
        edit_sign_times.push(t5.elapsed());
        edit_vote_len = edit_wire.len();

        let t6 = Instant::now();
        let dec_edit = postcard::from_bytes(&edit_wire).unwrap();
        offline_verifier
            .submit_vote_edit(version_id, &dec_edit)
            .unwrap();
        edit_verify_times.push(t6.elapsed());
    }

    let att_med_us = median_us(att_verify_times);
    println!("\n--- Option 4A: Attested TEE ML-DSA-65 (Offline Verification) ---");
    println!(
        "Attestation  | verify={:.1} us ({:.3} ms) | doc_wire={} B (ML-KEM-768 ek={} B, ML-DSA-65 pk={} B, sig={} B)",
        att_med_us,
        att_med_us / 1000.0,
        att_doc_bytes,
        ml_kem_768::EK_LEN,
        ml_dsa_65::PK_LEN,
        ml_dsa_65::SIG_LEN,
    );
    println!(
        "Issuance     | client_keygen+mlkem768+aesgcm={:.1} us | enclave_decaps+quota+mldsa65+aesgcm={:.1} us | client_dec={:.1} us | req={} B | resp={} B",
        median_us(client_enc_times),
        median_us(enclave_issue_times),
        median_us(client_dec_times),
        enc_req_len,
        enc_resp_len,
    );
    println!(
        "First Vote   | client_sign={:.1} us | freedink_offline_verify(2x ML-DSA-65)={:.1} us | wire={} B ({:.2} KiB)",
        median_us(first_sign_times),
        median_us(first_verify_times),
        first_vote_len,
        first_vote_len as f64 / 1024.0,
    );
    println!(
        "Vote Edit    | client_sign={:.1} us | freedink_offline_verify={:.1} us | wire={} B ({:.2} KiB)",
        median_us(edit_sign_times),
        median_us(edit_verify_times),
        edit_vote_len,
        edit_vote_len as f64 / 1024.0,
    );

    // --- 4B: Online Signet HMAC-SHA256 MAC Tokens ---
    let mut mac_signet = SignetOnlineMacService::new([0x77u8; 32]);
    let mut mac_verifier = FreedInkOnlineMacVerifier::new();

    let mut mac_issue_times = Vec::with_capacity(iters);
    let mut mac_first_verify_times = Vec::with_capacity(iters);
    let mut mac_raw_verify_times = Vec::with_capacity(iters);
    let mut mac_token_len = 0usize;
    let mut mac_first_vote_len = 0usize;

    for i in 0..iters {
        let mut kseed = [0x80u8; 32];
        let mut nonce = [0x90u8; 32];
        kseed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let pid = format!("mac-user-{i}");

        let mut voter = TeeVoterClient::generate(version_id, &kseed, nonce);
        let pk_hash = hash_pk_vote(&voter.pk_vote_bytes);

        let t0 = Instant::now();
        let token = mac_signet
            .issue_mac_token(group_id, &pid, version_id, nonce, pk_hash)
            .unwrap();
        let tok_wire = postcard::to_allocvec(&token).unwrap();
        mac_issue_times.push(t0.elapsed());
        mac_token_len = tok_wire.len();

        let t_raw = Instant::now();
        assert!(mac_signet.verify_mac_online(&token));
        mac_raw_verify_times.push(t_raw.elapsed());

        let mut msg1 = Vec::new();
        msg1.extend_from_slice(b"freedink-vote:");
        msg1.extend_from_slice(version_id.as_bytes());
        msg1.push(b':');
        msg1.push(VoteChoice::Approve as u8);
        msg1.extend_from_slice(&1u64.to_le_bytes());
        let sig1 = voter.sk_vote.try_sign(&msg1, CTX_VOTE_CAST).unwrap().to_vec();
        voter.last_edit_seq = 1;

        let first = MacFirstVote {
            token,
            pk_vote_bytes: voter.pk_vote_bytes.clone(),
            vote: VoteChoice::Approve,
            edit_seq: 1,
            vote_sig: sig1,
        };
        let first_wire = postcard::to_allocvec(&first).unwrap();
        mac_first_vote_len = first_wire.len();

        let t1 = Instant::now();
        let dec_first = postcard::from_bytes(&first_wire).unwrap();
        mac_verifier
            .submit_first_vote_online(&mac_signet, version_id, &dec_first)
            .unwrap();
        mac_first_verify_times.push(t1.elapsed());
    }

    println!("\n--- Option 4B: Online Signet HMAC-SHA256 MAC Tokens ---");
    println!(
        "Issuance     | signet_hmac_issue={:.2} us | mac_token_wire={} B (excluding network RTT)",
        median_us(mac_issue_times),
        mac_token_len,
    );
    println!(
        "First Vote   | signet_hmac_check_only={:.2} us | freedink+online_hmac+pk_vote_mldsa65={:.1} us | wire={} B ({:.2} KiB) [requires Signet online!]",
        median_us(mac_raw_verify_times),
        median_us(mac_first_verify_times),
        mac_first_vote_len,
        mac_first_vote_len as f64 / 1024.0,
    );
    if let Some(hwm) = read_vm_hwm_kb() {
        println!("\nPeak RSS (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
