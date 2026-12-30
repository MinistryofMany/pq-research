pub mod configs;
pub mod protocol;
pub mod vote_air;

#[cfg(test)]
mod tests {
    use crate::protocol::{
        FreedInkVerifier, PcsMode, ProtocolError, SignetIssuer, VoteChoice, VoteEditSubmission,
        VoterEphemeralState,
    };

    #[test]
    fn quota_enforcement_first_vote_edit_and_adversarial_rejections() {
        let mut signet = SignetIssuer::new_from_seed(&[0x11u8; 32]);
        let mut freedink = FreedInkVerifier::new(signet.public_key_bytes(), PcsMode::Blake3)
            .expect("init FreedInk verifier");

        let group_id = "blog-ministry-main";
        let version_a = "post-42-v1";
        let version_b = "post-42-v2";

        // Voter 1 enrolls for version A
        let mut voter1 = VoterEphemeralState::generate(version_a, &[0x22u8; 32], &[0x33u8; 32]);
        let (ckpt1, idx1) = signet
            .issue_leaf(group_id, "alice", version_a, voter1.leaf_commitment)
            .expect("first issuance succeeds");
        assert_eq!(idx1, 0);

        // Quota double-issuance for same (group, participant, version) MUST be rejected
        let voter1_dup = VoterEphemeralState::generate(version_a, &[0x24u8; 32], &[0x34u8; 32]);
        assert_eq!(
            signet
                .issue_leaf(group_id, "alice", version_a, voter1_dup.leaf_commitment)
                .unwrap_err(),
            ProtocolError::QuotaExceeded
        );

        // Same participant in a different version succeeds independently
        let voter1_v2 = VoterEphemeralState::generate(version_b, &[0x25u8; 32], &[0x35u8; 32]);
        assert!(signet
            .issue_leaf(group_id, "alice", version_b, voter1_v2.leaf_commitment)
            .is_ok());

        // Voter 2 also enrolls for version A to form a multi-voter anonymity cohort
        let mut voter2 = VoterEphemeralState::generate(version_a, &[0x44u8; 32], &[0x55u8; 32]);
        let (ckpt2, idx2) = signet
            .issue_leaf(group_id, "bob", version_a, voter2.leaf_commitment)
            .expect("second voter issuance succeeds");
        assert_eq!(idx2, 1);
        assert_eq!(ckpt2.tree_size, 2);

        // Voter 1 downloads full public leaf list for version A and submits first vote (Approve)
        let leaves_a = signet.public_leaves(group_id, version_a);
        let first_vote_1 = voter1
            .build_first_vote(
                ckpt2.clone(),
                &leaves_a,
                idx1,
                VoteChoice::Approve,
                PcsMode::Blake3,
                1001,
            )
            .expect("build first vote proof");

        // Wrong version_id on first vote MUST be rejected
        assert!(freedink
            .submit_first_vote(version_b, &first_vote_1)
            .is_err());

        // Tampered ZK proof byte MUST be rejected
        let mut tampered_first = first_vote_1.clone();
        let mid = tampered_first.zk_proof_bytes.len() / 2;
        tampered_first.zk_proof_bytes[mid] ^= 0x01;
        assert_eq!(
            freedink
                .submit_first_vote(version_a, &tampered_first)
                .unwrap_err(),
            ProtocolError::InvalidZkProof
        );

        // Valid first vote verifies offline at FreedInk
        freedink
            .submit_first_vote(version_a, &first_vote_1)
            .expect("valid first vote must verify");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (1, 0, 0));

        // Re-submitting first vote even against an earlier/later checkpoint is rejected (root-independent nullifier!)
        let voter1_re_attempt = voter1
            .build_first_vote(
                ckpt1,
                &leaves_a[..1],
                idx1,
                VoteChoice::Reject,
                PcsMode::Blake3,
                1002,
            )
            .expect("build second proof for same leaf");
        assert_eq!(
            freedink
                .submit_first_vote(version_a, &voter1_re_attempt)
                .unwrap_err(),
            ProtocolError::DuplicateVote
        );

        // Voter 1 edits vote from Approve -> Reject with incremented edit_seq = 2 (ZERO ZK!)
        let edit_valid = voter1
            .build_vote_edit(VoteChoice::Reject)
            .expect("sign edit");
        assert_eq!(edit_valid.edit_seq, 2);
        freedink
            .submit_vote_edit(version_a, &edit_valid)
            .expect("valid vote edit must succeed");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (0, 1, 0));

        // Replayed edit_seq (2 again, or stale 1) MUST be rejected
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &edit_valid)
                .unwrap_err(),
            ProtocolError::StaleEditSequence
        );
        let stale_edit = voter1
            .build_vote_edit_with_seq(version_a, VoteChoice::Approve, 1)
            .expect("sign stale edit");
        assert_eq!(
            freedink.submit_vote_edit(version_a, &stale_edit).unwrap_err(),
            ProtocolError::StaleEditSequence
        );

        // Forged signature (flipped byte) MUST be rejected
        let mut forged_edit = voter1
            .build_vote_edit(VoteChoice::Approve)
            .expect("sign seq 3");
        forged_edit.vote_sig[10] ^= 0x80;
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &forged_edit)
                .unwrap_err(),
            ProtocolError::InvalidVoteSignature
        );

        // Wrong-key edit (attacker / log-leaker knows voter1's nullifier but signs with voter2's key) MUST be rejected
        let attacker_signed = voter2
            .build_vote_edit_with_seq(version_a, VoteChoice::Approve, 4)
            .expect("attacker signs with wrong key");
        let wrong_key_edit = VoteEditSubmission {
            version_id: version_a.to_string(),
            nullifier: edit_valid.nullifier,
            new_vote: VoteChoice::Approve,
            edit_seq: 4,
            vote_sig: attacker_signed.vote_sig,
        };
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &wrong_key_edit)
                .unwrap_err(),
            ProtocolError::InvalidVoteSignature
        );

        // Wrong version_id on edit MUST be rejected
        let wrong_ver_edit = voter1
            .build_vote_edit_with_seq(version_b, VoteChoice::Abstain, 5)
            .expect("sign wrong version");
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &wrong_ver_edit)
                .unwrap_err(),
            ProtocolError::UnknownBallot
        );
        assert_eq!(
            freedink
                .submit_vote_edit(version_b, &wrong_ver_edit)
                .unwrap_err(),
            ProtocolError::UnknownBallot
        );

        // Tally remained Reject (0, 1, 0) throughout all rejected attacks
        assert_eq!(freedink.tally(version_a), (0, 1, 0));
        assert_eq!(freedink.ballot_count(version_a), 1);
    }

    #[test]
    fn poseidon2_pcs_variant_verifies_end_to_end() {
        let mut signet = SignetIssuer::new_from_seed(&[0x77u8; 32]);
        let mut freedink = FreedInkVerifier::new(signet.public_key_bytes(), PcsMode::Poseidon2)
            .expect("init verifier");
        let mut voter = VoterEphemeralState::generate("post-99-v1", &[0x88u8; 32], &[0x99u8; 32]);
        let (ckpt, idx) = signet
            .issue_leaf("blog-2", "carol", "post-99-v1", voter.leaf_commitment)
            .expect("issue");
        let leaves = signet.public_leaves("blog-2", "post-99-v1");
        let first = voter
            .build_first_vote(
                ckpt,
                &leaves,
                idx,
                VoteChoice::Approve,
                PcsMode::Poseidon2,
                2026,
            )
            .expect("prove p2");
        freedink
            .submit_first_vote("post-99-v1", &first)
            .expect("verify p2");
        let edit = voter.build_vote_edit(VoteChoice::Abstain).expect("edit");
        freedink
            .submit_vote_edit("post-99-v1", &edit)
            .expect("verify edit");
        assert_eq!(freedink.tally("post-99-v1"), (0, 0, 1));
    }
}
