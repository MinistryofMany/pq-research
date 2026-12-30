pub mod configs;
pub mod keccak_shake;
pub mod mldsa_air;
pub mod mldsa_ref;
pub mod protocol;

#[cfg(test)]
mod tests {
    use crate::protocol::{
        CommitVoteEdit, CommitVoteError, CommitVoterClient, FreedInkCommitVerifier, MlDsaVariant,
        SignetCommitIssuer, VoteChoice,
    };

    #[test]
    fn mldsa44_commit_zk_prove_verify_and_edit_lifecycle() {
        let mut signet = SignetCommitIssuer::new_from_seed(MlDsaVariant::MlDsa44, &[0x11u8; 32]);
        let wrong_signet = SignetCommitIssuer::new_from_seed(MlDsaVariant::MlDsa44, &[0x99u8; 32]);
        let mut freedink =
            FreedInkCommitVerifier::new(MlDsaVariant::MlDsa44, signet.public_key_bytes());
        let mut wrong_verifier =
            FreedInkCommitVerifier::new(MlDsaVariant::MlDsa44, wrong_signet.public_key_bytes());

        let group_id = "blog-main";
        let version_a = "post-44-v1";
        let version_b = "post-44-v2";

        let mut voter = CommitVoterClient::generate(version_a, &[0x22u8; 32], [0x33u8; 32]);
        let sig = signet
            .sign_blinded_commitment(group_id, "alice", version_a, &voter.commitment)
            .expect("sign blinded commitment");

        // Quota double-issuance MUST be rejected
        assert_eq!(
            signet
                .sign_blinded_commitment(group_id, "alice", version_a, &[0x44u8; 32])
                .unwrap_err(),
            CommitVoteError::QuotaExceeded
        );

        voter.store_signet_signature(sig);
        let breakdown = voter
            .build_first_vote(
                MlDsaVariant::MlDsa44,
                signet.public_key_bytes(),
                VoteChoice::Approve,
                101,
            )
            .expect("build ML-DSA-44 ZK vote proof");
        assert_eq!(breakdown.keccak_summary.num_permutations, 11);

        // Wrong Signet public key MUST reject algebraic proof!
        assert_eq!(
            wrong_verifier
                .submit_first_vote(version_a, &breakdown.submission)
                .unwrap_err(),
            CommitVoteError::AlgebraicProofInvalid
        );

        // Wrong version_id rejected
        assert_eq!(
            freedink
                .submit_first_vote(version_b, &breakdown.submission)
                .unwrap_err(),
            CommitVoteError::WrongVersionScope
        );

        // Tampered algebraic proof rejected
        let mut bad_alg = breakdown.submission.clone();
        let mid = bad_alg.alg_proof_bytes.len() / 2;
        bad_alg.alg_proof_bytes[mid] ^= 0x01;
        assert_eq!(
            freedink.submit_first_vote(version_a, &bad_alg).unwrap_err(),
            CommitVoteError::AlgebraicProofInvalid
        );

        // Tampered Keccak proof rejected
        let mut bad_k = breakdown.submission.clone();
        let mid_k = bad_k.keccak_proof_bytes.len() / 2;
        bad_k.keccak_proof_bytes[mid_k] ^= 0x01;
        assert_eq!(
            freedink.submit_first_vote(version_a, &bad_k).unwrap_err(),
            CommitVoteError::KeccakProofInvalid
        );

        // Valid first vote accepted offline
        freedink
            .submit_first_vote(version_a, &breakdown.submission)
            .expect("valid ML-DSA-44 ZK proof must verify");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (1, 0, 0));

        // Double redemption rejected
        assert_eq!(
            freedink
                .submit_first_vote(version_a, &breakdown.submission)
                .unwrap_err(),
            CommitVoteError::DuplicateVote
        );

        // Vote edit (zero ZK!) updates tally without double-counting
        let edit = voter.build_vote_edit(VoteChoice::Reject).unwrap();
        freedink
            .submit_vote_edit(version_a, &edit)
            .expect("valid vote edit succeeds");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (0, 1, 0));

        // Replayed seq rejected
        assert_eq!(
            freedink.submit_vote_edit(version_a, &edit).unwrap_err(),
            CommitVoteError::StaleEditSequence
        );

        // Wrong-key attacker edit rejected
        let mut attacker = CommitVoterClient::generate(version_a, &[0x77u8; 32], [0x88u8; 32]);
        let atk_edit = attacker
            .build_vote_edit_with_seq(version_a, VoteChoice::Approve, 3)
            .unwrap();
        let forged = CommitVoteEdit {
            version_id: version_a.to_string(),
            nullifier: voter.nullifier,
            new_vote: VoteChoice::Approve,
            edit_seq: 3,
            vote_sig: atk_edit.vote_sig,
        };
        assert_eq!(
            freedink.submit_vote_edit(version_a, &forged).unwrap_err(),
            CommitVoteError::InvalidVoteSignature
        );
        assert_eq!(freedink.tally(version_a), (0, 1, 0));
    }

    #[test]
    fn mldsa65_commit_zk_prove_and_verify() {
        let mut signet = SignetCommitIssuer::new_from_seed(MlDsaVariant::MlDsa65, &[0x55u8; 32]);
        let mut freedink =
            FreedInkCommitVerifier::new(MlDsaVariant::MlDsa65, signet.public_key_bytes());
        let mut voter = CommitVoterClient::generate("post-65-v1", &[0x66u8; 32], [0x77u8; 32]);
        let sig = signet
            .sign_blinded_commitment("blog-main", "bob", "post-65-v1", &voter.commitment)
            .expect("ML-DSA-65 sign");
        voter.store_signet_signature(sig);

        let breakdown = voter
            .build_first_vote(
                MlDsaVariant::MlDsa65,
                signet.public_key_bytes(),
                VoteChoice::Approve,
                202,
            )
            .expect("ML-DSA-65 ZK prove");
        assert_eq!(breakdown.keccak_summary.num_permutations, 11);

        freedink
            .submit_first_vote("post-65-v1", &breakdown.submission)
            .expect("ML-DSA-65 ZK verify");
        assert_eq!(freedink.tally("post-65-v1"), (1, 0, 0));
    }
}
