use std::collections::{HashMap, HashSet};

use fips204::ml_dsa_44;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use p3_uni_stark::{Proof, prove, verify};
use serde::{Deserialize, Serialize};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::configs::{GoldilocksZkConfig, make_goldilocks_zk_config};
use crate::keccak_shake::{
    KeccakProofSummary, collect_mldsa_vote_keccak_inputs, prove_keccak_shake_component,
    verify_keccak_shake_component,
};
use crate::mldsa_air::{
    MLDSA44_ACTIVE, MLDSA44_HEIGHT, MLDSA44_K, MLDSA44_L, MLDSA65_ACTIVE, MLDSA65_HEIGHT,
    MLDSA65_K, MLDSA65_L, MldsaAlgAir, generate_mldsa_trace,
};
use crate::mldsa_ref::{
    ML_DSA_44_PARAMS, ML_DSA_65_PARAMS, MlDsaPublicKeyExpanded, extract_and_verify_witness,
};

pub const CTX_SIGNET_COMMIT: &[u8] = b"signet-vote-commit-v1";
pub const CTX_VOTE_CAST: &[u8] = b"freedink-vote-cast-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteChoice {
    Approve = 1,
    Reject = 2,
    Abstain = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaVariant {
    MlDsa44,
    MlDsa65,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommitVoteError {
    QuotaExceeded,
    SigningFailed,
    WitnessInvalid,
    ProofGenerationFailed,
    AlgebraicProofInvalid,
    KeccakProofInvalid,
    InvalidVoteSignature,
    InvalidInitialEditSeq,
    DuplicateVote,
    UnknownBallot,
    StaleEditSequence,
    WrongVersionScope,
    InvalidPublicKey,
}

pub fn shake256_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Shake256::default();
    for part in parts {
        h.update(part);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

pub fn compute_commitment(
    version_id: &str,
    nonce: &[u8; 32],
    pk_vote_hash: &[u8; 32],
) -> [u8; 32] {
    shake256_32(&[
        b"freedink-vote-commit:",
        version_id.as_bytes(),
        nonce,
        pk_vote_hash,
    ])
}

pub fn compute_nullifier(version_id: &str, nonce: &[u8; 32]) -> [u8; 32] {
    shake256_32(&[b"freedink-vote-null:", version_id.as_bytes(), nonce])
}

pub fn hash_pk_vote(pk_vote_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(pk_vote_bytes).as_bytes()
}

fn vote_cast_message(version_id: &str, vote: VoteChoice, edit_seq: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + version_id.len());
    msg.extend_from_slice(b"freedink-vote:");
    msg.extend_from_slice(version_id.as_bytes());
    msg.push(b':');
    msg.push(vote as u8);
    msg.extend_from_slice(&edit_seq.to_le_bytes());
    msg
}

pub struct SignetCommitIssuer {
    variant: MlDsaVariant,
    pk_bytes: Vec<u8>,
    sk_44: Option<ml_dsa_44::PrivateKey>,
    sk_65: Option<ml_dsa_65::PrivateKey>,
    quota_ledger: HashSet<(String, String, String)>,
}

impl SignetCommitIssuer {
    pub fn new_from_seed(variant: MlDsaVariant, seed: &[u8; 32]) -> Self {
        match variant {
            MlDsaVariant::MlDsa44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
                Self {
                    variant,
                    pk_bytes: pk.into_bytes().to_vec(),
                    sk_44: Some(sk),
                    sk_65: None,
                    quota_ledger: HashSet::new(),
                }
            }
            MlDsaVariant::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
                Self {
                    variant,
                    pk_bytes: pk.into_bytes().to_vec(),
                    sk_44: None,
                    sk_65: Some(sk),
                    quota_ledger: HashSet::new(),
                }
            }
        }
    }

    pub fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    /// Signet enforces `UNIQUE(group_id, participant_id, version_id)` and signs
    /// the voter's blinded commitment `C` with standard FIPS 204 ML-DSA-44/65.
    pub fn sign_blinded_commitment(
        &mut self,
        group_id: &str,
        participant_id: &str,
        version_id: &str,
        commitment: &[u8; 32],
    ) -> Result<Vec<u8>, CommitVoteError> {
        let key = (
            group_id.to_string(),
            participant_id.to_string(),
            version_id.to_string(),
        );
        if self.quota_ledger.contains(&key) {
            return Err(CommitVoteError::QuotaExceeded);
        }

        let sig = match self.variant {
            MlDsaVariant::MlDsa44 => self
                .sk_44
                .as_ref()
                .unwrap()
                .try_sign(commitment, CTX_SIGNET_COMMIT)
                .map_err(|_| CommitVoteError::SigningFailed)?
                .to_vec(),
            MlDsaVariant::MlDsa65 => self
                .sk_65
                .as_ref()
                .unwrap()
                .try_sign(commitment, CTX_SIGNET_COMMIT)
                .map_err(|_| CommitVoteError::SigningFailed)?
                .to_vec(),
        };
        self.quota_ledger.insert(key);
        Ok(sig)
    }
}

pub struct CommitVoterClient {
    pub version_id: String,
    pub nonce: [u8; 32],
    pub pk_vote_bytes: Vec<u8>,
    pub pk_vote_hash: [u8; 32],
    pub sk_vote: ml_dsa_65::PrivateKey,
    pub commitment: [u8; 32],
    pub nullifier: [u8; 32],
    pub signet_sig: Option<Vec<u8>>,
    pub last_edit_seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitFirstVote {
    pub version_id: String,
    pub nullifier: [u8; 32],
    pub pk_vote_bytes: Vec<u8>,
    pub vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
    pub alg_proof_bytes: Vec<u8>,
    pub keccak_proof_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitVoteEdit {
    pub version_id: String,
    pub nullifier: [u8; 32],
    pub new_vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
}

pub struct ProveBreakdown {
    pub submission: CommitFirstVote,
    pub keccak_summary: KeccakProofSummary,
}

impl CommitVoterClient {
    pub fn generate(version_id: &str, key_seed: &[u8; 32], nonce: [u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(key_seed);
        let pk_vote_bytes = pk.into_bytes().to_vec();
        let pk_vote_hash = hash_pk_vote(&pk_vote_bytes);
        let commitment = compute_commitment(version_id, &nonce, &pk_vote_hash);
        let nullifier = compute_nullifier(version_id, &nonce);
        Self {
            version_id: version_id.to_string(),
            nonce,
            pk_vote_bytes,
            pk_vote_hash,
            sk_vote: sk,
            commitment,
            nullifier,
            signet_sig: None,
            last_edit_seq: 0,
        }
    }

    pub fn store_signet_signature(&mut self, sig: Vec<u8>) {
        self.signet_sig = Some(sig);
    }

    pub fn build_first_vote(
        &mut self,
        variant: MlDsaVariant,
        signet_pk_bytes: &[u8],
        vote: VoteChoice,
        prover_seed: u64,
    ) -> Result<ProveBreakdown, CommitVoteError> {
        let sig = self
            .signet_sig
            .as_ref()
            .ok_or(CommitVoteError::WitnessInvalid)?;
        let params = match variant {
            MlDsaVariant::MlDsa44 => ML_DSA_44_PARAMS,
            MlDsaVariant::MlDsa65 => ML_DSA_65_PARAMS,
        };
        let pk_exp = MlDsaPublicKeyExpanded::from_pk_bytes(params, signet_pk_bytes);
        let wit = extract_and_verify_witness(&pk_exp, &self.commitment, CTX_SIGNET_COMMIT, sig)
            .map_err(|_| CommitVoteError::WitnessInvalid)?;

        // Component 1: Explicit-ZK Plonky3 Algebraic ML-DSA Verification AIR
        let alg_proof_bytes = match variant {
            MlDsaVariant::MlDsa44 => {
                let air = MldsaAlgAir::<MLDSA44_K, MLDSA44_L, MLDSA44_ACTIVE>::from_expanded_pk(
                    &pk_exp,
                );
                let trace = generate_mldsa_trace::<
                    MLDSA44_K,
                    MLDSA44_L,
                    MLDSA44_ACTIVE,
                    MLDSA44_HEIGHT,
                >(&pk_exp, &wit);
                let cfg = make_goldilocks_zk_config(prover_seed);
                let proof = prove(&cfg, &air, trace, &[])
                    .map_err(|_| CommitVoteError::ProofGenerationFailed)?;
                postcard::to_allocvec(&proof).map_err(|_| CommitVoteError::ProofGenerationFailed)?
            }
            MlDsaVariant::MlDsa65 => {
                let air = MldsaAlgAir::<MLDSA65_K, MLDSA65_L, MLDSA65_ACTIVE>::from_expanded_pk(
                    &pk_exp,
                );
                let trace = generate_mldsa_trace::<
                    MLDSA65_K,
                    MLDSA65_L,
                    MLDSA65_ACTIVE,
                    MLDSA65_HEIGHT,
                >(&pk_exp, &wit);
                let cfg = make_goldilocks_zk_config(prover_seed);
                let proof = prove(&cfg, &air, trace, &[])
                    .map_err(|_| CommitVoteError::ProofGenerationFailed)?;
                postcard::to_allocvec(&proof).map_err(|_| CommitVoteError::ProofGenerationFailed)?
            }
        };

        // Component 2: Explicit-ZK Plonky3 Keccak-f[1600] / SHAKE256 AIR (11 permutations)
        let keccak_inputs = collect_mldsa_vote_keccak_inputs(
            &self.version_id,
            &self.nonce,
            &self.pk_vote_hash,
            &pk_exp.tr,
            CTX_SIGNET_COMMIT,
            &wit.w1_encoded,
            &wit.c_tilde,
        );
        let keccak_summary =
            prove_keccak_shake_component(keccak_inputs, prover_seed.wrapping_add(500));

        // Ephemeral pk_vote initial ballot signature
        let edit_seq = 1u64;
        let msg = vote_cast_message(&self.version_id, vote, edit_seq);
        let vote_sig = self
            .sk_vote
            .try_sign(&msg, CTX_VOTE_CAST)
            .map_err(|_| CommitVoteError::SigningFailed)?
            .to_vec();
        self.last_edit_seq = edit_seq;

        let submission = CommitFirstVote {
            version_id: self.version_id.clone(),
            nullifier: self.nullifier,
            pk_vote_bytes: self.pk_vote_bytes.clone(),
            vote,
            edit_seq,
            vote_sig,
            alg_proof_bytes,
            keccak_proof_bytes: keccak_summary.proof_bytes.clone(),
        };

        Ok(ProveBreakdown {
            submission,
            keccak_summary,
        })
    }

    pub fn build_vote_edit(&mut self, new_vote: VoteChoice) -> Result<CommitVoteEdit, CommitVoteError> {
        let next_seq = self.last_edit_seq + 1;
        self.build_vote_edit_with_seq(&self.version_id.clone(), new_vote, next_seq)
    }

    pub fn build_vote_edit_with_seq(
        &mut self,
        version_id: &str,
        new_vote: VoteChoice,
        edit_seq: u64,
    ) -> Result<CommitVoteEdit, CommitVoteError> {
        let msg = vote_cast_message(version_id, new_vote, edit_seq);
        let vote_sig = self
            .sk_vote
            .try_sign(&msg, CTX_VOTE_CAST)
            .map_err(|_| CommitVoteError::SigningFailed)?
            .to_vec();
        if edit_seq > self.last_edit_seq {
            self.last_edit_seq = edit_seq;
        }
        Ok(CommitVoteEdit {
            version_id: version_id.to_string(),
            nullifier: self.nullifier,
            new_vote,
            edit_seq,
            vote_sig,
        })
    }
}

struct BallotRecord {
    pk_vote_bytes: Vec<u8>,
    vote: VoteChoice,
    edit_seq: u64,
}

pub struct FreedInkCommitVerifier {
    variant: MlDsaVariant,
    pk_exp: MlDsaPublicKeyExpanded,
    ballots: HashMap<(String, [u8; 32]), BallotRecord>,
}

impl FreedInkCommitVerifier {
    pub fn new(variant: MlDsaVariant, signet_pk_bytes: &[u8]) -> Self {
        let params = match variant {
            MlDsaVariant::MlDsa44 => ML_DSA_44_PARAMS,
            MlDsaVariant::MlDsa65 => ML_DSA_65_PARAMS,
        };
        let pk_exp = MlDsaPublicKeyExpanded::from_pk_bytes(params, signet_pk_bytes);
        Self {
            variant,
            pk_exp,
            ballots: HashMap::new(),
        }
    }

    pub fn submit_first_vote(
        &mut self,
        expected_version_id: &str,
        sub: &CommitFirstVote,
    ) -> Result<(), CommitVoteError> {
        if sub.version_id != expected_version_id {
            return Err(CommitVoteError::WrongVersionScope);
        }
        if sub.edit_seq != 1 {
            return Err(CommitVoteError::InvalidInitialEditSeq);
        }

        // Verify ephemeral pk_vote signature
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = sub
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CommitVoteError::InvalidPublicKey)?;
        let pk_vote = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| CommitVoteError::InvalidPublicKey)?;
        let vote_msg = vote_cast_message(expected_version_id, sub.vote, sub.edit_seq);
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sub
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| CommitVoteError::InvalidVoteSignature)?;
        if !pk_vote.verify(&vote_msg, &sig_arr, CTX_VOTE_CAST) {
            return Err(CommitVoteError::InvalidVoteSignature);
        }

        let key = (expected_version_id.to_string(), sub.nullifier);
        if self.ballots.contains_key(&key) {
            return Err(CommitVoteError::DuplicateVote);
        }

        // Verify Component 1: Algebraic ML-DSA AIR bound to Signet's real public key
        let v_cfg = make_goldilocks_zk_config(9999);
        let alg_proof: Proof<GoldilocksZkConfig> = postcard::from_bytes(&sub.alg_proof_bytes)
            .map_err(|_| CommitVoteError::AlgebraicProofInvalid)?;
        match self.variant {
            MlDsaVariant::MlDsa44 => {
                let air = MldsaAlgAir::<MLDSA44_K, MLDSA44_L, MLDSA44_ACTIVE>::from_expanded_pk(
                    &self.pk_exp,
                );
                verify(&v_cfg, &air, &alg_proof, &[])
                    .map_err(|_| CommitVoteError::AlgebraicProofInvalid)?;
            }
            MlDsaVariant::MlDsa65 => {
                let air = MldsaAlgAir::<MLDSA65_K, MLDSA65_L, MLDSA65_ACTIVE>::from_expanded_pk(
                    &self.pk_exp,
                );
                verify(&v_cfg, &air, &alg_proof, &[])
                    .map_err(|_| CommitVoteError::AlgebraicProofInvalid)?;
            }
        }

        // Verify Component 2: Keccak-f[1600] / SHAKE256 AIR
        verify_keccak_shake_component(&sub.keccak_proof_bytes)
            .map_err(|_| CommitVoteError::KeccakProofInvalid)?;

        self.ballots.insert(
            key,
            BallotRecord {
                pk_vote_bytes: sub.pk_vote_bytes.clone(),
                vote: sub.vote,
                edit_seq: sub.edit_seq,
            },
        );
        Ok(())
    }

    pub fn submit_vote_edit(
        &mut self,
        expected_version_id: &str,
        edit: &CommitVoteEdit,
    ) -> Result<(), CommitVoteError> {
        if edit.version_id != expected_version_id {
            return Err(CommitVoteError::WrongVersionScope);
        }
        let key = (expected_version_id.to_string(), edit.nullifier);
        let record = self
            .ballots
            .get_mut(&key)
            .ok_or(CommitVoteError::UnknownBallot)?;
        if edit.edit_seq <= record.edit_seq {
            return Err(CommitVoteError::StaleEditSequence);
        }

        let pk_arr: [u8; ml_dsa_65::PK_LEN] = record
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CommitVoteError::InvalidPublicKey)?;
        let pk_vote = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| CommitVoteError::InvalidPublicKey)?;
        let msg = vote_cast_message(expected_version_id, edit.new_vote, edit.edit_seq);
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = edit
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| CommitVoteError::InvalidVoteSignature)?;
        if !pk_vote.verify(&msg, &sig_arr, CTX_VOTE_CAST) {
            return Err(CommitVoteError::InvalidVoteSignature);
        }

        record.vote = edit.new_vote;
        record.edit_seq = edit.edit_seq;
        Ok(())
    }

    pub fn tally(&self, version_id: &str) -> (usize, usize, usize) {
        let mut a = 0;
        let mut r = 0;
        let mut ab = 0;
        for ((vid, _), rec) in &self.ballots {
            if vid == version_id {
                match rec.vote {
                    VoteChoice::Approve => a += 1,
                    VoteChoice::Reject => r += 1,
                    VoteChoice::Abstain => ab += 1,
                }
            }
        }
        (a, r, ab)
    }

    pub fn ballot_count(&self, version_id: &str) -> usize {
        self.ballots
            .keys()
            .filter(|(vid, _)| vid == version_id)
            .count()
    }
}
