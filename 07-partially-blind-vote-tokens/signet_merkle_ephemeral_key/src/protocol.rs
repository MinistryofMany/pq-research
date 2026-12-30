use std::collections::{HashMap, HashSet};

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::{Proof, prove, verify};
use serde::{Deserialize, Serialize};

use crate::configs::{
    Blake3ZkConfig, Poseidon2ZkConfig, make_blake3_zk_config, make_poseidon2_zk_config,
};
use crate::vote_air::{
    DIGEST_ELEMS, Digest, MERKLE_DEPTH, VoteMembershipAir, VoteMembershipWitness, bytes_to_digest,
    digest_from_u32_array, digest_to_u32_array, generate_vote_trace, hash_merkle_node,
    hash_vote_inner, hash_vote_leaf, hash_vote_nullifier, public_values_from_digests, scope_digest,
};

pub const ML_DSA_65_CTX_CHECKPOINT: &[u8] = b"signet-vote-checkpoint-v1";
pub const ML_DSA_65_CTX_VOTE: &[u8] = b"freedink-vote-cast-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteChoice {
    Approve = 1,
    Reject = 2,
    Abstain = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcsMode {
    Blake3,
    Poseidon2,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtocolError {
    QuotaExceeded,
    TreeFull,
    InvalidCheckpointSignature,
    InvalidPkHash,
    InvalidInitialEditSeq,
    InvalidVoteSignature,
    InvalidZkProof,
    DuplicateVote,
    UnknownBallot,
    StaleEditSequence,
    InvalidPublicKeyBytes,
    SerializationError,
}

pub struct MerkleTree20 {
    zero_hashes: [Digest; MERKLE_DEPTH + 1],
    leaves: Vec<Digest>,
    filled_subtrees: [Digest; MERKLE_DEPTH],
    current_root: Digest,
}

impl Default for MerkleTree20 {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree20 {
    pub fn new() -> Self {
        let mut zero_hashes = [[BabyBear::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH + 1];
        zero_hashes[0] = bytes_to_digest(b"freedink-merkle-empty-leaf-v1");
        for lvl in 0..MERKLE_DEPTH {
            zero_hashes[lvl + 1] = hash_merkle_node(&zero_hashes[lvl], &zero_hashes[lvl]);
        }
        let filled_subtrees: [Digest; MERKLE_DEPTH] =
            core::array::from_fn(|i| zero_hashes[i]);
        let current_root = zero_hashes[MERKLE_DEPTH];
        Self {
            zero_hashes,
            leaves: Vec::new(),
            filled_subtrees,
            current_root,
        }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn root(&self) -> Digest {
        self.current_root
    }

    pub fn public_leaves(&self) -> &[Digest] {
        &self.leaves
    }

    pub fn append(&mut self, leaf: Digest) -> Result<u64, ProtocolError> {
        let index = self.leaves.len();
        if index >= (1usize << MERKLE_DEPTH) {
            return Err(ProtocolError::TreeFull);
        }
        self.leaves.push(leaf);

        let mut cur = leaf;
        let mut idx = index;
        for lvl in 0..MERKLE_DEPTH {
            if idx % 2 == 0 {
                self.filled_subtrees[lvl] = cur;
                cur = hash_merkle_node(&cur, &self.zero_hashes[lvl]);
            } else {
                cur = hash_merkle_node(&self.filled_subtrees[lvl], &cur);
            }
            idx /= 2;
        }
        self.current_root = cur;
        Ok(index as u64)
    }

    /// Computes a Merkle authentication path locally from the full public leaf array
    /// (zero witness-fetch linkability: the client downloads the whole leaf array).
    pub fn compute_path_from_leaves(
        leaves: &[Digest],
        leaf_index: u64,
    ) -> ([Digest; MERKLE_DEPTH], Digest) {
        let mut zero_hashes = [[BabyBear::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH + 1];
        zero_hashes[0] = bytes_to_digest(b"freedink-merkle-empty-leaf-v1");
        for lvl in 0..MERKLE_DEPTH {
            zero_hashes[lvl + 1] = hash_merkle_node(&zero_hashes[lvl], &zero_hashes[lvl]);
        }

        let mut level: Vec<Digest> = leaves.to_vec();
        let mut idx = leaf_index as usize;
        let mut siblings = [[BabyBear::ZERO; DIGEST_ELEMS]; MERKLE_DEPTH];

        for lvl in 0..MERKLE_DEPTH {
            let sib_idx = idx ^ 1;
            siblings[lvl] = if sib_idx < level.len() {
                level[sib_idx]
            } else {
                zero_hashes[lvl]
            };

            let next_len = level.len().div_ceil(2);
            let mut next_level = Vec::with_capacity(next_len);
            for pair in 0..next_len {
                let left = level[2 * pair];
                let right = if 2 * pair + 1 < level.len() {
                    level[2 * pair + 1]
                } else {
                    zero_hashes[lvl]
                };
                next_level.push(hash_merkle_node(&left, &right));
            }
            level = next_level;
            idx >>= 1;
        }

        let root = if level.is_empty() {
            zero_hashes[MERKLE_DEPTH]
        } else {
            level[0]
        };
        (siblings, root)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub group_id: String,
    pub version_id: String,
    pub tree_size: u64,
    pub root: [u32; DIGEST_ELEMS],
    pub signet_sig: Vec<u8>,
}

fn checkpoint_signing_message(
    group_id: &str,
    version_id: &str,
    tree_size: u64,
    root: &[u32; DIGEST_ELEMS],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"freedink-vote-checkpoint:v1:");
    msg.extend_from_slice(&(group_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(group_id.as_bytes());
    msg.extend_from_slice(&(version_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(version_id.as_bytes());
    msg.extend_from_slice(&tree_size.to_le_bytes());
    for elem in root {
        msg.extend_from_slice(&elem.to_le_bytes());
    }
    msg
}

fn vote_signing_message(version_id: &str, vote: VoteChoice, edit_seq: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + version_id.len());
    msg.extend_from_slice(b"freedink-vote:");
    msg.extend_from_slice(version_id.as_bytes());
    msg.push(b':');
    msg.push(vote as u8);
    msg.extend_from_slice(&edit_seq.to_le_bytes());
    msg
}

pub struct SignetIssuer {
    pk: ml_dsa_65::PublicKey,
    sk: ml_dsa_65::PrivateKey,
    quota_ledger: HashSet<(String, String, String)>,
    trees: HashMap<(String, String), MerkleTree20>,
}

impl SignetIssuer {
    pub fn new_from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            pk,
            sk,
            quota_ledger: HashSet::new(),
            trees: HashMap::new(),
        }
    }

    pub fn new_random() -> Self {
        let (pk, sk) = ml_dsa_65::KG::try_keygen().expect("ML-DSA-65 keygen");
        Self {
            pk,
            sk,
            quota_ledger: HashSet::new(),
            trees: HashMap::new(),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; ml_dsa_65::PK_LEN] {
        self.pk.clone().into_bytes()
    }

    pub fn issue_leaf(
        &mut self,
        group_id: &str,
        participant_id: &str,
        version_id: &str,
        leaf_commitment: [u32; DIGEST_ELEMS],
    ) -> Result<(SignedCheckpoint, u64), ProtocolError> {
        let quota_key = (
            group_id.to_string(),
            participant_id.to_string(),
            version_id.to_string(),
        );
        if self.quota_ledger.contains(&quota_key) {
            return Err(ProtocolError::QuotaExceeded);
        }

        let tree_key = (group_id.to_string(), version_id.to_string());
        let tree = self.trees.entry(tree_key).or_default();
        let leaf_digest = digest_from_u32_array(&leaf_commitment);
        let leaf_index = tree.append(leaf_digest)?;
        let tree_size = tree.len() as u64;
        let root_u32 = digest_to_u32_array(&tree.root());

        let msg = checkpoint_signing_message(group_id, version_id, tree_size, &root_u32);
        let sig = self
            .sk
            .try_sign(&msg, ML_DSA_65_CTX_CHECKPOINT)
            .map_err(|_| ProtocolError::InvalidCheckpointSignature)?;

        self.quota_ledger.insert(quota_key);

        Ok((
            SignedCheckpoint {
                group_id: group_id.to_string(),
                version_id: version_id.to_string(),
                tree_size,
                root: root_u32,
                signet_sig: sig.to_vec(),
            },
            leaf_index,
        ))
    }

    pub fn public_leaves(&self, group_id: &str, version_id: &str) -> Vec<Digest> {
        self.trees
            .get(&(group_id.to_string(), version_id.to_string()))
            .map(|t| t.public_leaves().to_vec())
            .unwrap_or_default()
    }
}

pub struct VoterEphemeralState {
    pub version_id: String,
    pub pk_vote_bytes: Vec<u8>,
    pub sk_vote: ml_dsa_65::PrivateKey,
    pub pk_hash: Digest,
    pub opening: Digest,
    pub leaf_commitment: [u32; DIGEST_ELEMS],
    pub nullifier: Digest,
    pub leaf_index: Option<u64>,
    pub last_edit_seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirstVoteSubmission {
    pub checkpoint: SignedCheckpoint,
    pub nullifier: [u32; DIGEST_ELEMS],
    pub pk_vote_bytes: Vec<u8>,
    pub vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
    pub zk_proof_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoteEditSubmission {
    pub version_id: String,
    pub nullifier: [u32; DIGEST_ELEMS],
    pub new_vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
}

impl VoterEphemeralState {
    pub fn generate(version_id: &str, key_seed: &[u8; 32], opening_bytes: &[u8; 32]) -> Self {
        let (pk_vote, sk_vote) = ml_dsa_65::KG::keygen_from_seed(key_seed);
        let pk_vote_bytes = pk_vote.into_bytes().to_vec();
        let pk_hash = bytes_to_digest(&pk_vote_bytes);
        let opening = bytes_to_digest(opening_bytes);
        let scope = scope_digest(version_id);
        let inner = hash_vote_inner(&pk_hash, &opening);
        let leaf = hash_vote_leaf(&pk_hash, &opening, &scope);
        let nullifier = hash_vote_nullifier(&inner, &scope);

        Self {
            version_id: version_id.to_string(),
            pk_vote_bytes,
            sk_vote,
            pk_hash,
            opening,
            leaf_commitment: digest_to_u32_array(&leaf),
            nullifier,
            leaf_index: None,
            last_edit_seq: 0,
        }
    }

    pub fn build_first_vote(
        &mut self,
        checkpoint: SignedCheckpoint,
        public_leaves: &[Digest],
        leaf_index: u64,
        vote: VoteChoice,
        pcs_mode: PcsMode,
        prover_seed: u64,
    ) -> Result<FirstVoteSubmission, ProtocolError> {
        self.leaf_index = Some(leaf_index);
        let (siblings, computed_root) =
            MerkleTree20::compute_path_from_leaves(public_leaves, leaf_index);
        let expected_root = digest_from_u32_array(&checkpoint.root);
        if computed_root != expected_root {
            return Err(ProtocolError::InvalidZkProof);
        }

        let scope = scope_digest(&self.version_id);
        let witness = VoteMembershipWitness {
            pk_hash: self.pk_hash,
            opening: self.opening,
            siblings,
            leaf_index,
            scope,
            root: computed_root,
            nullifier: self.nullifier,
        };
        let trace = generate_vote_trace(&witness);
        let pis = witness.public_values();

        let zk_proof_bytes = match pcs_mode {
            PcsMode::Blake3 => {
                let config = make_blake3_zk_config(prover_seed);
                let proof = prove(&config, &VoteMembershipAir, trace, &pis)
                    .map_err(|_| ProtocolError::InvalidZkProof)?;
                postcard::to_allocvec(&proof).map_err(|_| ProtocolError::SerializationError)?
            }
            PcsMode::Poseidon2 => {
                let config = make_poseidon2_zk_config(prover_seed);
                let proof = prove(&config, &VoteMembershipAir, trace, &pis)
                    .map_err(|_| ProtocolError::InvalidZkProof)?;
                postcard::to_allocvec(&proof).map_err(|_| ProtocolError::SerializationError)?
            }
        };

        let edit_seq = 1u64;
        let msg = vote_signing_message(&self.version_id, vote, edit_seq);
        let sig = self
            .sk_vote
            .try_sign(&msg, ML_DSA_65_CTX_VOTE)
            .map_err(|_| ProtocolError::InvalidVoteSignature)?;
        self.last_edit_seq = edit_seq;

        Ok(FirstVoteSubmission {
            checkpoint,
            nullifier: digest_to_u32_array(&self.nullifier),
            pk_vote_bytes: self.pk_vote_bytes.clone(),
            vote,
            edit_seq,
            vote_sig: sig.to_vec(),
            zk_proof_bytes,
        })
    }

    pub fn build_vote_edit(
        &mut self,
        new_vote: VoteChoice,
    ) -> Result<VoteEditSubmission, ProtocolError> {
        let next_seq = self.last_edit_seq + 1;
        self.build_vote_edit_with_seq(&self.version_id.clone(), new_vote, next_seq)
    }

    pub fn build_vote_edit_with_seq(
        &mut self,
        version_id: &str,
        new_vote: VoteChoice,
        edit_seq: u64,
    ) -> Result<VoteEditSubmission, ProtocolError> {
        let msg = vote_signing_message(version_id, new_vote, edit_seq);
        let sig = self
            .sk_vote
            .try_sign(&msg, ML_DSA_65_CTX_VOTE)
            .map_err(|_| ProtocolError::InvalidVoteSignature)?;
        if edit_seq > self.last_edit_seq {
            self.last_edit_seq = edit_seq;
        }
        Ok(VoteEditSubmission {
            version_id: version_id.to_string(),
            nullifier: digest_to_u32_array(&self.nullifier),
            new_vote,
            edit_seq,
            vote_sig: sig.to_vec(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct BallotRecord {
    pub pk_vote_bytes: Vec<u8>,
    pub vote: VoteChoice,
    pub edit_seq: u64,
}

pub struct FreedInkVerifier {
    signet_pk: ml_dsa_65::PublicKey,
    pcs_mode: PcsMode,
    ballots: HashMap<(String, [u32; DIGEST_ELEMS]), BallotRecord>,
    used_pk_hashes: HashSet<(String, [u32; DIGEST_ELEMS])>,
}

impl FreedInkVerifier {
    pub fn new(signet_pk_bytes: [u8; ml_dsa_65::PK_LEN], pcs_mode: PcsMode) -> Result<Self, ProtocolError> {
        let signet_pk = ml_dsa_65::PublicKey::try_from_bytes(signet_pk_bytes)
            .map_err(|_| ProtocolError::InvalidPublicKeyBytes)?;
        Ok(Self {
            signet_pk,
            pcs_mode,
            ballots: HashMap::new(),
            used_pk_hashes: HashSet::new(),
        })
    }

    pub fn submit_first_vote(
        &mut self,
        expected_version_id: &str,
        submission: &FirstVoteSubmission,
    ) -> Result<(), ProtocolError> {
        if submission.checkpoint.version_id != expected_version_id {
            return Err(ProtocolError::InvalidCheckpointSignature);
        }
        if submission.edit_seq != 1 {
            return Err(ProtocolError::InvalidInitialEditSeq);
        }

        // 1. Verify Signet's ML-DSA-65 signature over the Merkle checkpoint (offline!)
        let ckpt_msg = checkpoint_signing_message(
            &submission.checkpoint.group_id,
            &submission.checkpoint.version_id,
            submission.checkpoint.tree_size,
            &submission.checkpoint.root,
        );
        let ckpt_sig: [u8; ml_dsa_65::SIG_LEN] = submission
            .checkpoint
            .signet_sig
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::InvalidCheckpointSignature)?;
        if !self
            .signet_pk
            .verify(&ckpt_msg, &ckpt_sig, ML_DSA_65_CTX_CHECKPOINT)
        {
            return Err(ProtocolError::InvalidCheckpointSignature);
        }

        // 2. Parse ephemeral pk_vote and verify vote signature over (version_id, vote, 1)
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = submission
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::InvalidPublicKeyBytes)?;
        let pk_vote = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| ProtocolError::InvalidPublicKeyBytes)?;
        let vote_msg = vote_signing_message(expected_version_id, submission.vote, submission.edit_seq);
        let vote_sig: [u8; ml_dsa_65::SIG_LEN] = submission
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::InvalidVoteSignature)?;
        if !pk_vote.verify(&vote_msg, &vote_sig, ML_DSA_65_CTX_VOTE) {
            return Err(ProtocolError::InvalidVoteSignature);
        }

        // 3. Enforce root-independent uniqueness on (version_id, nullifier) and (version_id, pk_hash)
        let pk_hash = bytes_to_digest(&submission.pk_vote_bytes);
        let pk_hash_u32 = digest_to_u32_array(&pk_hash);
        let ballot_key = (expected_version_id.to_string(), submission.nullifier);
        let pk_key = (expected_version_id.to_string(), pk_hash_u32);
        if self.ballots.contains_key(&ballot_key) || self.used_pk_hashes.contains(&pk_key) {
            return Err(ProtocolError::DuplicateVote);
        }

        // 4. Verify Plonky3 PQ-ZK Merkle membership + pk_hash + scope + nullifier proof
        let root_digest = digest_from_u32_array(&submission.checkpoint.root);
        let scope = scope_digest(expected_version_id);
        let null_digest = digest_from_u32_array(&submission.nullifier);
        let pis = public_values_from_digests(&root_digest, &scope, &null_digest, &pk_hash);

        match self.pcs_mode {
            PcsMode::Blake3 => {
                let proof: Proof<Blake3ZkConfig> = postcard::from_bytes(&submission.zk_proof_bytes)
                    .map_err(|_| ProtocolError::InvalidZkProof)?;
                let v_config = make_blake3_zk_config(9999);
                verify(&v_config, &VoteMembershipAir, &proof, &pis)
                    .map_err(|_| ProtocolError::InvalidZkProof)?;
            }
            PcsMode::Poseidon2 => {
                let proof: Proof<Poseidon2ZkConfig> =
                    postcard::from_bytes(&submission.zk_proof_bytes)
                        .map_err(|_| ProtocolError::InvalidZkProof)?;
                let v_config = make_poseidon2_zk_config(9999);
                verify(&v_config, &VoteMembershipAir, &proof, &pis)
                    .map_err(|_| ProtocolError::InvalidZkProof)?;
            }
        }

        // 5. Record initial ballot certified by ephemeral pk_vote
        self.used_pk_hashes.insert(pk_key);
        self.ballots.insert(
            ballot_key,
            BallotRecord {
                pk_vote_bytes: submission.pk_vote_bytes.clone(),
                vote: submission.vote,
                edit_seq: submission.edit_seq,
            },
        );
        Ok(())
    }

    pub fn submit_vote_edit(
        &mut self,
        expected_version_id: &str,
        edit: &VoteEditSubmission,
    ) -> Result<(), ProtocolError> {
        if edit.version_id != expected_version_id {
            return Err(ProtocolError::UnknownBallot);
        }
        let ballot_key = (expected_version_id.to_string(), edit.nullifier);
        let record = self
            .ballots
            .get_mut(&ballot_key)
            .ok_or(ProtocolError::UnknownBallot)?;

        if edit.edit_seq <= record.edit_seq {
            return Err(ProtocolError::StaleEditSequence);
        }

        let pk_arr: [u8; ml_dsa_65::PK_LEN] = record
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::InvalidPublicKeyBytes)?;
        let pk_vote = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| ProtocolError::InvalidPublicKeyBytes)?;
        let msg = vote_signing_message(expected_version_id, edit.new_vote, edit.edit_seq);
        let sig: [u8; ml_dsa_65::SIG_LEN] = edit
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::InvalidVoteSignature)?;
        if !pk_vote.verify(&msg, &sig, ML_DSA_65_CTX_VOTE) {
            return Err(ProtocolError::InvalidVoteSignature);
        }

        record.vote = edit.new_vote;
        record.edit_seq = edit.edit_seq;
        Ok(())
    }

    pub fn tally(&self, version_id: &str) -> (usize, usize, usize) {
        let mut approve = 0;
        let mut reject = 0;
        let mut abstain = 0;
        for ((vid, _), rec) in &self.ballots {
            if vid == version_id {
                match rec.vote {
                    VoteChoice::Approve => approve += 1,
                    VoteChoice::Reject => reject += 1,
                    VoteChoice::Abstain => abstain += 1,
                }
            }
        }
        (approve, reject, abstain)
    }

    pub fn ballot_count(&self, version_id: &str) -> usize {
        self.ballots
            .keys()
            .filter(|(vid, _)| vid == version_id)
            .count()
    }
}
