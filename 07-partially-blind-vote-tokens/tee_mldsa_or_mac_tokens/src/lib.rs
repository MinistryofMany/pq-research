use std::collections::{HashMap, HashSet};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer, Verifier};
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const CTX_ATTESTATION: &[u8] = b"signet-tee-attestation-v1";
pub const CTX_VOTE_CERT: &[u8] = b"signet-tee-vote-cert-v1";
pub const CTX_VOTE_CAST: &[u8] = b"freedink-vote-cast-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteChoice {
    Approve = 1,
    Reject = 2,
    Abstain = 3,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    InvalidAttestation,
    UntrustedEnclaveMeasurement,
    ChannelEncryptionFailed,
    ChannelDecryptionFailed,
    InvalidKemKey,
    InvalidDsaKey,
    QuotaExceeded,
    SigningFailed,
    InvalidCertificateSignature,
    InvalidMacTag,
    InvalidVoteSignature,
    InvalidInitialEditSeq,
    DuplicateRedemption,
    UnknownBallot,
    StaleEditSequence,
    WrongVersionScope,
    SerializationError,
}

fn sha256_domain(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    for p in parts {
        h.update(&(p.len() as u32).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn build_channel_aad(group_id: &str, participant_id: &str, version_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + group_id.len() + participant_id.len() + version_id.len());
    aad.extend_from_slice(b"signet-tee-aad-v1:");
    aad.extend_from_slice(&(group_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&(participant_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(participant_id.as_bytes());
    aad.extend_from_slice(&(version_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(version_id.as_bytes());
    aad
}

fn vote_cert_message(version_id: &str, token_nonce: &[u8; 32], pk_vote_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + version_id.len() + pk_vote_bytes.len());
    msg.extend_from_slice(b"freedink-vote:");
    msg.extend_from_slice(version_id.as_bytes());
    msg.push(b':');
    msg.extend_from_slice(token_nonce);
    msg.extend_from_slice(pk_vote_bytes);
    msg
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

// ============================================================================
// Simulated COSE/ML-DSA-65 Enclave Attestation Document
// (On real AWS Nitro / AMD SEV-SNP today, vendor silicon attestation is ECDSA
// P-384; here we measure a PQ ML-DSA-65 attestation envelope in-process.)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationPayload {
    pub module_id: String,
    pub timestamp_unix_ms: u64,
    pub pcr0_enclave_image: Vec<u8>,
    pub pcr1_kernel: Vec<u8>,
    pub pcr2_application: Vec<u8>,
    pub enclave_ml_kem_768_ek: Vec<u8>,
    pub signet_ml_dsa_65_pk: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationDocument {
    pub payload_bytes: Vec<u8>,
    pub root_sig: Vec<u8>,
}

impl AttestationDocument {
    pub fn verify_and_decode(
        &self,
        attestation_root_pk: &ml_dsa_65::PublicKey,
        expected_pcr0: &[u8; 48],
    ) -> Result<AttestationPayload, TokenError> {
        let sig: [u8; ml_dsa_65::SIG_LEN] = self
            .root_sig
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidAttestation)?;
        if !attestation_root_pk.verify(&self.payload_bytes, &sig, CTX_ATTESTATION) {
            return Err(TokenError::InvalidAttestation);
        }
        let payload: AttestationPayload =
            postcard::from_bytes(&self.payload_bytes).map_err(|_| TokenError::InvalidAttestation)?;
        if payload.pcr0_enclave_image.as_slice() != expected_pcr0 {
            return Err(TokenError::UntrustedEnclaveMeasurement);
        }
        Ok(payload)
    }
}

// ============================================================================
// Option 4A: Attested TEE ML-DSA-65 Blind Signing (Offline FreedInk Verify)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlindIssueRequestPlain {
    pub token_nonce: [u8; 32],
    pub pk_vote_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedIssueRequest {
    pub group_id: String,
    pub participant_id: String,
    pub version_id: String,
    pub kem_ciphertext: Vec<u8>,
    pub aead_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedIssueResponse {
    pub aead_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeFirstVote {
    pub version_id: String,
    pub token_nonce: [u8; 32],
    pub pk_vote_bytes: Vec<u8>,
    pub signet_cert_sig: Vec<u8>,
    pub vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoteEdit {
    pub version_id: String,
    pub token_nonce: [u8; 32],
    pub new_vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
}

pub struct SimulatedTeeEnclave {
    kem_dk: ml_kem_768::DecapsKey,
    signet_pk: ml_dsa_65::PublicKey,
    signet_sk: ml_dsa_65::PrivateKey,
    attestation_doc: AttestationDocument,
    quota_ledger: HashSet<(String, String, String)>,
}

impl SimulatedTeeEnclave {
    pub fn boot(
        attestation_root_sk: &ml_dsa_65::PrivateKey,
        pcr0: [u8; 48],
        kem_d: [u8; 32],
        kem_z: [u8; 32],
        signet_seed: [u8; 32],
    ) -> Self {
        let (kem_ek, kem_dk) = ml_kem_768::KG::keygen_from_seed(kem_d, kem_z);
        let (signet_pk, signet_sk) = ml_dsa_65::KG::keygen_from_seed(&signet_seed);

        let payload = AttestationPayload {
            module_id: "i-simulated-enclave-0001".to_string(),
            timestamp_unix_ms: 1_798_500_000_000,
            pcr0_enclave_image: pcr0.to_vec(),
            pcr1_kernel: vec![0x11u8; 48],
            pcr2_application: vec![0x22u8; 48],
            enclave_ml_kem_768_ek: kem_ek.into_bytes().to_vec(),
            signet_ml_dsa_65_pk: signet_pk.clone().into_bytes().to_vec(),
        };
        let payload_bytes = postcard::to_allocvec(&payload).expect("encode attestation payload");
        let root_sig = attestation_root_sk
            .try_sign(&payload_bytes, CTX_ATTESTATION)
            .expect("sign attestation")
            .to_vec();

        Self {
            kem_dk,
            signet_pk,
            signet_sk,
            attestation_doc: AttestationDocument {
                payload_bytes,
                root_sig,
            },
            quota_ledger: HashSet::new(),
        }
    }

    pub fn attestation_document(&self) -> &AttestationDocument {
        &self.attestation_doc
    }

    pub fn signet_public_key_bytes(&self) -> [u8; ml_dsa_65::PK_LEN] {
        self.signet_pk.clone().into_bytes()
    }

    pub fn issue_blind_token(
        &mut self,
        req: &EncryptedIssueRequest,
    ) -> Result<EncryptedIssueResponse, TokenError> {
        // 1. Enforce Signet 1-tuple quota BEFORE decrypting/signing
        let quota_key = (
            req.group_id.clone(),
            req.participant_id.clone(),
            req.version_id.clone(),
        );
        if self.quota_ledger.contains(&quota_key) {
            return Err(TokenError::QuotaExceeded);
        }

        // 2. Decapsulate ML-KEM-768 shared secret inside simulated enclave
        let ct_arr: [u8; ml_kem_768::CT_LEN] = req
            .kem_ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::ChannelDecryptionFailed)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| TokenError::ChannelDecryptionFailed)?;
        let ssk = self
            .kem_dk
            .try_decaps(&ct)
            .map_err(|_| TokenError::ChannelDecryptionFailed)?;
        let ssk_bytes = ssk.into_bytes();

        let req_key_bytes = sha256_domain(b"tee-req-key-v1", &[&ssk_bytes]);
        let resp_key_bytes = sha256_domain(b"tee-resp-key-v1", &[&ssk_bytes]);
        let aad = build_channel_aad(&req.group_id, &req.participant_id, &req.version_id);

        let req_cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(req_key_bytes));
        let plain_bytes = req_cipher
            .decrypt(
                &Nonce::from(req.aead_nonce),
                Payload {
                    msg: &req.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| TokenError::ChannelDecryptionFailed)?;
        let plain: BlindIssueRequestPlain =
            postcard::from_bytes(&plain_bytes).map_err(|_| TokenError::SerializationError)?;

        // Validate ephemeral ML-DSA-65 pk format
        let _pk_arr: [u8; ml_dsa_65::PK_LEN] = plain
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidDsaKey)?;

        // 3. Sign (version_id, token_nonce, pk_vote) with Signet's ML-DSA-65 key
        let cert_msg = vote_cert_message(&req.version_id, &plain.token_nonce, &plain.pk_vote_bytes);
        let cert_sig = self
            .signet_sk
            .try_sign(&cert_msg, CTX_VOTE_CERT)
            .map_err(|_| TokenError::SigningFailed)?;

        // 4. Commit quota and immediately drop plaintext token_nonce / pk_vote (zero logging)
        self.quota_ledger.insert(quota_key);

        let resp_nonce_full = sha256_domain(b"tee-resp-nonce-v1", &[&ssk_bytes, &req.aead_nonce]);
        let mut resp_nonce = [0u8; 12];
        resp_nonce.copy_from_slice(&resp_nonce_full[..12]);
        let resp_cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(resp_key_bytes));
        let ciphertext = resp_cipher
            .encrypt(
                &Nonce::from(resp_nonce),
                Payload {
                    msg: &cert_sig,
                    aad: &aad,
                },
            )
            .map_err(|_| TokenError::ChannelEncryptionFailed)?;

        Ok(EncryptedIssueResponse {
            aead_nonce: resp_nonce,
            ciphertext,
        })
    }
}

pub struct TeeVoterClient {
    pub version_id: String,
    pub token_nonce: [u8; 32],
    pub pk_vote_bytes: Vec<u8>,
    pub sk_vote: ml_dsa_65::PrivateKey,
    pub signet_cert_sig: Option<Vec<u8>>,
    pub last_edit_seq: u64,
}

impl TeeVoterClient {
    pub fn generate(version_id: &str, key_seed: &[u8; 32], token_nonce: [u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(key_seed);
        Self {
            version_id: version_id.to_string(),
            token_nonce,
            pk_vote_bytes: pk.into_bytes().to_vec(),
            sk_vote: sk,
            signet_cert_sig: None,
            last_edit_seq: 0,
        }
    }

    pub fn build_encrypted_issue_request(
        &self,
        enclave_ek_bytes: &[u8],
        group_id: &str,
        participant_id: &str,
        aead_nonce: [u8; 12],
    ) -> Result<(EncryptedIssueRequest, [u8; 32]), TokenError> {
        let ek_arr: [u8; ml_kem_768::EK_LEN] = enclave_ek_bytes
            .try_into()
            .map_err(|_| TokenError::InvalidKemKey)?;
        let ek =
            ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|_| TokenError::InvalidKemKey)?;
        let (ssk, kem_ct) = ek
            .try_encaps()
            .map_err(|_| TokenError::ChannelEncryptionFailed)?;
        let ssk_bytes = ssk.into_bytes();

        let req_key_bytes = sha256_domain(b"tee-req-key-v1", &[&ssk_bytes]);
        let aad = build_channel_aad(group_id, participant_id, &self.version_id);
        let plain = BlindIssueRequestPlain {
            token_nonce: self.token_nonce,
            pk_vote_bytes: self.pk_vote_bytes.clone(),
        };
        let plain_bytes =
            postcard::to_allocvec(&plain).map_err(|_| TokenError::SerializationError)?;

        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(req_key_bytes));
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(aead_nonce),
                Payload {
                    msg: &plain_bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| TokenError::ChannelEncryptionFailed)?;

        Ok((
            EncryptedIssueRequest {
                group_id: group_id.to_string(),
                participant_id: participant_id.to_string(),
                version_id: self.version_id.clone(),
                kem_ciphertext: kem_ct.into_bytes().to_vec(),
                aead_nonce,
                ciphertext,
            },
            ssk_bytes,
        ))
    }

    pub fn decrypt_issue_response(
        &mut self,
        ssk_bytes: &[u8; 32],
        group_id: &str,
        participant_id: &str,
        resp: &EncryptedIssueResponse,
    ) -> Result<Vec<u8>, TokenError> {
        let resp_key_bytes = sha256_domain(b"tee-resp-key-v1", &[ssk_bytes]);
        let aad = build_channel_aad(group_id, participant_id, &self.version_id);
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(resp_key_bytes));
        let cert_sig = cipher
            .decrypt(
                &Nonce::from(resp.aead_nonce),
                Payload {
                    msg: &resp.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| TokenError::ChannelDecryptionFailed)?;
        self.signet_cert_sig = Some(cert_sig.clone());
        Ok(cert_sig)
    }

    pub fn build_first_vote(&mut self, vote: VoteChoice) -> Result<TeeFirstVote, TokenError> {
        let cert_sig = self
            .signet_cert_sig
            .clone()
            .ok_or(TokenError::InvalidCertificateSignature)?;
        let edit_seq = 1u64;
        let msg = vote_cast_message(&self.version_id, vote, edit_seq);
        let vote_sig = self
            .sk_vote
            .try_sign(&msg, CTX_VOTE_CAST)
            .map_err(|_| TokenError::SigningFailed)?;
        self.last_edit_seq = edit_seq;
        Ok(TeeFirstVote {
            version_id: self.version_id.clone(),
            token_nonce: self.token_nonce,
            pk_vote_bytes: self.pk_vote_bytes.clone(),
            signet_cert_sig: cert_sig,
            vote,
            edit_seq,
            vote_sig: vote_sig.to_vec(),
        })
    }

    pub fn build_vote_edit(&mut self, new_vote: VoteChoice) -> Result<VoteEdit, TokenError> {
        let next_seq = self.last_edit_seq + 1;
        self.build_vote_edit_with_seq(&self.version_id.clone(), new_vote, next_seq)
    }

    pub fn build_vote_edit_with_seq(
        &mut self,
        version_id: &str,
        new_vote: VoteChoice,
        edit_seq: u64,
    ) -> Result<VoteEdit, TokenError> {
        let msg = vote_cast_message(version_id, new_vote, edit_seq);
        let sig = self
            .sk_vote
            .try_sign(&msg, CTX_VOTE_CAST)
            .map_err(|_| TokenError::SigningFailed)?;
        if edit_seq > self.last_edit_seq {
            self.last_edit_seq = edit_seq;
        }
        Ok(VoteEdit {
            version_id: version_id.to_string(),
            token_nonce: self.token_nonce,
            new_vote,
            edit_seq,
            vote_sig: sig.to_vec(),
        })
    }
}

#[derive(Clone, Debug)]
struct BallotRecord {
    pk_vote_bytes: Vec<u8>,
    vote: VoteChoice,
    edit_seq: u64,
}

pub struct FreedInkOfflineTeeVerifier {
    signet_pk: ml_dsa_65::PublicKey,
    ballots: HashMap<(String, [u8; 32]), BallotRecord>,
}

impl FreedInkOfflineTeeVerifier {
    pub fn new(signet_pk_bytes: [u8; ml_dsa_65::PK_LEN]) -> Result<Self, TokenError> {
        let signet_pk = ml_dsa_65::PublicKey::try_from_bytes(signet_pk_bytes)
            .map_err(|_| TokenError::InvalidDsaKey)?;
        Ok(Self {
            signet_pk,
            ballots: HashMap::new(),
        })
    }

    pub fn submit_first_vote(
        &mut self,
        expected_version_id: &str,
        sub: &TeeFirstVote,
    ) -> Result<(), TokenError> {
        if sub.version_id != expected_version_id {
            return Err(TokenError::WrongVersionScope);
        }
        if sub.edit_seq != 1 {
            return Err(TokenError::InvalidInitialEditSeq);
        }

        // Offline verification of Signet's ML-DSA-65 certificate
        let cert_msg = vote_cert_message(expected_version_id, &sub.token_nonce, &sub.pk_vote_bytes);
        let cert_sig: [u8; ml_dsa_65::SIG_LEN] = sub
            .signet_cert_sig
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidCertificateSignature)?;
        if !self.signet_pk.verify(&cert_msg, &cert_sig, CTX_VOTE_CERT) {
            return Err(TokenError::InvalidCertificateSignature);
        }

        // Verify ephemeral pk_vote signature over initial ballot
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = sub
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidDsaKey)?;
        let pk_vote =
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| TokenError::InvalidDsaKey)?;
        let vote_msg = vote_cast_message(expected_version_id, sub.vote, sub.edit_seq);
        let vote_sig: [u8; ml_dsa_65::SIG_LEN] = sub
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidVoteSignature)?;
        if !pk_vote.verify(&vote_msg, &vote_sig, CTX_VOTE_CAST) {
            return Err(TokenError::InvalidVoteSignature);
        }

        let key = (expected_version_id.to_string(), sub.token_nonce);
        if self.ballots.contains_key(&key) {
            return Err(TokenError::DuplicateRedemption);
        }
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
        edit: &VoteEdit,
    ) -> Result<(), TokenError> {
        if edit.version_id != expected_version_id {
            return Err(TokenError::WrongVersionScope);
        }
        let key = (expected_version_id.to_string(), edit.token_nonce);
        let record = self.ballots.get_mut(&key).ok_or(TokenError::UnknownBallot)?;
        if edit.edit_seq <= record.edit_seq {
            return Err(TokenError::StaleEditSequence);
        }

        let pk_arr: [u8; ml_dsa_65::PK_LEN] = record
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidDsaKey)?;
        let pk_vote =
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| TokenError::InvalidDsaKey)?;
        let msg = vote_cast_message(expected_version_id, edit.new_vote, edit.edit_seq);
        let sig: [u8; ml_dsa_65::SIG_LEN] = edit
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidVoteSignature)?;
        if !pk_vote.verify(&msg, &sig, CTX_VOTE_CAST) {
            return Err(TokenError::InvalidVoteSignature);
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
        self.ballots.keys().filter(|(vid, _)| vid == version_id).count()
    }
}

// ============================================================================
// Option 4B: Online Signet HMAC-SHA256 MAC Tokens
// (Requires Signet online at redemption; exposes redemption timing to Signet)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MacToken {
    pub version_id: String,
    pub token_nonce: [u8; 32],
    pub pk_vote_hash: [u8; 32],
    pub mac_tag: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MacFirstVote {
    pub token: MacToken,
    pub pk_vote_bytes: Vec<u8>,
    pub vote: VoteChoice,
    pub edit_seq: u64,
    pub vote_sig: Vec<u8>,
}

pub struct SignetOnlineMacService {
    mac_key: [u8; 32],
    quota_ledger: HashSet<(String, String, String)>,
}

impl SignetOnlineMacService {
    pub fn new(mac_key: [u8; 32]) -> Self {
        Self {
            mac_key,
            quota_ledger: HashSet::new(),
        }
    }

    fn compute_mac(
        &self,
        version_id: &str,
        token_nonce: &[u8; 32],
        pk_vote_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut mac = <HmacSha256 as MacKeyInit>::new_from_slice(&self.mac_key).expect("HMAC key");
        mac.update(b"freedink-mac-token-v1:");
        mac.update(&(version_id.len() as u32).to_le_bytes());
        mac.update(version_id.as_bytes());
        mac.update(token_nonce);
        mac.update(pk_vote_hash);
        mac.finalize().into_bytes().into()
    }

    pub fn issue_mac_token(
        &mut self,
        group_id: &str,
        participant_id: &str,
        version_id: &str,
        token_nonce: [u8; 32],
        pk_vote_hash: [u8; 32],
    ) -> Result<MacToken, TokenError> {
        let quota_key = (
            group_id.to_string(),
            participant_id.to_string(),
            version_id.to_string(),
        );
        if self.quota_ledger.contains(&quota_key) {
            return Err(TokenError::QuotaExceeded);
        }
        let mac_tag = self.compute_mac(version_id, &token_nonce, &pk_vote_hash);
        self.quota_ledger.insert(quota_key);
        Ok(MacToken {
            version_id: version_id.to_string(),
            token_nonce,
            pk_vote_hash,
            mac_tag,
        })
    }

    /// Online verification oracle: FreedInk must call Signet at redemption time
    /// because giving FreedInk `mac_key` would let a compromised FreedInk mint tokens.
    pub fn verify_mac_online(&self, token: &MacToken) -> bool {
        let mut mac = <HmacSha256 as MacKeyInit>::new_from_slice(&self.mac_key).expect("HMAC key");
        mac.update(b"freedink-mac-token-v1:");
        mac.update(&(token.version_id.len() as u32).to_le_bytes());
        mac.update(token.version_id.as_bytes());
        mac.update(&token.token_nonce);
        mac.update(&token.pk_vote_hash);
        mac.verify_slice(&token.mac_tag).is_ok()
    }
}

pub fn hash_pk_vote(pk_vote_bytes: &[u8]) -> [u8; 32] {
    sha256_domain(b"freedink-pk-vote-v1", &[pk_vote_bytes])
}

pub struct FreedInkOnlineMacVerifier {
    ballots: HashMap<(String, [u8; 32]), BallotRecord>,
}

impl Default for FreedInkOnlineMacVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl FreedInkOnlineMacVerifier {
    pub fn new() -> Self {
        Self {
            ballots: HashMap::new(),
        }
    }

    pub fn submit_first_vote_online(
        &mut self,
        signet_oracle: &SignetOnlineMacService,
        expected_version_id: &str,
        sub: &MacFirstVote,
    ) -> Result<(), TokenError> {
        if sub.token.version_id != expected_version_id {
            return Err(TokenError::WrongVersionScope);
        }
        if sub.edit_seq != 1 {
            return Err(TokenError::InvalidInitialEditSeq);
        }
        if hash_pk_vote(&sub.pk_vote_bytes) != sub.token.pk_vote_hash {
            return Err(TokenError::InvalidMacTag);
        }
        if !signet_oracle.verify_mac_online(&sub.token) {
            return Err(TokenError::InvalidMacTag);
        }

        let pk_arr: [u8; ml_dsa_65::PK_LEN] = sub
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidDsaKey)?;
        let pk_vote =
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| TokenError::InvalidDsaKey)?;
        let msg = vote_cast_message(expected_version_id, sub.vote, sub.edit_seq);
        let sig: [u8; ml_dsa_65::SIG_LEN] = sub
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidVoteSignature)?;
        if !pk_vote.verify(&msg, &sig, CTX_VOTE_CAST) {
            return Err(TokenError::InvalidVoteSignature);
        }

        let key = (expected_version_id.to_string(), sub.token.token_nonce);
        if self.ballots.contains_key(&key) {
            return Err(TokenError::DuplicateRedemption);
        }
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
        edit: &VoteEdit,
    ) -> Result<(), TokenError> {
        if edit.version_id != expected_version_id {
            return Err(TokenError::WrongVersionScope);
        }
        let key = (expected_version_id.to_string(), edit.token_nonce);
        let record = self.ballots.get_mut(&key).ok_or(TokenError::UnknownBallot)?;
        if edit.edit_seq <= record.edit_seq {
            return Err(TokenError::StaleEditSequence);
        }
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = record
            .pk_vote_bytes
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidDsaKey)?;
        let pk_vote =
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| TokenError::InvalidDsaKey)?;
        let msg = vote_cast_message(expected_version_id, edit.new_vote, edit.edit_seq);
        let sig: [u8; ml_dsa_65::SIG_LEN] = edit
            .vote_sig
            .as_slice()
            .try_into()
            .map_err(|_| TokenError::InvalidVoteSignature)?;
        if !pk_vote.verify(&msg, &sig, CTX_VOTE_CAST) {
            return Err(TokenError::InvalidVoteSignature);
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
        self.ballots.keys().filter(|(vid, _)| vid == version_id).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_4a_attested_tee_mldsa65_full_lifecycle_and_rejections() {
        let (att_root_pk, att_root_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x01u8; 32]);
        let expected_pcr0 = [0xAAu8; 48];
        let mut enclave = SimulatedTeeEnclave::boot(
            &att_root_sk,
            expected_pcr0,
            [0x02u8; 32],
            [0x03u8; 32],
            [0x04u8; 32],
        );

        // 1. Client verifies enclave attestation document
        let att_payload = enclave
            .attestation_document()
            .verify_and_decode(&att_root_pk, &expected_pcr0)
            .expect("valid attestation verifies");

        // Wrong PCR0 rejected
        assert_eq!(
            enclave
                .attestation_document()
                .verify_and_decode(&att_root_pk, &[0xBBu8; 48])
                .unwrap_err(),
            TokenError::UntrustedEnclaveMeasurement
        );
        // Tampered attestation payload rejected
        let mut bad_doc = enclave.attestation_document().clone();
        bad_doc.payload_bytes[5] ^= 0x01;
        assert_eq!(
            bad_doc
                .verify_and_decode(&att_root_pk, &expected_pcr0)
                .unwrap_err(),
            TokenError::InvalidAttestation
        );

        let group_id = "blog-ministry";
        let version_a = "post-77-v1";
        let version_b = "post-77-v2";

        // 2. Client encrypts (token_nonce, pk_vote) to enclave ML-KEM-768 ek
        let mut voter1 = TeeVoterClient::generate(version_a, &[0x10u8; 32], [0x20u8; 32]);
        let (enc_req, ssk) = voter1
            .build_encrypted_issue_request(
                &att_payload.enclave_ml_kem_768_ek,
                group_id,
                "alice",
                [0x30u8; 12],
            )
            .expect("encrypt issue request");

        // MITM tampering version_id in outer envelope fails AEAD AAD check
        let mut mitm_req = enc_req.clone();
        mitm_req.version_id = version_b.to_string();
        assert_eq!(
            enclave.issue_blind_token(&mitm_req).unwrap_err(),
            TokenError::ChannelDecryptionFailed
        );

        // Valid issuance succeeds
        let enc_resp = enclave
            .issue_blind_token(&enc_req)
            .expect("enclave issues blind token");
        voter1
            .decrypt_issue_response(&ssk, group_id, "alice", &enc_resp)
            .expect("decrypt cert sig");

        // Quota double-issuance rejected
        let voter1_dup = TeeVoterClient::generate(version_a, &[0x11u8; 32], [0x21u8; 32]);
        let (dup_req, _) = voter1_dup
            .build_encrypted_issue_request(
                &att_payload.enclave_ml_kem_768_ek,
                group_id,
                "alice",
                [0x31u8; 12],
            )
            .expect("encrypt dup");
        assert_eq!(
            enclave.issue_blind_token(&dup_req).unwrap_err(),
            TokenError::QuotaExceeded
        );

        // 3. Offline redemption at FreedInk (no call to enclave!)
        let mut freedink =
            FreedInkOfflineTeeVerifier::new(enclave.signet_public_key_bytes()).unwrap();
        let first_vote = voter1.build_first_vote(VoteChoice::Approve).unwrap();

        // Wrong version_id rejected
        assert_eq!(
            freedink
                .submit_first_vote(version_b, &first_vote)
                .unwrap_err(),
            TokenError::WrongVersionScope
        );
        // Valid first vote accepted
        freedink
            .submit_first_vote(version_a, &first_vote)
            .expect("first vote accepted");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (1, 0, 0));

        // Double redemption rejected
        assert_eq!(
            freedink
                .submit_first_vote(version_a, &first_vote)
                .unwrap_err(),
            TokenError::DuplicateRedemption
        );

        // 4. Vote edit with ephemeral pk_vote updates ballot in-place
        let edit_ok = voter1.build_vote_edit(VoteChoice::Reject).unwrap();
        freedink
            .submit_vote_edit(version_a, &edit_ok)
            .expect("valid edit accepted");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (0, 1, 0));

        // Replayed seq rejected
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &edit_ok)
                .unwrap_err(),
            TokenError::StaleEditSequence
        );

        // Wrong-key edit (attacker) rejected
        let mut attacker = TeeVoterClient::generate(version_a, &[0x99u8; 32], [0x20u8; 32]);
        let forged_by_attacker = attacker
            .build_vote_edit_with_seq(version_a, VoteChoice::Approve, 3)
            .unwrap();
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &forged_by_attacker)
                .unwrap_err(),
            TokenError::InvalidVoteSignature
        );

        // Wrong version on edit rejected
        let wrong_ver = voter1
            .build_vote_edit_with_seq(version_b, VoteChoice::Abstain, 4)
            .unwrap();
        assert_eq!(
            freedink
                .submit_vote_edit(version_a, &wrong_ver)
                .unwrap_err(),
            TokenError::WrongVersionScope
        );
        assert_eq!(freedink.tally(version_a), (0, 1, 0));
    }

    #[test]
    fn option_4b_online_hmac_mac_token_full_lifecycle_and_rejections() {
        let mut signet = SignetOnlineMacService::new([0x55u8; 32]);
        let mut freedink = FreedInkOnlineMacVerifier::new();

        let group_id = "blog-ministry";
        let version_a = "post-88-v1";
        let version_b = "post-88-v2";

        let mut voter = TeeVoterClient::generate(version_a, &[0x61u8; 32], [0x62u8; 32]);
        let pk_hash = hash_pk_vote(&voter.pk_vote_bytes);

        let token = signet
            .issue_mac_token(group_id, "bob", version_a, voter.token_nonce, pk_hash)
            .expect("issue MAC token");

        // Double issuance rejected
        assert_eq!(
            signet
                .issue_mac_token(group_id, "bob", version_a, [0x63u8; 32], pk_hash)
                .unwrap_err(),
            TokenError::QuotaExceeded
        );

        // Initial vote + online Signet MAC check
        let msg1 = vote_cast_message(version_a, VoteChoice::Approve, 1);
        let sig1 = voter.sk_vote.try_sign(&msg1, CTX_VOTE_CAST).unwrap().to_vec();
        voter.last_edit_seq = 1;
        let first = MacFirstVote {
            token: token.clone(),
            pk_vote_bytes: voter.pk_vote_bytes.clone(),
            vote: VoteChoice::Approve,
            edit_seq: 1,
            vote_sig: sig1,
        };

        // Tampered MAC tag rejected
        let mut bad_mac = first.clone();
        bad_mac.token.mac_tag[0] ^= 0x01;
        assert_eq!(
            freedink
                .submit_first_vote_online(&signet, version_a, &bad_mac)
                .unwrap_err(),
            TokenError::InvalidMacTag
        );

        // Wrong version rejected
        assert_eq!(
            freedink
                .submit_first_vote_online(&signet, version_b, &first)
                .unwrap_err(),
            TokenError::WrongVersionScope
        );

        // Valid redemption succeeds
        freedink
            .submit_first_vote_online(&signet, version_a, &first)
            .expect("valid MAC redemption");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (1, 0, 0));

        // Edit via ephemeral pk_vote
        let edit = voter.build_vote_edit(VoteChoice::Reject).unwrap();
        freedink
            .submit_vote_edit(version_a, &edit)
            .expect("edit succeeds");
        assert_eq!(freedink.ballot_count(version_a), 1);
        assert_eq!(freedink.tally(version_a), (0, 1, 0));
    }
}
