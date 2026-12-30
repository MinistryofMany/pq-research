# Candidate 4: Attested TEE ML-DSA-65 (4A) & Online Signet HMAC-SHA256 MAC Tokens (4B)

Full Rust implementation and benchmark comparing two non-ZK, low-latency vote-token architectures:

1. **Option 4A — Attested TEE ML-DSA-65 Blind Signing (Offline FreedInk Verification):**
   - Client verifies a signed enclave attestation document (binding PCR0/PCR1/PCR2 measurements, enclave **FIPS 203 ML-KEM-768** encapsulation key `ek_tee`, and Signet's **FIPS 204 ML-DSA-65** verification key `pk_signet`).
   - Client generates an ephemeral **FIPS 204 ML-DSA-65** voting keypair `(pk_vote, sk_vote)` + 256-bit `token_nonce`, encapsulates a shared secret to `ek_tee` (`fips203`), and encrypts `(token_nonce, pk_vote)` using **AES-256-GCM** (`aes-gcm`) bound to AAD `(group_id, participant_id, version_id)`.
   - Inside the enclave, Signet enforces `UNIQUE(group_id, participant_id, version_id)`, decrypts the request, signs `("freedink-vote:" || version_id || token_nonce || pk_vote)` with **FIPS 204 ML-DSA-65** (`fips204`), discards the participant-to-token pairing (zero logging), and returns the encrypted signature.
   - **First Vote & Edits (100% Offline at FreedInk):** FreedInk verifies Signet's ML-DSA-65 certificate and the voter's ephemeral `pk_vote` signature offline. Subsequent vote edits sign `(version_id, new_vote, edit_seq)` with `sk_vote` (monotonic `edit_seq > last_edit_seq`), preventing double-counting and blocking log-leaker overwrites.
2. **Option 4B — Online Signet HMAC-SHA256 MAC Tokens:**
   - Signet enforces `UNIQUE(group_id, participant_id, version_id)` and issues `HMAC-SHA256(k_signet, version_id || token_nonce || H(pk_vote))`.
   - At first-vote redemption, FreedInk must call Signet's online verification oracle (sharing `k_signet` with FreedInk would break the independent quota boundary). Subsequent edits verify offline against the registered ephemeral `pk_vote`.

## Honest Hardware & Trust Boundary Disclosure
- **Simulated Enclave Boundary:** This benchmark runs on a standard AMD Ryzen 7 5800X NixOS host without AWS Nitro Enclaves, AMD SEV-SNP, or Intel TDX hardware. The enclave isolation boundary is simulated in-process; measured timings reflect the exact **cryptographic path** (ML-DSA-65 attestation verification, ML-KEM-768 + AES-256-GCM channel, ML-DSA-65 signing/verification, HMAC-SHA256) and **exclude** Nitro vsock/hypervisor IPC latency (~0.5–2 ms) and network RTT.
- **Classical Silicon Attestation Today:** Real AWS Nitro Enclaves currently sign COSE attestation documents with classical ECDSA P-384 (and KMS `RecipientInfo` uses RSAES-OAEP-SHA-256); AMD SEV-SNP uses ECDSA P-384. Here we benchmark a PQ ML-DSA-65 attestation envelope to measure the PQ cryptographic cost.
- **No Mathematical Blindness:** Unlike Candidates 1–3, the enclave observes both participant identity and the unblinded `(token_nonce, pk_vote)` during issuance; unlinkability depends on hardware isolation, remote attestation, zero logging, and side-channel resistance, plus an external anti-rollback ledger to prevent disk-snapshot quota replay.
- **Option 4B Trade-offs:** Online MAC verification breaks FreedInk's offline-redemption requirement (if Signet is offline, votes cannot be redeemed) and exposes redemption timing directly to Signet (enabling timing correlation if issuance and redemption occur close together).

## Running Tests & Benchmarks
```bash
CARGO_BUILD_JOBS=2 nice -n 19 cargo test
CARGO_BUILD_JOBS=2 RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --release --bin bench
RAYON_NUM_THREADS=1 nice -n 19 target/release/bench
```
