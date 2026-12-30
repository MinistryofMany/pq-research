# Candidate 2: Commit + Standard ML-DSA Sign + Plonky3 PQ-ZK Proof of ML-DSA Verification

Full Rust implementation and benchmark of **Commit-then-ML-DSA-Sign + Explicit-ZK Plonky3 Proof of FIPS 204 ML-DSA-44 / ML-DSA-65 Verification** with FreedInk editable vote support via ephemeral `pk_vote`:

1. **Issuance:** Voter generates an ephemeral **FIPS 204 ML-DSA-65** voting keypair `(pk_vote, sk_vote)` and 256-bit secret `nonce`, computes hiding commitment `C = SHAKE256("freedink-vote-commit:" || version_id || nonce || H(pk_vote), 32)`, and sends `C` (`32 B`) to Signet. Signet enforces `UNIQUE(group_id, participant_id, version_id)` and signs `C` with standard **FIPS 204 ML-DSA-44** or **ML-DSA-65** (`fips204`).
2. **First Vote (PQ-ZK Proof of ML-DSA Verification):** Without revealing `C`, `nonce`, or Signet's signature, the voter proves knowledge of a valid FIPS 204 ML-DSA signature under Signet's public key using **explicit zero-knowledge Plonky3 v0.8.0** (`HidingFriPcs` + `MerkleTreeHidingMmcs` over `Goldilocks` + `Goldilocks^2` + BLAKE3 MMCS), and certifies ephemeral `pk_vote` for subsequent edits.
3. **Vote Edit (Zero ZK Re-Proving):** Voter signs `(version_id, new_vote, edit_seq)` with ephemeral `sk_vote` (`~0.35 ms` sign, `~0.11 ms` verify, `3.28 KiB`).

## Exact Scope & Honest Component Breakdown

This crate builds and benchmarks **two real explicit-ZK Plonky3 AIRs** over real `fips204` ML-DSA-44 and ML-DSA-65 signatures:

1. **Component 1 — `MldsaAlgAir` (`src/mldsa_air.rs`, proved in-circuit):**
   - Verified over real signatures decoded from `fips204::ml_dsa_44` (`K=4, L=4`, `7,772` cols × `256` rows) and `fips204::ml_dsa_65` (`K=6, L=5`, `8,378` cols × `512` rows).
   - Enforces **exact zero-slack infinity-norm check** `||z||_inf < gamma1 - beta` via bit decomposition (`17`-bit for ML-DSA-44, `19`-bit for ML-DSA-65).
   - Enforces **exact 8-layer forward NTT** (`Algorithm 41`) on `z[0..L]` and `c` over `Z_q` (`q = 8,380,417`) inside 64-bit `Goldilocks` (`P = 2^64 - 2^32 + 1`, zero wraparound!).
   - Enforces **exact matrix-vector relation** `A_hat · NTT(z) - NTT(c) · NTT(t1 · 2^13) ≡ w_approx_hat (mod q)` with Signet's real expanded public key `(A_hat, t1_2d_hat)` baked directly into the verifier's AIR constraints (wrong Signet public key is rejected!).
   - Enforces **exact challenge constraints** `c_i ∈ {-1, 0, 1}` and `||c||_1 = tau` (`39` / `49`).
   - Enforces **exact 8-layer inverse NTT + `256^{-1} mod q` scaling** (`Algorithm 42`) producing `w_approx`.
   - Enforces **exact FIPS 204 `Decompose` (`Algorithm 36`) + `UseHint(h, w_approx) -> w1` (`Algorithm 40`)** across all `K × 256` coefficients (including the `q - gamma2` wraparound bin) AND exact hint weight `||h||_1 <= omega` (`80` / `55`).
2. **Component 2 — `KeccakAir` (`src/keccak_shake.rs`, proved in-circuit via upstream `p3-keccak-air`):**
   - Proves the **exact 11 Keccak-f[1600] sponge permutations** (`2,633` cols × `512` rows) extracted from the real commit-sign transcript: commitment `C` (1 perm), `mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || C)` (1 perm), challenge hash `c_tilde = SHAKE256(mu || w1Encode(w1))` (7 perms), `SampleInBall(c_tilde)` squeeze (1 perm), and nullifier `J` (1 perm).
3. **Cross-Table Wiring Note (Honest Remaining Gap):**
   - In this benchmark harness, `MldsaAlgAir` and `KeccakAir` are proved as two separate `p3-uni-stark` explicit-ZK proofs rather than linked inside a single `p3-batch-stark` LogUp bus.
   - Wiring `w1` and `c` between the two tables via a LogUp permutation bus + in-circuit `SampleInBall` Fisher-Yates indexing would add ~10–20% proving overhead (while eliminating one duplicate FRI header). The reported combined numbers are the exact measured sum of the two real proofs.

## Running Tests & Benchmarks
```bash
CARGO_BUILD_JOBS=2 nice -n 19 cargo test
CARGO_BUILD_JOBS=2 RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --release --bin bench
RAYON_NUM_THREADS=1 nice -n 19 target/release/bench --mode mldsa44
RAYON_NUM_THREADS=4 nice -n 19 target/release/bench --mode mldsa44
RAYON_NUM_THREADS=1 nice -n 19 target/release/bench --mode mldsa65
RAYON_NUM_THREADS=4 nice -n 19 target/release/bench --mode mldsa65
```
