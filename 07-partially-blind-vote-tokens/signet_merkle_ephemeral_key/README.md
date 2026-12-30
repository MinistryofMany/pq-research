# Candidate 1: Signet Per-Version Merkle Tree + Ephemeral ML-DSA-65 Key + Plonky3 PQ-ZK

Full Rust implementation and benchmark of FreedInk's anonymous editable vote tokens using:
- **Signet** per-`(group_id, version_id)` depth-20 incremental Poseidon2 Merkle tree with independent `UNIQUE(group_id, participant_id, version_id)` quota enforcement and standard **FIPS 204 ML-DSA-65** (`fips204`) checkpoint signing.
- **Voter** ephemeral **FIPS 204 ML-DSA-65** keypair `(pk_vote, sk_vote)` bound inside a hiding leaf commitment `C = H(VLEA, H(VKEY, H(pk_vote), r), scope)` where `scope = "freedink-vote:<version_id>"`.
- **First Vote:** Explicit zero-knowledge **Plonky3 v0.8.0** STARK (`HidingFriPcs` + `MerkleTreeHidingMmcs` + `BabyBear^5` 155-bit challenge, 128-bit conjectured LDT soundness) proving membership of `C` in a Signet-signed root, public binding of `H(pk_vote)`, and derivation of root-independent version nullifier `J = H(VNUL, inner, scope)` — verified completely **offline** by FreedInk alongside `ML-DSA-65.Verify(pk_signet, checkpoint)` and `ML-DSA-65.Verify(pk_vote, (version_id, vote, seq=1))`.
- **Vote Edit (Zero ZK Re-Proving):** Voter signs `(version_id, new_vote, edit_seq)` with ephemeral `sk_vote`. FreedInk checks strictly monotonic `edit_seq > last_edit_seq` and verifies the ML-DSA-65 signature offline against the certified `pk_vote`, updating the ballot in-place without double-counting. Even if redemption logs leak, an attacker without `sk_vote` cannot overwrite the voter's ballot.

## Files
- `src/configs.rs` — Explicit-ZK Plonky3 configurations (`Blake3ZkConfig` and `Poseidon2ZkConfig`).
- `src/vote_air.rs` — Depth-20 Wide Poseidon2-32 Vote Membership AIR (`756` columns, `256` rows, max constraint degree 3, 403-bit sponge capacity).
- `src/protocol.rs` — `SignetIssuer`, `MerkleTree20`, `VoterEphemeralState`, and offline `FreedInkVerifier`.
- `src/lib.rs` — End-to-end tests covering quota double-issuance rejection, offline verification, root-independent double-vote rejection, monotonic vote edits, forged/wrong-key/replayed-seq edit rejection, and cross-version rejection.
- `src/bin/bench.rs` — Issuance, first-vote (1T/4T), vote-edit, wire-size, and Peak RSS (`VmHWM`) benchmark harness.

## Running Tests & Benchmarks
```bash
CARGO_BUILD_JOBS=2 nice -n 19 cargo test
CARGO_BUILD_JOBS=2 RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --release --bin bench
RAYON_NUM_THREADS=1 nice -n 19 target/release/bench --pcs blake3
RAYON_NUM_THREADS=4 nice -n 19 target/release/bench --pcs blake3
```

## Security & Operational Notes
- **Cohort anonymity timing:** A voter's anonymity set is the set of leaves already enrolled in the signed checkpoint root (`tree_size`). FreedInk should batch checkpoints or require a minimum cohort size before opening voting so voter #1 does not vote from a singleton tree.
- **Zero witness-fetch linkability:** Clients download the entire public leaf array for the post version (`36 B × N`, e.g., `4.1 KB` for 115 reviewers) and compute the Merkle path locally.
- **Offline verification:** FreedInk holds only Signet's ML-DSA-65 public key (`1,952 B`) and never contacts Signet at vote redemption or edit time.
