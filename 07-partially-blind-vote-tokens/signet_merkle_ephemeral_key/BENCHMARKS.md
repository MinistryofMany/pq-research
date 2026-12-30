# Benchmarks: Candidate 1 (`signet_merkle_ephemeral_key`)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux NixOS, 94 GiB RAM
- **Compiler:** `rustc 1.99.1`, `RUSTFLAGS="-C target-cpu=native"`, `CARGO_BUILD_JOBS=2`, `nice -n 19`
- **Plonky3:** `Plonky3/Plonky3` rev `0d803737b681774186cd283b1fd2d8e493655c82` (v0.8.0)
- **ML-DSA-65:** `fips204 v0.5.2` (FIPS 204 standard, `pk = 1,952 B`, `sig = 3,309 B`)
- **Explicit ZK Parameters:**
  - Field: `BabyBear`, Extension: `BinomialExtensionField<BabyBear, 5>` (155 bits)
  - `HidingFriPcs` (`num_random_codewords = 5`) + `MerkleTreeHidingMmcs` (`SALT_ELEMS = 5`, 155-bit leaf salt)
  - FRI: `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16`, `log_final_poly_len = 2` -> **`ConjecturedSecurity::compute_ldt_only = 128` bits**
  - AIR: Depth-20 Wide Poseidon2-32 (403-bit sponge capacity), `756` columns, `256` rows, 0 B setup key
- **Methodology:** Median over 15 issuance runs (after 100 pre-populated cohort leaves), 5 first-vote prove/verify runs, and 25 vote-edit sign/verify runs; Peak RSS via `/proc/self/status` `VmHWM`; wire sizes via `postcard`.
- **Tests:** 2/2 integration test suites PASS (quota double-issuance rejected, cross-version allowed, first vote verified offline, tampered proof rejected, root-independent double-vote rejected, valid edit updates tally without double-counting, replayed/stale `edit_seq` rejected, forged & wrong-key edits rejected, wrong `version_id` rejected on first vote and edit).

## Measured Results

### Issuance & Vote Edits (Identical Across PCS Modes)

| Operation | Latency (median) | Wire Payload | Notes |
| :--- | ---: | ---: | :--- |
| **Voter keygen + leaf commit** | **0.145–0.163 ms** | **44 B** (leaf req) | Ephemeral ML-DSA-65 keygen + 2× Poseidon2-32 |
| **Signet quota + Merkle insert + ML-DSA-65 sign** | **0.344–0.407 ms** | **3,379 B** (checkpoint) | `UNIQUE(g,p,v)` + 20× Poseidon2 + ML-DSA-65 sig |
| **Public cohort leaf list download (115 voters)** | — | **4,140 B** (4.0 KiB) | Eliminates witness-fetch linkability (`36 B/voter`) |
| **Vote Edit — Voter Sign (ZERO ZK!)** | **0.226–0.431 ms** | **3,369 B** (3.29 KiB) | Plain ML-DSA-65 sign over `(version_id, vote, seq)` |
| **Vote Edit — FreedInk Offline Verify** | **0.110–0.119 ms** | — | Monotonic `edit_seq` + ML-DSA-65 verify |

### First Vote (Explicit-ZK Plonky3 Proof + Offline ML-DSA-65 Checks)

| PCS Mode | Threads | First-Vote Prove | First-Vote Verify | ZK Proof Size | Full Wire Size | Peak RSS (`VmHWM`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| **BLAKE3 Hiding PCS** | 1 | **56.54 ms** | **28.95 ms** | **295,107 B** (288.2 KiB) | **303,800 B** (296.7 KiB) | **16.86 MB** |
| **BLAKE3 Hiding PCS** | 4 | **44.37 ms** | **29.74 ms** | **295,107 B** (288.2 KiB) | **303,800 B** (296.7 KiB) | **17.82 MB** |
| **Poseidon2 Hiding PCS** | 1 | **92.52 ms** | **31.70 ms** | **295,555 B** (288.6 KiB) | **304,248 B** (297.1 KiB) | **16.48 MB** |
| **Poseidon2 Hiding PCS** | 4 | **55.85 ms** | **31.21 ms** | **295,555 B** (288.6 KiB) | **304,248 B** (297.1 KiB) | **16.78 MB** |

## Key Findings
1. **Meets every FreedInk latency, memory, and size target with massive headroom:** First-vote proving is **44.4 ms (4T) / 56.5 ms (1T)** at **17 MB Peak RSS** and **296.7 KiB** total wire size (well under the 350 KB target and 650 KB ceiling).
2. **Instant tamper-proof vote edits:** Subsequent edits bypass ZK completely (`0.23 ms` sign, `0.11 ms` verify, `3.29 KiB` payload) while preventing log-leakers from overwriting ballots.
3. **Zero Signet redemption dependency:** FreedInk verifies Signet's ML-DSA-65 checkpoint signature, ephemeral `pk_vote` signature, and Plonky3 proof completely offline.
