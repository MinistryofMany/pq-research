# Benchmarks: Candidate 3 (`pq_blind_signatures` — Jeudy–Sanders CRYPTO 2025)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2, AES-NI), Linux NixOS, 94 GiB RAM
- **Toolchain:** `GCC 16.2.0` (`-O3 -march=native`), `CMake`, `FLINT 3.6.0`, `GMP`, `MPFR`, `nice -n 19`, `make -j 2`
- **Upstream Source:** `https://github.com/latticeblindsignature/lattice-blind-signature` (CRYPTO 2025, `ePrint 2024/1289`)
- **Tests:** 10/10 upstream C unit test suites PASS under ASan + UBSan (`tag_gen_test`, `keygen_test`, `commit_test`, `encrypt_test`, `embed_1_test`, `prove_1_test`, `pre_sig_test`, `complete_decompose_test`, `prove_2_test`, `bsig_test`), plus negative tampered-message rejection PASS in `bench_e2e.c`.

## Measured Timings (Single-Threaded, `nice -n 19`)

### Upstream Component Benchmark (`./bench`, N = 10 iterations)

| Operation | Role | Mean (ms) | Median (ms) | Min (ms) | Max (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `KEYGEN` | Signer | 1,235.73 | **1,104.87** | 764.51 | 2,094.54 |
| `TAG_GEN` (Move 1) | Signer | 0.008 | **0.008** | 0.007 | 0.011 |
| `COMMIT` (Move 2) | User | 1.19 | **1.18** | 1.14 | 1.30 |
| `ENCRYPT` (Move 2) | User | 0.33 | **0.30** | 0.29 | 0.42 |
| `EMBED_1` (Move 2) | User | 1.03 | **0.98** | 0.88 | 1.52 |
| `PROVE_1` (Move 2) | User | 648.28 | **683.40** | 210.14 | 1,350.64 |
| `EMBED_1` (Move 2) | Signer | 0.84 | **0.82** | 0.76 | 0.97 |
| `VERIFY_1` (Move 2) | Signer | 145.29 | **142.88** | 139.94 | 156.20 |
| `PRE_SIGN_COMMITMENT` (Move 3) | Signer | 88.82 | **86.97** | 83.51 | 99.02 |
| `PRE_SIG_VERIFY` (Finalize) | User | 1.11 | **1.12** | 1.02 | 1.23 |
| `COMPLETE_DECOMPOSE` (Finalize) | User | 0.15 | **0.13** | 0.12 | 0.23 |
| `EMBED_2` (Finalize) | User | 1.71 | **1.64** | 1.60 | 1.88 |
| `PROVE_2` (Finalize) | User | 505.47 | **443.45** | 143.88 | 1,203.61 |
| **`BSIG_VERIFY` (Offline Verify)** | **FreedInk** | **102.91** | **102.63** | **98.56** | **106.88** |

### End-to-End Protocol Benchmark (`./bench_e2e`, N = 5 full runs)

| End-to-End Stage | Median Latency (ms) | Notes |
| :--- | ---: | :--- |
| **Signer KeyGen** | **825.70 ms** | Required per `(group, version)` due to lack of partial blindness |
| **Move 1 (Signer -> User)** | **0.005 ms** | Stateful unique binary tag (`w = 5`) |
| **Move 2 — User (`commit+enc+embed1+prove1`)** | **592.61 ms** | High variance from rejection sampling (`210–1,351 ms`) |
| **Move 2 — Signer (`embed1+verify1`)** | **145.27 ms** | Verifies user issuance ZKP |
| **Move 3 — Signer (`pre_sign_commitment`)** | **83.29 ms** | Lattice trapdoor pre-signature |
| **Finalize — User (`pre_ver+decomp+embed2+prove2`)** | **165.82 ms** | Upstream 10-run median for `prove_2` is `443.45 ms` (`144–1,204 ms`) |
| **Total Blind Issuance + Unblind (User + Signer)** | **987.00 ms** | User `758.44 ms` + Signer `228.56 ms` (~1,361 ms using upstream medians) |
| **Public Offline Verify (`bsig_verify`)** | **107.67 ms** | Includes `embed_2_verifier` + `verify_2`; tampered msg rejected |
| **Peak RSS (`VmHWM`)** | **51.07 MB** | `52,292 kB` (single process holding Signer + User + Verifier) |

## Exact Wire Sizes & Round Complexity

*(Entropy-coded sizes follow upstream `scripts/parameters.py` Gaussian compression formulas; note that the upstream C reference implementation does not implement the entropy coder, so uncompressed fixed-width sizes are also listed honestly.)*

| Artifact / Protocol Move | Compressed (Paper) | Uncompressed (Raw) | Details |
| :--- | ---: | ---: | :--- |
| **Public Key (`pk`)** | **55,232 B** (53.94 KiB) | 55,232 B | `seed (32 B)` + `3 × 5×5` polys mod `q` (23-bit) |
| **Issuance Round Count** | **3 moves (1.5 RTT)** | — | **Stateful signer** (unique tag per session) |
| **Move 1 (Signer -> User)** | **32 B** (0.03 KiB) | 32 B | Binary tag poly (`n = 256, w = 5`) |
| **Move 2 (User -> Signer)** | **52,120 B** (50.90 KiB) | 107,876 B | `cmt (3,680 B)` + `ct (1,664 B)` + `proof_1 (46,776 B / 102,532 B raw)` |
| **Move 3 (Signer -> User)** | **8,912 B** (8.70 KiB) | ~13,800 B | `pre_sig` (`v12, v2[3], v3`) |
| **Total Issuance Transcript** | **61,063 B** (59.63 KiB) | ~121,700 B | Moves 1 + 2 + 3 combined |
| **Final Blind Signature (`bsig_t`)** | **42,134 B** (41.15 KiB) | 83,820 B | `crs_seed (32 B)` + `wL (5,504 B)` + `proof_2 (36,598 B / 78,284 B raw)` |
| **With Ephemeral ML-DSA-65 Edit Layer** | **+5,261 B** (`47.3 KiB` first vote) | — | Vote edits then take **0.25 ms / 3.3 KiB** with zero blind-sig re-verify |
