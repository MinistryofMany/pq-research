# Benchmarks: Candidate 2 (`commit_mldsa_zk_prove`)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux NixOS, 94 GiB RAM
- **Compiler:** `rustc 1.99.1`, `RUSTFLAGS="-C target-cpu=native"`, `CARGO_BUILD_JOBS=2`, `nice -n 19`
- **Plonky3:** `Plonky3/Plonky3` rev `0d803737b681774186cd283b1fd2d8e493655c82` (v0.8.0)
- **ML-DSA:** `fips204 v0.5.2` (real FIPS 204 ML-DSA-44 and ML-DSA-65 signatures)
- **Explicit ZK Parameters:**
  - Field: `Goldilocks` ($2^{64} - 2^{32} + 1$), Extension: `BinomialExtensionField<Goldilocks, 2>` (128 bits)
  - `HidingFriPcs` (`num_random_codewords = 2`) + `MerkleTreeHidingMmcs` (`SALT_ELEMS = 3`, 192-bit leaf salt, BLAKE3)
  - FRI: `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16`, `log_final_poly_len = 2` -> **`ConjecturedSecurity::compute_ldt_only = 125` bits** *(note: `Goldilocks^2` has 128-bit challenge field, capping conjectured LDT at 125 bits; upgrading to `CubicTrinomialExtensionField<Goldilocks>` (192-bit) achieves >= 128 bits at ~1.2× proof/time cost)*
- **Methodology:** Median over 15 issuance runs, 3 prove/verify runs per AIR, and 20 vote-edit runs; Peak RSS via `/proc/self/status` `VmHWM`; proof bytes via `postcard`.
- **Tests:** 2/2 full integration test suites PASS (ML-DSA-44 & ML-DSA-65 real signature witness extraction matching `fips204` bit-for-bit, Plonky3 debug constraint checker, wrong Signet public key rejection, tampered algebraic & Keccak proof rejection, quota double-issuance rejection, double-redemption rejection, valid vote edit without double-counting, replayed `edit_seq` and wrong-key edit rejection).

## Measured Results

### Issuance & Vote Edits

| Operation | Variant | Median Latency | Wire Payload |
| :--- | :--- | ---: | ---: |
| **Signet Blind-Commit Sign** | ML-DSA-44 | **0.184–0.272 ms** | `32 B` req / `2,420 B` sig (`pk = 1,312 B`) |
| **Signet Blind-Commit Sign** | ML-DSA-65 | **0.193–0.252 ms** | `32 B` req / `3,309 B` sig (`pk = 1,952 B`) |
| **Vote Edit — Sign (ZERO ZK!)** | Ephemeral ML-DSA-65 | **0.307–0.372 ms** | **3,357 B** (3.28 KiB) |
| **Vote Edit — Offline Verify** | Ephemeral ML-DSA-65 | **0.103–0.117 ms** | — |

### First-Vote PQ-ZK Proof Breakdown (Algebraic ML-DSA AIR + Keccak/SHAKE256 AIR)

| Variant | Component | Cols × Rows | Threads | Trace (ms) | Prove (ms) | Verify (ms) | Proof Size (`postcard`) | Peak RSS (`VmHWM`) |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| **ML-DSA-44** | Algebraic ML-DSA AIR | `7,772 × 256` | 1 | 2.85 | **1,170.33** | **193.36** | **3,882,743 B** (3.70 MiB) | — |
| **ML-DSA-44** | Keccak/SHAKE256 AIR (11 perms) | `2,633 × 512` | 1 | — | **311.12** | **12.85** | **1,390,655 B** (1.33 MiB) | — |
| **ML-DSA-44** | **Combined Sum (1T)** | — | **1** | — | **1,481.45** (1.48 s) | **206.21** | **5,273,398 B** (**5.03 MiB**) | **257.79 MB** |
| **ML-DSA-44** | Algebraic ML-DSA AIR | `7,772 × 256` | 4 | 2.62 | **528.26** | **189.04** | **3,882,839 B** (3.70 MiB) | — |
| **ML-DSA-44** | Keccak/SHAKE256 AIR (11 perms) | `2,633 × 512` | 4 | — | **123.48** | **11.88** | **1,392,255 B** (1.33 MiB) | — |
| **ML-DSA-44** | **Combined Sum (4T)** | — | **4** | — | **651.74** (0.65 s) | **200.92** | **5,275,094 B** (**5.03 MiB**) | **267.90 MB** |
| **ML-DSA-65** | Algebraic ML-DSA AIR | `8,378 × 512` | 1 | 10.02 | **2,090.90** | **202.78** | **4,195,239 B** (4.00 MiB) | — |
| **ML-DSA-65** | Keccak/SHAKE256 AIR (11 perms) | `2,633 × 512` | 1 | — | **296.70** | **11.19** | **1,392,383 B** (1.33 MiB) | — |
| **ML-DSA-65** | **Combined Sum (1T)** | — | **1** | — | **2,387.61** (2.39 s) | **213.97** | **5,587,622 B** (**5.33 MiB**) | **404.09 MB** |
| **ML-DSA-65** | Algebraic ML-DSA AIR | `8,378 × 512` | 4 | 9.98 | **847.17** | **198.58** | **4,194,215 B** (4.00 MiB) | — |
| **ML-DSA-65** | Keccak/SHAKE256 AIR (11 perms) | `2,633 × 512` | 4 | — | **121.41** | **11.08** | **1,393,183 B** (1.33 MiB) | — |
| **ML-DSA-65** | **Combined Sum (4T)** | — | **4** | — | **968.57** (0.97 s) | **209.66** | **5,587,398 B** (**5.33 MiB**) | **416.46 MB** |

*(Note: Unifying both AIRs into one cross-table `p3-batch-stark` proof with a LogUp bus for `w1`/`c` + in-circuit `SampleInBall` indexing would add ~10–20% proving overhead on top of the combined sums above.)*

## Key Engineering Findings
1. **Exceeds FreedInk's payload ceiling and crowds mobile RAM:** Even on a fast desktop Ryzen 7 5800X, ML-DSA-65 in-circuit verification produces **5.33 MiB** of explicit-ZK STARK proofs (**8.2× over FreedInk's 650 KB ceiling** and **18.5× larger** than Candidate 1's 288 KiB Merkle ZK proof) and peaks at **404–416 MB RSS** (unsafe on 2 GB Android / iOS Safari Jetsam).
2. **Proving is ~21×–42× slower than Candidate 1's Merkle ZK:** Single-threaded proving takes **1.48 s (ML-DSA-44)** / **2.39 s (ML-DSA-65)** natively (vs. **56.5 ms** for Candidate 1), which translates to ~5–12 s on single-threaded iOS Safari WASM.
3. **Why proof size is ~5 MiB in plain Plonky3:** Without lookup arguments (`LogUp`) or recursive proof compression, zero-slack bit-decomposition of 64 butterflies/row requires ~6,016 boolean columns (and `p3-keccak-air` uses 2,633 columns), and 57 FRI queries × 8-byte Goldilocks openings dominate proof size. Using a recursive STARK wrapper or specialized small-field folding (e.g. SmallWood+ at 88–162 KB) shrinks proofs substantially, at the cost of either higher prover RAM/latency or **1.7–5.0 s server verification** (a DoS vector).
