# Benchmarks: Plonky3 Custom ZK-AIR Extension-Field PQ-RLN

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.99.1`, `cargo 1.99.0`, `RUSTFLAGS="-C target-cpu=native"`
- **Upstream Commit:** `Plonky3/Plonky3` `0d803737b681774186cd283b1fd2d8e493655c82` (v0.8.0)
- **Shamir Field:** $K = \mathbb{F}_{p^8} = \mathbb{F}_p[u] / (u^8 - 11)$ over BabyBear ($247.26\text{ bits}$, single true finite field, zero divisors impossible)
- **Security & ZK Parameters:**
  - Explicit ZK: `HidingFriPcs` (`num_random_codewords = 5`) + `MerkleTreeHidingMmcs` (`SALT_ELEMS = 5`, 155-bit leaf salt) + `p3-uni-stark` ZK randomization polynomial
  - FRI challenge extension: `BinomialExtensionField<BabyBear, 5>` (155 bits)
  - FRI: `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16`, `log_final_poly_len = 2` -> **`ConjecturedSecurity::compute_ldt_only = 128` bits** (conjectured regime)
  - Trace geometry: `N = 256` rows, `796` columns (`25` next-row columns), `43` public values, max constraint degree `3`, **0 B** setup/prover key
- **Methodology:** `nice -n 19`, median over 5 runs per isolated process (`RAYON_NUM_THREADS=1` and `4`); Peak RSS via `/proc/self/status` `VmHWM`; proof size via exact `postcard::to_allocvec(&proof)` byte length (deserialization included inside verify timing).
- **Tests:** 3/3 test suites PASS in both debug and `--release` profiles (including end-to-end $\mathbb{F}_{p^8}$ Shamir slashing recovery, leaf `rateCommitment` re-derivation, and negative rejection of wrong root, `messageId >= userMessageLimit`, `userMessageLimit == 0`, `x == 0`, tampered `y`, tampered `externalNullifier`, tampered `nullifier`, and tampered proof bytes).

## Summary Results (All Variants Explicitly ZK-Hiding)

| Variant | In-Circuit Hash | PCS / MMCS Hash | Columns | Threads | Trace (ms) | Prove (ms) | Verify (ms) | Proof Size (`postcard`) | Setup Key | Peak RSS (`VmHWM`) |
| :--- | :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`p2-p2`** | Wide Poseidon2-32 (402b cap) | Poseidon2-16 Hiding MMCS | 796 | 1 | 0.56 | **95.72** | **29.16** | **307,331 B** (300.1 KiB) | 0 B | **14.72 MB** |
| **`p2-p2`** | Wide Poseidon2-32 (402b cap) | Poseidon2-16 Hiding MMCS | 796 | 4 | 0.55 | **52.88** | **30.41** | **307,331 B** (300.1 KiB) | 0 B | **15.09 MB** |
| **`p2-b3`** | Wide Poseidon2-32 (402b cap) | **BLAKE3** Hiding MMCS | 796 | 1 | 0.44 | **54.20** | **26.83** | **308,483 B** (301.3 KiB) | 0 B | **15.18 MB** |
| **`p2-b3`** | Wide Poseidon2-32 (402b cap) | **BLAKE3** Hiding MMCS | 796 | 4 | 0.54 | **38.63** | **27.05** | **308,483 B** (301.3 KiB) | 0 B | **16.13 MB** |

## Key Engineering Observations

1. **RLN adds minimal overhead over plain Semaphore:** Adding rate commitment, 16-bit quota range check (`0 <= messageId < userMessageLimit`), slope hash, $\mathbb{F}_{p^8}$ extension-field Shamir share, and $x \neq 0$ invertibility adds only `+50` columns (`796` vs. `746`), `+2` active rows (still easily within `N = 256`), `+14–15 KiB` proof size (~300 KiB), and `+2–7 ms` proving time compared to the Folder 04 Semaphore AIR.
2. **Sub-60 ms single-threaded proving & ~15 MB RAM:** `p2-b3` proves full explicit-ZK RLN in **54.2 ms (1T) / 38.6 ms (4T)** with **15.2–16.1 MB Peak RSS** and **0 B setup key download** — ideal for single-threaded iOS Safari interactive chat UX and Jetsam memory ceilings.
3. **BLAKE3 PCS outperforms Poseidon2 PCS by 1.4–1.8×** on CPU while eliminating algebraic hash assumptions from FRI/Merkle commitments (`+1.1 KiB` proof size).
4. **Verifier latency (~27–30 ms):** As in Folder 04, `p3_uni_stark::verify` re-extracts symbolic `AirConstraints` on every call (~20–24 ms); caching `AirConstraints` in a persistent Discreetly API server would cut steady-state verification well below `5 ms`.
