# Benchmarks: Plonky3 Depth-20 Explicit-ZK Custom AIRs

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.99.1`, `cargo 1.99.0`, `RUSTFLAGS="-C target-cpu=native"`
- **Upstream Commit:** `Plonky3/Plonky3` `0d803737b681774186cd283b1fd2d8e493655c82` (v0.8.0)
- **Security & ZK Parameters:**
  - Field: `BabyBear` ($2^{31} - 2^{27} + 1$), Extension: `BinomialExtensionField<BabyBear, 5>` (155 bits)
  - Explicit ZK: `HidingFriPcs` (`num_random_codewords = 5`) + `MerkleTreeHidingMmcs` (`SALT_ELEMS = 5`, 155-bit leaf salt) + `p3-uni-stark` ZK randomization polynomial
  - FRI: `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16`, `log_final_poly_len = 2` -> **`ConjecturedSecurity::compute_ldt_only = 128` bits** (conjectured regime)
  - Trace height: `N = 256` rows, **0 B** setup / preprocessed key
- **Methodology:** `nice -n 19`, median over 5 runs (`p2-p2`, `p2-b3`) / 3 runs (`b3-b3`); isolated Peak RSS via `/proc/self/status` `VmHWM`; proof size measured via exact `postcard::to_allocvec(&proof)` byte length (includes deserialization inside verify timing).
- **Tests:** 3/3 test suites PASS (`poseidon2_air_poseidon2_pcs_zk_positive_and_negative`, `poseidon2_air_blake3_pcs_zk_positive_and_negative`, `blake3_air_blake3_pcs_zk_positive_and_negative` — including Plonky3's debug constraint checker, undeclared next-row check, and rejection of wrong root, wrong scope, wrong nullifier, wrong signal, and tampered proof bytes).

## Summary Results (All Variants Explicitly ZK-Hiding)

| Variant | In-Circuit Hash | PCS / MMCS Hash | Columns | Threads | Trace (ms) | Prove (ms) | Verify (ms) | Proof Size (`postcard`) | Setup Key | Peak RSS (`VmHWM`) |
| :--- | :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`p2-p2`** | Wide Poseidon2-32 (403b cap) | Poseidon2-16 Hiding MMCS | 746 | 1 | 0.43 | **79.68** | **27.81** | **292,075 B** (285.2 KiB) | 0 B | **14.37 MB** |
| **`p2-p2`** | Wide Poseidon2-32 (403b cap) | Poseidon2-16 Hiding MMCS | 746 | 4 | 0.43 | **50.36** | **28.08** | **292,075 B** (285.2 KiB) | 0 B | **14.78 MB** |
| **`p2-b3`** | Wide Poseidon2-32 (403b cap) | **BLAKE3** Hiding MMCS | 746 | 1 | 0.41 | **47.12** | **25.78** | **294,763 B** (287.9 KiB) | 0 B | **14.93 MB** |
| **`p2-b3`** | Wide Poseidon2-32 (403b cap) | **BLAKE3** Hiding MMCS | 746 | 4 | 0.54 | **36.73** | **26.71** | **294,763 B** (287.9 KiB) | 0 B | **15.69 MB** |
| **`b3-b3`** | **Full BLAKE3** (`p3-blake3-air`) | **BLAKE3** Hiding MMCS | 9,962 | 1 | 6.82 | **252.73** | **28.47** | **2,762,187 B** (2.63 MiB) | 0 B | **124.84 MB** |
| **`b3-b3`** | **Full BLAKE3** (`p3-blake3-air`) | **BLAKE3** Hiding MMCS | 9,962 | 4 | 5.03 | **123.66** | **28.09** | **2,762,187 B** (2.63 MiB) | 0 B | **135.29 MB** |

## Key Engineering Findings

1. **BLAKE3 PCS beats Poseidon2 PCS on CPU while removing algebraic assumptions from commitments:** Switching the Merkle/FRI commitment scheme from Poseidon2-16 (`p2-p2`) to batched AVX2 BLAKE3 (`p2-b3`) makes proving **1.4–1.7× faster** (47.1 ms vs. 79.7 ms single-threaded; 36.7 ms vs. 50.4 ms at 4T) at essentially identical proof size (+2.7 KB, ~288 KiB) and RAM (~15 MB).
2. **Ultra-low memory footprint for browser/iOS Safari:** Even with full explicit ZK hiding (`HidingFriPcs` + `MerkleTreeHidingMmcs`), `p2-p2` and `p2-b3` peak at **~15 MB RSS** — **~38× lower** than Binius64's ZK wrapper (581 MB).
3. **Full BLAKE3-in-circuit (`b3-b3`) proof-size trade-off:** Using upstream `p3-blake3-air`'s 1-row-per-compression layout (9,962 columns wide) eliminates Poseidon2 completely with fast proving (**123.7 ms 4T / 252.7 ms 1T**) and moderate RAM (**~125–135 MB**), but 57 FRI queries × 9,962 columns produce a **2.63 MiB** proof. Folding BLAKE3 to 1 round per row (8 rows per compression -> 176 active rows, still fitting in `N = 256`!) would reduce width ~7× and proof size ~6× (to ~450 KiB), representing the main custom engineering optimization if pure BLAKE3 in Plonky3 is selected.
4. **Verifier overhead diagnosis (`~26–28 ms`):** In Plonky3 v0.8.0, `p3_uni_stark::verify` re-runs `AirConstraints::evaluate` (symbolic AST extraction + next-row read check) on every call (~20–24 ms). Precomputing/caching `AirConstraints` in a persistent server verifier would drop steady-state verification well under 5 ms.
5. **WASM buildability note:** All used Plonky3 crates are `no_std`-compatible (`p3-blake3` ships explicit `wasm32` `simd128` kernels; `p3-baby-bear` + `p3-dft` + `p3-fri` compile cleanly without x86 intrinsics when disabling `parallel` for single-threaded iOS Safari).
