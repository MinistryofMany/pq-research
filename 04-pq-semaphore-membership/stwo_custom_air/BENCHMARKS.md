# Benchmarks: StarkWare Stwo v2.2.0 Depth-20 Circle-STARK Semaphore (Validity-Only)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.94.0-nightly (86a49fd71 2026-01-14)` (`nightly-2026-01-15`), `RUSTFLAGS="-C target-cpu=native"`
- **Upstream Commit:** `starkware-libs/stwo` `d5a6afa9be3bea86032156401d37c079ddd3204d` (v2.2.0)
- **ZK Hiding Status:** **NO — VALIDITY-ONLY (NOT ZERO-KNOWLEDGE)** (upstream `stwo` v2.2.0 has no trace blinding, salted Merkle leaves, or hiding FRI randomization).
- **Parameters:** `M31` / `QM31` (124-bit challenge field), `Blake2sMerkleChannel`, `632` main trace columns + `4` preprocessed columns + `4` LogUp interaction columns, `log_blowup = 2`, `n_queries = 56`, `pow_bits = 16` (`config.security_bits() = 128` conjectured Circle-FRI).
- **Methodology:** `nice -n 19`, median over 5 runs; proof size measured via exact `postcard::to_allocvec(&proof)` (and Stwo's `proof.size_estimate()`); isolated Peak RSS via `/proc/self/status` `VmHWM`.
- **Tests:** 2/2 test suites PASS (`debug_assert_constraints`, `valid_and_negative_verification_depth20` — verifying valid proof and rejecting wrong root, wrong scope, wrong nullifier, wrong signal, and tampered proof bytes at byte 0, 32, mid, and end).

## Summary Results (Validity-Only — No ZK Blinding!)

| Trace Height $N$ | Threads | VK Setup (ms) | VK Size | Prove (ms) | Verify (ms) | Proof Size (`postcard`) | Stwo `size_estimate` | Peak RSS (`VmHWM`) |
| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **32** (`log=5`, min) | 1 | 0.27 | 32 B | **4.12** | **1.52** | **170,920 B** (166.9 KiB) | 143,208 B | **5.02 MB** |
| **32** (`log=5`, min) | 4 | 0.26 | 32 B | **20.03**\* | **1.67** | **170,920 B** (166.9 KiB) | 143,208 B | **5.25 MB** |
| **256** (`log=8`, Plonky3 parity) | 1 | 0.91 | 32 B | **15.63** | **1.68** | **217,884 B** (212.8 KiB) | 187,080 B | **8.17 MB** |
| **256** (`log=8`, Plonky3 parity) | 4 | 0.39 | 32 B | **14.37** | **1.78** | **217,884 B** (212.8 KiB) | 187,080 B | **8.39 MB** |

\*At `N = 32` rows (only 2 AVX2 SIMD lanes of 16 M31 elements), Rayon 4-thread wake-up/synchronization overhead dominates and slows proving from 4.12 ms to 20.03 ms. Single-thread is optimal for tiny traces.

## Key Engineering Observations

1. **Blazing raw Circle-STARK speed and ultra-low RAM:** On an identical 256-row Wide Poseidon2-32 depth-20 Semaphore trace, Stwo proves in **14.4–15.6 ms**, verifies in **1.68 ms**, and uses only **8.2 MB RSS** (down to **4.12 ms / 1.52 ms / 5.0 MB** at minimum height $N = 32$).
2. **Critical gap — missing ZK hiding:** Unlike Plonky3 v0.8.0 (`HidingFriPcs` + `MerkleTreeHidingMmcs`) and Binius64 (`ZKProver`/`ZKVerifier`), `stwo` v2.2.0 does **not** ship zero-knowledge witness hiding. Deploying Stwo for anonymous Semaphore proofs requires building and auditing salted Merkle commitments, trace blinding, and hiding FRI masking inside `stwo`, which will add ~2× domain extension + random codewords + leaf salts (pushing proof size and prover time closer to Plonky3's explicit-ZK numbers).
3. **Nightly Rust requirement:** `stwo` v2.2.0 requires `nightly-2026-01-15` (`#![feature(portable_simd)]`), whereas Plonky3, Binius64, and Anthropic's `000013` crates all build on stable Rust (`1.99.1`).
4. **WASM buildability note:** Upstream `stwo` explicitly supports `wasm32` (`wasm-bindgen-test` targets + `simd128` portable SIMD + `no_std` verifier), making its non-ZK prover/verifier browser-friendly — though nightly Rust and missing ZK hiding remain gating blockers.
