# Benchmarks: Binius64 Depth-20 SHA-256 Semaphore

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2 + PCLMULQDQ + SHA-NI, no AVX-512/GFNI), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.99.1`, `cargo 1.99.0`, `RUSTFLAGS="-C target-cpu=native"`
- **Upstream Commit:** `binius-zk/binius64` `4110b5ad04dfcbd81d2ab3353401acb2d699ea01` (2026-12-29)
- **Parameters:** `StdHashSuite` (SHA-256 Merkle commitments), `log_inv_rate = 1`, `SECURITY_BITS = 96` (hardcoded upstream)
- **Methodology:** `nice -n 19`, median over 5 runs per configuration; isolated Peak RSS measured via `/proc/self/status` `VmHWM`.
- **Tests:** 2/2 test suites PASS (`zk_valid_and_negative_verification`, `non_zk_valid_and_negative_verification` — verifying valid proof and rejecting wrong root, wrong scope, wrong nullifier, wrong signal, tampered proof bytes, and truncated proof).

## Summary Results

| Mode | ZK Hiding? | Threads | Setup (ms) | Witness (ms) | Prove (ms) | Verify (ms) | Proof Size | Serialized PK / VK | Peak RSS (`VmHWM`) |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`ZKProver` / `ZKVerifier`** | **Yes** (IronSpartan + ZK BaseFold) | 1 | 430.86 | 1.53 | **278.02** | **291.47** | **378,272 B** (369.4 KiB) | 5.26 MiB / 3.47 MiB | **581.27 MB** |
| **`ZKProver` / `ZKVerifier`** | **Yes** (IronSpartan + ZK BaseFold) | 4 | 421.08 | 1.50 | **258.37** | **305.26** | **378,272 B** (369.4 KiB) | 5.26 MiB / 3.47 MiB | **581.78 MB** |
| `Prover` / `Verifier` (baseline) | **No** (validity only) | 1 | 9.25 | 1.53 | 9.92 | 3.39 | 135,936 B (132.8 KiB) | 5.26 MiB / 3.47 MiB | 34.72 MB |
| `Prover` / `Verifier` (baseline) | **No** (validity only) | 4 | 9.80 | 1.50 | 5.90 | 3.17 | 135,936 B (132.8 KiB) | 5.26 MiB / 3.47 MiB | 34.72 MB |

## Circuit & Setup Metrics

- **Circuit build time:** ~45–54 ms
- **Constraints:** `15,652` AND constraints, `0` IMUL constraints, `4,258` zero constraints (`24` public words, `20,207` private witness words)
- **Serialized setup sizes:**
  - `ZKProver`: `5,516,117 B` (5.26 MiB — includes `ConstraintSystem` + `KeyCollection`)
  - `ZKVerifier`: `3,641,786 B` (3.47 MiB — `ConstraintSystem` + `log_inv_rate`)
- **WASM buildability note:** Core crates compile with pure Rust fallbacks when x86 SIMD is absent, but browser WASM lacks `PCLMULQDQ`/`GFNI`/`SHA-NI` AND the ZK wrapper's **581 MB native peak RSS** already exceeds iOS Safari's ~450–500 MB tab memory ceiling.

## Key Engineering Observations

1. **ZK wrapper overhead dominates small circuits:** Adding the IronSpartan + Batched ZK BaseFold wrapper increases prove time by **~28–44×**, verify time by **~86–96×** (~290 ms verify), proof size by **2.78×** (378 KB), and peak RAM by **16.7×** (581 MB vs. 35 MB).
2. **Pure NIST SHA-256 assumption:** Zero algebraic hash risk — every Merkle node, leaf, nullifier, and PCS commitment uses standard SHA-256.
3. **Soundness gap:** Upstream `binius64` currently fixes `SECURITY_BITS = 96`; raising to 128 bits requires an upstream parameter bump.
