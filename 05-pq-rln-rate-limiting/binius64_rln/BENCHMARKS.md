# Benchmarks: Binius64 Depth-20 SHA-256 + $\mathbb{F}_{2^{256}}$ PQ-RLN

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2 + PCLMULQDQ + SHA-NI, no AVX-512/GFNI), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.99.1`, `cargo 1.99.0`, `RUSTFLAGS="-C target-cpu=native"`
- **Upstream Commit:** `binius-zk/binius64` `4110b5ad04dfcbd81d2ab3353401acb2d699ea01`
- **Shamir Field:** $K = \mathbb{F}_{2^{256}}$ (`binius_field::GhashSq256b = F_{2^{128}}[Y] / (Y^2 + X \cdot Y + X)`, zero divisors impossible)
- **Parameters:** `StdHashSuite` (SHA-256 Merkle commitments), `log_inv_rate = 1`, **`SECURITY_BITS = 96`** (hardcoded upstream — below 100–128-bit target)
- **Methodology:** `nice -n 19`, median over 5 runs per isolated process (`RAYON_NUM_THREADS=1` and `4`); Peak RSS via `/proc/self/status` `VmHWM`.
- **Tests:** 3/3 test suites PASS (`gf256_roundtrip_and_inversion_exact`, `zk_end_to_end_slashing_and_negative_tests`, `non_zk_baseline_positive_and_negative` — including full $\mathbb{F}_{2^{256}}$ Shamir slashing recovery, leaf `rateCommitment` re-derivation, and all 10 negative checks).

## Summary Results

| Mode | ZK Hiding? | Threads | Setup (ms) | Witness (ms) | Prove (ms) | Verify (ms) | Proof Size | Serialized PK / VK | Peak RSS (`VmHWM`) |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`ZKProver` / `ZKVerifier`** | **Yes** (IronSpartan + ZK BaseFold) | 1 | 508.47 | 1.75 | **343.81** | **377.76** | **378,320 B** (369.5 KiB) | 5.53 MiB / 3.65 MiB | **580.71 MB** |
| **`ZKProver` / `ZKVerifier`** | **Yes** (IronSpartan + ZK BaseFold) | 4 | 519.18 | 1.63 | **332.28** | **425.53** | **378,320 B** (369.5 KiB) | 5.53 MiB / 3.65 MiB | **581.46 MB** |
| `Prover` / `Verifier` (baseline) | **No** (validity only) | 1 | 15.79 | 1.70 | **10.47** | **3.78** | **135,984 B** (132.8 KiB) | 5.53 MiB / 3.65 MiB | **36.50 MB** |
| `Prover` / `Verifier` (baseline) | **No** (validity only) | 4 | 13.46 | 2.01 | **8.07** | **4.79** | **135,984 B** (132.8 KiB) | 5.53 MiB / 3.65 MiB | **37.53 MB** |

## Circuit & Setup Metrics

- **Circuit build time:** `~60.5–65.3 ms`
- **Constraints:** `16,387` AND constraints, `0` IMUL constraints, `324` BMUL constraints, `4,569` zero constraints (`40` public words, `21,225` private witness words)
- **Serialized setup sizes:**
  - `ZKProver`: `5,798,087 B` (5.53 MiB)
  - `ZKVerifier`: `3,826,434 B` (3.65 MiB)

## Key Engineering Observations

1. **ZK wrapper is currently prohibitive for Discreetly web chat:** While the underlying non-ZK SHA-256 + $\mathbb{F}_{2^{256}}$ circuit is extremely fast (`8.1–10.5 ms` prove / `3.8 ms` verify / `36.5 MB` RAM), Binius64's IronSpartan + Batched ZK BaseFold wrapper inflates proving **33–41×** (`332–344 ms`), verification **89–100×** (**`378–426 ms`**, ~20× above Discreetly's `1–20 ms` server verifier budget!), proof size **2.78×** (`369.5 KiB`), and native Peak RSS **15.9×** (**`581 MB`**, already exceeding iOS Safari's ~450–500 MB tab Jetsam ceiling before adding browser WASM overhead or losing x86 `PCLMULQDQ`/`SHA-NI`).
2. **Zero algebraic-hash risk & exact 256-bit Shamir field:** Every hash uses standard NIST SHA-256 and Shamir sharing runs natively in `GhashSq256b` ($\mathbb{F}_{2^{256}}$), eliminating both algebraic-hash assumptions and extension-field zero divisors.
3. **Upstream security gap:** `binius-verifier::SECURITY_BITS` is hardcoded to **`96` bits**, below Ministry's `100–128`-bit PQ soundness floor.
