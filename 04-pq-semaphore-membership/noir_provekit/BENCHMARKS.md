# Benchmarks: Noir + ProveKit Depth-20 PQ Semaphore

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2, SHA-NI), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.96.0-nightly (d9563937f 2026-03-03)` (`nightly-2026-03-04`), `nargo 1.0.0-beta.26`, `RUSTFLAGS="-C target-cpu=native"`, `--profile release-fast` (`opt-level = 3`, `lto = "thin"`)
- **Upstream Commit:** `worldfnd/provekit` `88f109dd24fbe117eb313384378f3ebf0a33b1db` (2026-12-28)
- **Circuit Size:** Depth-20 Poseidon2 Merkle membership + 2-perm nullifier + signal binding (`6,132` R1CS constraints, `6,160` committed witnesses -> padded to $2^{13} = 8{,}192$ WHIR variables)
- **Soundness Regime:** **128-bit proved Johnson bound** (`DecodingRegime::Johnson`, `pow_bits = 10`, initial rate $1/4$, folding factor `3`)
- **ZK Hiding Status:** **PARTIAL ZK (Default `--witness-mode zk`)** — Spartan sumcheck blinding (`g`) + Zook hiding witness commitment are active, **but** the 3 linear witness evaluation claims `[A(α)·w, B(α)·w, C(α)·w]` are sent in the clear (`provekit/common/src/whir_r1cs.rs:147-149`). `--witness-mode standard` disables witness hiding altogether.
- **Methodology:** `nice -n 19`, 1 warm-up + median of 5 runs per configuration (`RAYON_NUM_THREADS=1` and `4`); Peak RSS measured per isolated child invocation via Linux `ru_maxrss` (`VmHWM`).
- **Tests:** All PASS — 3/3 Noir unit tests (`nargo test`), valid depth-20 prove+verify, `show-inputs` verification of all 4 public inputs (`root`, `scope`, `nullifier`, `signal_hash`), plus 9/9 negative tests (rejects wrong root, wrong scope, wrong nullifier, tampered `.np` bytes at offsets `0`, `32`, `mid`, `end`, cross-mode VK mismatch, and tampered `signal_hash` inside decompressed postcard payload).

## Summary Results

| Configuration | Threads | `.pkp` (XZ) | `.pkv` (Zstd) | Proof `.np` (Zstd) | Proof (Raw Postcard) | Core Prove (ms) | CLI Prove (ms) | Core Verify (ms) | CLI Verify (ms) | Prove Peak RSS | Verify Peak RSS |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`zk` + `skyscraper` (default)** | 1 | 150,013 B (146.5 KiB) | 82,810 B (80.9 KiB) | **235,030 B** (229.5 KiB) | 279,483 B | **83.70** | 112.99 | **27.50** | 36.05 | **22.62 MB** | 17.10 MB |
| **`zk` + `skyscraper` (default)** | 4 | 150,013 B (146.5 KiB) | 82,810 B (80.9 KiB) | **234,128 B** (228.6 KiB) | 279,387 B | **40.80** | 70.93 | **19.80** | 27.67 | **23.43 MB** | 16.47 MB |
| `standard` + `skyscraper` (non-hiding) | 1 | 149,885 B (146.4 KiB) | 82,690 B (80.8 KiB) | 119,233 B (116.4 KiB) | 164,930 B | 56.60 | 84.64 | 22.40 | 30.46 | 22.62 MB | 16.39 MB |
| `standard` + `skyscraper` (non-hiding) | 4 | 149,885 B (146.4 KiB) | 82,690 B (80.8 KiB) | 116,729 B (114.0 KiB) | 165,314 B | 27.90 | 56.55 | 13.60 | 21.04 | 24.08 MB | 16.65 MB |
| **`zk` + `sha256` (HW SHA-NI)** | 1 | 151,605 B (148.1 KiB) | 82,814 B (80.9 KiB) | **234,492 B** (229.0 KiB) | 278,811 B | **46.30** | 74.68 | **22.00** | 30.11 | **22.12 MB** | 16.74 MB |
| **`zk` + `sha256` (HW SHA-NI)** | 4 | 151,605 B (148.1 KiB) | 82,814 B (80.9 KiB) | **238,170 B** (232.6 KiB) | 279,579 B | **23.80** | 52.60 | **14.00** | 22.08 | **23.09 MB** | 17.00 MB |

*Notes:*
- `Core Prove` / `Core Verify` are the internal `provekit_backend_bn254` durations reported by `provekit-cli`'s tracing spans (excluding `.pkp`/`.pkv` disk deserialization and `.np` file write). `CLI Prove` / `CLI Verify` are full wall-clock subprocess times.
- `.np` proof sizes vary by ~1–4 KB across runs due to Zstd compression over random blinding bytes; medians over 5 runs are reported.

## Key Engineering Observations

1. **Tiny keys, fast native proving, ultra-low RAM:** For a pure depth-20 PQ Semaphore circuit (no RSA/passport verification), `.pkp` is only **146.5 KiB** (150 KB, far below the 1–10 MB budget), `.pkv` is **80.9 KiB**, Peak RSS is **22–24 MB**, and proving takes only **40.8–83.7 ms** (Skyscraper) or **23.8–46.3 ms** (SHA-256 with hardware SHA-NI) — under **100 ms** even single-threaded!
2. **Proved Johnson bound at ~230 KiB:** Unlike conjectured-FRI STARK prototypes, ProveKit `main` proves **128-bit soundness under the proved Johnson bound** with a **~229 KiB** compressed proof (well within Ministry's `< 250 KiB` ideal ceiling).
3. **Zook hiding overhead is ~2× proof size and ~1.5× prove time:** Enabling `--witness-mode zk` increases `.np` size from ~119 KB to ~235 KB and 1T core prove time from 56.6 ms to 83.7 ms.
4. **Verifier latency is near the 30 ms budget ceiling:** Core verification is **19.8–27.5 ms** (Skyscraper) / **14.0–22.0 ms** (SHA-256), dominated by R1CS matrix transposition (`6.7 ms`), `multiply_transposed_by_eq_alpha` (`4.5 ms`), and Zook verification (`9.1 ms`). Pre-transposing R1CS matrices in a long-lived verifier server would cut ~6.7 ms per proof.
5. **Remaining ZK-completeness gap:** As noted in `README.md`, ProveKit `88f109dd` explicitly warns that sending `[A(α)·w, B(α)·w, C(α)·w]` in the clear means a hiding witness commitment alone is **not full proof ZK**. Closing that gap before production deployment is essential for multi-use unlinkability of a single user's secret key `sk`.
6. **WASM & browser readiness:** ProveKit includes a `tooling/provekit-wasm` workspace crate and compiles for `wasm32-unknown-unknown`, though nightly Rust (`nightly-2026-03-04`) is currently required and single-threaded iOS Safari WASM proving remains to be benchmarked directly in-browser.
