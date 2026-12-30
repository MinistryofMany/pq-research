# Benchmarks: Noir + ProveKit Depth-20 PQ-RLN (Native 254-bit `Fr`)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2, SHA-NI), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.96.0-nightly (d9563937f 2026-03-03)` (`nightly-2026-03-04`), `nargo 1.0.0-beta.26`, `RUSTFLAGS="-C target-cpu=native"`, `--profile release-fast` (`opt-level = 3`, `lto = "thin"`)
- **Upstream Commit:** `worldfnd/provekit` `88f109dd24fbe117eb313384378f3ebf0a33b1db`
- **Shamir Field:** Noir's native 254-bit prime field `Fr` (~253.6 bits, 126.8-bit PQ secret search, zero extension-field math)
- **Circuit Size:** Depth-20 Poseidon2 Merkle + rate commitment + `u32` quota check + `x != 0` + Shamir share (`6,709` R1CS constraints, `6,773` committed witnesses split into `w1 = 109`, `w2 = 6,664` due to LogUp 32-bit range checks, plus `2,217` virtual witnesses)
- **Soundness Regime:** **128-bit proved Johnson bound** (`DecodingRegime::Johnson`, `pow_bits = 10`, initial rate $1/4$, folding factor `3`)
- **ZK Hiding Status:** **PARTIAL ZK (`--witness-mode zk`)** — Spartan sumcheck blinding + Zook hiding witness commitment active, **but** `[A(α)·w, B(α)·w, C(α)·w]` are sent unblinded (`provekit/common/src/whir_r1cs.rs:147-149`). `--witness-mode standard` disables witness hiding altogether.
- **Methodology:** `nice -n 19`, 1 warm-up + median of 5 runs per configuration (`RAYON_NUM_THREADS=1` and `4`); Peak RSS measured per isolated child invocation via Linux `ru_maxrss` (`VmHWM`).
- **Tests:** All PASS — 6/6 Noir unit tests (`nargo test`), end-to-end two-proof BN254 `Fr` slashing recovery (`s_recovered == s` extracted directly from verified `proof1.np` and `proof2.np` via `show-inputs`), plus 10/10 ProveKit negative tests.

## Summary Results

| Configuration | Threads | `.pkp` (XZ) | `.pkv` (Zstd) | Proof `.np` (Zstd) | Proof (Raw Postcard) | Core Prove (ms) | CLI Prove (ms) | Core Verify (ms) | CLI Verify (ms) | Prove Peak RSS | Verify Peak RSS |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`zk` + `skyscraper` (default)** | 1 | 163,933 B (160.1 KiB) | 88,560 B (86.5 KiB) | **292,133 B** (285.3 KiB) | 338,700 B | **120.00** | 150.69 | **30.10** | 39.37 | **25.76 MB** | 18.25 MB |
| **`zk` + `skyscraper` (default)** | 4 | 163,933 B (160.1 KiB) | 88,560 B (86.5 KiB) | **291,111 B** (284.3 KiB) | 338,476 B | **61.30** | 94.14 | **19.70** | 28.71 | **26.57 MB** | 19.34 MB |
| `standard` + `skyscraper` (non-hiding) | 1 | 163,805 B (160.0 KiB) | 88,440 B (86.4 KiB) | 139,291 B (136.0 KiB) | 214,931 B | 94.20 | 125.17 | 24.50 | 32.81 | 25.45 MB | 18.74 MB |
| `standard` + `skyscraper` (non-hiding) | 4 | 163,805 B (160.0 KiB) | 88,440 B (86.4 KiB) | 140,359 B (136.0 KiB) | 214,931 B | 48.30 | 79.01 | 15.30 | 22.85 | 26.33 MB | 19.05 MB |
| **`zk` + `sha256` (HW SHA-NI)** | 1 | 163,925 B (160.1 KiB) | 88,563 B (86.5 KiB) | **293,432 B** (286.6 KiB) | 338,188 B | **71.80** | 103.34 | **24.20** | 34.34 | **26.02 MB** | 18.48 MB |
| **`zk` + `sha256` (HW SHA-NI)** | 4 | 163,925 B (160.1 KiB) | 88,563 B (86.5 KiB) | **289,783 B** (283.0 KiB) | 338,220 B | **41.10** | 72.16 | **16.10** | 24.36 | **25.89 MB** | 19.23 MB |

*Notes:*
- `Core Prove` / `Core Verify` are the internal `provekit_backend_bn254` durations reported by `provekit-cli`'s tracing spans (excluding `.pkp`/`.pkv` disk deserialization and `.np` file write). `CLI Prove` / `CLI Verify` are full wall-clock subprocess times.
- `.np` sizes vary by ~1–4 KB across runs due to Zstd compression over random blinding bytes; medians over 5 runs are reported.

## Key Engineering Observations

1. **Simplest RLN arithmetic, tiny keys, and ~26 MB RAM:** The entire RLN circuit is ~70 lines of standard Noir over native 254-bit `Fr`, `.pkp` is only **160.1 KiB**, `.pkv` is **86.5 KiB**, Peak RSS is **~25.8–26.6 MB**, and proving runs in **71.8 ms (1T) / 41.1 ms (4T)** with SHA-256 PCS (or **120.0 ms 1T / 61.3 ms 4T** with Skyscraper).
2. **Proved 128-bit Johnson bound:** Unlike Plonky3's conjectured FRI regime or Binius64's hardcoded 96-bit security, ProveKit proves **128-bit soundness under the proved Johnson bound** at **~283–287 KiB** compressed proof size.
3. **Optimization opportunity (`w2` elimination):** Using Noir `u32` triggers ProveKit's LogUp range-check lookup, splitting witnesses into `w1 = 109` and `w2 = 6,664` and adding ~57 KiB to `.np` proofs (and ~36 ms 1T prove time) vs. the single-commitment Folder 04 Semaphore circuit (`235 KiB` / `83.7 ms`). Replacing the `u32` range check with 16 explicit boolean bit constraints in Noir would collapse `w2` to `0`, dropping proof size back to ~235 KiB and 1T proving to ~85 ms (`skyscraper`) / ~47 ms (`sha256`).
4. **Partial-ZK blocker for high-frequency chat:** Until ProveKit blinds `[A(α)·w, B(α)·w, C(α)·w]` (tracked in `provekit/common/src/whir_r1cs.rs:147-149`), repeated proofs from the same room secret `s` leak 3 linear witness evaluations per message; full evaluation blinding must land upstream before Discreetly production cutover.
