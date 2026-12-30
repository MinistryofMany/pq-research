# Benchmarks: Anthropic `000013-pq-vrf` (Ascon Ring VRF, Ascon VRF, Lattice VRF)

- **Host:** AMD Ryzen 7 5800X (8C/16T), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** `rustc 1.99.1`, `cargo 1.99.0`
- **Upstream Commit:** `anthropics/crypto-notes` `a9d52cd52f439085d5bcb306a8c318cd258878e9` (2026-12-22)
- **Execution:** Single-threaded (crates are single-threaded; no Rayon dependency), `nice -n 19`, median over 21 samples (5 samples for `ascon-vrf Slow` and `portable` runs; 9 samples for `lattice-vrf`).
- **Tests:** 3/3 adapter positive+negative tests PASS; 39/39 default upstream `ascon-ring-vrf` tests (unit, flags, rejection, traits, vectors, doctest) PASS.

## 1. Ascon Ring VRF (`ascon-ring-vrf`, Unmodified Fixed-1024 Crate)

All logical ring sizes $N \le 1024$ pad unused slots by repeating the last member key to 1,024 keys (40,960 B raw ring). Proof size is constant **4,428 B** (4,436 B with the +8 B salt required for the stronger quantum PR bound).

### Native x86-64 (`RUSTFLAGS="-C target-cpu=native"`, AES-NI / AVX2 / PCLMULQDQ)

| Logical Ring Size $N$ | Padded Ring | Suite | Ring Hash (ms) | Prove (ms) | Verify (ms) | Proof Size (B) | Peak RSS (`VmHWM`) |
| ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| 16 | 1,024 | `Suite::Aes` | 0.077 | 3.279 | 2.098 | 4,428 | 4.54 MB |
| 16 | 1,024 | `Suite::Shake` | 0.077 | 7.943 | 6.735 | 4,428 | 4.54 MB |
| 64 | 1,024 | `Suite::Aes` | 0.062 | 3.268 | 2.059 | 4,428 | 4.54 MB |
| 64 | 1,024 | `Suite::Shake` | 0.062 | 7.890 | 6.619 | 4,428 | 4.54 MB |
| 256 | 1,024 | `Suite::Aes` | 0.065 | 3.253 | 2.055 | 4,428 | 4.54 MB |
| 256 | 1,024 | `Suite::Shake` | 0.065 | 7.760 | 6.600 | 4,428 | 4.54 MB |
| 1,024 | 1,024 | `Suite::Aes` | 0.064 | 3.274 | 1.937 | 4,428 | 4.54 MB |
| 1,024 | 1,024 | `Suite::Shake` | 0.064 | 7.913 | 6.491 | 4,428 | 4.54 MB |

### Portable Backend (`--features portable`, No Hardware Intrinsics — WASM/Scalar Proxy)

| Logical Ring Size $N$ | Suite | Ring Hash (ms) | Prove (ms) | Verify (ms) | Proof Size (B) | Peak RSS (`VmHWM`) |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| 16 | `Suite::Aes` | 0.092 | 110.426 | 100.009 | 4,428 | 4.50 MB |
| 16 | `Suite::Shake` | 0.092 | 22.273 | 13.287 | 4,428 | 4.50 MB |
| 64 | `Suite::Aes` | 0.075 | 109.561 | 100.035 | 4,428 | 4.50 MB |
| 64 | `Suite::Shake` | 0.075 | 24.098 | 13.240 | 4,428 | 4.50 MB |
| 256 | `Suite::Aes` | 0.073 | 107.733 | 101.561 | 4,428 | 4.50 MB |
| 256 | `Suite::Shake` | 0.073 | 23.003 | 13.180 | 4,428 | 4.50 MB |
| 1,024 | `Suite::Aes` | 0.077 | 108.144 | 101.050 | 4,428 | 4.50 MB |
| 1,024 | `Suite::Shake` | 0.077 | 22.692 | 13.682 | 4,428 | 4.50 MB |

Note: Without AES-NI (as in browser WASM), `Suite::Shake` is **~4.8× faster to prove** and **~7.4× faster to verify** than `Suite::Aes` (~23 ms / ~13 ms vs. ~108 ms / ~101 ms), with stronger classical/quantum security assumptions (no ideal-cipher assumption on AES).

## 2. $O(N)$ Ring Scaling Behavior (Up to $2^{20}$ Members)

Measured directly using `vrf-primitives` (`Xof::shake128` ring hashing + 3× `GF(2^128)` packed-key inner product per key matching `ring::table`):

| Ring Size $N$ | Raw Ring Payload (40 B/pk) | SHAKE128 Ring Hash (ms) | Table `GF(2^128)` Compress (ms) | Unpadded Proof Size (formula, deg 9) |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 0.6 KB | 0.001 | 0.002 | 4,418 B (4 sel bits) |
| 64 | 2.5 KB | 0.004 | 0.008 | 4,421 B (6 sel bits) |
| 256 | 10.0 KB | 0.014 | 0.032 | 4,423 B (8 sel bits) |
| 1,024 | 40.0 KB | 0.058 | 0.129 | **4,428 B** (11 sel bits, crate) |
| 4,096 | 160.0 KB | 0.236 | 0.520 | 4,433 B (15 sel bits) |
| 16,384 | 640.0 KB | 0.964 | 2.114 | 4,439 B (19 sel bits) |
| 65,536 | 2,560.0 KB (2.5 MB) | 4.049 | 8.654 | 4,444 B (23 sel bits) |
| 262,144 | 10,240.0 KB (10 MB) | 16.818 | 34.045 | 4,452 B (29 sel bits) |
| 1,048,576 ($2^{20}$) | 40,960.0 KB (40 MB) | 60.565 | 137.370 | 4,459 B (34 sel bits) |

**Key takeaway vs. depth-20 Merkle STARKs:** Proof size grows logarithmically (+31 B from $2^{10}$ to $2^{20}$), staying ~25–75× smaller than STARK proofs. However, **bandwidth and verifier/prover memory grow linearly $O(N)$**: at $2^{20}$ members, every client and server must hold and scan a **40 MiB** public-key table (vs. a single 32-byte Merkle root for STARKs).

## 3. Companion Single-Key VRFs (`ascon-vrf` & `lattice-vrf`)

| Primitive | Variant / Backend | Public Key | Proof Size | Keygen (ms) | Prove (ms) | Verify (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `ascon-vrf` | `Recommended` (native AES-NI/PCLMULQDQ) | 56 B | 3,464 B | <0.01 | 4.014 | 2.412 |
| `ascon-vrf` | `Fast` (native AES-NI/PCLMULQDQ) | 56 B | 4,103 B | <0.01 | 1.292 | 0.626 |
| `ascon-vrf` | `Slow` (native AES-NI/PCLMULQDQ) | 56 B | 3,204 B | <0.01 | 23.397 | 15.698 |
| `ascon-vrf` | `Recommended` (portable scalar) | 56 B | 3,464 B | <0.01 | 187.868 | 84.467 |
| `ascon-vrf` | `Fast` (portable scalar) | 56 B | 4,103 B | <0.01 | 20.562 | 11.900 |
| `ascon-vrf` | `Slow` (portable scalar) | 56 B | 3,204 B | <0.01 | 1,286.172 | 605.006 |
| `lattice-vrf` | MLWE Cat-1 (`integer` backend) | 323,328 B | 886 B (885–888 B) | 10.56 | 187.117 | 39.751 |

## 4. Key / Setup Size & WASM Status

- **Setup size:** **0 B** (transparent; no proving/verifying keys beyond the 40 B/member public-key list).
- **WASM buildability:** **Verified `wasm32-unknown-unknown` clean build** (`cargo check --release --target wasm32-unknown-unknown --features portable` on `ascon-ring-vrf` succeeded in 1.18 s with zero errors or warnings). Zero external crates.io dependencies (`#![deny(unsafe_code)]`), ~23 ms portable native proxy with `Suite::Shake`.
