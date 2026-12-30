# Candidate: Binius64 (`binius-zk/binius64` — Binary Tower Fields + SHA-256 / BLAKE3)

## Overview
Build the PQ Semaphore circuit in Rust using **Binius64** (`binius-zk/binius64`, Irreducible's v1 successor to the deprecated Binius V0), which operates natively over **binary tower fields** ($\mathbb{F}_{2^k}$, 1-bit to 64/128-bit words) with `--zk` enabled (wrapping its core linear IOP in an IronSpartan / Batched ZK BaseFold outer argument).

## The Case For Binius64
- **Zero algebraic-hash risk:** Native binary-field XOR/AND/shift operations make **NIST-standard SHA-256, SHA-3, and BLAKE3 ~64× cheaper** than in prime fields—completely sidestepping Poseidon2 algebraic cryptanalysis (`2026/150`, `2026/306`) and small-field sponge-capacity gymnastics.
- **Pure hash-based transparent PQ security:** Only assumes collision-resistant standard hashes (no lattices, no elliptic curves, no trusted setup).
- **Strong low-RAM native architecture:** Binary-field representation avoids inflating 1-bit/64-bit values into large prime field elements, keeping memory pressure low (especially valuable if Ministry ever ships native mobile apps via Mopro/Rust).
- **Clean binary-field extension math:** If shared with PQ RLN, $\mathbb{F}_{2^{256}}$ gives exact 256-bit Shamir secret sharing naturally.

## Weaknesses, Risks & Honest Gaps
- **Browser WASM hardware-instruction penalty (critical gap):** Native Binius64 speed leans heavily on x86 `GFNI`/`CLMUL`/`AVX-512` and ARM `PMULL` carry-less multiplication instructions. **Browser WebAssembly (`simd128`) lacks native `CLMUL`/`GFNI`/`PMULL`**, causing a much steeper browser slowdown vs. native than 31-bit prime-field STARKs (Stwo/Plonky3).
- **Benchmark attribution warning (cross-review catch):** PSE's widely cited ~5 s / 22–45 MB mobile SHA-256 result was measured on **original non-ZK Binius V0**, *not* Binius64 with `--zk` enabled! Real mobile-browser `--zk` Binius64 latency and RAM are currently **unmeasured**.
- **Proof size & verifier latency:** Binius64 proofs are roughly constant around **~188–350 KiB** (relatively large for a tiny depth-20 Merkle circuit), with multi-threaded cloud verifier timings around **~15–34 ms** on larger benchmarks (slower than Groth16 or WHIR).
- **ZK is opt-in (`--zk`):** Core LIOP is non-hiding; must ensure `--zk` wrapper is enabled and independently audited.
- **Rust-only circuit authoring:** Circuits are written in `binius_circuits` (younger v1 API, no Noir/Circom compiler).

## Custom Engineering & Lean 4 Effort
- Comparable to Option 1B (Custom Rust circuits): ~4,500–7,000 LOC Rust/WASM/TS (~65–120 LLM hrs) + ~3,500–6,000 LOC Lean 4 (~90–170 LLM hrs) → **~155–290 frontier LLM hours**.
