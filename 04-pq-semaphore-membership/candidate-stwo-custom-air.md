# Candidate: StarkWare Stwo (Circle STARKs over Mersenne31)

## Overview
Build a custom `no_std` Rust **Circle STARK** Algebraic Intermediate Representation (AIR) for PQ Semaphore on top of **StarkWare Stwo** (`starkware-libs/stwo`), operating over the 31-bit **Mersenne31** field ($\mathbb{M}_{31} = 2^{31}-1$) with Poseidon2 or BLAKE2s/BLAKE3 commitments, compiled directly to browser WASM with `+simd128`.

## The Case For StarkWare Stwo
- **Zero `.zkey` / prover-key download:** Only a compact **~1–3 MB WASM binary** needs to be downloaded and cached by browsers—ideal for mobile cold-start UX.
- **Built for consumer CPU & WASM `simd128` speed:** Mersenne31 maps cleanly onto 4×32-bit `simd128` vector lanes available in every desktop and mobile browser (Chrome, Firefox, Safari) without needing WebGPU. Stwo achieves **500,000+ batched Poseidon2 hashes/sec** natively and includes a fast `no_std` Rust verifier.
- **Pure hash-based transparent PQ security:** Zero elliptic curves, zero trusted setup.
- **Compact-to-moderate STARK proof sizes:** Typically **~80–350 KB** depending on trace size, security parameters, and hash function—potentially smaller than ProveKit's 635 KB proofs.
- **Strong single-threaded fallback potential:** High raw CPU efficiency helps keep single-threaded Safari WASM viable even when `SharedArrayBuffer` / COOP-COEP is unavailable.

## Weaknesses, Risks & Honest Gaps
- **NOT zero-knowledge by default (critical safety burden):** Raw Stwo benchmarks and examples are *validity proofs* without witness hiding. You must explicitly engineer, verify, and externally audit trace blinding rows and masking polynomials so FRI queries cannot leak the user's Merkle path.
- **Steepest cryptography engineering & audit burden:** Requires hand-writing custom low-level Circle-STARK AIR constraint tables in Rust (no mature Circom/Noir-style high-level compiler for custom Stwo AIRs).
- **Unmeasured mobile-browser hiding Semaphore benchmark:** StarkWare's 500k hashes/s headline is batched native Poseidon2 throughput—it excludes private Merkle witness generation, ZK blinding overhead, WASM compilation spikes, and serialization on iOS Safari.
- **31-bit field & Poseidon2 cryptanalysis constraints:** To meet 128-bit PQ security (and quantum sponge collision bounds $\min(d,c)/3$), digests and sponge capacities require wide states (8–13+ M31 elements), and Poseidon2 over 31-bit fields is under active algebraic scrutiny (`ePrint 2026/150`, `2026/306`)—or switching to BLAKE3 increases trace size.

## Custom Engineering & Lean 4 Effort (`ministry-pq-semaphore` Option 1B)
- **Code:** ~2,500–4,000 LOC custom Rust AIR + blinding + ~2,000–3,000 LOC Rust/WASM SDK & LeanIMT + ~600–900 LOC TS (**5,100–7,900 LOC** → **~70–130 frontier LLM hours**).
- **Lean 4:** ~4,000–7,000 LOC (AIR polynomial constraint soundness/completeness, blinding & field specs → **~100–200 frontier LLM hours**).
- **Total:** **~170–330 frontier LLM hours**.
