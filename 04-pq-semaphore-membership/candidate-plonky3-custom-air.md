# Candidate: Polygon Plonky3 (Modular FRI / WHIR STARK Toolkit)

## Overview
Build a custom Rust AIR for PQ Semaphore on **Polygon Plonky3** (`Plonky3/Plonky3`, the active modular successor to the officially deprecated/archived Plonky2), choosing a small prime field (**BabyBear** $2^{31}-2^{27}+1$, **KoalaBear** $2^{31}-2^{24}+1$, or **Goldilocks** $2^{64}-2^{32}+1$), a hash function (Poseidon2, Rescue-Prime, or BLAKE3), and an opt-in hiding commitment scheme (**`HidingFriPcs`** or WHIR).

## The Case For Plonky3
- **Opt-in hiding PCS already exists upstream:** Unlike raw Stwo demos, `p3-fri` ships **`HidingFriPcs`**, giving a concrete upstream primitive for zero-knowledge witness hiding (still requiring end-to-end AIR/blinding verification).
- **Flexible field & PCS modularity:** Supports **Goldilocks** (64-bit, where a degree-4 extension gives ~256 bits cleanly—great if sharing the stack with PQ RLN!) as well as 31-bit BabyBear/KoalaBear (which ship native binomial extensions of degrees 4, 5, and 8), and allows swapping FRI for **WHIR** for sub-millisecond PCS openings.
- **Zero `.zkey` download & fast `simd128` WASM:** Only a ~1–3 MB WASM binary, with mature Rust ecosystem adoption (powers SP1, Valida, OpenVM, and PSE's Spartan-WHIR R&D).
- **Compact STARK proofs (~60–250 KB)** and fast native Rust verification.

## Weaknesses, Risks & Honest Gaps
- **Toolkit, not a turnkey circuit SDK:** Requires hand-writing custom Rust AIRs and verifying that the entire prover pipeline (not just `HidingFriPcs`, but every public/private boundary and lookup) preserves zero knowledge.
- **Historical FRI verifier soundness advisory (`GHSA-f69f-5fx9-w9r9`):** Plonky3 has had real upstream soundness bugs in verifier code—pinning exact audited commits and checking the exact audit scope of Plonky3 crates is mandatory.
- **No measured mobile-browser hiding Semaphore benchmark:** Like Stwo, single-threaded iOS Safari proving speed, peak RAM, and bundle size for a hiding Ministry circuit must be benchmarked directly.
- **Poseidon2 algebraic-attack & sponge-capacity sizing:** 2026 reduced-round CICO and matrix-skipping attacks (`2026/150`, `2026/306`) plus the single-squeeze quantum sponge bound $\min(d,c)/3$ (`arXiv:2609.28469`) require wide sponges (e.g., 13 BabyBear elements for 384-bit capacity) or using Rescue-Prime / BLAKE3.

## Custom Engineering & Lean 4 Effort (`ministry-pq-semaphore` Option 1B)
- **Code:** ~5,100–7,900 LOC Rust/WASM/TS → **~70–130 frontier LLM hours**.
- **Lean 4:** ~4,000–7,000 LOC → **~100–200 frontier LLM hours**.
- **Total:** **~170–330 frontier LLM hours**.
