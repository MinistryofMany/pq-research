# Candidate: Custom AIR RLN on Plonky3 or Stwo (True Extension-Field Shamir)

## Overview
Build a custom Rust STARK AIR for RLN on **Polygon Plonky3** (using **Goldilocks** $\mathbb{F}_{p^4} \approx 256\text{ bits}$ or **BabyBear/KoalaBear** $\mathbb{F}_{p^8} \approx 247.3\text{–}247.9\text{ bits}$ with `HidingFriPcs` / WHIR) or **StarkWare Stwo** (Mersenne31 extension field + explicit trace blinding). Implement the RLN Shamir line $y = s + a_1 \cdot x$ strictly over **one true degree-$d$ extension field** with canonical extension-field inversion in Discreetly's slashing code.

## The Case For Custom AIR Extension-Field RLN
- **Best chance at true interactive chat speed in single-threaded mobile browsers:** Small-field STARKs (`simd128`-friendly) have the fastest CPU/WASM proving path—critical for Discreetly chat where users send messages every few seconds and iOS Safari may run single-threaded without `SharedArrayBuffer`.
- **Zero `.zkey` / `.pkp` download (~1–3 MB WASM only):** Fast mobile cold start when joining a Discreetly chat room.
- **Smaller proofs than ProveKit (~60–250 KB):** ~2×–5× lower per-message upload bandwidth on mobile cellular networks and smaller persistent Postgres rows.
- **Clean extension-field alignment in Plonky3:** Plonky3 natively ships Goldilocks degree-4 (~256 bits) and BabyBear/KoalaBear degree-8 (~247.3–247.9 bits; note Plonky3 does *not* ship degree-9!), avoiding the broken 9-limb product-ring trap.
- **Reuses hash & Merkle AIR gadgets** directly from `ministry-pq-semaphore` (Option 1B).

## Weaknesses, Risks & Honest Gaps
- **Highest cryptographic engineering & audit burden:** Hand-written AIR constraints for extension-field multiplication, `0 <= messageId < userMessageLimit` range checks, Merkle path hashing, AND explicit zero-knowledge blinding (`HidingFriPcs` / Stwo blinding) are subtle and easy to get fatally wrong without formal verification and an external audit.
- **Extension-field serialization & slashing precision:** Discreetly's API and ephemeral Redis collision store (`eph:nul:... -> "<x>:<y>"`) must serialize full degree-$d$ extension-field tuples canonically and implement exact extension-field inversion $(x_2 - x_1)^{-1} \in \mathbb{F}_{p^d}$ (checked against irreducible polynomial/basis).
- **Poseidon2 cryptanalysis & sponge width:** Requires vetted full-round canonical parameters and wide enough sponge capacity against quantum sponge bounds ($\min(d,c)/3$) and 2026 algebraic attacks (`2026/150`, `2026/306`).
- **Historical Plonky3 verifier soundness advisory (`GHSA-f69f-5fx9-w9r9`):** Requires pinning audited verifier releases.

## Custom Engineering & Lean 4 Effort (`ministry-pq-rln` Option 2B, sharing Lib 1B)
- **Code:** ~3,500–4,800 LOC incremental Rust AIR + extension-field Shamir/WASM/TS → **~50–90 frontier LLM hours**.
- **Lean 4:** ~3,000–5,500 LOC incremental (extension-field irreducibility, zero-divisor freedom, Shamir recovery over $\mathbb{F}_{p^d}$, AIR soundness → **~80–160 frontier LLM hours**).
- **Total:** **~130–250 frontier LLM hours**.
