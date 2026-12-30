# Candidate: Lattice-Based ZK & Folding (LaBRADOR, Greyhound, LatticeFold+, Neo / SuperNeo)

## Overview
A rapidly advancing research family building succinct transparent PQ arguments directly from **structured lattice assumptions (Module-SIS / Module-LWE)** instead of hash-based FRI/STARKs—including **LaBRADOR** (CRYPTO 2023), **Greyhound** (CRYPTO 2024), **LatticeFold+** (CRYPTO 2025), and **Neo / SuperNeo** (`ePrint 2025/294`, `2026/242`).

## The Case For Lattice-Based ZK (Long-Term Horizon)
- **Smallest post-quantum proof sizes in cryptography:** Non-ZK proof-of-knowledge benchmarks achieve **~53 KB** (Greyhound PCS opening) to **~58 KB** (LaBRADOR for $2^{20}$ constraints)—roughly **3×–10× smaller** than STARK/WHIR/Binius proofs.
- **Fast linear-time native provers:** Pay-per-bit Ajtai commitments (Neo/SuperNeo) and algebraic sumcheck range proofs (LatticeFold+) offer compelling native proving throughput without elliptic curves or trusted setups.
- **Natural fit for lattice credentials:** If Ministry later proves possession of ML-DSA/lattice credentials inside ZK, lattice-native proofs avoid expensive prime-field emulation of lattice ring arithmetic.

## Weaknesses, Risks & Honest Gaps
- **Not production-ready in late 2026 (research/PoC only):** Existing repositories (`lattirust/labrador`, `LaZer`, `NethermindEth/latticefold`) are research prototypes with **no audited production prover**, **no browser WASM or mobile SDK**, and **no Noir/Circom-class circuit compiler**.
- **ZK overhead & parameter fragility (cross-review catch):** The headline 53–58 KB numbers are *non-ZK* proofs of knowledge / PCS openings. Adding concrete zero-knowledge masking (`ePrint 2026/1289`, ZK-LaBRADOR) increases proof sizes and measured commitment-proof cost (**1.22 s prove / 0.62 s verify** on a single Tiger Lake-H core). Furthermore, the November 2026 **LEASH** preprint (`ePrint 2026/2898`) reported **completeness and knowledge-extraction issues** for specific original LaBRADOR parameters.
- **Stronger assumption than hash-only STARKs:** Introduces Module-SIS/MLWE assumptions with complex soundness-slack and rejection-sampling parameters rather than pure hash functions.

## Fit Summary for Ministry
Not viable for immediate production adoption in 2026 without a dedicated cryptography R&D team, **but the leading future-horizon candidate** if Ministry later needs < 60 KB PQ proofs once audited Rust/WASM toolchains stabilize.
