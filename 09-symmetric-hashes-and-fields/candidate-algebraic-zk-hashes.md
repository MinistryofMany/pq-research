# Candidate: Algebraic ZK-Friendly Hashes (`Poseidon2` vs. `Rescue-Prime / RPO`)

## Overview
Inside prime-field STARKs (Plonky3, Stwo, ProveKit over prime fields), standard hashes like SHA-256 cost ~25,000–30,000 constraints per compression, whereas algebraic hashes cost only ~250–1,000 constraints—making client-side mobile proving 10×–50× faster.

*(Critical codebase clarification: Ministry's current `poseidon-lite/poseidon2` import is **2-input original Poseidon over BN254**, NOT the newer **Poseidon2** permutation published in `ePrint 2023/323`. Changing from BN254 Poseidon to any small-field Poseidon2 or Rescue-Prime changes every Merkle root and nullifier.)*

| Algebraic Hash | Speed Inside Prime-Field STARKs | Native Speed Outside ZK | Cryptanalytic Posture (Late 2026) | Best Pairing |
| :--- | :--- | :--- | :--- | :--- |
| **Poseidon2** *(canonical full-round over BabyBear / KoalaBear / M31 / Goldilocks / `Fr`)* | **Fastest** (~250–400 constraints; 500k–600k+ hashes/s in Stwo/Plonky3) | Very fast | **Active algebraic scrutiny:** EF Poseidon Initiative yielded **ePrint 2026/150** (resultant-based CICO attacks on reduced-round 31-bit Poseidon2) and **ePrint 2026/306** (*"Skipping Class"* weak-matrix & mode-specific round-skipping) plus CRYPTO 2026 Graeffe root-finding. **Full-round vetted instances with audited MDS matrices remain unbroken**, but margins are narrower than SHA-256. | Stwo, Plonky3, ProveKit (when prioritizing fastest phone proving) |
| **Rescue-Prime / RPO** *(over Goldilocks / prime fields)* | **Moderate** (~2×–4× heavier than Poseidon2 due to forward $x^\alpha$ + inverse $x^{\alpha^{-1}}$ S-boxes) | Slower outside ZK (high-degree inverse exponentiation) | **More conservative algebraic design:** Alternating forward/inverse S-boxes resist simple linearization and subspace-skipping attacks better than Poseidon2; full 14-round Goldilocks instances hold. | Miden, Winterfell, conservative Plonky3 custom AIRs |

## Critical Quantum Sponge Capacity Finding (`arXiv:2609.28469`, Sept 2026)
- Cross-review verified Carolan & Majenz (`arXiv:2609.28469`): in the single-squeeze ideal-permutation model, a sponge with digest $d$ and capacity $c$ has generic quantum collision bound **$\min(d, c)/3$**—meaning **a 256-bit sponge capacity does NOT give 128-bit unrestricted quantum collision resistance** (~85.3 bits only!).
- Achieving 384-bit capacity for strict unrestricted-QROM 128-bit collision resistance requires **13 BabyBear/KoalaBear/M31 elements** or **6 Goldilocks elements** (plus rate elements—driving wider permutation states like $t = 24$).
- Note also that applying a bit-sponge theorem to a fixed-input compression function requires a separate argument; full-round canonical parameters from Plonky3/Stwo/EF must be used verbatim (never reduced rounds or ad-hoc matrices).

## Trade-Off Summary
- **Choose Poseidon2** if mobile/browser STARK proving speed is paramount and you accept monitoring EF Poseidon Cryptanalysis Initiative updates + using strictly vetted full-round parameters with adequate capacity.
- **Choose Rescue-Prime / RPO** if you want a prime-field STARK with stronger resistance to algebraic linearization at a ~2×–4× prover speed cost.
- **Skip algebraic hashes completely** (use **SHA-256 / BLAKE3** with **Binius64** or **ProveKit SHA-256**) if you want zero novel algebraic-hash risk.
