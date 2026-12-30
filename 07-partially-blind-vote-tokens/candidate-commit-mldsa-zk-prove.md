# Candidate: Commit + Standard ML-DSA Sign + PQ-ZK Proof of Signature (`SmallWood+` / In-Circuit ML-DSA)

## Overview
Avoid both bespoke blind-signature math *and* Merkle cohort-timing delays by having Signet sign a hiding commitment using **ordinary, standardized FIPS 204 ML-DSA**:

1. **Issuance:** Browser samples 256-bit secret `s` (or ephemeral `pk_vote`) and random opening `r`, computes hiding commitment `C = H("vote-leaf", scope, s, r)`, and requests Signet's signature. Signet enforces `UNIQUE(group, participant, version)` and signs `("vote-credential", scope, C)` with **standard ML-DSA-44/65** under the group's common key.
2. **Redemption:** Without revealing `C`, `r`, or the ML-DSA signature (revealing any of them breaks unlinkability!), the browser generates a **PQ-ZK proof** proving knowledge of `(s, r, C, sig)` such that `sig` is a valid ML-DSA signature under the group's public key on `("vote-credential", scope, C)`, and outputs deterministic upsert handle `J = PRF_s("vote-use", scope)` (or certifies ephemeral `pk_vote` for `< 1 ms` subsequent edits!).

## The Case For Commit + Standard ML-DSA + PQ-ZK Prove
- **Immediate bearer entitlement (no Merkle cohort delay or witness download):** A voter can obtain their signed commitment and redeem it immediately without waiting for other reviewers to enroll or downloading a tree.
- **100% standardized FIPS 204 ML-DSA on Signet:** Eliminates all interactive blind-signature concurrency (ROS) attacks, multi-round restarts, and custom lattice trapdoor sampling on the server.
- **Preserves Signet's 1-tuple boundary and public offline verification** cleanly using one common group public key.
- **Compatible with ephemeral `pk_vote` edits:** Proving possession once to certify `pk_vote` keeps subsequent vote edits `< 1 ms`!

## Weaknesses, Risks & Honest Gaps
- **Proving ML-DSA verification inside a PQ-ZK circuit is heavy on phone browsers:** In-circuit ML-DSA requires proving NTTs, SHAKE256 (`ExpandA`/challenge hashing), polynomial multiplication, and hint/norm checks:
  - **SmallWood+** (`ePrint 2026/2961`, single-thread Intel Core Ultra 7 255H, Python/C research code): ML-DSA-44 blind-sig proof = **87.9 KB, 2.0 s prove, 1.7 s verify**; ML-DSA-65 = **161.9 KB, 6.4 s prove, 5.0 s verify** (note slow **1.7 – 5.0 s server verification**, a major DoS concern!).
  - **Hekate** (native iPhone 14 Pro Max, binary tower fields + BaseFold): ML-DSA-65 example = **~1.34 s prove, ~1,577 KiB proof**—**but** relies on native ARM `PMULL` instructions that do **not** exist in browser WASM, so mobile Safari/Chrome speeds will degrade sharply.
  - **zkDilithium** (`ePrint 2023/414`): Used a *modified* Dilithium and its benchmarked Winterfell prototype **omitted zero knowledge** (unusable for anonymous voting as benchmarked).
- **Large custom circuit & formalization burden:** Implementing and formally verifying a complete FIPS 204 verifier inside a PQ-ZK circuit is 4×–5× heavier than a Merkle-path circuit.
- **Strict linkage discipline:** Revealing `C`, `r`, or `sig` at redemption instantly links the voter back to Signet's issuance record.

## Custom Engineering & Lean 4 Effort (`ministry-pq-blind-token` Option 4B)
- **Code:** ~3,500–6,000 LOC in-circuit ML-DSA verifier + ~1,500–2,200 LOC WASM/Signet/TS (**5,000–8,200 LOC** → **~75–140 frontier LLM hours**).
- **Lean 4:** ~4,000–7,000 LOC (circuit-to-FIPS-204 equivalence + commitment hiding/binding → **~110–210 frontier LLM hours**).
- **Total:** **~185–350 frontier LLM hours**.
