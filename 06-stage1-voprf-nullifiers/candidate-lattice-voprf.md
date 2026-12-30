# Candidate: Dedicated Lattice VOPRF (`LeOPaRd`, `Beasley`, `Albrecht–Gür`)

## Overview
Replace RFC 9497 Ristretto255 with a dedicated two-message **lattice-based Verifiable OPRF** built from Module-LWE / Ring-LWR / Module-SIS assumptions paired with lattice zero-knowledge proofs replacing the Ristretto DLEQ proof. Key 2024–2026 constructions:

- **LeOPaRd** (`ePrint 2024/1615`, Dec 6, 2026 revision): 2-message malicious VOPRF (~128-bit profile $\kappa=64$: 113 KB one-time, 301 KB offline/query, 61.6 KB online **before** two estimated ~45 KB proofs ≈ **152 KB online**; latest revision adds slot-reuse guards and deterministic secret-seeded noise).
- **Beasley** (`ePrint 2026/2010`): Closest measured newer lattice client (single AVX2 core: 46.7 ms client / 9.8 ms verifier *excluding* polynomial commitment; headline **520 ms / 15.3 ms, 109 KB req, 75.4 KB proof, 113.7 MB RAM** including component estimates).
- **Albrecht–Gür** (ASIACRYPT 2024, `ePrint 2024/1459`): Analytical 2-message lattice VOPRF (~108 KB setup + 189 KB online at ~95-bit RLWE / $2^{16}$ queries; ~222 KB + 316 KB at ~167-bit / $2^{64}$ queries).

*(Also evaluated and flagged as **unsuitable** for Stage 1:* **Leap** `2025/333` & **Pool** `2025/1816` are **semi-honest only** with no key-pinning proof, and Leap has a **64-bit output** causing dedup collisions; **ADDG / Crypto Dark Matter** `2023/232` & `2026/2928` suffered a 26.3% verification-heuristic cheating break and a Nov 2026 $2^{67.3}$ key-recovery challenge against claimed 128-bit parameters.)

## The Case For a Dedicated Lattice VOPRF
- **Closest wire shape to RFC 9497:** Two-message request/response (~150–320 KB online—~50×–100× smaller than garbled AES-256 2PC!).
- **Preserves all three invariants mathematically:** Blind input, unrevealable Signet secret, and pinned-key verifiability without needing hardware enclaves or multi-party operator committees.
- **Fast local computation once engineered:** Sub-second client/server math on commodity server x86_64 CPUs.

## Weaknesses, Risks & Honest Gaps
- **No audited, complete end-to-end Rust implementation exists in late 2026:** LeOPaRd provides parameter scripts (no full service timing); Beasley's Rust research code **omits the integrated server key-consistency proof** and must be reconciled with LeOPaRd's December 2026 revision.
- **Lattice rounding correctness error (dangerous for a permanent dedup ledger):** Rounding introduces a non-zero probability that two valid evaluations of the same anchor disagree (e.g., Beasley's illustrative $\kappa \ge 32$ gives ~$2^{-32}$ failure budget—material over large lifetime query counts; $\kappa \ge 64$ or higher is mandatory).
- **High cryptanalytic & proof-gap volatility:** Recent history shows subtle extraction gaps (ADDS straight-line extraction gap fixed in LeOPaRd), slot-reuse attacks, and parameter breaks (Dark Matter 2026). Building a bespoke lattice VOPRF from papers carries the highest risk of subtle soundness/key-leak bugs.
- **Stateful slot-consumption discipline (LeOPaRd):** Slot consumption must survive network retries, server crashes, and replicas without ever reusing noise/slots.

## Custom Engineering & Lean 4 Effort (`signet-pq-voprf` Option 3B)
- **Code:** ~8,500–13,500 LOC Rust (Module-LWE/SIS PRF, constant-time sampling, client & server lattice ZK proofs, transport/KATs → **~150–260 frontier LLM hours**).
- **Lean 4:** ~5,000–10,000 LOC (ring/norm/rounding correctness-error bounds & verification specs → **~150–320 frontier LLM hours**).
- **Total:** **~300–580 frontier LLM hours**, plus mandatory external academic-grade cryptographer audit.
