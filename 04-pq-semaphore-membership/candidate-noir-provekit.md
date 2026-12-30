# Candidate: Noir + ProveKit (`worldfnd/provekit` — Spartan + WHIR)

## Overview
Write the PQ Semaphore circuit in **Noir** (stripping BabyJubJub EdDSA from existing `semaphore-noir` into a pure hash-based membership circuit), compile Noir ACIR → R1CS, and prove/verify using **ProveKit** (`worldfnd/provekit`, open-sourced by World Foundation), which runs **Spartan + WHIR** (a transparent, hash-based, post-quantum multilinear polynomial commitment scheme) over the 254-bit prime field `Fr` used **purely arithmetically** (no elliptic curve operations).

## The Case For Noir + ProveKit
- **Hiding (Zero-Knowledge) by default:** Unlike Plonky3, Stwo, and Binius64 (which default to non-hiding validity proofs), ProveKit's witness commitments use blinding univariates by default (`whir_r1cs.rs`).
- **Real production deployment & independent audit:** World Foundation deployed ProveKit v1 in production and had it **independently audited by Least Authority**—stronger real-world maturity than most 2026 PQ-ZK alternatives.
- **Proved soundness parameters (`main`):** Because WHIR's original up-to-capacity conjecture has counterexamples (`ePrint 2025/2046`), ProveKit `main` explicitly selects the **proved Johnson bound**, `security_level: 128`, and 10 grinding bits.
- **Fastest developer path & lowest custom-crypto risk:** Noir is a high-level circuit DSL (not hand-written Rust AIR tables), and existing `semaphore-noir` patterns cut circuit engineering and Lean 4 formalization effort by ~3× compared to custom AIRs.
- **Proven low-RAM mobile execution:** Measured on real phones for World's anonymous credential + OPRF circuit: **1.20 s on iPhone SE 3 native**, **12.68 s / ~145 MB RSS on a 2 GB RAM Moto E15 Android**, and **3.02 s on M4 Max desktop Chrome (16 workers)** with a 1.65 MB circuit payload.

## Weaknesses, Risks & Honest Gaps
- **Large proof sizes (~150 KB – 635+ KB):** World's measured proof was **635 KB** (smaller for a minimal Merkle-only Semaphore circuit, but still hundreds of KB). At 1 Mbps mobile uplink, uploading 635 KB takes ~5 seconds before verification even begins.
- **Missing real mobile *browser* benchmark:** Published phone timings are **native mobile**, and the Chrome 3.02 s run used 16 `SharedArrayBuffer` workers on an M4 Max. Single-threaded iOS Safari WASM proving time and peak RAM for a Ministry Semaphore circuit remain **unmeasured** and must be prototyped first.
- **Requires a compiled `.pkp` prover key download:** Unlike zero-key custom STARK AIRs, ProveKit ships a sparse-R1CS `.pkp` payload (~1.5–10 MB depending on circuit size).
- **Young v1 codebase still evolving:** CLI flags (`--witness-mode` on `main` vs. v1) and field transitions (BN254 `Fr` → Goldilocks/BabyBear/Skyscraper) are actively changing.

## Custom Engineering & Lean 4 Effort (`ministry-pq-semaphore` Option 1A)
- **Code:** ~250–350 LOC Noir + ~1,800–2,600 LOC Rust/WASM SDK & LeanIMT + ~600–900 LOC TS (**2,650–3,850 LOC** → **~25–45 frontier LLM hours**).
- **Lean 4:** ~1,500–2,500 LOC (Merkle inclusion, leaf uniqueness, nullifier determinism, circuit-to-spec equivalence → **~30–60 frontier LLM hours**).
- **Total:** **~55–105 frontier LLM hours**.
