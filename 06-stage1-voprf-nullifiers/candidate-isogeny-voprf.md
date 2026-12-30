# Candidate: Isogeny / Group-Action VOPRF (`OPUS`, `Basso`, `Pedersen PKC 2026`, `PIVOT`)

## Overview
Construct a PQ VOPRF using **commutative isogeny group actions** (CSIDH-style) or specialized isogeny machinery—closest mathematically to classical Diffie-Hellman blinding ($g^{k \cdot r}$):

- **OPUS** (`ePrint 2023/639`): Commutative group-action OPRF (~24 KiB communication, ~3.0 s client + 5.7 s server at 128 input bits; **no key-pinning verification proof**).
- **Basso** (2024): Verifiable isogeny OPRF (2 messages, **1.9 MB** Fiat-Shamir or **8.7 MB** UC/Unruh at $\lambda = 128$).
- **Pedersen** (PKC 2026, `ePrint 2026/489`): First **threshold VOPRF** from isogeny group actions (verifies against public image of secret, robust $t$-of-$n$, estimated **62–124 KB** after preprocessing).
- **PIVOT** (`arXiv:2608.01390`, Aug 2026): Adds proactive share refresh at a stable public key under vectorization and one-more hidden-group-action assumptions.

*(Note: The separate **POKÉ** isogeny OPRF (`2024/624`) was withdrawn.)*

## The Case For Isogeny VOPRFs
- **Lowest bandwidth among dedicated PQ VOPRFs:** 24–124 KB online (comparable to or smaller than lattice VOPRFs).
- **Exact algebraic determinism (zero rounding error):** Unlike lattice rounding OPRFs, group-action evaluation is algebraically exact—no rounding divergence on a permanent dedup ledger.
- **Natural threshold & proactive refresh path (Pedersen / PIVOT):** Cleanest algebraic fit if you ever want a robust $t$-of-$n$ distributed Signet without server-count bandwidth blowup.

## Weaknesses, Risks & Honest Gaps
- **Subexponential quantum attacks (Kuperberg hidden-shift) & parameter uncertainty:** CSIDH does *not* enjoy exponential quantum security; CSIDH-512 has a <70-bit classical security estimate, and genuinely high-security CSIDH groups (128-bit quantum) drive latency to **tens of seconds** per evaluation.
- **High computational latency & zero production libraries:** OPUS already takes ~8.7 s on weak parameters; Pedersen PKC 2026 and PIVOT have **no validated PQ end-to-end latency measurements** and **no audited Rust/TS libraries** in late 2026.
- **Unsettled cryptanalytic ground:** Isogeny cryptography has seen major breaks (SIDH/SIKE, POKÉ withdrawal, early key-leaking isogeny OPRFs), making novel group-action assumptions much riskier to bet a permanent dedup namespace on than AES/SHA or NIST-vetted lattices.

## Fit Summary for Ministry
Worth monitoring academically for its clean threshold properties and exact determinism, **but not practically deployable in 2026** due to Kuperberg parameter latency and total lack of production Rust libraries.
