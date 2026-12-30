# Candidate: Short-Term Bridge — Keep Groth16 RLN (Hash-Only v3 Identity) While PQ Prover Matures

## Overview
Because Discreetly **already uses a Semaphore v3-style hash-only per-room identity** (no BabyJubJub public keys!) and **Groth16 is perfectly zero-knowledge**, keep Discreetly's existing audited `rlnjs` / Groth16 RLN circuit in production temporarily while immediately migrating HNDL-vulnerable layers (TLS `X25519MLKEM768`, Minister ML-DSA badges, Signet mTLS) and running real iOS Safari / 2 GB Android Chrome prototypes of ProveKit vs. Plonky3/Stwo/Binius64 before locking in a PQ RLN circuit.

## The Case For a Staged Groth16 Bridge
- **Honest threat-model alignment:** Recorded past Groth16 proofs **cannot** be retroactively deanonymized even by an unbounded quantum computer (perfect ZK, and Discreetly exposes no BabyJubJub public point). The quantum threat to Discreetly's RLN is **live proof forgery (soundness)** once a CRQC exists—not immediate Harvest-Now-Decrypt-Later!
- **Preserves best-in-class chat UX today:** 128–192 B proofs, 1–2 ms server verification, existing audited Circom circuits, zero mobile Safari crashes.
- **Prevents locking into an immature or slow PQ circuit:** Provides time to benchmark real hiding proofs on iOS Safari and watch ProveKit v1, Plonky3/Stwo hiding configs, and LaBRADOR/LatticeFold+ mature over 2027 without blocking the rest of the PQ migration.
- **Forces clean migration-seam design up front:** Lets you design versioned proof envelopes and unified logical-membership quotas so old and new proofs can never grant double spam quotas during cutover.

## Weaknesses, Risks & Honest Gaps
- **Does NOT achieve post-quantum soundness:** Leaves Discreetly vulnerable to room-membership forgery and unslashed spam once CRQCs arrive; retains a circuit-specific trusted setup.
- **Deferral risk:** A temporary bridge becomes permanent technical debt unless paired with concrete benchmark gates and a scheduled cutover milestone.
- **Not acceptable if your mandate is "zero classical crypto anywhere at launch":** Only viable as a phased rollout step, not as a final PQ end-state.

## Custom Engineering & Lean 4 Effort
- **Zero new RLN crypto code now**; ~200–400 LOC to add versioned proof envelopes and migration-ready schema seams in `@ministryofmany/rln` and Discreetly.
